//! Streams TCP: uma porta de escuta por stream, encaminhada a um destino do pool.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use pms_contract::StreamError;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::metrics::Metrics;
use crate::state::{Runtime, StatusBoard};
use crate::sync::DesiredStreams;

/// Intervalo entre tentativas de abrir as portas que falharam.
const RETRY_INTERVAL: Duration = Duration::from_secs(10);
/// Conexões simultâneas aceitas por stream.
const MAX_CONNECTIONS_PER_STREAM: usize = 10_000;
/// Tempo ocioso até o primeiro keepalive TCP.
const KEEPALIVE_TIME: Duration = Duration::from_secs(60);
/// Pausa depois de uma falha de `accept`, para não girar em falso.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// Serviço de segundo plano que mantém as portas de stream iguais às da configuração
/// corrente. As portas pertencem a este serviço, não ao servidor Pingora, que só cria
/// listeners antes de iniciar.
pub struct StreamSupervisor {
    board: Arc<StatusBoard>,
    desired_rx: watch::Receiver<DesiredStreams>,
    metrics: Metrics,
}

/// Portas abertas e erros de abertura, por stream.
#[derive(Default)]
struct Listeners {
    /// Stream em escuta: a porta e a tarefa que aceita conexões nela.
    running: HashMap<Uuid, (u16, JoinHandle<()>)>,
    /// Stream cuja porta não abriu na última tentativa.
    errors: HashMap<Uuid, StreamError>,
}

impl StreamSupervisor {
    /// Cria o supervisor.
    ///
    /// # Arguments
    /// * `board` - Estado da instância: fonte da configuração corrente e destino dos
    ///   erros de abertura de porta.
    /// * `desired_rx` - Canal com a lista de streams de cada snapshot aplicado.
    /// * `metrics` - Métricas atualizadas a cada reconciliação.
    pub fn new(
        board: Arc<StatusBoard>,
        desired_rx: watch::Receiver<DesiredStreams>,
        metrics: Metrics,
    ) -> Self {
        StreamSupervisor {
            board,
            desired_rx,
            metrics,
        }
    }

    /// Leva as portas abertas ao estado pedido.
    ///
    /// Modifica `listeners`: fecha a porta dos streams ausentes de `desired` ou com
    /// porta diferente (e espera o fechamento), e tenta abrir a dos que não estão em
    /// escuta. Publica os erros de abertura no relatório de estado e na métrica
    /// `pms_edge_stream_bind_errors`, e avisa o relatório quando eles mudam. Conexões
    /// já aceitas não são interrompidas.
    ///
    /// # Arguments
    /// * `listeners` - Portas abertas e erros conhecidos.
    /// * `desired` - Todos os streams que devem estar em escuta.
    async fn reconcile(&self, listeners: &mut Listeners, desired: &DesiredStreams) {
        let wanted: HashMap<Uuid, u16> = desired.iter().copied().collect();

        let stale: Vec<Uuid> = listeners
            .running
            .iter()
            .filter(|(id, (port, task))| wanted.get(*id) != Some(port) || task.is_finished())
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            if let Some((_, task)) = listeners.running.remove(&id) {
                task.abort();
                // A porta só fecha quando a tarefa termina de fato.
                let _ = task.await;
            }
        }

        let before = listeners.errors.clone();
        listeners.errors.retain(|id, _| wanted.contains_key(id));
        for (id, port) in &wanted {
            if listeners.running.contains_key(id) {
                continue;
            }
            match TcpListener::bind(("0.0.0.0", *port)).await {
                Ok(listener) => {
                    let task =
                        tokio::spawn(accept_loop(listener, *id, self.board.runtime().clone()));
                    listeners.running.insert(*id, (*port, task));
                    listeners.errors.remove(id);
                }
                Err(e) => {
                    log::warn!("stream {id}: porta {port} não abriu: {e}");
                    listeners.errors.insert(
                        *id,
                        StreamError {
                            stream_id: *id,
                            listen_port: *port,
                            error: e.to_string(),
                        },
                    );
                }
            }
        }

        if listeners.errors != before {
            self.board
                .set_stream_errors(listeners.errors.values().cloned().collect());
            self.metrics.set_stream_bind_errors(listeners.errors.len());
            self.board.notify_changed();
        }
    }
}

#[async_trait]
impl BackgroundService for StreamSupervisor {
    /// Abre e fecha portas conforme a configuração muda, até o desligamento.
    ///
    /// Modifica as portas de escuta do processo e os erros de stream do relatório de
    /// estado. Reconcilia a cada snapshot aplicado e a cada [`RETRY_INTERVAL`], para
    /// tentar de novo as portas que falharam. No desligamento, fecha todas as portas.
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut desired_rx = self.desired_rx.clone();
        let mut listeners = Listeners::default();
        let mut retry = tokio::time::interval(RETRY_INTERVAL);
        retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            let desired = desired_rx.borrow_and_update().clone();
            self.reconcile(&mut listeners, &desired).await;
            tokio::select! {
                _ = shutdown.changed() => break,
                changed = desired_rx.changed() => {
                    if changed.is_err() {
                        // O serviço de sincronização terminou; nada mais vai mudar.
                        let _ = shutdown.changed().await;
                        break;
                    }
                }
                _ = retry.tick() => {}
            }
        }
        for (_, (_, task)) in listeners.running.drain() {
            task.abort();
        }
    }
}

/// Aceita conexões na porta de um stream até a tarefa ser abortada.
///
/// Inicia uma tarefa por conexão aceita, até [`MAX_CONNECTIONS_PER_STREAM`]
/// simultâneas; acima disso a conexão é fechada na hora. Abortar esta tarefa fecha a
/// porta e não interrompe as conexões já aceitas.
///
/// # Arguments
/// * `listener` - Porta do stream.
/// * `stream_id` - Stream a que a porta pertence.
/// * `runtime` - Configuração corrente, consultada a cada conexão.
async fn accept_loop(listener: TcpListener, stream_id: Uuid, runtime: Arc<Runtime>) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS_PER_STREAM));
    loop {
        match listener.accept().await {
            Ok((conn, peer)) => match permits.clone().try_acquire_owned() {
                Ok(permit) => {
                    let runtime = runtime.clone();
                    tokio::spawn(async move {
                        handle(conn, peer, stream_id, &runtime).await;
                        drop(permit);
                    });
                }
                Err(_) => {
                    log::warn!("stream {stream_id}: limite de conexões atingido, recusando {peer}");
                }
            },
            Err(e) => {
                log::warn!("stream {stream_id}: accept falhou: {e}");
                tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
            }
        }
    }
}

/// Encaminha uma conexão aceita a um destino do pool do stream e copia os bytes nos
/// dois sentidos até um dos lados fechar.
///
/// Abre uma conexão TCP com o destino e liga keepalive nos dois sockets. A conexão do
/// cliente é fechada sem resposta quando o stream saiu da configuração, nenhum destino
/// está habilitado e saudável, ou o destino não conecta dentro de `connect_ms` do pool.
/// O TLS de destino do pool não se aplica: os bytes passam como chegam.
///
/// # Arguments
/// * `conn` - Conexão do cliente.
/// * `peer` - Endereço do cliente; o IP é a chave do hash consistente.
/// * `stream_id` - Stream que aceitou a conexão.
/// * `runtime` - Configuração corrente.
async fn handle(mut conn: TcpStream, peer: SocketAddr, stream_id: Uuid, runtime: &Runtime) {
    let Some(pool) = runtime
        .load()
        .streams
        .get(&stream_id)
        .map(|route| route.pool.clone())
    else {
        return;
    };
    let key = match peer.ip().to_canonical() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    let Some(addr) = pool
        .lb
        .select(&key)
        .and_then(|backend| backend.addr.as_inet().copied())
    else {
        log::warn!("stream {stream_id}: nenhum destino saudável para {peer}");
        return;
    };
    let connect_timeout = Duration::from_millis(u64::from(pool.timeouts.connect_ms));
    let mut upstream = match tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(upstream)) => upstream,
        Ok(Err(e)) => {
            log::warn!("stream {stream_id}: conexão com {addr} falhou: {e}");
            return;
        }
        Err(_) => {
            log::warn!("stream {stream_id}: conexão com {addr} passou de {connect_timeout:?}");
            return;
        }
    };

    let keepalive = socket2::TcpKeepalive::new().with_time(KEEPALIVE_TIME);
    for socket in [&conn, &upstream] {
        if let Err(e) = socket2::SockRef::from(socket).set_tcp_keepalive(&keepalive) {
            log::warn!("stream {stream_id}: keepalive não pôde ser ligado: {e}");
        }
    }
    // Erro aqui é o fim normal de uma conexão interrompida por um dos lados.
    if let Err(e) = tokio::io::copy_bidirectional(&mut conn, &mut upstream).await {
        log::debug!("stream {stream_id}: conexão {peer} -> {addr} terminou: {e}");
    }
}
