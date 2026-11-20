//! Túneis da Cloudflare: um processo `cloudflared` por túnel da configuração corrente.

use std::collections::HashMap;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use pms_contract::{TunnelProcess, TunnelSpec};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use uuid::Uuid;

use crate::state::StatusBoard;
use crate::sync::DesiredTunnels;

/// Primeira espera antes de iniciar de novo um `cloudflared` que terminou.
const RESTART_MIN: Duration = Duration::from_secs(1);
/// Maior espera antes de iniciar de novo um `cloudflared` que terminou.
const RESTART_MAX: Duration = Duration::from_secs(60);
/// Tempo em execução a partir do qual a espera de nova partida volta a [`RESTART_MIN`].
const STABLE_RUN: Duration = Duration::from_secs(60);
/// Intervalo entre tentativas quando o binário do `cloudflared` não existe.
const MISSING_BINARY_RETRY: Duration = Duration::from_secs(60);
/// Espera entre o SIGTERM e o kill de um `cloudflared` que está sendo parado.
const STOP_GRACE: Duration = Duration::from_secs(10);
/// Espera pelo fim da saída de erro depois que o processo termina.
const STDERR_DRAIN: Duration = Duration::from_secs(1);
/// Porta TLS em que o `cloudflared` procura a instância, em 127.0.0.1.
const TUNNEL_TLS_PORT: u16 = 443;
/// Problema de aplicação relatado quando há túneis e a porta TLS não é [`TUNNEL_TLS_PORT`].
const TLS_PORT_NOTE: &str = "túnel exige a porta TLS 443 em 127.0.0.1";
/// Número do sinal SIGTERM no Linux.
const SIGTERM: i32 = 15;

unsafe extern "C" {
    /// `kill(2)` da biblioteca C: envia o sinal `sig` ao processo `pid`.
    ///
    /// Modifica o processo de destino conforme o sinal; não toca a memória do chamador.
    /// Devolve 0 no sucesso e -1 quando o processo não existe ou não pode ser sinalizado.
    safe fn kill(pid: i32, sig: i32) -> i32;
}

/// Serviço de segundo plano que mantém um processo `cloudflared` em execução para cada
/// túnel da configuração corrente e publica o estado de cada um no relatório.
pub struct TunnelSupervisor {
    board: Arc<StatusBoard>,
    desired_rx: watch::Receiver<DesiredTunnels>,
    launch: Arc<Launch>,
    tls_port: u16,
}

/// Como iniciar um `cloudflared`.
struct Launch {
    /// Binário executado; um nome sem barra é procurado no `PATH`.
    binary: PathBuf,
    /// Valor de `HOME` do processo.
    home: PathBuf,
}

/// Processo de um túnel acompanhado pelo supervisor.
struct Connector {
    /// Token com que o processo foi iniciado.
    token: String,
    /// Pede à tarefa que pare o processo; descartar o valor tem o mesmo efeito.
    stop: oneshot::Sender<()>,
    /// Tarefa que inicia, acompanha e para o processo.
    task: JoinHandle<()>,
}

/// Mudança de estado enviada pela tarefa de um túnel ao supervisor.
struct Event {
    /// Partida que mudou de estado; eventos de partidas já encerradas são ignorados.
    generation: u64,
    /// Estado novo do processo.
    state: TunnelProcess,
}

/// `cloudflared` em execução e as tarefas que leem a saída dele.
struct Running {
    child: Child,
    /// Leitura da saída de erro; devolve a última linha lida.
    stderr: Option<JoinHandle<Option<String>>>,
    /// Leitura da saída padrão.
    stdout: Option<JoinHandle<Option<String>>>,
}

impl TunnelSupervisor {
    /// Cria o supervisor.
    ///
    /// # Arguments
    /// * `board` - Estado da instância; recebe o estado dos processos e o problema da
    ///   porta TLS.
    /// * `desired_rx` - Canal com os túneis de cada snapshot aplicado.
    /// * `binary` - Binário do `cloudflared`; um nome sem barra é procurado no `PATH`.
    /// * `home` - Valor de `HOME` de cada processo: o diretório de estado da instância.
    /// * `tls_port` - Porta em que a instância atende HTTPS.
    pub fn new(
        board: Arc<StatusBoard>,
        desired_rx: watch::Receiver<DesiredTunnels>,
        binary: PathBuf,
        home: PathBuf,
        tls_port: u16,
    ) -> Self {
        TunnelSupervisor {
            board,
            desired_rx,
            launch: Arc::new(Launch { binary, home }),
            tls_port,
        }
    }

    /// Leva os processos ao estado pedido.
    ///
    /// Modifica `connectors` e `states`: para os processos dos túneis ausentes de
    /// `desired` ou cujo token mudou, esperando cada um terminar (até [`STOP_GRACE`] e
    /// o kill), e inicia a tarefa dos túneis sem processo, com o estado inicial
    /// `running: false`. Um túnel repetido em `desired` vale pela primeira ocorrência.
    /// Não publica nada no relatório.
    ///
    /// # Arguments
    /// * `connectors` - Processos acompanhados, por túnel.
    /// * `states` - Estado de cada túnel acompanhado, com a partida a que pertence.
    /// * `desired` - Todos os túneis que devem ter um processo.
    /// * `events` - Canal por onde as tarefas novas enviam as mudanças de estado.
    /// * `next_generation` - Contador das partidas; avança a cada tarefa iniciada.
    async fn reconcile(
        &self,
        connectors: &mut HashMap<Uuid, Connector>,
        states: &mut HashMap<Uuid, (u64, TunnelProcess)>,
        desired: &DesiredTunnels,
        events: &mpsc::UnboundedSender<(Uuid, Event)>,
        next_generation: &mut u64,
    ) {
        let mut wanted: HashMap<Uuid, &TunnelSpec> = HashMap::new();
        for spec in desired {
            wanted.entry(spec.id).or_insert(spec);
        }

        let stale: Vec<Uuid> = connectors
            .iter()
            .filter(|(id, connector)| {
                wanted
                    .get(*id)
                    .is_none_or(|spec| spec.token != connector.token)
            })
            .map(|(id, _)| *id)
            .collect();
        let mut stopping = Vec::with_capacity(stale.len());
        for id in stale {
            if let Some(connector) = connectors.remove(&id) {
                states.remove(&id);
                let _ = connector.stop.send(());
                stopping.push(connector.task);
            }
        }
        for task in stopping {
            let _ = task.await;
        }

        for (id, spec) in wanted {
            if connectors.contains_key(&id) {
                continue;
            }
            *next_generation += 1;
            let generation = *next_generation;
            let (stop_tx, stop_rx) = oneshot::channel();
            let task = tokio::spawn(run_connector(
                self.launch.clone(),
                id,
                generation,
                spec.token.clone(),
                events.clone(),
                stop_rx,
            ));
            connectors.insert(
                id,
                Connector {
                    token: spec.token.clone(),
                    stop: stop_tx,
                    task,
                },
            );
            states.insert(
                id,
                (
                    generation,
                    TunnelProcess {
                        tunnel_id: id,
                        running: false,
                        last_error: None,
                    },
                ),
            );
        }
    }

    /// Publica no relatório o estado dos processos e o problema da porta TLS.
    ///
    /// Modifica o relatório de estado e avisa que ele mudou, só quando o que seria
    /// publicado difere de `published`, que passa a guardar o novo conteúdo.
    ///
    /// # Arguments
    /// * `states` - Estado de cada túnel acompanhado.
    /// * `published` - Último conteúdo publicado: estados em ordem de túnel e problemas.
    fn publish(
        &self,
        states: &HashMap<Uuid, (u64, TunnelProcess)>,
        published: &mut (Vec<TunnelProcess>, Vec<String>),
    ) {
        let mut list: Vec<TunnelProcess> = states.values().map(|(_, s)| s.clone()).collect();
        list.sort_by_key(|s| s.tunnel_id);
        let notes = if !list.is_empty() && self.tls_port != TUNNEL_TLS_PORT {
            vec![TLS_PORT_NOTE.to_string()]
        } else {
            Vec::new()
        };
        if published.0 == list && published.1 == notes {
            return;
        }
        self.board.set_tunnel_states(list.clone());
        self.board.set_tunnel_notes(notes.clone());
        *published = (list, notes);
        self.board.notify_changed();
    }
}

#[async_trait]
impl BackgroundService for TunnelSupervisor {
    /// Inicia e para processos `cloudflared` conforme a configuração muda, até o
    /// desligamento.
    ///
    /// Modifica os processos filhos da instância e o estado dos túneis no relatório.
    /// Reconcilia a cada snapshot aplicado e publica cada mudança de estado de um
    /// processo assim que ela chega. No desligamento, para todos os processos: SIGTERM,
    /// espera de até [`STOP_GRACE`] e kill.
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut desired_rx = self.desired_rx.clone();
        let (events_tx, mut events_rx) = mpsc::unbounded_channel::<(Uuid, Event)>();
        let mut connectors: HashMap<Uuid, Connector> = HashMap::new();
        let mut states: HashMap<Uuid, (u64, TunnelProcess)> = HashMap::new();
        let mut published = (Vec::new(), Vec::new());
        let mut next_generation = 0_u64;
        let mut sync_open = true;
        let mut pending = true;

        loop {
            if pending {
                let desired = desired_rx.borrow_and_update().clone();
                self.reconcile(
                    &mut connectors,
                    &mut states,
                    &desired,
                    &events_tx,
                    &mut next_generation,
                )
                .await;
                self.publish(&states, &mut published);
                pending = false;
            }
            tokio::select! {
                _ = shutdown.changed() => break,
                changed = desired_rx.changed(), if sync_open => match changed {
                    Ok(()) => pending = true,
                    // O serviço de sincronização terminou; os túneis atuais seguem.
                    Err(_) => sync_open = false,
                },
                Some((id, event)) = events_rx.recv() => {
                    if let Some(entry) = states.get_mut(&id)
                        && entry.0 == event.generation
                    {
                        entry.1 = event.state;
                        self.publish(&states, &mut published);
                    }
                }
            }
        }

        let tasks: Vec<JoinHandle<()>> = connectors
            .into_values()
            .map(|connector| {
                let _ = connector.stop.send(());
                connector.task
            })
            .collect();
        for task in tasks {
            let _ = task.await;
        }
    }
}

/// Mantém o `cloudflared` de um túnel em execução até receber o pedido de parada.
///
/// Inicia o processo, envia por `events` cada mudança de estado e, quando ele termina,
/// inicia de novo depois de uma espera que dobra de [`RESTART_MIN`] a [`RESTART_MAX`] e
/// volta a [`RESTART_MIN`] depois de [`STABLE_RUN`] em execução. Binário ausente é
/// tentado de novo a cada [`MISSING_BINARY_RETRY`]. Com o pedido de parada (ou o
/// remetente descartado), para o processo em execução e termina. O token nunca entra
/// na linha de comando, no log nem em `last_error`.
///
/// # Arguments
/// * `launch` - Binário e `HOME` dos processos.
/// * `tunnel_id` - Túnel a que o processo pertence.
/// * `generation` - Partida enviada em cada evento.
/// * `token` - Token do túnel, entregue só por `TUNNEL_TOKEN`.
/// * `events` - Canal das mudanças de estado; falha no envio é ignorada.
/// * `stop` - Pedido de parada.
async fn run_connector(
    launch: Arc<Launch>,
    tunnel_id: Uuid,
    generation: u64,
    token: String,
    events: mpsc::UnboundedSender<(Uuid, Event)>,
    mut stop: oneshot::Receiver<()>,
) {
    let mut restart = RESTART_MIN;
    let mut last_error: Option<String> = None;
    let send = |running: bool, last_error: &Option<String>| {
        let _ = events.send((
            tunnel_id,
            Event {
                generation,
                state: TunnelProcess {
                    tunnel_id,
                    running,
                    last_error: last_error.clone(),
                },
            },
        ));
    };

    loop {
        let wait = match start_process(&launch, &token, tunnel_id) {
            Err(e) => {
                let missing = e.kind() == io::ErrorKind::NotFound;
                let message = if missing {
                    format!("cloudflared não encontrado em {}", launch.binary.display())
                } else {
                    format!("cloudflared não iniciou: {e}")
                };
                log::warn!("túnel {tunnel_id}: {message}");
                last_error = Some(message);
                send(false, &last_error);
                if missing {
                    MISSING_BINARY_RETRY
                } else {
                    next_wait(&mut restart)
                }
            }
            Ok(mut running) => {
                log::info!("túnel {tunnel_id}: cloudflared iniciado");
                send(true, &last_error);
                let started = Instant::now();
                tokio::select! {
                    status = running.child.wait() => {
                        let message = match status {
                            Ok(status) => {
                                let line = running.last_stderr_line().await;
                                describe_exit(status, line)
                            }
                            Err(e) => format!("falha ao acompanhar o cloudflared: {e}"),
                        };
                        running.abort_readers();
                        log::warn!("túnel {tunnel_id}: {message}");
                        last_error = Some(message);
                        send(false, &last_error);
                        if started.elapsed() >= STABLE_RUN {
                            restart = RESTART_MIN;
                        }
                        next_wait(&mut restart)
                    }
                    _ = &mut stop => {
                        running.terminate(tunnel_id).await;
                        return;
                    }
                }
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = &mut stop => return,
        }
    }
}

/// Devolve a espera atual antes de uma nova partida.
///
/// Modifica `restart`: a espera seguinte dobra, até [`RESTART_MAX`].
fn next_wait(restart: &mut Duration) -> Duration {
    let wait = *restart;
    *restart = (wait * 2).min(RESTART_MAX);
    wait
}

/// Inicia um `cloudflared` para o túnel, com a saída padrão e a de erro repassadas ao
/// log.
///
/// Cria um processo filho e duas tarefas de leitura. O processo recebe
/// `tunnel --no-autoupdate run` na linha de comando e um ambiente só com `TUNNEL_TOKEN`,
/// `NO_AUTOUPDATE=true`, `TUNNEL_LOGLEVEL=info`, `TUNNEL_METRICS` numa porta livre de
/// 127.0.0.1, `HOME` e o `PATH` da instância; nenhuma outra variável da instância chega
/// a ele. O processo morre com kill quando o [`Child`] é descartado.
///
/// # Arguments
/// * `launch` - Binário e `HOME`.
/// * `token` - Token do túnel.
/// * `tunnel_id` - Túnel, para as linhas de log.
///
/// # Errors
/// O erro de E/S de [`Command::spawn`] (`NotFound` quando o binário não existe) ou da
/// reserva da porta de métricas.
fn start_process(launch: &Launch, token: &str, tunnel_id: Uuid) -> io::Result<Running> {
    let metrics_port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let mut command = Command::new(&launch.binary);
    command.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    let mut child = command
        .args(["tunnel", "--no-autoupdate", "run"])
        .env("TUNNEL_TOKEN", token)
        .env("NO_AUTOUPDATE", "true")
        .env("TUNNEL_LOGLEVEL", "info")
        .env("TUNNEL_METRICS", format!("127.0.0.1:{metrics_port}"))
        .env("HOME", &launch.home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .map(|out| tokio::spawn(forward_lines(out, tunnel_id, token.to_string())));
    let stderr = child
        .stderr
        .take()
        .map(|err| tokio::spawn(forward_lines(err, tunnel_id, token.to_string())));
    Ok(Running {
        child,
        stderr,
        stdout,
    })
}

/// Repassa ao log, linha a linha, uma saída do `cloudflared` até ela fechar.
///
/// Escreve no log; guarda só a última linha. Bytes que não são UTF-8 viram o caractere
/// de substituição e o token, se aparecer, é trocado por `[token]`.
///
/// # Arguments
/// * `stream` - Saída padrão ou de erro do processo.
/// * `tunnel_id` - Túnel, para as linhas de log.
/// * `token` - Token do túnel, ocultado das linhas.
///
/// # Returns
/// A última linha não vazia lida, já sem o token; `None` quando não houve nenhuma.
async fn forward_lines(
    stream: impl AsyncRead + Unpin,
    tunnel_id: Uuid,
    token: String,
) -> Option<String> {
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::new();
    let mut last = None;
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf).await {
            Ok(0) => break,
            Ok(_) => {
                let line = redact(String::from_utf8_lossy(&buf).trim_end(), &token);
                if line.is_empty() {
                    continue;
                }
                log::info!("cloudflared {tunnel_id}: {line}");
                last = Some(line);
            }
            Err(e) => {
                log::warn!("cloudflared {tunnel_id}: leitura da saída falhou: {e}");
                break;
            }
        }
    }
    last
}

/// Troca as ocorrências do token por `[token]`.
///
/// Não modifica os argumentos.
///
/// # Returns
/// `line` sem o token; igual a `line` quando `token` é vazio.
fn redact(line: &str, token: &str) -> String {
    if token.is_empty() {
        line.to_string()
    } else {
        line.replace(token, "[token]")
    }
}

/// Descreve o fim de um `cloudflared`.
///
/// Não modifica os argumentos.
///
/// # Arguments
/// * `status` - Como o processo terminou.
/// * `line` - Última linha da saída de erro, já sem o token.
///
/// # Returns
/// O código de saída ou o sinal, seguido da linha quando há uma.
fn describe_exit(status: ExitStatus, line: Option<String>) -> String {
    let how = match (status.code(), status.signal()) {
        (Some(code), _) => format!("cloudflared terminou com código {code}"),
        (None, Some(signal)) => format!("cloudflared terminou pelo sinal {signal}"),
        (None, None) => "cloudflared terminou".to_string(),
    };
    match line {
        Some(line) => format!("{how}: {line}"),
        None => how,
    }
}

impl Running {
    /// Espera a saída de erro fechar e devolve a última linha dela.
    ///
    /// Modifica a instância: consome a tarefa de leitura da saída de erro. Espera até
    /// [`STDERR_DRAIN`]; passado esse prazo, a leitura é abortada.
    ///
    /// # Returns
    /// A última linha, já sem o token; `None` quando não houve nenhuma ou o prazo
    /// acabou.
    async fn last_stderr_line(&mut self) -> Option<String> {
        let mut task = self.stderr.take()?;
        match tokio::time::timeout(STDERR_DRAIN, &mut task).await {
            Ok(result) => result.ok().flatten(),
            Err(_) => {
                task.abort();
                None
            }
        }
    }

    /// Aborta as tarefas de leitura que ainda estão em curso.
    ///
    /// Modifica a instância: consome as tarefas de leitura.
    fn abort_readers(&mut self) {
        for task in [self.stdout.take(), self.stderr.take()]
            .into_iter()
            .flatten()
        {
            task.abort();
        }
    }

    /// Para o processo: SIGTERM, espera de até [`STOP_GRACE`] e, se ele não terminar,
    /// kill e espera.
    ///
    /// Consome a instância; o processo termina e é colhido, e as tarefas de leitura são
    /// abortadas. Escreve no log quando o kill é necessário.
    ///
    /// # Arguments
    /// * `tunnel_id` - Túnel, para o log.
    async fn terminate(mut self, tunnel_id: Uuid) {
        // `id` é `None` só depois de o processo ser colhido; até lá o PID não é reusado.
        if let Some(pid) = self.child.id().and_then(|pid| i32::try_from(pid).ok()) {
            kill(pid, SIGTERM);
        }
        if tokio::time::timeout(STOP_GRACE, self.child.wait())
            .await
            .is_err()
        {
            log::warn!("túnel {tunnel_id}: cloudflared não parou com SIGTERM; usando kill");
            let _ = self.child.kill().await;
        }
        self.abort_readers();
        log::info!("túnel {tunnel_id}: cloudflared parado");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_wait_dobra_ate_o_teto() {
        let mut restart = RESTART_MIN;
        let waits: Vec<u64> = (0..8).map(|_| next_wait(&mut restart).as_secs()).collect();
        assert_eq!(waits, vec![1, 2, 4, 8, 16, 32, 60, 60]);
    }

    #[test]
    fn redact_oculta_o_token() {
        assert_eq!(
            redact("erro com abc no meio abc", "abc"),
            "erro com [token] no meio [token]"
        );
        assert_eq!(redact("sem token", ""), "sem token");
    }

    #[test]
    fn describe_exit_traz_codigo_ou_sinal_e_a_linha() {
        assert_eq!(
            describe_exit(ExitStatus::from_raw(3 << 8), Some("falhou".to_string())),
            "cloudflared terminou com código 3: falhou"
        );
        assert_eq!(
            describe_exit(ExitStatus::from_raw(9), None),
            "cloudflared terminou pelo sinal 9"
        );
    }
}
