//! Pools de destino: balanceamento, descoberta e health check de cada pool do snapshot.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use pingora::http::RequestHeader;
use pingora::lb::health_check::{HttpHealthCheck, TcpHealthCheck};
use pingora::lb::selection::{Consistent, Random, RoundRobin};
use pingora::lb::{Backend, Backends, LoadBalancer};
use pms_contract::{
    Algorithm, BackendStatus, HcParams, HealthCheck, PoolStatus, Target, Timeouts,
    UpstreamProtocol, UpstreamTls,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time::MissedTickBehavior;
use uuid::Uuid;

use crate::discovery::SnapshotDiscovery;

/// Limite de backends examinados por escolha.
const MAX_SELECT_ITERATIONS: usize = 256;
/// Tempo máximo de espera pela confirmação de uma troca de destinos.
const SET_TARGETS_TIMEOUT: Duration = Duration::from_secs(10);
/// Intervalo entre duas resoluções dos destinos com nome DNS.
const DNS_REFRESH: Duration = Duration::from_secs(30);

/// Balanceador de um pool, no algoritmo escolhido.
///
/// Clonar devolve outra referência ao mesmo balanceador.
#[derive(Clone)]
pub enum LbKind {
    /// Alternância proporcional ao peso.
    RoundRobin(Arc<LoadBalancer<RoundRobin>>),
    /// Sorteio proporcional ao peso.
    Random(Arc<LoadBalancer<Random>>),
    /// Hash consistente da chave.
    IpHash(Arc<LoadBalancer<Consistent>>),
}

impl LbKind {
    /// Monta o balanceador do algoritmo pedido sobre um conjunto de backends.
    ///
    /// # Arguments
    /// * `algorithm` - Algoritmo de escolha.
    /// * `backends` - Conjunto de backends, com descoberta e health check já definidos.
    fn new(algorithm: Algorithm, backends: Backends) -> Self {
        match algorithm {
            Algorithm::RoundRobin => {
                LbKind::RoundRobin(Arc::new(LoadBalancer::from_backends(backends)))
            }
            Algorithm::Random => LbKind::Random(Arc::new(LoadBalancer::from_backends(backends))),
            Algorithm::IpHash => LbKind::IpHash(Arc::new(LoadBalancer::from_backends(backends))),
        }
    }

    /// Escolhe um backend habilitado e saudável.
    ///
    /// Não modifica a configuração do pool; no round-robin, avança o cursor interno.
    ///
    /// # Arguments
    /// * `key` - Chave do hash consistente; ignorada nos outros algoritmos.
    ///
    /// # Returns
    /// O backend escolhido; `None` quando nenhum está habilitado e saudável.
    pub fn select(&self, key: &[u8]) -> Option<Backend> {
        match self {
            LbKind::RoundRobin(lb) => lb.select(key, MAX_SELECT_ITERATIONS),
            LbKind::Random(lb) => lb.select(key, MAX_SELECT_ITERATIONS),
            LbKind::IpHash(lb) => lb.select(key, MAX_SELECT_ITERATIONS),
        }
    }

    /// Devolve o conjunto de backends e a saúde deles.
    ///
    /// Não modifica a instância.
    pub fn backends(&self) -> &Backends {
        match self {
            LbKind::RoundRobin(lb) => lb.backends(),
            LbKind::Random(lb) => lb.backends(),
            LbKind::IpHash(lb) => lb.backends(),
        }
    }

    /// Roda a descoberta e reconstrói a seleção.
    ///
    /// Modifica o balanceador: a lista de backends e a habilitação passam a refletir a
    /// descoberta. Se a descoberta falhar, nada muda.
    ///
    /// # Errors
    /// Erro do Pingora devolvido pela descoberta.
    ///
    /// # Preconditions
    /// Duas chamadas para o mesmo pool não podem se sobrepor; só a tarefa do pool e a
    /// criação do pool chamam esta função.
    async fn update(&self) -> pingora::Result<()> {
        match self {
            LbKind::RoundRobin(lb) => lb.update().await,
            LbKind::Random(lb) => lb.update().await,
            LbKind::IpHash(lb) => lb.update().await,
        }
    }
}

/// Visão de um pool usada pelo proxy e pelos streams.
pub struct PoolRuntime {
    /// Identificador do pool.
    pub id: Uuid,
    /// Nome exibido na interface e nas métricas.
    pub name: String,
    /// Balanceador do pool.
    pub lb: LbKind,
    /// TLS na conexão com o destino; `None` conecta em texto puro.
    pub upstream_tls: Option<UpstreamTls>,
    /// Protocolo HTTP falado com os destinos.
    pub protocol: UpstreamProtocol,
    /// Limites de tempo da conexão com o destino.
    pub timeouts: Timeouts,
    /// Fonte dos backends do pool.
    pub discovery: SnapshotDiscovery,
}

impl PoolRuntime {
    /// Descreve a saúde de cada backend do pool.
    ///
    /// Não modifica a instância.
    ///
    /// # Returns
    /// Um item por endereço resolvido; `target` repete o endereço resolvido quando
    /// nenhum destino atual o produz.
    pub fn status(&self) -> PoolStatus {
        let backends = self.lb.backends();
        let members = backends.get_backend();
        let statuses = members
            .iter()
            .map(|backend| {
                let resolved = backend.addr.to_string();
                let target = backend
                    .addr
                    .as_inet()
                    .and_then(|addr| self.discovery.target_of(addr))
                    .unwrap_or_else(|| resolved.clone());
                BackendStatus {
                    target,
                    resolved,
                    ready: backends.ready(backend),
                }
            })
            .collect();
        PoolStatus {
            pool_id: self.id,
            backends: statuses,
        }
    }
}

/// Mensagem para a tarefa de um pool.
enum PoolMsg {
    /// Troca os destinos e confirma depois de refazer a descoberta.
    SetTargets(Vec<Target>, oneshot::Sender<()>),
}

/// Um pool em execução: a especificação aplicada, a visão compartilhada e o canal da
/// tarefa que o mantém. Soltar o canal encerra a tarefa.
struct PoolHandle {
    spec: pms_contract::Pool,
    runtime: Arc<PoolRuntime>,
    tx: mpsc::Sender<PoolMsg>,
}

/// Conjunto dos pools em execução na instância.
#[derive(Default)]
pub struct PoolSet {
    pools: HashMap<Uuid, PoolHandle>,
}

impl PoolSet {
    /// Cria um conjunto vazio.
    pub fn new() -> Self {
        Self::default()
    }

    /// Devolve a visão de um pool em execução.
    ///
    /// Não modifica a instância.
    ///
    /// # Arguments
    /// * `id` - Identificador do pool.
    ///
    /// # Returns
    /// `None` quando o pool não está em execução.
    pub fn get(&self, id: &Uuid) -> Option<Arc<PoolRuntime>> {
        self.pools.get(id).map(|handle| handle.runtime.clone())
    }

    /// Diz quantos pools estão em execução.
    ///
    /// Não modifica a instância.
    pub fn len(&self) -> usize {
        self.pools.len()
    }

    /// Diz se não há pool em execução.
    ///
    /// Não modifica a instância.
    pub fn is_empty(&self) -> bool {
        self.pools.is_empty()
    }

    /// Leva o conjunto ao estado pedido.
    ///
    /// Modifica a instância: cria os pools novos, troca os destinos dos que só mudaram
    /// de destinos (a saúde conhecida é mantida), recria os que mudaram em qualquer
    /// outro campo (a saúde recomeça saudável) e encerra os ausentes de `desired`. Um
    /// pool cuja criação falha fica fora do conjunto; os demais são aplicados.
    ///
    /// # Arguments
    /// * `desired` - Todos os pools que devem existir.
    ///
    /// # Returns
    /// Uma linha por pool que não pôde ser criado; vazio quando tudo foi aplicado.
    ///
    /// # Preconditions
    /// Precisa rodar dentro de um runtime tokio, e uma chamada por vez.
    pub async fn reconcile(&mut self, desired: &[pms_contract::Pool]) -> Vec<String> {
        let mut errors = Vec::new();
        for spec in desired {
            if let Some(handle) = self.pools.get_mut(&spec.id) {
                if handle.spec == *spec {
                    continue;
                }
                let only_targets_differ = pms_contract::Pool {
                    targets: spec.targets.clone(),
                    ..handle.spec.clone()
                } == *spec;
                if only_targets_differ && set_targets(&handle.tx, spec.targets.clone()).await {
                    handle.spec = spec.clone();
                    continue;
                }
            }
            match create_pool(spec).await {
                Ok(handle) => {
                    self.pools.insert(spec.id, handle);
                }
                Err(e) => {
                    self.pools.remove(&spec.id);
                    errors.push(format!("pool {} ({}): {e}", spec.name, spec.id));
                }
            }
        }
        self.pools
            .retain(|id, _| desired.iter().any(|spec| &spec.id == id));
        errors
    }
}

/// Pede à tarefa de um pool que troque os destinos e espera a confirmação.
///
/// Não modifica nada diretamente; a troca é feita pela tarefa do pool.
///
/// # Arguments
/// * `tx` - Canal da tarefa do pool.
/// * `targets` - Nova lista completa de destinos.
///
/// # Returns
/// `true` quando a tarefa confirmou em até [`SET_TARGETS_TIMEOUT`]; `false` quando a
/// tarefa terminou ou não respondeu a tempo.
async fn set_targets(tx: &mpsc::Sender<PoolMsg>, targets: Vec<Target>) -> bool {
    let (ack_tx, ack_rx) = oneshot::channel();
    let exchange = async {
        tx.send(PoolMsg::SetTargets(targets, ack_tx)).await.ok()?;
        ack_rx.await.ok()
    };
    matches!(
        tokio::time::timeout(SET_TARGETS_TIMEOUT, exchange).await,
        Ok(Some(()))
    )
}

/// Cria um pool: faz a primeira descoberta e inicia a tarefa que o mantém.
///
/// Inicia uma tarefa tokio que vive até o canal do [`PoolHandle`] devolvido ser solto.
/// Em caso de erro, nenhuma tarefa é iniciada.
///
/// # Arguments
/// * `spec` - Pool como publicado no snapshot.
///
/// # Errors
/// Mensagem do Pingora quando o health check não pode ser montado ou a primeira
/// descoberta falha.
async fn create_pool(spec: &pms_contract::Pool) -> Result<PoolHandle, String> {
    let discovery = SnapshotDiscovery::new(spec.targets.clone());
    let mut backends = Backends::new(Box::new(discovery.clone()));
    let hc_interval =
        configure_health_check(&mut backends, spec).map_err(|e| format!("health check: {e}"))?;
    let lb = LbKind::new(spec.algorithm, backends);
    lb.update().await.map_err(|e| format!("descoberta: {e}"))?;

    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(pool_task(lb.clone(), discovery.clone(), rx, hc_interval));
    Ok(PoolHandle {
        spec: spec.clone(),
        runtime: Arc::new(PoolRuntime {
            id: spec.id,
            name: spec.name.clone(),
            lb,
            upstream_tls: spec.upstream_tls.clone(),
            protocol: spec.protocol,
            timeouts: spec.timeouts.clone(),
            discovery,
        }),
        tx,
    })
}

/// Instala em `backends` o health check descrito pelo pool.
///
/// Modifica `backends`: define o health check quando o pool pede um; com
/// [`HealthCheck::None`] nada muda. O health check HTTP fala o protocolo do pool.
///
/// # Arguments
/// * `backends` - Conjunto de backends ainda não entregue a um balanceador.
/// * `spec` - Pool como publicado no snapshot.
///
/// # Returns
/// O intervalo entre passadas, ou `None` quando o pool não tem health check.
///
/// # Errors
/// Erro do Pingora quando o caminho ou o `Host` do health check HTTP não forma uma
/// requisição válida.
fn configure_health_check(
    backends: &mut Backends,
    spec: &pms_contract::Pool,
) -> pingora::Result<Option<Duration>> {
    match &spec.health_check {
        HealthCheck::None => Ok(None),
        HealthCheck::Tcp { params } => {
            let timeout = hc_timeout(params);
            let mut hc = TcpHealthCheck::new();
            hc.consecutive_success = threshold(params.success_threshold);
            hc.consecutive_failure = threshold(params.fail_threshold);
            hc.peer_template.options.connection_timeout = Some(timeout);
            hc.peer_template.options.total_connection_timeout = Some(timeout);
            backends.set_health_check(hc);
            Ok(Some(hc_interval(params)))
        }
        HealthCheck::Http {
            params,
            path,
            host,
            expect_status,
        } => {
            let timeout = hc_timeout(params);
            let expect_status = *expect_status;
            let mut hc = HttpHealthCheck::new(host, spec.upstream_tls.is_some());
            hc.consecutive_success = threshold(params.success_threshold);
            hc.consecutive_failure = threshold(params.fail_threshold);
            hc.req = RequestHeader::build("GET", path.as_bytes(), None)?;
            hc.req.insert_header("Host", host.as_str())?;
            hc.validator = Some(Box::new(move |resp| {
                let status = resp.status.as_u16();
                if status == expect_status {
                    Ok(())
                } else {
                    Err(pingora::Error::explain(
                        pingora::ErrorType::HTTPStatus(status),
                        "status inesperado",
                    ))
                }
            }));
            hc.peer_template.options.connection_timeout = Some(timeout);
            hc.peer_template.options.total_connection_timeout = Some(timeout);
            hc.peer_template.options.read_timeout = Some(timeout);
            if let Some(tls) = &spec.upstream_tls {
                hc.peer_template.sni = tls.sni.clone();
                hc.peer_template.options.verify_cert = tls.verify;
                hc.peer_template.options.verify_hostname = tls.verify;
            }
            if spec.protocol == UpstreamProtocol::Http2 {
                hc.peer_template.options.set_http_version(2, 2);
            }
            backends.set_health_check(Box::new(hc));
            Ok(Some(hc_interval(params)))
        }
    }
}

/// Converte um limiar do snapshot para o tipo do Pingora, com mínimo de 1.
///
/// Não modifica nada.
fn threshold(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX).max(1)
}

/// Tempo máximo de uma verificação, com mínimo de 1 ms.
///
/// Não modifica nada.
fn hc_timeout(params: &HcParams) -> Duration {
    Duration::from_millis(u64::from(params.timeout_ms.max(1)))
}

/// Intervalo entre passadas de health check, com mínimo de 1 s.
///
/// Não modifica nada.
fn hc_interval(params: &HcParams) -> Duration {
    Duration::from_secs(u64::from(params.interval_secs.max(1)))
}

/// Mantém um pool até o canal ser fechado: aplica trocas de destinos, refaz a
/// resolução DNS e roda o health check.
///
/// Modifica o balanceador e a descoberta do pool. É a única chamadora de
/// [`LbKind::update`] e de `run_health_check` depois da criação, e trata um evento por
/// vez, de modo que essas chamadas nunca se sobrepõem.
///
/// # Arguments
/// * `lb` - Balanceador do pool.
/// * `discovery` - Fonte dos backends do pool.
/// * `rx` - Canal de mensagens; fechado, a tarefa termina.
/// * `hc_interval` - Intervalo entre passadas de health check; `None` não verifica.
async fn pool_task(
    lb: LbKind,
    discovery: SnapshotDiscovery,
    mut rx: mpsc::Receiver<PoolMsg>,
    hc_interval: Option<Duration>,
) {
    let mut dns_tick =
        tokio::time::interval_at(tokio::time::Instant::now() + DNS_REFRESH, DNS_REFRESH);
    dns_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // A primeira passada de health check acontece assim que a tarefa começa.
    let mut hc_tick = tokio::time::interval(hc_interval.unwrap_or(Duration::from_secs(3600)));
    hc_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            msg = rx.recv() => match msg {
                Some(PoolMsg::SetTargets(targets, ack)) => {
                    discovery.set_targets(targets);
                    if let Err(e) = lb.update().await {
                        log::error!("descoberta do pool falhou após troca de destinos: {e}");
                    }
                    // Quem pediu pode ter desistido de esperar; a troca já foi feita.
                    let _ = ack.send(());
                }
                None => break,
            },
            _ = dns_tick.tick(), if discovery.has_dns_targets() => {
                if let Err(e) = lb.update().await {
                    log::error!("descoberta periódica do pool falhou: {e}");
                }
            }
            _ = hc_tick.tick(), if hc_interval.is_some() => {
                lb.backends().run_health_check(true).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn target(address: &str, enabled: bool) -> Target {
        Target {
            address: address.to_string(),
            weight: 1,
            enabled,
        }
    }

    fn pool(id: u128, targets: Vec<Target>) -> pms_contract::Pool {
        pms_contract::Pool {
            id: Uuid::from_u128(id),
            name: format!("pool-{id}"),
            algorithm: Algorithm::RoundRobin,
            targets,
            upstream_tls: None,
            health_check: HealthCheck::None,
            timeouts: Timeouts {
                connect_ms: 1000,
                read_ms: 1000,
                write_ms: 1000,
                idle_ms: 1000,
            },
            protocol: pms_contract::UpstreamProtocol::Http1,
        }
    }

    /// Endereços devolvidos por `n` escolhas seguidas.
    fn selected(runtime: &PoolRuntime, n: usize) -> BTreeSet<String> {
        (0..n)
            .filter_map(|_| runtime.lb.select(b""))
            .map(|b| b.addr.to_string())
            .collect()
    }

    fn ready_of(status: &PoolStatus, resolved: &str) -> Option<bool> {
        status
            .backends
            .iter()
            .find(|b| b.resolved == resolved)
            .map(|b| b.ready)
    }

    #[tokio::test]
    async fn pools_cria_e_escolhe_entre_os_destinos() {
        let mut set = PoolSet::new();
        let spec = pool(
            1,
            vec![
                target("127.0.0.1:8001", true),
                target("127.0.0.1:8002", true),
            ],
        );
        assert!(set.reconcile(std::slice::from_ref(&spec)).await.is_empty());
        assert_eq!(set.len(), 1);

        let runtime = set.get(&spec.id).unwrap();
        assert_eq!(runtime.name, "pool-1");
        let status = runtime.status();
        assert_eq!(status.pool_id, spec.id);
        assert_eq!(status.backends.len(), 2);
        assert!(
            status
                .backends
                .iter()
                .all(|b| b.ready && b.target == b.resolved)
        );
        assert_eq!(
            selected(&runtime, 10),
            BTreeSet::from(["127.0.0.1:8001".to_string(), "127.0.0.1:8002".to_string()])
        );
    }

    #[tokio::test]
    async fn pools_troca_destinos_sem_recriar() {
        let mut set = PoolSet::new();
        let v1 = pool(1, vec![target("127.0.0.1:8001", true)]);
        set.reconcile(std::slice::from_ref(&v1)).await;
        let before = set.get(&v1.id).unwrap();

        let v2 = pool(
            1,
            vec![
                target("127.0.0.1:8002", true),
                target("127.0.0.1:8003", true),
            ],
        );
        assert!(set.reconcile(std::slice::from_ref(&v2)).await.is_empty());
        let after = set.get(&v1.id).unwrap();

        assert!(Arc::ptr_eq(&before, &after));
        assert_eq!(
            selected(&before, 10),
            BTreeSet::from(["127.0.0.1:8002".to_string(), "127.0.0.1:8003".to_string()])
        );
        assert_eq!(ready_of(&after.status(), "127.0.0.1:8001"), None);

        // Reaplicar o mesmo estado não muda nada.
        assert!(set.reconcile(&[v2]).await.is_empty());
        assert!(Arc::ptr_eq(&before, &set.get(&v1.id).unwrap()));
    }

    #[tokio::test]
    async fn pools_recria_quando_outro_campo_muda() {
        let mut set = PoolSet::new();
        let v1 = pool(1, vec![target("127.0.0.1:8001", true)]);
        set.reconcile(std::slice::from_ref(&v1)).await;
        let before = set.get(&v1.id).unwrap();

        let mut v2 = v1.clone();
        v2.algorithm = Algorithm::IpHash;
        v2.timeouts.connect_ms = 5;
        assert!(set.reconcile(&[v2.clone()]).await.is_empty());
        let after = set.get(&v1.id).unwrap();

        assert!(!Arc::ptr_eq(&before, &after));
        assert_eq!(after.protocol, UpstreamProtocol::Http1);
        let mut v3 = v2.clone();
        v3.protocol = UpstreamProtocol::Http2;
        assert!(set.reconcile(&[v3]).await.is_empty());
        let http2 = set.get(&v1.id).unwrap();
        assert!(!Arc::ptr_eq(&after, &http2));
        assert_eq!(http2.protocol, UpstreamProtocol::Http2);
        assert!(matches!(after.lb, LbKind::IpHash(_)));
        assert_eq!(after.timeouts.connect_ms, 5);
        assert_eq!(
            selected(&after, 3),
            BTreeSet::from(["127.0.0.1:8001".to_string()])
        );
    }

    #[tokio::test]
    async fn pools_destino_drenado_nao_e_escolhido() {
        let mut set = PoolSet::new();
        let v1 = pool(
            1,
            vec![
                target("127.0.0.1:8001", true),
                target("127.0.0.1:8002", true),
            ],
        );
        set.reconcile(std::slice::from_ref(&v1)).await;
        let runtime = set.get(&v1.id).unwrap();

        let v2 = pool(
            1,
            vec![
                target("127.0.0.1:8001", false),
                target("127.0.0.1:8002", true),
            ],
        );
        set.reconcile(&[v2]).await;
        assert_eq!(
            selected(&runtime, 10),
            BTreeSet::from(["127.0.0.1:8002".to_string()])
        );
        let status = runtime.status();
        assert_eq!(ready_of(&status, "127.0.0.1:8001"), Some(false));
        assert_eq!(ready_of(&status, "127.0.0.1:8002"), Some(true));

        let v3 = pool(
            1,
            vec![
                target("127.0.0.1:8001", false),
                target("127.0.0.1:8002", false),
            ],
        );
        set.reconcile(&[v3]).await;
        assert!(runtime.lb.select(b"").is_none());

        let v4 = pool(
            1,
            vec![
                target("127.0.0.1:8001", true),
                target("127.0.0.1:8002", false),
            ],
        );
        set.reconcile(&[v4]).await;
        assert_eq!(
            selected(&runtime, 10),
            BTreeSet::from(["127.0.0.1:8001".to_string()])
        );
    }

    #[tokio::test]
    async fn pools_remove_os_ausentes() {
        let mut set = PoolSet::new();
        let a = pool(1, vec![target("127.0.0.1:8001", true)]);
        let b = pool(2, vec![target("127.0.0.1:8002", true)]);
        set.reconcile(&[a.clone(), b.clone()]).await;
        assert_eq!(set.len(), 2);

        assert!(set.reconcile(std::slice::from_ref(&b)).await.is_empty());
        assert!(set.get(&a.id).is_none());
        assert!(set.get(&b.id).is_some());

        set.reconcile(&[]).await;
        assert!(set.is_empty());
    }

    #[tokio::test]
    async fn pools_resolve_nome_dns_localhost() {
        let mut set = PoolSet::new();
        let spec = pool(1, vec![target("localhost:8080", true)]);
        assert!(set.reconcile(std::slice::from_ref(&spec)).await.is_empty());
        let runtime = set.get(&spec.id).unwrap();

        assert!(runtime.discovery.has_dns_targets());
        let status = runtime.status();
        assert!(!status.backends.is_empty());
        for backend in &status.backends {
            assert_eq!(backend.target, "localhost:8080");
            let addr: std::net::SocketAddr = backend.resolved.parse().unwrap();
            assert!(addr.ip().is_loopback());
            assert_eq!(addr.port(), 8080);
            assert!(backend.ready);
        }
        assert!(runtime.lb.select(b"").is_some());
    }

    #[tokio::test]
    async fn pools_nome_que_nao_resolve_fica_sem_backends() {
        let mut set = PoolSet::new();
        let spec = pool(1, vec![target("nao-existe.invalid:80", true)]);
        assert!(set.reconcile(std::slice::from_ref(&spec)).await.is_empty());
        let runtime = set.get(&spec.id).unwrap();
        assert!(runtime.status().backends.is_empty());
        assert!(runtime.lb.select(b"").is_none());
    }

    #[tokio::test]
    async fn pools_health_check_tcp_tira_destino_morto() {
        let alive = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let alive_addr = alive.local_addr().unwrap().to_string();
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap().to_string();
        drop(dead);

        let mut spec = pool(1, vec![target(&alive_addr, true), target(&dead_addr, true)]);
        spec.health_check = HealthCheck::Tcp {
            params: HcParams {
                interval_secs: 1,
                timeout_ms: 500,
                fail_threshold: 1,
                success_threshold: 1,
            },
        };
        let mut set = PoolSet::new();
        assert!(set.reconcile(std::slice::from_ref(&spec)).await.is_empty());
        let runtime = set.get(&spec.id).unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while ready_of(&runtime.status(), &dead_addr) != Some(false) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "destino morto continua pronto: {:?}",
                runtime.status()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(ready_of(&runtime.status(), &alive_addr), Some(true));
        assert_eq!(selected(&runtime, 10), BTreeSet::from([alive_addr]));
    }
}
