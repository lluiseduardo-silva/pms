//! Configuração em uso pela instância: o snapshot já transformado nas estruturas que o
//! proxy, o TLS e os streams consultam a cada conexão.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use arc_swap::{ArcSwap, Guard};
use ipnet::IpNet;
use pms_contract::{
    ClientIpHeader, HostAction, PathMatchKind, SCHEMA_VERSION, Snapshot, StatusReport, StreamError,
    TunnelProcess, TunnelSpec, wildcard_key,
};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::access::{CompiledAccessList, parse_net};
use crate::pools::{PoolRuntime, PoolSet};
use crate::tls::CertEntry;

/// Configuração corrente da instância, trocada de forma atômica a cada snapshot.
pub struct Runtime {
    current: ArcSwap<Compiled>,
}

impl Runtime {
    /// Cria o estado inicial, sem snapshot aplicado.
    pub fn empty() -> Self {
        Runtime {
            current: ArcSwap::from_pointee(Compiled::empty()),
        }
    }

    /// Empresta a configuração corrente para uma consulta curta.
    ///
    /// Não modifica a instância.
    pub fn load(&self) -> Guard<Arc<Compiled>> {
        self.current.load()
    }

    /// Devolve uma referência própria à configuração corrente, para quem a mantém por
    /// toda uma requisição.
    ///
    /// Não modifica a instância.
    pub fn load_full(&self) -> Arc<Compiled> {
        self.current.load_full()
    }

    /// Substitui a configuração corrente.
    ///
    /// Modifica a instância de forma atômica; quem já carregou a configuração anterior
    /// continua com ela.
    ///
    /// # Arguments
    /// * `compiled` - Nova configuração.
    pub fn store(&self, compiled: Arc<Compiled>) {
        self.current.store(compiled);
    }

    /// Devolve a versão do snapshot em uso; `None` antes do primeiro.
    ///
    /// Não modifica a instância.
    pub fn version(&self) -> Option<i64> {
        self.current.load().version
    }
}

/// Tudo o que compõe o relatório de estado da instância.
///
/// Reúne a configuração corrente com o que não faz parte dela: as portas de stream que
/// não abriram, o estado dos processos dos túneis e os problemas da última tentativa de
/// aplicar um snapshot.
pub struct StatusBoard {
    runtime: Arc<Runtime>,
    /// Streams cuja porta não pôde ser aberta.
    stream_errors: Mutex<Vec<StreamError>>,
    /// Estado do processo `cloudflared` de cada túnel, em ordem de `tunnel_id`.
    tunnel_states: Mutex<Vec<TunnelProcess>>,
    /// Problemas que impedem os túneis de alcançar a instância.
    tunnel_notes: Mutex<Vec<String>>,
    /// Problemas da última tentativa de aplicar um snapshot que não estão em
    /// [`Compiled::apply_errors`] (formato recusado, falha ao gravar em disco).
    apply_notes: Mutex<Vec<String>>,
    /// Sinal de que o relatório mudou e vale enviá-lo sem esperar o intervalo.
    changed: Notify,
}

impl StatusBoard {
    /// Cria o quadro sem erros registrados.
    ///
    /// # Arguments
    /// * `runtime` - Configuração corrente da instância.
    pub fn new(runtime: Arc<Runtime>) -> Self {
        StatusBoard {
            runtime,
            stream_errors: Mutex::new(Vec::new()),
            tunnel_states: Mutex::new(Vec::new()),
            tunnel_notes: Mutex::new(Vec::new()),
            apply_notes: Mutex::new(Vec::new()),
            changed: Notify::new(),
        }
    }

    /// Avisa que o relatório mudou.
    ///
    /// Modifica a instância: a espera em curso de [`StatusBoard::changed`] termina; se
    /// não houver nenhuma, a próxima termina de imediato. Avisos repetidos antes de
    /// uma espera contam como um só.
    pub fn notify_changed(&self) {
        self.changed.notify_one();
    }

    /// Espera o próximo aviso de [`StatusBoard::notify_changed`].
    ///
    /// Modifica a instância: consome o aviso pendente.
    ///
    /// # Preconditions
    /// Só uma tarefa por vez deve esperar; cada aviso acorda uma única espera.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    /// Devolve a configuração corrente da instância.
    ///
    /// Não modifica a instância.
    pub fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    /// Substitui a lista de streams cuja porta não abriu.
    ///
    /// Modifica a instância; o relatório seguinte já traz a lista nova.
    ///
    /// # Arguments
    /// * `errors` - Lista completa; vazia quando todas as portas abriram.
    pub fn set_stream_errors(&self, mut errors: Vec<StreamError>) {
        errors.sort_by_key(|e| e.stream_id);
        *lock(&self.stream_errors) = errors;
    }

    /// Substitui o estado dos processos dos túneis.
    ///
    /// Modifica a instância; o relatório seguinte já traz a lista nova, em ordem de
    /// `tunnel_id`.
    ///
    /// # Arguments
    /// * `states` - Lista completa; vazia quando não há túneis.
    pub fn set_tunnel_states(&self, mut states: Vec<TunnelProcess>) {
        states.sort_by_key(|s| s.tunnel_id);
        *lock(&self.tunnel_states) = states;
    }

    /// Substitui os problemas que impedem os túneis de alcançar a instância.
    ///
    /// Modifica a instância; o relatório seguinte já traz a lista nova em
    /// `apply_errors`.
    ///
    /// # Arguments
    /// * `notes` - Lista completa; vazia quando não há problema.
    pub fn set_tunnel_notes(&self, notes: Vec<String>) {
        *lock(&self.tunnel_notes) = notes;
    }

    /// Substitui os problemas da última tentativa de aplicar um snapshot.
    ///
    /// Modifica a instância; o relatório seguinte já traz a lista nova.
    ///
    /// # Arguments
    /// * `notes` - Lista completa; vazia quando a última tentativa não teve problema.
    pub fn set_apply_notes(&self, notes: Vec<String>) {
        *lock(&self.apply_notes) = notes;
    }

    /// Põe uma configuração em uso junto com os problemas da tentativa que a aplicou.
    ///
    /// Modifica a instância: troca a configuração corrente e substitui os problemas da
    /// última tentativa. Um relatório de [`StatusBoard::report`] traz as duas partes de
    /// antes da chamada ou as duas de depois, nunca uma de cada. As requisições em curso
    /// seguem com a configuração anterior.
    ///
    /// # Arguments
    /// * `compiled` - Configuração que passa a valer.
    /// * `notes` - Problemas da tentativa; vazia quando não houve nenhum.
    pub fn install(&self, compiled: Arc<Compiled>, notes: Vec<String>) {
        // A troca acontece com a trava de `apply_notes` tomada, a mesma que `report`
        // segura enquanto lê a configuração.
        let mut apply_notes = lock(&self.apply_notes);
        self.runtime.store(compiled);
        *apply_notes = notes;
    }

    /// Monta o relatório de estado completo da instância neste instante.
    ///
    /// Não modifica a instância.
    ///
    /// # Returns
    /// Relatório com os pools em ordem de `pool_id`, os erros de stream em ordem de
    /// `stream_id`, os processos dos túneis em ordem de `tunnel_id` e, em
    /// `apply_errors`, os itens descartados do snapshot em uso seguidos dos problemas da
    /// última tentativa de aplicação e dos problemas dos túneis; `applied_version` é 0
    /// antes do primeiro snapshot. A configuração e os problemas da tentativa são os de
    /// um mesmo instante, mesmo com [`StatusBoard::install`] em andamento.
    pub fn report(&self) -> StatusReport {
        let (compiled, notes) = {
            let notes = lock(&self.apply_notes);
            (self.runtime.load_full(), notes.clone())
        };
        let mut pools: Vec<_> = compiled.pools.values().map(|p| p.status()).collect();
        pools.sort_by_key(|p| p.pool_id);
        let mut apply_errors = compiled.apply_errors.clone();
        apply_errors.extend(notes);
        apply_errors.extend(lock(&self.tunnel_notes).iter().cloned());
        StatusReport {
            schema: SCHEMA_VERSION,
            applied_version: compiled.version.unwrap_or(0),
            pools,
            stream_errors: lock(&self.stream_errors).clone(),
            apply_errors,
            traffic: Vec::new(),
            tunnels: lock(&self.tunnel_states).clone(),
        }
    }
}

/// Trava um mutex mesmo que outra thread tenha entrado em pânico com ele travado.
///
/// Não modifica o valor; o chamador modifica pelo guard devolvido.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Um snapshot transformado para consulta.
pub struct Compiled {
    /// Versão do snapshot; `None` quando nenhum foi aplicado.
    pub version: Option<i64>,
    /// Rota de cada domínio; a chave é o domínio exato ou `*.sufixo`.
    pub hosts: HashMap<String, Arc<HostRoute>>,
    /// Certificado de cada domínio, com as mesmas chaves de `hosts`. Domínio ausente
    /// recebe o certificado padrão da instância.
    pub certs: HashMap<String, Arc<CertEntry>>,
    /// Pools do snapshot que estão em execução.
    pub pools: HashMap<Uuid, Arc<PoolRuntime>>,
    /// Streams TCP do snapshot.
    pub streams: HashMap<Uuid, StreamRoute>,
    /// Desafios ACME HTTP-01: token para key authorization.
    pub http01: HashMap<String, String>,
    /// Itens do snapshot que foram descartados, uma linha por item.
    pub apply_errors: Vec<String>,
    /// Proxies confiáveis do snapshot.
    pub trusted: TrustedNets,
    /// Túneis da Cloudflare que a instância deve manter conectados, como vieram no
    /// snapshot.
    pub tunnels: Vec<TunnelSpec>,
    /// Redes que alcançam os hosts de túnel sem passar pelo túnel.
    pub tunnel_direct: Vec<IpNet>,
}

/// Proxies confiáveis prontos para consulta.
///
/// O padrão não tem nenhuma rede: ninguém é confiável.
#[derive(Debug, Clone, Default)]
pub struct TrustedNets {
    /// Redes cujos endereços são proxies confiáveis.
    nets: Vec<IpNet>,
    /// Cabeçalho que traz o endereço do cliente quando quem conecta é confiável.
    header: ClientIpHeader,
}

impl TrustedNets {
    /// Cria o conjunto a partir de redes já interpretadas.
    ///
    /// # Arguments
    /// * `nets` - Redes confiáveis; vazia desliga o recurso.
    /// * `header` - Cabeçalho lido quando quem conecta está numa das redes.
    pub fn new(nets: Vec<IpNet>, header: ClientIpHeader) -> Self {
        TrustedNets { nets, header }
    }

    /// Diz se não há nenhuma rede confiável.
    ///
    /// Não modifica a instância.
    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    /// Diz se um endereço pertence a uma das redes confiáveis.
    ///
    /// Não modifica a instância.
    ///
    /// # Arguments
    /// * `ip` - Endereço consultado; um IPv4 mapeado em IPv6 é comparado como IPv4.
    ///
    /// # Returns
    /// `true` quando alguma rede contém o endereço; `false` sempre que o conjunto é vazio.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.nets.iter().any(|net| net.contains(&ip))
    }

    /// Devolve o cabeçalho que traz o endereço do cliente.
    ///
    /// Não modifica a instância.
    pub fn header(&self) -> ClientIpHeader {
        self.header
    }
}

/// O que a instância faz com as requisições de um domínio.
pub struct HostRoute {
    /// Primeiro domínio do host; rótulo de métrica.
    pub domain_label: String,
    /// Regras em ordem de avaliação; a última casa qualquer caminho e traz a ação do host.
    pub rules: Vec<RouteRule>,
    /// Redireciona HTTP para HTTPS com 308.
    pub force_https: bool,
    /// Envia `Strict-Transport-Security` nas respostas HTTPS.
    pub hsts: bool,
    /// Lista de acesso aplicada antes da ação.
    pub access: Option<Arc<CompiledAccessList>>,
    /// `true` quando o host é publicado só pelo túnel: atendido apenas para conexões do
    /// próprio computador ou de uma rede de [`Compiled::tunnel_direct`].
    pub tunnel: bool,
}

impl HostRoute {
    /// Escolhe a regra que vale para um caminho.
    ///
    /// Não modifica a instância.
    ///
    /// # Arguments
    /// * `path` - Caminho da requisição, sem a query.
    ///
    /// # Returns
    /// O índice, em [`HostRoute::rules`], da primeira regra que casa com `path`; a
    /// última regra, [`PathMatcher::Any`], casa qualquer caminho.
    ///
    /// # Panics
    /// Quando `rules` está vazio, o que [`compile`] nunca produz.
    pub fn rule_for(&self, path: &str) -> usize {
        self.rules
            .iter()
            .position(|rule| rule.matcher.matches(path))
            .expect("a última regra de uma rota casa qualquer caminho")
    }
}

/// Uma regra de uma [`HostRoute`].
pub struct RouteRule {
    /// Caminhos a que a regra se aplica.
    pub matcher: PathMatcher,
    /// Ação aplicada.
    pub action: RouteAction,
}

/// Comparação de caminho de uma [`RouteRule`].
pub enum PathMatcher {
    /// Caminho igual ao texto.
    Exact(String),
    /// Caminho que começa pelo texto, comparado caractere a caractere.
    Prefix(String),
    /// Qualquer caminho.
    Any,
}

impl PathMatcher {
    /// Diz se um caminho casa com a comparação.
    ///
    /// Não modifica a instância.
    ///
    /// # Arguments
    /// * `path` - Caminho da requisição, sem a query.
    ///
    /// # Returns
    /// `true` quando o caminho é igual ao texto (`Exact`), começa por ele (`Prefix`) ou
    /// para qualquer caminho (`Any`).
    pub fn matches(&self, path: &str) -> bool {
        match self {
            PathMatcher::Exact(text) => path == text,
            PathMatcher::Prefix(text) => path.starts_with(text.as_str()),
            PathMatcher::Any => true,
        }
    }
}

/// Ação de uma [`RouteRule`].
pub enum RouteAction {
    /// Encaminha a requisição a um destino do pool.
    Proxy {
        /// Pool de destino.
        pool: Arc<PoolRuntime>,
        /// `true` repassa o `Host` original.
        preserve_host: bool,
    },
    /// Responde com redirecionamento.
    Redirect {
        /// Destino: `http(s)://autoridade`, com caminho opcional, ou só um caminho
        /// iniciado por `/`, no mesmo host da requisição.
        target: String,
        /// Código de status da resposta.
        status: u16,
        /// `true` anexa caminho e query da requisição ao destino.
        preserve_path: bool,
    },
}

/// Porta TCP encaminhada a um pool.
pub struct StreamRoute {
    /// Porta em que a instância escuta.
    pub listen_port: u16,
    /// Pool de destino.
    pub pool: Arc<PoolRuntime>,
}

impl Compiled {
    /// Cria a configuração vazia, sem versão.
    pub fn empty() -> Self {
        Compiled {
            version: None,
            hosts: HashMap::new(),
            certs: HashMap::new(),
            pools: HashMap::new(),
            streams: HashMap::new(),
            http01: HashMap::new(),
            apply_errors: Vec::new(),
            trusted: TrustedNets::default(),
            tunnels: Vec::new(),
            tunnel_direct: Vec::new(),
        }
    }

    /// Encontra a rota de um domínio.
    ///
    /// Não modifica a instância.
    ///
    /// # Arguments
    /// * `host` - Domínio em minúsculas, sem porta e sem ponto final.
    ///
    /// # Returns
    /// A rota do domínio exato; na falta dela, a do curinga `*.sufixo` que troca o
    /// primeiro rótulo; `None` quando nenhuma das duas existe.
    pub fn route(&self, host: &str) -> Option<&Arc<HostRoute>> {
        lookup(&self.hosts, host)
    }

    /// Encontra o certificado de um nome de servidor.
    ///
    /// Não modifica a instância.
    ///
    /// # Arguments
    /// * `sni` - Nome enviado pelo cliente, em minúsculas.
    ///
    /// # Returns
    /// O certificado do domínio exato; na falta dele, o do curinga `*.sufixo`; `None`
    /// quando o nome deve receber o certificado padrão.
    pub fn cert_for(&self, sni: &str) -> Option<&Arc<CertEntry>> {
        lookup(&self.certs, sni)
    }
}

/// Busca um domínio pela chave exata e, na falta dela, pela chave curinga.
///
/// Não modifica os argumentos.
fn lookup<'a, T>(map: &'a HashMap<String, T>, host: &str) -> Option<&'a T> {
    map.get(host)
        .or_else(|| wildcard_key(host).and_then(|key| map.get(&key)))
}

/// Converte a ação de um host ou de uma regra na ação usada pelo proxy.
///
/// Não modifica os argumentos.
///
/// # Arguments
/// * `action` - Ação recebida no snapshot.
/// * `pools` - Pools em execução, por id.
///
/// # Returns
/// A ação com o pool já resolvido.
///
/// # Errors
/// O id do pool quando a ação encaminha a um pool que não está em `pools`.
fn route_action(
    action: &HostAction,
    pools: &HashMap<Uuid, Arc<PoolRuntime>>,
) -> Result<RouteAction, Uuid> {
    match action {
        HostAction::Proxy {
            pool_id,
            preserve_host,
        } => match pools.get(pool_id) {
            Some(pool) => Ok(RouteAction::Proxy {
                pool: pool.clone(),
                preserve_host: *preserve_host,
            }),
            None => Err(*pool_id),
        },
        HostAction::Redirect {
            target,
            status,
            preserve_path,
        } => Ok(RouteAction::Redirect {
            target: target.clone(),
            status: *status,
            preserve_path: *preserve_path,
        }),
    }
}

/// Transforma um snapshot nas estruturas de consulta.
///
/// Não modifica os argumentos. Um item que não pode ser usado é descartado e descrito
/// em [`Compiled::apply_errors`]; o restante do snapshot é aplicado:
///
/// * certificado com PEM inválido e lista de acesso com CIDR inválido são descartados;
/// * CIDR inválido entre os proxies confiáveis ou entre as redes de acesso direto aos
///   hosts de túnel é descartado e as demais redes valem;
/// * host ou stream cujo pool não está em `pools`, host com uma regra cujo pool não
///   está em `pools`, e host cuja lista de acesso não existe, são descartados;
/// * as regras de cada host ficam na ordem do snapshot, seguidas de uma regra que casa
///   qualquer caminho com a ação do host;
/// * host cujo certificado não existe continua roteado e recebe o certificado padrão;
/// * domínio repetido fica com o primeiro host que o declara.
///
/// # Arguments
/// * `snapshot` - Snapshot recebido da gestão.
/// * `pools` - Pools em execução, já reconciliados com `snapshot.pools`.
///
/// # Returns
/// A configuração com a versão do snapshot.
pub fn compile(snapshot: &Snapshot, pools: &PoolSet) -> Compiled {
    let mut errors = Vec::new();

    let mut pool_map = HashMap::new();
    for pool in &snapshot.pools {
        if let Some(runtime) = pools.get(&pool.id) {
            pool_map.insert(pool.id, runtime);
        }
    }

    let mut certs_by_id = HashMap::new();
    for cert in &snapshot.certificates {
        match CertEntry::from_pem(&cert.cert_chain_pem, &cert.private_key_pem) {
            Ok(entry) => {
                certs_by_id.insert(cert.id, Arc::new(entry));
            }
            Err(e) => errors.push(format!("certificado {} descartado: {e}", cert.id)),
        }
    }

    let mut lists_by_id = HashMap::new();
    for list in &snapshot.access_lists {
        match CompiledAccessList::compile(list) {
            Ok(compiled) => {
                lists_by_id.insert(list.id, Arc::new(compiled));
            }
            Err(e) => errors.push(format!("lista de acesso {} descartada: {e}", list.id)),
        }
    }

    let mut hosts: HashMap<String, Arc<HostRoute>> = HashMap::new();
    let mut certs: HashMap<String, Arc<CertEntry>> = HashMap::new();
    for host in &snapshot.http_hosts {
        let Some(domain_label) = host.domains.first().cloned() else {
            errors.push(format!("host {} descartado: sem domínios", host.id));
            continue;
        };
        let mut rules = Vec::with_capacity(host.rules.len() + 1);
        let mut missing = None;
        for rule in &host.rules {
            match route_action(&rule.action, &pool_map) {
                Ok(action) => rules.push(RouteRule {
                    matcher: match rule.match_kind {
                        PathMatchKind::Exact => PathMatcher::Exact(rule.path.clone()),
                        PathMatchKind::Prefix => PathMatcher::Prefix(rule.path.clone()),
                    },
                    action,
                }),
                Err(pool_id) => {
                    missing = Some(format!(
                        "host {} ({domain_label}) descartado: pool {pool_id} ausente na regra {}",
                        host.id, rule.path
                    ));
                    break;
                }
            }
        }
        if let Some(message) = missing {
            errors.push(message);
            continue;
        }
        match route_action(&host.action, &pool_map) {
            Ok(action) => rules.push(RouteRule {
                matcher: PathMatcher::Any,
                action,
            }),
            Err(pool_id) => {
                errors.push(format!(
                    "host {} ({domain_label}) descartado: pool {pool_id} ausente",
                    host.id
                ));
                continue;
            }
        }
        let access = match host.access_list_id {
            None => None,
            Some(list_id) => match lists_by_id.get(&list_id) {
                Some(list) => Some(list.clone()),
                None => {
                    errors.push(format!(
                        "host {} ({domain_label}) descartado: lista de acesso {list_id} ausente",
                        host.id
                    ));
                    continue;
                }
            },
        };
        let cert = host.certificate_id.and_then(|cert_id| {
            let found = certs_by_id.get(&cert_id).cloned();
            if found.is_none() {
                errors.push(format!(
                    "host {} ({domain_label}): certificado {cert_id} ausente, usando o padrão",
                    host.id
                ));
            }
            found
        });

        let route = Arc::new(HostRoute {
            domain_label,
            rules,
            force_https: host.force_https,
            hsts: host.hsts,
            access,
            tunnel: host.tunnel_id.is_some(),
        });
        for domain in &host.domains {
            if hosts.contains_key(domain) {
                errors.push(format!(
                    "domínio {domain} do host {} descartado: já pertence a outro host",
                    host.id
                ));
                continue;
            }
            hosts.insert(domain.clone(), route.clone());
            if let Some(cert) = &cert {
                certs.insert(domain.clone(), cert.clone());
            }
        }
    }

    let mut streams = HashMap::new();
    for stream in &snapshot.streams {
        match pool_map.get(&stream.pool_id) {
            Some(pool) => {
                streams.insert(
                    stream.id,
                    StreamRoute {
                        listen_port: stream.listen_port,
                        pool: pool.clone(),
                    },
                );
            }
            None => errors.push(format!(
                "stream {} (porta {}) descartado: pool {} ausente",
                stream.id, stream.listen_port, stream.pool_id
            )),
        }
    }

    let mut trusted_nets = Vec::with_capacity(snapshot.trusted_proxies.cidrs.len());
    for cidr in &snapshot.trusted_proxies.cidrs {
        match parse_net(cidr) {
            Some(net) => trusted_nets.push(net),
            None => errors.push(format!(
                "proxy confiável {cidr:?} descartado: CIDR inválido"
            )),
        }
    }

    let mut tunnel_direct = Vec::with_capacity(snapshot.tunnel_direct_cidrs.len());
    for cidr in &snapshot.tunnel_direct_cidrs {
        match parse_net(cidr) {
            Some(net) => tunnel_direct.push(net),
            None => errors.push(format!(
                "rede de acesso direto a túnel {cidr:?} descartada: CIDR inválido"
            )),
        }
    }

    let http01 = snapshot
        .acme_http01
        .iter()
        .map(|c| (c.token.clone(), c.key_authorization.clone()))
        .collect();

    Compiled {
        version: Some(snapshot.version),
        hosts,
        certs,
        pools: pool_map,
        streams,
        http01,
        apply_errors: errors,
        trusted: TrustedNets::new(trusted_nets, snapshot.trusted_proxies.header),
        tunnels: snapshot.tunnels.clone(),
        tunnel_direct,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pms_contract::{
        AccessList, AcmeHttp01, Algorithm, Certificate, HealthCheck, HttpHost, IpAction, IpRule,
        PathRule, Pool, Satisfy, Stream, Target, Timeouts,
    };

    fn uid() -> Uuid {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Uuid::from_u128(u128::from(
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ))
    }

    fn pool(id: Uuid) -> Pool {
        Pool {
            id,
            name: format!("pool-{id}"),
            algorithm: Algorithm::RoundRobin,
            targets: vec![Target {
                address: "127.0.0.1:9".to_string(),
                weight: 1,
                enabled: true,
            }],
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

    fn proxy_host(domains: &[&str], pool_id: Uuid) -> HttpHost {
        HttpHost {
            id: uid(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
            action: HostAction::Proxy {
                pool_id,
                preserve_host: true,
            },
            certificate_id: None,
            force_https: false,
            hsts: false,
            access_list_id: None,
            rules: Vec::new(),
            tunnel_id: None,
        }
    }

    fn snapshot(version: i64) -> Snapshot {
        Snapshot {
            schema: SCHEMA_VERSION,
            version,
            pools: vec![],
            http_hosts: vec![],
            streams: vec![],
            certificates: vec![],
            access_lists: vec![],
            acme_http01: vec![],
            trusted_proxies: pms_contract::TrustedProxies::default(),
            tunnels: Vec::new(),
            tunnel_direct_cidrs: Vec::new(),
        }
    }

    fn certificate(domain: &str) -> Certificate {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![domain.to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Certificate {
            id: uid(),
            cert_chain_pem: cert.pem(),
            private_key_pem: key.serialize_pem(),
        }
    }

    async fn compiled(snap: &Snapshot) -> Compiled {
        let mut pools = PoolSet::new();
        let errors = pools.reconcile(&snap.pools).await;
        assert!(errors.is_empty(), "{errors:?}");
        compile(snap, &pools)
    }

    #[tokio::test]
    async fn route_prefere_exato_e_cai_no_curinga() {
        let pool_id = uid();
        let mut snap = snapshot(3);
        snap.pools = vec![pool(pool_id)];
        snap.http_hosts = vec![
            proxy_host(&["a.test", "outro.test"], pool_id),
            proxy_host(&["*.a.test"], pool_id),
            proxy_host(&["x.a.test"], pool_id),
        ];
        let c = compiled(&snap).await;

        assert!(c.apply_errors.is_empty(), "{:?}", c.apply_errors);
        assert_eq!(c.version, Some(3));
        assert_eq!(c.route("a.test").unwrap().domain_label, "a.test");
        assert_eq!(c.route("outro.test").unwrap().domain_label, "a.test");
        assert_eq!(c.route("b.a.test").unwrap().domain_label, "*.a.test");
        assert_eq!(c.route("x.a.test").unwrap().domain_label, "x.a.test");
        assert!(c.route("c.b.a.test").is_none());
        assert!(c.route("desconhecido.test").is_none());
        assert!(c.route("test").is_none());
    }

    #[tokio::test]
    async fn cert_for_usa_a_mesma_regra_de_route() {
        let pool_id = uid();
        let exact = certificate("a.test");
        let wild = certificate("*.a.test");
        let mut snap = snapshot(1);
        snap.pools = vec![pool(pool_id)];
        let mut h_exact = proxy_host(&["a.test"], pool_id);
        h_exact.certificate_id = Some(exact.id);
        let mut h_wild = proxy_host(&["*.a.test"], pool_id);
        h_wild.certificate_id = Some(wild.id);
        let h_none = proxy_host(&["sem.test"], pool_id);
        snap.http_hosts = vec![h_exact, h_wild, h_none];
        snap.certificates = vec![exact.clone(), wild.clone()];
        let c = compiled(&snap).await;

        assert!(c.apply_errors.is_empty(), "{:?}", c.apply_errors);
        let der = |pem: &str| {
            CertEntry::from_pem(pem, &exact.private_key_pem)
                .unwrap()
                .leaf_der()
                .unwrap()
        };
        assert_eq!(
            c.cert_for("a.test").unwrap().leaf_der().unwrap(),
            der(&exact.cert_chain_pem)
        );
        assert_eq!(
            c.cert_for("b.a.test").unwrap().leaf_der().unwrap(),
            der(&wild.cert_chain_pem)
        );
        assert!(c.cert_for("sem.test").is_none());
        assert!(c.cert_for("desconhecido.test").is_none());
        assert!(c.route("sem.test").is_some());
    }

    #[tokio::test]
    async fn compile_descarta_itens_invalidos_e_aplica_o_resto() {
        let pool_id = uid();
        let missing_pool = uid();
        let missing_list = uid();
        let bad_cert = Certificate {
            id: uid(),
            cert_chain_pem: "isto não é PEM".to_string(),
            private_key_pem: "nem isto".to_string(),
        };
        let bad_list = AccessList {
            id: uid(),
            satisfy: Satisfy::All,
            ip_rules: vec![IpRule {
                action: IpAction::Allow,
                cidr: "10.0.0.0/99".to_string(),
            }],
            basic_users: vec![],
        };
        let good_list = AccessList {
            id: uid(),
            satisfy: Satisfy::Any,
            ip_rules: vec![
                IpRule {
                    action: IpAction::Deny,
                    cidr: "10.1.0.0/16".to_string(),
                },
                IpRule {
                    action: IpAction::Allow,
                    cidr: "2001:db8::/32".to_string(),
                },
            ],
            basic_users: vec![],
        };

        let mut ok = proxy_host(&["ok.test"], pool_id);
        ok.access_list_id = Some(good_list.id);
        let mut with_bad_cert = proxy_host(&["cert.test"], pool_id);
        with_bad_cert.certificate_id = Some(bad_cert.id);
        let mut with_bad_list = proxy_host(&["lista.test"], pool_id);
        with_bad_list.access_list_id = Some(bad_list.id);
        let mut with_missing_list = proxy_host(&["semlista.test"], pool_id);
        with_missing_list.access_list_id = Some(missing_list);
        let with_missing_pool = proxy_host(&["sempool.test"], missing_pool);
        let duplicate = proxy_host(&["ok.test", "dup.test"], pool_id);
        let redirect = HttpHost {
            action: HostAction::Redirect {
                target: "https://destino.test".to_string(),
                status: 301,
                preserve_path: true,
            },
            ..proxy_host(&["redir.test"], missing_pool)
        };

        let good_stream = Stream {
            id: uid(),
            listen_port: 7001,
            pool_id,
        };
        let bad_stream = Stream {
            id: uid(),
            listen_port: 7002,
            pool_id: missing_pool,
        };

        let mut snap = snapshot(9);
        snap.pools = vec![pool(pool_id)];
        snap.http_hosts = vec![
            ok,
            with_bad_cert,
            with_bad_list,
            with_missing_list,
            with_missing_pool,
            duplicate,
            redirect,
        ];
        snap.streams = vec![good_stream.clone(), bad_stream.clone()];
        snap.certificates = vec![bad_cert];
        snap.access_lists = vec![bad_list, good_list];
        snap.acme_http01 = vec![AcmeHttp01 {
            token: "tok".to_string(),
            key_authorization: "tok.abc".to_string(),
        }];
        let c = compiled(&snap).await;

        assert_eq!(c.version, Some(9));
        assert_eq!(c.pools.len(), 1);
        assert_eq!(c.http01.get("tok").map(String::as_str), Some("tok.abc"));

        let ok_route = c.route("ok.test").unwrap();
        assert_eq!(ok_route.access.as_ref().unwrap().ip_rules.len(), 2);
        assert_eq!(ok_route.rules.len(), 1);
        assert!(matches!(
            ok_route.rules[0].action,
            RouteAction::Proxy { .. }
        ));
        assert!(c.route("cert.test").is_some());
        assert!(c.cert_for("cert.test").is_none());
        assert!(c.route("lista.test").is_none());
        assert!(c.route("semlista.test").is_none());
        assert!(c.route("sempool.test").is_none());
        assert_eq!(c.route("dup.test").unwrap().domain_label, "ok.test");
        assert!(matches!(
            c.route("redir.test").unwrap().rules[0].action,
            RouteAction::Redirect {
                status: 301,
                preserve_path: true,
                ..
            }
        ));

        assert_eq!(c.streams.len(), 1);
        assert_eq!(c.streams.get(&good_stream.id).unwrap().listen_port, 7001);
        assert!(!c.streams.contains_key(&bad_stream.id));

        // certificado, lista, host sem certificado, 3 hosts descartados, domínio repetido, stream
        assert_eq!(c.apply_errors.len(), 8, "{:#?}", c.apply_errors);
        for needle in [
            "certificado",
            "CIDR",
            "pool",
            "lista de acesso",
            "já pertence",
            "stream",
        ] {
            assert!(
                c.apply_errors.iter().any(|e| e.contains(needle)),
                "falta erro com {needle:?}: {:#?}",
                c.apply_errors
            );
        }
    }

    fn rule(match_kind: PathMatchKind, path: &str, action: HostAction) -> PathRule {
        PathRule {
            match_kind,
            path: path.to_string(),
            action,
        }
    }

    fn redirect(target: &str) -> HostAction {
        HostAction::Redirect {
            target: target.to_string(),
            status: 302,
            preserve_path: false,
        }
    }

    fn redirect_target(route: &HostRoute, index: usize) -> &str {
        match &route.rules[index].action {
            RouteAction::Redirect { target, .. } => target,
            RouteAction::Proxy { .. } => panic!("regra {index} não é redirecionamento"),
        }
    }

    #[tokio::test]
    async fn rule_for_escolhe_a_primeira_regra_que_casa() {
        let pool_id = uid();
        let mut host = proxy_host(&["r.test"], pool_id);
        host.rules = vec![
            rule(PathMatchKind::Exact, "/", redirect("/exato")),
            rule(PathMatchKind::Prefix, "/api", redirect("/api")),
            rule(PathMatchKind::Prefix, "/api/v2", redirect("/nunca")),
            rule(PathMatchKind::Exact, "/api/v2", redirect("/nunca")),
        ];
        let mut snap = snapshot(1);
        snap.pools = vec![pool(pool_id)];
        snap.http_hosts = vec![host, proxy_host(&["sem.test"], pool_id)];
        let c = compiled(&snap).await;
        assert!(c.apply_errors.is_empty(), "{:?}", c.apply_errors);

        let route = c.route("r.test").unwrap();
        assert_eq!(route.rules.len(), 5);
        assert!(matches!(route.rules[4].matcher, PathMatcher::Any));
        assert!(matches!(route.rules[4].action, RouteAction::Proxy { .. }));
        assert_eq!(redirect_target(route, 0), "/exato");

        assert_eq!(route.rule_for("/"), 0);
        assert_eq!(route.rule_for("/api"), 1);
        assert_eq!(route.rule_for("/apiv2"), 1);
        assert_eq!(route.rule_for("/api/v2"), 1);
        assert_eq!(route.rule_for("/outro"), 4);
        assert_eq!(route.rule_for("/x/"), 4);
        assert_eq!(route.rule_for(""), 4);

        let uri: http::Uri = "/?q=1".parse().unwrap();
        assert_eq!(route.rule_for(uri.path()), 0);
        let uri: http::Uri = "/outro?p=/api".parse().unwrap();
        assert_eq!(route.rule_for(uri.path()), 4);

        let plain = c.route("sem.test").unwrap();
        assert_eq!(plain.rules.len(), 1);
        assert_eq!(plain.rule_for("/qualquer"), 0);
    }

    #[tokio::test]
    async fn compile_descarta_host_cuja_regra_aponta_para_pool_ausente() {
        let pool_id = uid();
        let missing_pool = uid();
        let mut host = proxy_host(&["regra.test"], pool_id);
        host.rules = vec![
            rule(PathMatchKind::Exact, "/", redirect("/ok")),
            rule(
                PathMatchKind::Prefix,
                "/perdido",
                HostAction::Proxy {
                    pool_id: missing_pool,
                    preserve_host: true,
                },
            ),
        ];
        let mut snap = snapshot(1);
        snap.pools = vec![pool(pool_id)];
        snap.http_hosts = vec![host, proxy_host(&["bom.test"], pool_id)];
        let c = compiled(&snap).await;

        assert!(c.route("regra.test").is_none());
        assert!(c.route("bom.test").is_some());
        assert_eq!(c.apply_errors.len(), 1, "{:?}", c.apply_errors);
        let error = &c.apply_errors[0];
        assert!(
            error.contains("regra.test")
                && error.contains(&missing_pool.to_string())
                && error.contains("/perdido"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn compile_interpreta_proxies_confiaveis_e_descarta_cidr_invalido() {
        let mut snap = snapshot(2);
        snap.trusted_proxies = pms_contract::TrustedProxies {
            cidrs: vec![
                "10.0.0.0/8".to_string(),
                "não é rede".to_string(),
                " 2001:db8::1 ".to_string(),
            ],
            header: ClientIpHeader::CfConnectingIp,
        };
        let c = compiled(&snap).await;

        assert_eq!(c.apply_errors.len(), 1, "{:?}", c.apply_errors);
        assert!(
            c.apply_errors[0].contains("não é rede"),
            "{:?}",
            c.apply_errors
        );
        assert_eq!(c.trusted.header(), ClientIpHeader::CfConnectingIp);
        assert!(c.trusted.contains("10.1.2.3".parse().unwrap()));
        assert!(c.trusted.contains("::ffff:10.1.2.3".parse().unwrap()));
        assert!(c.trusted.contains("2001:db8::1".parse().unwrap()));
        assert!(!c.trusted.contains("2001:db8::2".parse().unwrap()));
        assert!(!c.trusted.contains("192.0.2.1".parse().unwrap()));

        let empty = Compiled::empty();
        assert!(empty.trusted.is_empty());
        assert!(!empty.trusted.contains("10.1.2.3".parse().unwrap()));
        assert_eq!(empty.trusted.header(), ClientIpHeader::XForwardedFor);
    }

    #[tokio::test]
    async fn compile_interpreta_tuneis_e_redes_de_acesso_direto() {
        let pool_id = uid();
        let tunnel_id = uid();
        let mut snap = snapshot(4);
        snap.pools = vec![pool(pool_id)];
        let mut by_tunnel = proxy_host(&["tunel.test"], pool_id);
        by_tunnel.tunnel_id = Some(tunnel_id);
        snap.http_hosts = vec![by_tunnel, proxy_host(&["aberto.test"], pool_id)];
        snap.tunnels = vec![TunnelSpec {
            id: tunnel_id,
            token: "segredo".to_string(),
        }];
        snap.tunnel_direct_cidrs = vec![
            "10.0.1.0/24".to_string(),
            "rede ruim".to_string(),
            "2001:db8::/32".to_string(),
        ];
        let c = compiled(&snap).await;

        assert_eq!(c.apply_errors.len(), 1, "{:?}", c.apply_errors);
        assert!(
            c.apply_errors[0].contains("rede ruim"),
            "{:?}",
            c.apply_errors
        );
        assert!(c.route("tunel.test").unwrap().tunnel);
        assert!(!c.route("aberto.test").unwrap().tunnel);
        assert_eq!(c.tunnels, snap.tunnels);
        assert_eq!(
            c.tunnel_direct,
            vec![
                "10.0.1.0/24".parse::<IpNet>().unwrap(),
                "2001:db8::/32".parse::<IpNet>().unwrap()
            ]
        );

        let empty = Compiled::empty();
        assert!(empty.tunnels.is_empty());
        assert!(empty.tunnel_direct.is_empty());
    }

    #[tokio::test]
    async fn runtime_troca_a_configuracao() {
        let runtime = Runtime::empty();
        assert_eq!(runtime.version(), None);
        assert!(runtime.load().route("a.test").is_none());

        let held = runtime.load_full();
        runtime.store(Arc::new(compiled(&snapshot(5)).await));
        assert_eq!(runtime.version(), Some(5));
        assert_eq!(held.version, None);
    }

    #[test]
    fn relatorio_traz_os_tuneis_em_ordem_e_os_problemas_deles() {
        let board = StatusBoard::new(Arc::new(Runtime::empty()));
        board.install(Arc::new(Compiled::empty()), vec!["nota".to_string()]);
        let state = |n: u128, running: bool| TunnelProcess {
            tunnel_id: Uuid::from_u128(n),
            running,
            last_error: None,
        };
        board.set_tunnel_states(vec![state(2, false), state(1, true)]);
        board.set_tunnel_notes(vec!["porta".to_string()]);

        let report = board.report();
        assert_eq!(report.tunnels, vec![state(1, true), state(2, false)]);
        assert_eq!(report.apply_errors, vec!["nota", "porta"]);

        board.set_tunnel_states(Vec::new());
        board.set_tunnel_notes(Vec::new());
        let report = board.report();
        assert!(report.tunnels.is_empty());
        assert_eq!(report.apply_errors, vec!["nota"]);
    }

    #[test]
    fn relatorio_nunca_mistura_versao_e_problemas_de_tentativas_diferentes() {
        let board = Arc::new(StatusBoard::new(Arc::new(Runtime::empty())));
        let writer = {
            let board = board.clone();
            std::thread::spawn(move || {
                for version in 1..=50_000_i64 {
                    let compiled = Compiled {
                        version: Some(version),
                        ..Compiled::empty()
                    };
                    board.install(Arc::new(compiled), vec![version.to_string()]);
                }
            })
        };
        let mut reports = 0_u64;
        while !writer.is_finished() {
            let report = board.report();
            if report.applied_version != 0 {
                assert_eq!(
                    report.apply_errors,
                    vec![report.applied_version.to_string()]
                );
            }
            reports += 1;
        }
        writer.join().unwrap();
        assert!(reports > 0);
        assert_eq!(board.report().apply_errors, vec!["50000".to_owned()]);
    }
}
