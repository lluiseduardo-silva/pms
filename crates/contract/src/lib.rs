//! Contrato entre o servidor de gestão e as instâncias Pingora: o snapshot de
//! configuração publicado pela gestão e o relatório de estado enviado por cada instância.
//!
//! Compatibilidade: todo campo novo entra com `#[serde(default)]`; campos desconhecidos
//! são ignorados na leitura.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Maior formato de [`Snapshot`] e [`StatusReport`] que este crate entende.
pub const SCHEMA_VERSION: u32 = 1;
/// Caminho, no servidor de gestão, do long-poll de snapshot.
pub const EDGE_SNAPSHOT_PATH: &str = "/edge/v1/snapshot";
/// Caminho, no servidor de gestão, do envio do relatório de estado.
pub const EDGE_STATUS_PATH: &str = "/edge/v1/status";

/// Configuração completa que uma instância aplica, em uma versão.
///
/// Contém só entidades habilitadas e só o que alguma delas referencia.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Formato do documento; a instância recusa valores maiores que [`SCHEMA_VERSION`].
    pub schema: u32,
    /// Versão monotônica da configuração; a instância só aplica versão maior que a atual.
    pub version: i64,
    /// Pools referenciados por hosts ou streams, em ordem de `id`.
    pub pools: Vec<Pool>,
    /// Hosts HTTP habilitados, em ordem de `id`.
    pub http_hosts: Vec<HttpHost>,
    /// Streams TCP habilitados, em ordem de `id`.
    pub streams: Vec<Stream>,
    /// Certificados ativos referenciados por algum host, em ordem de `id`.
    pub certificates: Vec<Certificate>,
    /// Listas de acesso referenciadas por algum host, em ordem de `id`.
    pub access_lists: Vec<AccessList>,
    /// Desafios ACME HTTP-01 em andamento, em ordem de `token`.
    pub acme_http01: Vec<AcmeHttp01>,
    /// Proxies confiáveis; o padrão não confia em nenhum.
    #[serde(default)]
    pub trusted_proxies: TrustedProxies,
    /// Túneis da Cloudflare que a instância mantém conectados: os que têm token e ao
    /// menos um host habilitado.
    #[serde(default)]
    pub tunnels: Vec<TunnelSpec>,
    /// Redes, em CIDR, que alcançam os hosts de túnel sem passar pelo túnel.
    #[serde(default)]
    pub tunnel_direct_cidrs: Vec<String>,
}

/// Túnel da Cloudflare que a instância mantém conectado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelSpec {
    /// Identificador do túnel na gestão.
    pub id: Uuid,
    /// Token entregue ao `cloudflared`.
    pub token: String,
}

/// Estado do processo `cloudflared` de um túnel numa instância.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelProcess {
    /// Túnel a que o processo pertence.
    pub tunnel_id: Uuid,
    /// `true` quando o processo está em execução.
    pub running: bool,
    /// Motivo da última parada ou da falha ao iniciar; `None` se nunca falhou.
    pub last_error: Option<String>,
}

/// De onde vem o endereço do cliente quando a conexão chega por um proxy confiável.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedProxies {
    /// Redes, em CIDR, cujos endereços são proxies confiáveis; vazia desliga o recurso.
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Cabeçalho lido quando quem conecta é um proxy confiável.
    #[serde(default)]
    pub header: ClientIpHeader,
}

/// Cabeçalho que traz o endereço do cliente.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientIpHeader {
    /// `X-Forwarded-For`: o endereço mais à direita que não é de um proxy confiável.
    #[default]
    XForwardedFor,
    /// `CF-Connecting-IP`.
    CfConnectingIp,
}

/// Limites superiores, em milissegundos, das faixas dos histogramas de latência; a
/// última posição de cada histograma conta o que passa do último limite.
pub const LATENCY_BOUNDS_MS: [u64; 14] = [
    1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000,
];

/// Tráfego que uma instância atendeu numa janela de tempo já encerrada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficWindow {
    /// Identificador sorteado na subida do processo da instância.
    pub boot_id: Uuid,
    /// Número da janela desde a subida, a partir de 0.
    pub seq: u64,
    /// Duração da janela, em segundos.
    pub duration_secs: u32,
    /// Um item por host que recebeu requisição na janela.
    pub hosts: Vec<HostTraffic>,
}

/// Tráfego de um host numa janela.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTraffic {
    /// Primeiro domínio do host, ou o rótulo de host desconhecido.
    pub host: String,
    /// Requisições encerradas, por classe: 1xx, 2xx, 3xx, 4xx, 5xx, sem resposta.
    pub by_class: [u64; 6],
    /// Bytes de corpo enviados ao cliente.
    pub bytes_sent: u64,
    /// Histograma da duração total; `LATENCY_BOUNDS_MS.len() + 1` posições.
    pub total_ms: Vec<u64>,
    /// Histograma do tempo até o destino responder; mesmas posições. Só conta
    /// requisições encaminhadas a um destino.
    pub upstream_ms: Vec<u64>,
}

/// Conjunto de servidores de destino com balanceamento e health check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pool {
    /// Identificador estável do pool.
    pub id: Uuid,
    /// Nome exibido na interface e nas métricas.
    pub name: String,
    /// Algoritmo de escolha do destino.
    pub algorithm: Algorithm,
    /// Destinos do pool; nunca vazio.
    pub targets: Vec<Target>,
    /// TLS na conexão com o destino; `None` conecta em texto puro.
    pub upstream_tls: Option<UpstreamTls>,
    /// Verificação ativa de saúde.
    pub health_check: HealthCheck,
    /// Limites de tempo da conexão com o destino.
    pub timeouts: Timeouts,
    /// Protocolo usado com os destinos.
    #[serde(default)]
    pub protocol: UpstreamProtocol,
}

/// Algoritmo de escolha do destino dentro de um pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    /// Alterna entre os destinos, proporcional ao peso.
    RoundRobin,
    /// Sorteia o destino, proporcional ao peso.
    Random,
    /// Hash consistente do IP do cliente: o mesmo cliente cai no mesmo destino.
    IpHash,
}

/// Um destino de um pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// `host:porta`; `host` é um IP ou um nome DNS resolvido pela instância.
    pub address: String,
    /// Peso relativo, de 1 a 1000.
    pub weight: u16,
    /// `false` mantém o destino no pool sem receber tráfego (drenado).
    pub enabled: bool,
}

/// Parâmetros de TLS na conexão com o destino.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamTls {
    /// Nome enviado como SNI e esperado no certificado do destino.
    pub sni: String,
    /// `false` aceita qualquer certificado do destino.
    pub verify: bool,
}

/// Verificação ativa de saúde dos destinos de um pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HealthCheck {
    /// Sem verificação: todo destino habilitado é considerado saudável.
    None,
    /// Saudável quando a conexão TCP abre.
    Tcp {
        /// Cadência e limiares.
        params: HcParams,
    },
    /// Saudável quando `GET path` responde `expect_status`.
    Http {
        /// Cadência e limiares.
        params: HcParams,
        /// Caminho da requisição, começando com `/`.
        path: String,
        /// Valor do cabeçalho `Host`.
        host: String,
        /// Código de status esperado.
        expect_status: u16,
    },
}

/// Cadência e limiares de um health check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HcParams {
    /// Segundos entre duas passadas.
    pub interval_secs: u32,
    /// Tempo máximo de uma verificação, em milissegundos.
    pub timeout_ms: u32,
    /// Falhas seguidas para marcar o destino como doente.
    pub fail_threshold: u32,
    /// Sucessos seguidos para marcar o destino como saudável.
    pub success_threshold: u32,
}

/// Limites de tempo da conexão com o destino, em milissegundos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeouts {
    /// Abertura da conexão.
    pub connect_ms: u32,
    /// Espera por dados do destino.
    pub read_ms: u32,
    /// Envio de dados ao destino.
    pub write_ms: u32,
    /// Conexão ociosa mantida para reuso.
    pub idle_ms: u32,
}

/// Um conjunto de domínios e o que a instância faz com as requisições deles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHost {
    /// Identificador estável do host.
    pub id: Uuid,
    /// Domínios normalizados por [`normalize_domain`]; nunca vazio.
    pub domains: Vec<String>,
    /// O que fazer com a requisição.
    pub action: HostAction,
    /// Certificado servido para os domínios; `None` usa o certificado padrão da instância.
    pub certificate_id: Option<Uuid>,
    /// Redireciona HTTP para HTTPS com 308.
    pub force_https: bool,
    /// Envia `Strict-Transport-Security` nas respostas HTTPS.
    pub hsts: bool,
    /// Lista de acesso aplicada antes da ação.
    pub access_list_id: Option<Uuid>,
    /// Regras por caminho, avaliadas em ordem antes de `action`; a primeira que casa
    /// define a ação.
    #[serde(default)]
    pub rules: Vec<PathRule>,
    /// Túnel pelo qual o host é publicado; `Some` atende o host só por esse túnel e
    /// `None` o deixa na porta aberta.
    #[serde(default)]
    pub tunnel_id: Option<Uuid>,
}

/// Ação de um host para as requisições cujo caminho casa com a regra.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathRule {
    /// Como `path` é comparado com o caminho da requisição.
    pub match_kind: PathMatchKind,
    /// Texto comparado; começa com `/` e não inclui a query.
    pub path: String,
    /// O que fazer com a requisição.
    pub action: HostAction,
}

/// Forma de comparar o caminho da requisição com o de uma [`PathRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathMatchKind {
    /// O caminho é igual ao texto.
    Exact,
    /// O caminho começa pelo texto.
    Prefix,
}

/// Protocolo que a instância fala com os destinos de um pool.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProtocol {
    /// HTTP/1.1.
    #[default]
    Http1,
    /// HTTP/2; sem TLS, por conhecimento prévio.
    Http2,
}

/// Ação de um [`HttpHost`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostAction {
    /// Encaminha a requisição a um destino do pool.
    Proxy {
        /// Pool de destino; sempre presente em [`Snapshot::pools`].
        pool_id: Uuid,
        /// `true` repassa o `Host` original; `false` usa o SNI ou o endereço do destino.
        preserve_host: bool,
    },
    /// Responde com redirecionamento.
    Redirect {
        /// Destino: `http(s)://autoridade`, com caminho opcional, ou só um caminho
        /// iniciado por `/`, no mesmo host da requisição.
        target: String,
        /// 301, 302, 307 ou 308.
        status: u16,
        /// `true` anexa caminho e query da requisição ao destino; só com destino sem
        /// caminho.
        preserve_path: bool,
    },
}

/// Porta TCP encaminhada a um pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stream {
    /// Identificador estável do stream.
    pub id: Uuid,
    /// Porta em que a instância escuta.
    pub listen_port: u16,
    /// Pool de destino; sempre presente em [`Snapshot::pools`].
    pub pool_id: Uuid,
}

/// Certificado e chave servidos por SNI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    /// Identificador estável do certificado.
    pub id: Uuid,
    /// Cadeia em PEM, folha primeiro.
    pub cert_chain_pem: String,
    /// Chave privada em PEM.
    pub private_key_pem: String,
}

/// Restrição de acesso por IP e por autenticação básica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessList {
    /// Identificador estável da lista.
    pub id: Uuid,
    /// Como combinar a verificação de IP com a de credencial.
    pub satisfy: Satisfy,
    /// Regras de IP avaliadas em ordem; vale a primeira que casar. Vazio = sem verificação de IP.
    pub ip_rules: Vec<IpRule>,
    /// Usuários aceitos. Vazio = sem verificação de credencial.
    pub basic_users: Vec<BasicUser>,
}

/// Combinação das verificações de uma [`AccessList`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Satisfy {
    /// Toda verificação configurada precisa passar.
    All,
    /// Basta uma verificação configurada passar.
    Any,
}

/// Regra de IP de uma [`AccessList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpRule {
    /// Efeito quando o IP do cliente está em `cidr`.
    pub action: IpAction,
    /// Rede em notação CIDR, IPv4 ou IPv6.
    pub cidr: String,
}

/// Efeito de uma [`IpRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpAction {
    /// O IP passa na verificação.
    Allow,
    /// O IP é recusado.
    Deny,
}

/// Credencial aceita por uma [`AccessList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicUser {
    /// Nome de usuário.
    pub username: String,
    /// Hash Argon2id da senha, no formato PHC.
    pub password_hash: String,
}

/// Resposta que a instância serve em `/.well-known/acme-challenge/<token>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeHttp01 {
    /// Token do desafio.
    pub token: String,
    /// Corpo exato da resposta.
    pub key_authorization: String,
}

/// Estado completo de uma instância num instante.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    /// Formato do documento.
    pub schema: u32,
    /// Versão de snapshot em uso; 0 antes do primeiro snapshot.
    pub applied_version: i64,
    /// Saúde dos destinos de cada pool em uso.
    pub pools: Vec<PoolStatus>,
    /// Streams cuja porta não pôde ser aberta.
    pub stream_errors: Vec<StreamError>,
    /// Problemas ao aplicar o snapshot atual (certificado inválido, formato recusado).
    pub apply_errors: Vec<String>,
    /// Janelas de tráfego encerradas e ainda não confirmadas pela gestão; o campo não é
    /// escrito no JSON quando a lista está vazia.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traffic: Vec<TrafficWindow>,
    /// Estado do processo `cloudflared` de cada túnel da instância; o campo não é
    /// escrito no JSON quando a lista está vazia.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnels: Vec<TunnelProcess>,
}

/// Saúde dos destinos de um pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolStatus {
    /// Pool observado.
    pub pool_id: Uuid,
    /// Um item por endereço resolvido.
    pub backends: Vec<BackendStatus>,
}

/// Saúde de um endereço resolvido de um destino.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendStatus {
    /// Endereço como configurado em [`Target::address`].
    pub target: String,
    /// Endereço `ip:porta` resolvido.
    pub resolved: String,
    /// `true` quando habilitado e saudável.
    pub ready: bool,
}

/// Falha ao abrir a porta de um stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamError {
    /// Stream afetado.
    pub stream_id: Uuid,
    /// Porta que não abriu.
    pub listen_port: u16,
    /// Mensagem do sistema operacional.
    pub error: String,
}

/// Motivo pelo qual um nome não é um domínio aceito.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DomainError {
    /// O nome é vazio depois de aparado.
    #[error("domínio vazio")]
    Empty,
    /// O nome passa de 253 caracteres.
    #[error("domínio com mais de 253 caracteres")]
    TooLong,
    /// O nome tem menos de dois rótulos.
    #[error("domínio precisa de ao menos dois rótulos")]
    SingleLabel,
    /// Um rótulo é vazio, passa de 63 caracteres, tem caractere fora de `a-z0-9-` ou
    /// começa ou termina com `-`.
    #[error("rótulo inválido: {0}")]
    BadLabel(String),
    /// `*` aparece fora do primeiro rótulo ou acompanhado de outros caracteres.
    #[error("curinga só é aceito como primeiro rótulo inteiro")]
    BadWildcard,
}

/// Normaliza um nome de domínio para a forma usada como chave de roteamento.
///
/// Não modifica o argumento.
///
/// # Arguments
/// * `input` - Nome como digitado; aceita maiúsculas, espaços nas pontas e ponto final.
///
/// # Returns
/// O nome em minúsculas e sem ponto final; pode começar com `*.`.
///
/// # Errors
/// [`DomainError`] conforme a variante que descreve a violação.
pub fn normalize_domain(input: &str) -> Result<String, DomainError> {
    let trimmed = input.trim();
    let name = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if name.is_empty() {
        return Err(DomainError::Empty);
    }
    if name.chars().count() > 253 {
        return Err(DomainError::TooLong);
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return Err(DomainError::SingleLabel);
    }
    for (index, label) in labels.iter().enumerate() {
        if label.contains('*') {
            if index != 0 || *label != "*" {
                return Err(DomainError::BadWildcard);
            }
        } else if !is_valid_label(label) {
            return Err(DomainError::BadLabel((*label).to_owned()));
        }
    }
    Ok(name)
}

/// Diz se `label` é um rótulo DNS aceito, já em minúsculas.
///
/// Não modifica o argumento.
///
/// # Arguments
/// * `label` - Trecho do nome entre dois pontos.
///
/// # Returns
/// `true` quando tem de 1 a 63 caracteres, todos em `a-z0-9-`, e não começa nem termina
/// com `-`.
fn is_valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// Diz se `host` é atendido por `pattern`.
///
/// Não modifica os argumentos.
///
/// # Arguments
/// * `pattern` - Domínio normalizado, exato ou com `*.` no início.
/// * `host` - Domínio normalizado sem curinga.
///
/// # Returns
/// `true` quando são iguais, ou quando `pattern` é `*.sufixo` e `host` é exatamente um
/// rótulo seguido de `.sufixo`.
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    if pattern == host {
        return true;
    }
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    host.strip_suffix(suffix)
        .and_then(|head| head.strip_suffix('.'))
        .is_some_and(|label| !label.is_empty() && !label.contains('.'))
}

/// Devolve a chave curinga que atenderia `host`.
///
/// Não modifica o argumento.
///
/// # Arguments
/// * `host` - Domínio normalizado sem curinga.
///
/// # Returns
/// `Some("*.sufixo")` trocando o primeiro rótulo por `*`; `None` quando `host` tem
/// menos de três rótulos.
pub fn wildcard_key(host: &str) -> Option<String> {
    let (_, rest) = host.split_once('.')?;
    rest.contains('.').then(|| format!("*.{rest}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Monta um [`HcParams`] fixo para os testes.
    ///
    /// Não modifica nenhum estado.
    fn hc_params() -> HcParams {
        HcParams {
            interval_secs: 5,
            timeout_ms: 1500,
            fail_threshold: 3,
            success_threshold: 2,
        }
    }

    /// Monta um [`Pool`] com um destino habilitado e um drenado.
    ///
    /// Não modifica os argumentos.
    fn pool(
        id: u128,
        algorithm: Algorithm,
        upstream_tls: Option<UpstreamTls>,
        health_check: HealthCheck,
        protocol: UpstreamProtocol,
    ) -> Pool {
        Pool {
            id: Uuid::from_u128(id),
            name: format!("pool-{id}"),
            algorithm,
            targets: vec![
                Target {
                    address: "10.0.0.1:8080".to_owned(),
                    weight: 1,
                    enabled: true,
                },
                Target {
                    address: "app.interno:8080".to_owned(),
                    weight: 1000,
                    enabled: false,
                },
            ],
            upstream_tls,
            health_check,
            timeouts: Timeouts {
                connect_ms: 1000,
                read_ms: 30000,
                write_ms: 30000,
                idle_ms: 60000,
            },
            protocol,
        }
    }

    /// Monta um [`Snapshot`] que usa todas as variantes de todos os enums do contrato.
    ///
    /// Não modifica nenhum estado.
    fn full_snapshot() -> Snapshot {
        Snapshot {
            schema: SCHEMA_VERSION,
            version: 42,
            pools: vec![
                pool(
                    1,
                    Algorithm::RoundRobin,
                    None,
                    HealthCheck::None,
                    UpstreamProtocol::Http1,
                ),
                pool(
                    2,
                    Algorithm::Random,
                    Some(UpstreamTls {
                        sni: "app.interno".to_owned(),
                        verify: false,
                    }),
                    HealthCheck::Tcp {
                        params: hc_params(),
                    },
                    UpstreamProtocol::Http2,
                ),
                pool(
                    3,
                    Algorithm::IpHash,
                    Some(UpstreamTls {
                        sni: "api.interno".to_owned(),
                        verify: true,
                    }),
                    HealthCheck::Http {
                        params: hc_params(),
                        path: "/healthz".to_owned(),
                        host: "api.interno".to_owned(),
                        expect_status: 200,
                    },
                    UpstreamProtocol::Http1,
                ),
            ],
            http_hosts: vec![
                HttpHost {
                    id: Uuid::from_u128(10),
                    domains: vec!["exemplo.com".to_owned(), "*.exemplo.com".to_owned()],
                    action: HostAction::Proxy {
                        pool_id: Uuid::from_u128(1),
                        preserve_host: true,
                    },
                    certificate_id: Some(Uuid::from_u128(20)),
                    force_https: true,
                    hsts: true,
                    access_list_id: Some(Uuid::from_u128(30)),
                    rules: vec![
                        PathRule {
                            match_kind: PathMatchKind::Exact,
                            path: "/".to_owned(),
                            action: HostAction::Redirect {
                                target: "/entrada/".to_owned(),
                                status: 302,
                                preserve_path: false,
                            },
                        },
                        PathRule {
                            match_kind: PathMatchKind::Prefix,
                            path: "/api".to_owned(),
                            action: HostAction::Proxy {
                                pool_id: Uuid::from_u128(2),
                                preserve_host: false,
                            },
                        },
                    ],
                    tunnel_id: Some(Uuid::from_u128(50)),
                },
                HttpHost {
                    id: Uuid::from_u128(11),
                    domains: vec!["antigo.exemplo.org".to_owned()],
                    action: HostAction::Redirect {
                        target: "https://exemplo.com".to_owned(),
                        status: 308,
                        preserve_path: true,
                    },
                    certificate_id: None,
                    force_https: false,
                    hsts: false,
                    access_list_id: None,
                    rules: Vec::new(),
                    tunnel_id: None,
                },
            ],
            streams: vec![Stream {
                id: Uuid::from_u128(40),
                listen_port: 5432,
                pool_id: Uuid::from_u128(2),
            }],
            certificates: vec![Certificate {
                id: Uuid::from_u128(20),
                cert_chain_pem: "-----BEGIN CERTIFICATE-----\n".to_owned(),
                private_key_pem: "-----BEGIN PRIVATE KEY-----\n".to_owned(),
            }],
            access_lists: vec![
                AccessList {
                    id: Uuid::from_u128(30),
                    satisfy: Satisfy::All,
                    ip_rules: vec![
                        IpRule {
                            action: IpAction::Allow,
                            cidr: "10.0.0.0/8".to_owned(),
                        },
                        IpRule {
                            action: IpAction::Deny,
                            cidr: "::/0".to_owned(),
                        },
                    ],
                    basic_users: vec![BasicUser {
                        username: "ana".to_owned(),
                        password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2Fs$aGFzaA".to_owned(),
                    }],
                },
                AccessList {
                    id: Uuid::from_u128(31),
                    satisfy: Satisfy::Any,
                    ip_rules: vec![],
                    basic_users: vec![],
                },
            ],
            acme_http01: vec![AcmeHttp01 {
                token: "tok".to_owned(),
                key_authorization: "tok.thumb".to_owned(),
            }],
            trusted_proxies: TrustedProxies {
                cidrs: vec!["173.245.48.0/20".to_owned()],
                header: ClientIpHeader::CfConnectingIp,
            },
            tunnels: vec![TunnelSpec {
                id: Uuid::from_u128(50),
                token: "token-do-tunel".to_owned(),
            }],
            tunnel_direct_cidrs: vec!["10.0.1.0/24".to_owned()],
        }
    }

    #[test]
    fn snapshot_json_round_trip() {
        let snapshot = full_snapshot();
        let json = serde_json::to_string(&snapshot).unwrap();
        let back: Snapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(back, snapshot);
    }

    #[test]
    fn snapshot_json_uses_snake_case_tags() {
        let json = serde_json::to_value(full_snapshot()).unwrap();
        assert_eq!(json["pools"][0]["algorithm"], "round_robin");
        assert_eq!(json["pools"][2]["algorithm"], "ip_hash");
        assert_eq!(json["pools"][0]["health_check"]["kind"], "none");
        assert_eq!(json["pools"][1]["health_check"]["kind"], "tcp");
        assert_eq!(json["pools"][2]["health_check"]["kind"], "http");
        assert_eq!(json["http_hosts"][0]["action"]["kind"], "proxy");
        assert_eq!(json["http_hosts"][1]["action"]["kind"], "redirect");
        assert_eq!(json["access_lists"][0]["satisfy"], "all");
        assert_eq!(json["access_lists"][0]["ip_rules"][1]["action"], "deny");
    }

    #[test]
    fn campos_novos_ausentes_assumem_o_padrao() {
        let snapshot: Snapshot = serde_json::from_str(
            r#"{"schema":1,"version":1,"pools":[],"http_hosts":[],"streams":[],
                "certificates":[],"access_lists":[],"acme_http01":[]}"#,
        )
        .unwrap();
        assert_eq!(snapshot.trusted_proxies, TrustedProxies::default());
        assert!(snapshot.trusted_proxies.cidrs.is_empty());
        assert_eq!(
            snapshot.trusted_proxies.header,
            ClientIpHeader::XForwardedFor
        );

        let report: StatusReport = serde_json::from_str(
            r#"{"schema":1,"applied_version":0,"pools":[],"stream_errors":[],"apply_errors":[]}"#,
        )
        .unwrap();
        assert!(report.traffic.is_empty());
        assert!(!serde_json::to_string(&report).unwrap().contains("traffic"));
        assert!(snapshot.tunnels.is_empty());
        assert!(snapshot.tunnel_direct_cidrs.is_empty());
        assert!(report.tunnels.is_empty());
        assert!(!serde_json::to_string(&report).unwrap().contains("tunnels"));
    }

    #[test]
    fn regras_e_protocolo_ausentes_assumem_o_padrao() {
        let host: HttpHost = serde_json::from_str(
            r#"{"id":"00000000-0000-0000-0000-00000000000a","domains":["exemplo.com"],
                "action":{"kind":"proxy","pool_id":"00000000-0000-0000-0000-000000000001",
                          "preserve_host":true},
                "certificate_id":null,"force_https":false,"hsts":false,
                "access_list_id":null}"#,
        )
        .unwrap();
        assert!(host.rules.is_empty());
        assert_eq!(host.tunnel_id, None);

        let pool: Pool = serde_json::from_str(
            r#"{"id":"00000000-0000-0000-0000-000000000001","name":"p","algorithm":"round_robin",
                "targets":[],"upstream_tls":null,"health_check":{"kind":"none"},
                "timeouts":{"connect_ms":1,"read_ms":1,"write_ms":1,"idle_ms":1}}"#,
        )
        .unwrap();
        assert_eq!(pool.protocol, UpstreamProtocol::Http1);
    }

    #[test]
    fn status_report_json_round_trip() {
        let report = StatusReport {
            schema: SCHEMA_VERSION,
            applied_version: 42,
            pools: vec![PoolStatus {
                pool_id: Uuid::from_u128(1),
                backends: vec![
                    BackendStatus {
                        target: "app.interno:8080".to_owned(),
                        resolved: "10.0.0.7:8080".to_owned(),
                        ready: true,
                    },
                    BackendStatus {
                        target: "10.0.0.1:8080".to_owned(),
                        resolved: "10.0.0.1:8080".to_owned(),
                        ready: false,
                    },
                ],
            }],
            stream_errors: vec![StreamError {
                stream_id: Uuid::from_u128(40),
                listen_port: 5432,
                error: "address already in use".to_owned(),
            }],
            apply_errors: vec!["certificado inválido".to_owned()],
            traffic: vec![TrafficWindow {
                boot_id: Uuid::from_u128(9),
                seq: 3,
                duration_secs: 60,
                hosts: vec![HostTraffic {
                    host: "app.test".to_owned(),
                    by_class: [0, 10, 0, 1, 2, 0],
                    bytes_sent: 2048,
                    total_ms: vec![0; LATENCY_BOUNDS_MS.len() + 1],
                    upstream_ms: vec![0; LATENCY_BOUNDS_MS.len() + 1],
                }],
            }],
            tunnels: vec![TunnelProcess {
                tunnel_id: Uuid::from_u128(50),
                running: false,
                last_error: Some("saiu com código 1".to_owned()),
            }],
        };
        let json = serde_json::to_string(&report).unwrap();
        let back: StatusReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back, report);
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let mut json = serde_json::to_value(full_snapshot()).unwrap();
        json["campo_novo"] = serde_json::json!({"x": 1});
        json["pools"][0]["campo_novo"] = serde_json::json!(true);
        json["pools"][1]["health_check"]["campo_novo"] = serde_json::json!("y");
        json["http_hosts"][0]["action"]["campo_novo"] = serde_json::json!([1, 2]);
        let back: Snapshot = serde_json::from_value(json).unwrap();
        assert_eq!(back, full_snapshot());

        let report: StatusReport = serde_json::from_str(
            r#"{"schema":1,"applied_version":0,"pools":[],"stream_errors":[],
                "apply_errors":[],"campo_novo":null}"#,
        )
        .unwrap();
        assert_eq!(report.applied_version, 0);
    }

    #[test]
    fn normalize_domain_accepts() {
        assert_eq!(normalize_domain(" Exemplo.COM. ").unwrap(), "exemplo.com");
        assert_eq!(normalize_domain("*.a.com").unwrap(), "*.a.com");
        assert_eq!(normalize_domain("a-b.x9.com").unwrap(), "a-b.x9.com");
    }

    #[test]
    fn normalize_domain_rejects() {
        assert_eq!(normalize_domain("a.*.com"), Err(DomainError::BadWildcard));
        assert_eq!(normalize_domain("*a.com"), Err(DomainError::BadWildcard));
        assert_eq!(normalize_domain("com"), Err(DomainError::SingleLabel));
        assert_eq!(
            normalize_domain("-a.com"),
            Err(DomainError::BadLabel("-a".to_owned()))
        );
        assert_eq!(
            normalize_domain("a..com"),
            Err(DomainError::BadLabel(String::new()))
        );
        assert_eq!(normalize_domain("   "), Err(DomainError::Empty));
        assert_eq!(normalize_domain("."), Err(DomainError::Empty));
        assert_eq!(
            normalize_domain("a_b.com"),
            Err(DomainError::BadLabel("a_b".to_owned()))
        );
        let long_label = "a".repeat(64);
        assert_eq!(
            normalize_domain(&format!("{long_label}.com")),
            Err(DomainError::BadLabel(long_label))
        );
        let long_name = vec!["a".repeat(63); 4].join(".");
        assert_eq!(normalize_domain(&long_name), Err(DomainError::TooLong));
    }

    #[test]
    fn domain_matches_rules() {
        assert!(domain_matches("a.com", "a.com"));
        assert!(domain_matches("*.a.com", "b.a.com"));
        assert!(!domain_matches("*.a.com", "a.com"));
        assert!(!domain_matches("*.a.com", "c.b.a.com"));
        assert!(!domain_matches("*.a.com", "ba.com"));
        assert!(!domain_matches("a.com", "b.a.com"));
    }

    #[test]
    fn wildcard_key_rules() {
        assert_eq!(wildcard_key("b.a.com"), Some("*.a.com".to_owned()));
        assert_eq!(wildcard_key("c.b.a.com"), Some("*.b.a.com".to_owned()));
        assert_eq!(wildcard_key("a.com"), None);
        assert_eq!(wildcard_key("com"), None);
    }
}
