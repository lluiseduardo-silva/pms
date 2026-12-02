//! Proxy HTTP: roteia cada requisição pelo domínio e aplica a ação da regra do host que
//! casa com o caminho.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use ipnet::IpNet;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::lb::Backend;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorType};
use pms_contract::{ClientIpHeader, UpstreamProtocol};

use crate::access::{AccessEvaluator, Decision};
use crate::metrics::{Metrics, UNKNOWN_HOST};
use crate::state::{Compiled, HostRoute, RouteAction, Runtime, TrustedNets};
use crate::traffic::Traffic;

/// Prefixo dos caminhos de desafio ACME HTTP-01.
const ACME_PREFIX: &str = "/.well-known/acme-challenge/";
/// Valor de `Strict-Transport-Security` enviado pelos hosts com HSTS.
const HSTS_VALUE: &str = "max-age=31536000";

/// Proxy da instância.
pub struct EdgeProxy {
    runtime: Arc<Runtime>,
    access: AccessEvaluator,
    metrics: Metrics,
    traffic: Traffic,
}

/// Estado de uma requisição entre as fases do proxy.
pub struct Ctx {
    /// Configuração vigente quando a requisição chegou; vale até o fim dela.
    compiled: Option<Arc<Compiled>>,
    /// Rota do host, definida quando a requisição casa com um host cadastrado.
    route: Option<Arc<HostRoute>>,
    /// Índice, em `route.rules`, da regra que vale para o caminho da requisição.
    rule: usize,
    /// `true` quando a conexão com o cliente é TLS.
    is_tls: bool,
    /// Domínio pedido, em minúsculas, sem porta e sem ponto final.
    host: String,
    /// Autoridade como o cliente enviou (`Host` ou autoridade da URI).
    authority: String,
    /// Destino escolhido para a requisição.
    backend: Option<Backend>,
    /// Endereço de quem conectou na instância.
    peer_ip: Option<IpAddr>,
    /// Endereço do cliente: o de `peer_ip`, ou o informado por um proxy confiável.
    client_ip: Option<IpAddr>,
    /// `true` quando `peer_ip` é de um proxy confiável.
    peer_trusted: bool,
    /// Instante em que a requisição começou a ser atendida.
    started: Instant,
    /// Instante em que o destino da última tentativa foi escolhido.
    upstream_started: Option<Instant>,
    /// Tempo entre a escolha do destino e a primeira resposta dele.
    upstream_elapsed: Option<Duration>,
}

impl Ctx {
    /// Devolve a ação da regra escolhida para a requisição.
    ///
    /// Não modifica a instância.
    ///
    /// # Returns
    /// A ação de `route.rules[rule]`; `None` antes de a requisição casar com um host.
    fn action(&self) -> Option<&RouteAction> {
        self.route
            .as_ref()
            .map(|route| &route.rules[self.rule].action)
    }
}

impl EdgeProxy {
    /// Cria o proxy.
    ///
    /// # Arguments
    /// * `runtime` - Configuração corrente da instância, lida a cada requisição.
    /// * `metrics` - Métricas atualizadas ao fim de cada requisição.
    /// * `traffic` - Acumulador que recebe cada requisição encerrada.
    pub fn new(runtime: Arc<Runtime>, metrics: Metrics, traffic: Traffic) -> Self {
        EdgeProxy {
            runtime,
            access: AccessEvaluator::new(),
            metrics,
            traffic,
        }
    }
}

/// Normaliza a autoridade de uma requisição para a chave de roteamento.
///
/// Não modifica o argumento.
///
/// # Arguments
/// * `authority` - Valor de `Host` ou autoridade da URI, com ou sem porta.
///
/// # Returns
/// O nome em minúsculas, sem porta, sem ponto final; um IPv6 literal vem sem colchetes.
fn normalize_host(authority: &str) -> String {
    let authority = authority.trim();
    let name = match authority.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None => authority
            .rsplit_once(':')
            .map_or(authority, |(name, port)| {
                if port.bytes().all(|b| b.is_ascii_digit()) {
                    name
                } else {
                    authority
                }
            }),
    };
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// Devolve a autoridade pedida pelo cliente.
///
/// Não modifica o argumento.
///
/// # Returns
/// O cabeçalho `Host`; na falta dele (HTTP/2), a autoridade da URI; `None` quando
/// nenhum dos dois existe ou o `Host` não é texto.
fn request_authority(req: &RequestHeader) -> Option<String> {
    match req.headers.get(http::header::HOST) {
        Some(value) => value.to_str().ok().map(str::to_string),
        None => req.uri.authority().map(|a| a.as_str().to_string()),
    }
}

/// Devolve o IP do cliente da conexão.
///
/// Não modifica o argumento.
///
/// # Returns
/// `None` quando a conexão não é TCP/IP. Um IPv4 mapeado em IPv6 vem como IPv4.
fn client_ip(session: &Session) -> Option<IpAddr> {
    session
        .client_addr()
        .and_then(|addr| addr.as_inet())
        .map(|addr| addr.ip().to_canonical())
}

/// Interpreta um endereço de cabeçalho: IP puro, `ip:porta` ou `[ipv6]:porta`.
///
/// Não modifica o argumento.
///
/// # Returns
/// O endereço, com um IPv4 mapeado em IPv6 convertido para IPv4; `None` quando o texto
/// não é um endereço.
fn parse_header_ip(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    value
        .parse::<IpAddr>()
        .or_else(|_| value.parse::<SocketAddr>().map(|addr| addr.ip()))
        .ok()
        .map(|ip| ip.to_canonical())
}

/// Decide o endereço do cliente a partir de quem conectou e dos cabeçalhos recebidos.
///
/// Não modifica os argumentos.
///
/// # Arguments
/// * `peer` - Endereço de quem conectou; `None` quando a conexão não é TCP/IP.
/// * `trusted` - Proxies confiáveis em vigor.
/// * `local_tunnel` - `true` quando a instância mantém túneis da Cloudflare: quem
///   conecta pelo loopback é o `cloudflared` e informa o visitante em `CF-Connecting-IP`.
/// * `forwarded_for` - Todos os valores de `X-Forwarded-For` recebidos, unidos por
///   vírgula; `None` quando o cabeçalho não veio.
/// * `cf_connecting_ip` - Valor de `CF-Connecting-IP`; `None` quando não veio.
///
/// # Returns
/// `(cliente, confiável)`. Com `local_tunnel` e `peer` de loopback, qualquer que seja
/// `trusted`: o endereço de `CF-Connecting-IP`, ou `(peer, true)` quando o cabeçalho
/// falta ou é ilegível. Nos demais casos, com `peer` fora de `trusted`, ou `trusted`
/// vazio: `(peer, false)`; com `peer` confiável: o endereço do cabeçalho configurado;
/// para `X-Forwarded-For`, o mais à direita que não está em `trusted`. Cabeçalho
/// ausente, ilegível ou só com proxies confiáveis devolve `(peer, true)`. Um IPv4
/// mapeado em IPv6 vem como IPv4.
fn resolve_client(
    peer: Option<IpAddr>,
    trusted: &TrustedNets,
    local_tunnel: bool,
    forwarded_for: Option<&str>,
    cf_connecting_ip: Option<&str>,
) -> (Option<IpAddr>, bool) {
    if local_tunnel && let Some(peer_ip) = peer.filter(|ip| ip.to_canonical().is_loopback()) {
        let from_header = cf_connecting_ip.and_then(parse_header_ip);
        return (Some(from_header.unwrap_or(peer_ip)), true);
    }
    let Some(peer_ip) = peer.filter(|ip| trusted.contains(*ip)) else {
        return (peer, false);
    };
    let from_header = match trusted.header() {
        ClientIpHeader::CfConnectingIp => cf_connecting_ip.and_then(parse_header_ip),
        ClientIpHeader::XForwardedFor => forwarded_for.and_then(|chain| {
            for hop in chain.rsplit(',') {
                let ip = parse_header_ip(hop)?;
                if !trusted.contains(ip) {
                    return Some(ip);
                }
            }
            None
        }),
    };
    (Some(from_header.unwrap_or(peer_ip)), true)
}

/// Diz se uma conexão pode ser atendida num host publicado só pelo túnel.
///
/// Não modifica os argumentos.
///
/// # Arguments
/// * `peer` - Endereço de quem conectou na instância, nunca o informado por cabeçalho;
///   `None` quando a conexão não é TCP/IP.
/// * `direct` - Redes de acesso direto aos hosts de túnel.
///
/// # Returns
/// `true` para endereço de loopback ou contido numa rede de `direct`, com um IPv4
/// mapeado em IPv6 comparado como IPv4; `false` para os demais e para `None`.
fn reaches_tunnel_host(peer: Option<IpAddr>, direct: &[IpNet]) -> bool {
    peer.map(|ip| ip.to_canonical())
        .is_some_and(|ip| ip.is_loopback() || direct.iter().any(|net| net.contains(&ip)))
}

/// Junta todos os valores de um cabeçalho, na ordem recebida, separados por vírgula.
///
/// Não modifica o argumento.
///
/// # Returns
/// `None` quando o cabeçalho não veio ou algum valor não é texto.
fn joined_header(req: &RequestHeader, name: &str) -> Option<String> {
    let values: Option<Vec<&str>> = req
        .headers
        .get_all(name)
        .iter()
        .map(|value| value.to_str().ok())
        .collect();
    values
        .filter(|values| !values.is_empty())
        .map(|values| values.join(","))
}

/// Une os cabeçalhos `Cookie` de uma requisição num só.
///
/// Modifica `req` quando há dois ou mais cabeçalhos `Cookie`: eles passam a ser um único,
/// com os valores não vazios na ordem recebida e separados por `"; "`; se todos forem
/// vazios, o cabeçalho é removido. Com nenhum ou um só, `req` não muda.
///
/// Um cliente HTTP/2 ou HTTP/3 pode enviar cada cookie num campo próprio; um destino
/// HTTP/1.1 espera todos num único cabeçalho.
///
/// # Errors
/// Erro do Pingora quando o valor unido não pode ser gravado como cabeçalho.
fn merge_cookie_headers(req: &mut RequestHeader) -> pingora::Result<()> {
    let values: Vec<&[u8]> = req
        .headers
        .get_all(http::header::COOKIE)
        .iter()
        .map(|value| value.as_bytes())
        .collect();
    if values.len() < 2 {
        return Ok(());
    }
    let merged = values
        .into_iter()
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>()
        .join(&b"; "[..]);
    if merged.is_empty() {
        req.remove_header("Cookie");
    } else {
        req.insert_header("Cookie", merged)?;
    }
    Ok(())
}

/// Envia ao cliente uma resposta gerada pela própria instância.
///
/// Escreve na conexão do cliente. Se a escrita falhar no meio, parte da resposta pode
/// já ter sido enviada.
///
/// # Arguments
/// * `session` - Sessão da requisição; nenhuma resposta pode ter sido iniciada.
/// * `status` - Código de status.
/// * `headers` - Cabeçalhos além de `Content-Length`.
/// * `body` - Corpo; vazio encerra a resposta no cabeçalho.
///
/// # Errors
/// Erro do Pingora quando o status ou um cabeçalho é inválido, ou a escrita falha.
async fn respond(
    session: &mut Session,
    status: u16,
    headers: &[(&'static str, &str)],
    body: Bytes,
) -> pingora::Result<()> {
    let mut response = ResponseHeader::build(status, Some(headers.len() + 1))?;
    for (name, value) in headers {
        response.insert_header(*name, *value)?;
    }
    response.insert_header("Content-Length", body.len().to_string())?;
    let empty = body.is_empty();
    session
        .write_response_header(Box::new(response), empty)
        .await?;
    if !empty {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(())
}

/// Converte um limite do snapshot, em milissegundos, para [`Duration`].
///
/// Não modifica nada.
fn millis(value: u32) -> Duration {
    Duration::from_millis(u64::from(value))
}

#[async_trait]
impl ProxyHttp for EdgeProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Ctx {
        Ctx {
            compiled: None,
            route: None,
            rule: 0,
            is_tls: false,
            host: String::new(),
            authority: String::new(),
            backend: None,
            peer_ip: None,
            client_ip: None,
            peer_trusted: false,
            started: Instant::now(),
            upstream_started: None,
            upstream_elapsed: None,
        }
    }

    /// Roteia a requisição e responde direto quando a ação não é encaminhar.
    ///
    /// Modifica `ctx` (configuração, endereços de quem conectou e do cliente, rota, regra
    /// escolhida pelo caminho sem a query, host, TLS) e, quando responde, escreve na
    /// conexão do cliente. A lista de acesso avalia o endereço do cliente, que vem do
    /// cabeçalho configurado quando quem conecta é um proxy confiável, ou de
    /// `CF-Connecting-IP` quando a instância mantém túneis e quem conecta é o loopback.
    /// Em ordem: desafio ACME HTTP-01 em conexão sem TLS (200); host não cadastrado
    /// (404); host publicado só pelo túnel com quem conecta fora do loopback e das redes
    /// de acesso direto (404, a mesma resposta do host não cadastrado; decide pelo
    /// endereço de quem conectou, nunca pelo de cabeçalho); `force_https` sem TLS (308);
    /// lista de acesso (403 ou 401); redirecionamento (status da regra escolhida).
    ///
    /// # Returns
    /// `Ok(true)` quando a resposta já foi enviada; `Ok(false)` quando a requisição
    /// segue para um destino do pool.
    ///
    /// # Errors
    /// Erro do Pingora quando a escrita da resposta falha.
    async fn request_filter(&self, session: &mut Session, ctx: &mut Ctx) -> pingora::Result<bool> {
        let compiled = self.runtime.load_full();
        ctx.compiled = Some(compiled.clone());
        ctx.peer_ip = client_ip(session);
        {
            let req = session.req_header();
            let forwarded_for = joined_header(req, "x-forwarded-for");
            let cf_connecting_ip = req
                .headers
                .get("cf-connecting-ip")
                .and_then(|value| value.to_str().ok());
            (ctx.client_ip, ctx.peer_trusted) = resolve_client(
                ctx.peer_ip,
                &compiled.trusted,
                !compiled.tunnels.is_empty(),
                forwarded_for.as_deref(),
                cf_connecting_ip,
            );
        }
        ctx.is_tls = session
            .digest()
            .and_then(|digest| digest.ssl_digest.as_ref())
            .is_some();

        let req = session.req_header();
        let path = req.uri.path();
        if !ctx.is_tls
            && let Some(key_authorization) = path
                .strip_prefix(ACME_PREFIX)
                .and_then(|token| compiled.http01.get(token))
        {
            let body = Bytes::from(key_authorization.clone());
            respond(session, 200, &[("Content-Type", "text/plain")], body).await?;
            return Ok(true);
        }

        ctx.authority = request_authority(req).unwrap_or_default();
        ctx.host = normalize_host(&ctx.authority);
        let Some(route) = compiled.route(&ctx.host).cloned() else {
            respond(session, 404, &[], Bytes::new()).await?;
            return Ok(true);
        };
        if route.tunnel && !reaches_tunnel_host(ctx.peer_ip, &compiled.tunnel_direct) {
            respond(session, 404, &[], Bytes::new()).await?;
            return Ok(true);
        }
        ctx.route = Some(route.clone());
        ctx.rule = route.rule_for(req.uri.path());

        let path_and_query = req
            .uri
            .path_and_query()
            .map_or("/", |pq| pq.as_str())
            .to_string();
        if route.force_https && !ctx.is_tls {
            let location = format!("https://{}{path_and_query}", ctx.host);
            respond(session, 308, &[("Location", &location)], Bytes::new()).await?;
            return Ok(true);
        }

        if let Some(list) = &route.access {
            let authorization = req
                .headers
                .get(http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            let decision = self
                .access
                .evaluate(list, ctx.client_ip, authorization.as_deref())
                .await;
            match decision {
                Decision::Allow => {}
                Decision::Forbidden => {
                    respond(session, 403, &[], Bytes::new()).await?;
                    return Ok(true);
                }
                Decision::Unauthorized => {
                    let challenge = [("WWW-Authenticate", "Basic realm=\"restrito\"")];
                    respond(session, 401, &challenge, Bytes::new()).await?;
                    return Ok(true);
                }
            }
        }

        match &route.rules[ctx.rule].action {
            RouteAction::Redirect {
                target,
                status,
                preserve_path,
            } => {
                let location = if *preserve_path {
                    format!("{target}{path_and_query}")
                } else {
                    target.clone()
                };
                respond(session, *status, &[("Location", &location)], Bytes::new()).await?;
                Ok(true)
            }
            RouteAction::Proxy { .. } => Ok(false),
        }
    }

    /// Escolhe o destino da requisição no pool da regra escolhida.
    ///
    /// Modifica `ctx.backend` e `ctx.upstream_started`, o instante da escolha. No hash
    /// consistente, a chave é o endereço do cliente de `ctx.client_ip`. Com o pool em
    /// HTTP/2, o peer só aceita HTTP/2: negociado no ALPN com TLS, por conhecimento prévio
    /// sem TLS.
    ///
    /// # Errors
    /// * `HTTPStatus(503)` quando nenhum destino do pool está habilitado e saudável.
    /// * `InternalError` quando a requisição chega aqui sem rota de proxy.
    /// * Erro do Pingora quando o endereço do destino não forma um peer.
    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<Box<HttpPeer>> {
        let Some(RouteAction::Proxy { pool, .. }) = ctx.action() else {
            return Err(Error::explain(
                ErrorType::InternalError,
                "requisição sem rota de proxy",
            ));
        };
        let key = match ctx.client_ip {
            Some(IpAddr::V4(ip)) => ip.octets().to_vec(),
            Some(IpAddr::V6(ip)) => ip.octets().to_vec(),
            None => Vec::new(),
        };
        let backend = pool
            .lb
            .select(&key)
            .ok_or_else(|| Error::explain(ErrorType::HTTPStatus(503), "nenhum destino saudável"))?;
        let (tls, sni, verify) = match &pool.upstream_tls {
            Some(tls) => (true, tls.sni.clone(), tls.verify),
            None => (false, String::new(), true),
        };
        let mut peer = HttpPeer::new(&backend, tls, sni)?;
        let connect = millis(pool.timeouts.connect_ms);
        peer.options.connection_timeout = Some(connect);
        peer.options.total_connection_timeout = Some(connect * 2);
        peer.options.read_timeout = Some(millis(pool.timeouts.read_ms));
        peer.options.write_timeout = Some(millis(pool.timeouts.write_ms));
        peer.options.idle_timeout = Some(millis(pool.timeouts.idle_ms));
        peer.options.verify_cert = verify;
        peer.options.verify_hostname = verify;
        if pool.protocol == UpstreamProtocol::Http2 {
            peer.options.set_http_version(2, 2);
        }
        ctx.backend = Some(backend);
        ctx.upstream_started = Some(Instant::now());
        Ok(Box::new(peer))
    }

    /// Ajusta os cabeçalhos da requisição enviada ao destino.
    ///
    /// Modifica `upstream_request`. `X-Forwarded-For` recebe o endereço de quem conectou
    /// no fim do valor recebido; `X-Real-IP` recebe o endereço do cliente quando quem
    /// conecta é um proxy confiável e o de quem conectou nos demais casos; os dois são
    /// removidos quando a conexão não é TCP/IP. Com proxies confiáveis configurados e
    /// quem conecta fora deles, o `X-Forwarded-For` e o `CF-Connecting-IP` recebidos são
    /// descartados: o primeiro passa a ter só quem conectou e o segundo é removido.
    /// Grava `X-Forwarded-Proto` e `X-Forwarded-Host` (substituindo o que o cliente
    /// tenha enviado) e define `Host`: o original quando a ação da regra escolhida
    /// preserva o `Host`; senão o SNI do pool ou, sem TLS, o destino como configurado.
    /// Dois ou mais cabeçalhos `Cookie` viram um só, com os valores unidos por `"; "`.
    ///
    /// # Errors
    /// Erro do Pingora quando um valor não pode ser gravado como cabeçalho.
    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
        merge_cookie_headers(upstream_request)?;
        let distrust_headers = !ctx.peer_trusted
            && ctx
                .compiled
                .as_ref()
                .is_some_and(|compiled| !compiled.trusted.is_empty());
        if distrust_headers {
            upstream_request.remove_header("X-Forwarded-For");
            upstream_request.remove_header("CF-Connecting-IP");
        }
        match ctx.peer_ip {
            Some(peer) => {
                let peer = peer.to_string();
                let forwarded_for = match upstream_request
                    .headers
                    .get("x-forwarded-for")
                    .and_then(|value| value.to_str().ok())
                {
                    Some(previous) if !previous.trim().is_empty() => {
                        format!("{previous}, {peer}")
                    }
                    _ => peer.clone(),
                };
                upstream_request.insert_header("X-Forwarded-For", forwarded_for)?;
                let real_ip = match ctx.client_ip {
                    Some(client) if ctx.peer_trusted => client.to_string(),
                    _ => peer,
                };
                upstream_request.insert_header("X-Real-IP", real_ip)?;
            }
            None => {
                upstream_request.remove_header("X-Real-IP");
            }
        }
        upstream_request.insert_header(
            "X-Forwarded-Proto",
            if ctx.is_tls { "https" } else { "http" },
        )?;
        upstream_request.insert_header("X-Forwarded-Host", ctx.authority.as_str())?;

        if let Some(RouteAction::Proxy {
            pool,
            preserve_host,
        }) = ctx.action()
        {
            let host = if *preserve_host {
                ctx.authority.clone()
            } else {
                match &pool.upstream_tls {
                    Some(tls) => tls.sni.clone(),
                    None => {
                        let addr = ctx.backend.as_ref().and_then(|b| b.addr.as_inet());
                        addr.and_then(|addr| pool.discovery.target_of(addr))
                            .or_else(|| addr.map(|addr| addr.to_string()))
                            .unwrap_or_else(|| ctx.authority.clone())
                    }
                }
            };
            upstream_request.insert_header("Host", host)?;
        }
        Ok(())
    }

    /// Mede o tempo até o destino responder.
    ///
    /// Modifica `ctx.upstream_elapsed` só na primeira resposta do destino na requisição;
    /// não altera `upstream_response`.
    async fn upstream_response_filter(
        &self,
        _session: &mut Session,
        _upstream_response: &mut ResponseHeader,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
        if ctx.upstream_elapsed.is_none() {
            ctx.upstream_elapsed = ctx.upstream_started.map(|started| started.elapsed());
        }
        Ok(())
    }

    /// Acrescenta `Strict-Transport-Security` às respostas HTTPS dos hosts com HSTS.
    ///
    /// Modifica `upstream_response` só nesse caso.
    ///
    /// # Errors
    /// Erro do Pingora quando o cabeçalho não pode ser gravado.
    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
        if ctx.is_tls && ctx.route.as_ref().is_some_and(|route| route.hsts) {
            upstream_response.insert_header("Strict-Transport-Security", HSTS_VALUE)?;
        }
        Ok(())
    }

    /// Conta a requisição encerrada e escreve a linha de acesso.
    ///
    /// Modifica `pms_edge_requests_total` e o acumulador de tráfego (classe do status,
    /// duração total, tempo do destino e bytes de corpo enviados) e escreve no log; não
    /// altera `ctx`. A linha
    /// começa pelo endereço do cliente de `ctx.client_ip` ou, quando a requisição não
    /// chegou a ser roteada, pelo de quem conectou.
    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Ctx) {
        let status = session
            .response_written()
            .map(|response| response.status.as_u16());
        let label = ctx
            .route
            .as_ref()
            .map_or(UNKNOWN_HOST, |route| route.domain_label.as_str());
        self.metrics.observe_request(label, status);
        self.traffic.observe(
            label,
            status,
            ctx.started.elapsed(),
            ctx.upstream_elapsed,
            u64::try_from(session.body_bytes_sent()).unwrap_or(u64::MAX),
        );

        if log::log_enabled!(log::Level::Info) {
            let req = session.req_header();
            log::info!(
                "{} \"{} {}\" {} host={:?} destino={} versão={}{}",
                ctx.client_ip
                    .or_else(|| client_ip(session))
                    .map_or_else(|| "-".to_string(), |ip| ip.to_string()),
                req.method,
                req.uri,
                status.map_or_else(|| "-".to_string(), |s| s.to_string()),
                ctx.host,
                ctx.backend
                    .as_ref()
                    .map_or_else(|| "-".to_string(), |b| b.addr.to_string()),
                ctx.compiled.as_ref().and_then(|c| c.version).unwrap_or(0),
                error.map_or_else(String::new, |e| format!(" erro={e}")),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Caso de `resolve_client`: nome, quem conectou, proxies confiáveis, túnel local,
    /// `X-Forwarded-For`, `CF-Connecting-IP` e resultado esperado.
    type Case<'a> = (
        &'a str,
        Option<IpAddr>,
        &'a TrustedNets,
        bool,
        Option<&'a str>,
        Option<&'a str>,
        (Option<IpAddr>, bool),
    );

    fn nets(cidrs: &[&str], header: ClientIpHeader) -> TrustedNets {
        TrustedNets::new(cidrs.iter().map(|c| c.parse().unwrap()).collect(), header)
    }

    #[test]
    fn resolve_client_decide_o_endereco_do_cliente() {
        let peer = Some(ip("10.0.0.5"));
        let none = TrustedNets::default();
        let cf = nets(&["10.0.0.0/8"], ClientIpHeader::CfConnectingIp);
        let xff = nets(
            &["10.0.0.0/8", "192.168.0.0/16"],
            ClientIpHeader::XForwardedFor,
        );
        let cases: &[Case] = &[
            (
                "lista vazia ignora os cabeçalhos",
                peer,
                &none,
                false,
                Some("203.0.113.9"),
                Some("203.0.113.9"),
                (peer, false),
            ),
            (
                "conexão não confiável com cabeçalho forjado",
                Some(ip("198.51.100.7")),
                &cf,
                false,
                Some("203.0.113.9"),
                Some("203.0.113.9"),
                (Some(ip("198.51.100.7")), false),
            ),
            (
                "CF-Connecting-IP válido",
                peer,
                &cf,
                false,
                Some("198.51.100.1"),
                Some(" 203.0.113.9 "),
                (Some(ip("203.0.113.9")), true),
            ),
            (
                "CF-Connecting-IP ausente",
                peer,
                &cf,
                false,
                Some("198.51.100.1"),
                None,
                (peer, true),
            ),
            (
                "CF-Connecting-IP ilegível",
                peer,
                &cf,
                false,
                None,
                Some("não é ip"),
                (peer, true),
            ),
            (
                "X-Forwarded-For com dois proxies confiáveis em cadeia",
                peer,
                &xff,
                false,
                Some("198.51.100.1, 203.0.113.9, 192.168.1.1,10.0.0.9"),
                Some("198.51.100.2"),
                (Some(ip("203.0.113.9")), true),
            ),
            (
                "X-Forwarded-For só com proxies confiáveis",
                peer,
                &xff,
                false,
                Some("192.168.1.1, 10.0.0.9"),
                None,
                (peer, true),
            ),
            (
                "X-Forwarded-For ilegível antes de um endereço não confiável",
                peer,
                &xff,
                false,
                Some("203.0.113.9, lixo, 10.0.0.9"),
                None,
                (peer, true),
            ),
            (
                "X-Forwarded-For com porta",
                peer,
                &xff,
                false,
                Some("[2001:db8::9]:443, 203.0.113.9:5000"),
                None,
                (Some(ip("203.0.113.9")), true),
            ),
            (
                "IPv4 mapeado em IPv6 no cabeçalho e em quem conecta",
                Some(ip("::ffff:10.0.0.5")),
                &cf,
                false,
                None,
                Some("::ffff:203.0.113.9"),
                (Some(ip("203.0.113.9")), true),
            ),
            (
                "conexão que não é TCP/IP",
                None,
                &cf,
                false,
                None,
                Some("203.0.113.9"),
                (None, false),
            ),
            (
                "túnel local: loopback com CF-Connecting-IP, sem proxies confiáveis",
                Some(ip("127.0.0.1")),
                &none,
                true,
                Some("198.51.100.1"),
                Some("203.0.113.9"),
                (Some(ip("203.0.113.9")), true),
            ),
            (
                "túnel local: loopback IPv6 com CF-Connecting-IP mapeado",
                Some(ip("::1")),
                &xff,
                true,
                Some("198.51.100.1"),
                Some("::ffff:203.0.113.9"),
                (Some(ip("203.0.113.9")), true),
            ),
            (
                "túnel local: loopback sem CF-Connecting-IP",
                Some(ip("127.0.0.1")),
                &none,
                true,
                Some("198.51.100.1"),
                None,
                (Some(ip("127.0.0.1")), true),
            ),
            (
                "túnel local: loopback com CF-Connecting-IP ilegível",
                Some(ip("127.0.0.1")),
                &cf,
                true,
                None,
                Some("não é ip"),
                (Some(ip("127.0.0.1")), true),
            ),
            (
                "sem túnel, loopback segue a lista vazia",
                Some(ip("127.0.0.1")),
                &none,
                false,
                None,
                Some("203.0.113.9"),
                (Some(ip("127.0.0.1")), false),
            ),
            (
                "sem túnel, loopback segue a lista que o contém",
                Some(ip("127.0.0.1")),
                &nets(&["127.0.0.0/8"], ClientIpHeader::XForwardedFor),
                false,
                Some("198.51.100.1"),
                Some("203.0.113.9"),
                (Some(ip("198.51.100.1")), true),
            ),
            (
                "túnel, quem conecta fora do loopback segue a lista: não confiável",
                Some(ip("198.51.100.7")),
                &cf,
                true,
                None,
                Some("203.0.113.9"),
                (Some(ip("198.51.100.7")), false),
            ),
            (
                "túnel, quem conecta fora do loopback segue a lista: confiável",
                peer,
                &xff,
                true,
                Some("203.0.113.9"),
                Some("198.51.100.2"),
                (Some(ip("203.0.113.9")), true),
            ),
            (
                "túnel, conexão que não é TCP/IP",
                None,
                &none,
                true,
                None,
                Some("203.0.113.9"),
                (None, false),
            ),
        ];
        for (name, peer, trusted, local_tunnel, forwarded_for, cf_ip, expected) in cases {
            assert_eq!(
                resolve_client(*peer, trusted, *local_tunnel, *forwarded_for, *cf_ip),
                *expected,
                "{name}"
            );
        }
    }

    #[test]
    fn reaches_tunnel_host_aceita_loopback_e_redes_de_acesso_direto() {
        let direct: Vec<IpNet> = vec!["10.0.1.0/24".parse().unwrap()];
        let cases: &[(&str, Option<IpAddr>, &[IpNet], bool)] = &[
            ("loopback IPv4", Some(ip("127.0.0.1")), &[], true),
            ("outro loopback IPv4", Some(ip("127.5.6.7")), &[], true),
            ("loopback IPv6", Some(ip("::1")), &[], true),
            ("dentro da rede", Some(ip("10.0.1.20")), &direct, true),
            ("fora da rede", Some(ip("10.0.2.20")), &direct, false),
            ("lista vazia", Some(ip("10.0.1.20")), &[], false),
            ("sem endereço", None, &direct, false),
            (
                "IPv4 mapeado dentro",
                Some(ip("::ffff:10.0.1.20")),
                &direct,
                true,
            ),
            (
                "IPv4 mapeado fora",
                Some(ip("::ffff:192.0.2.1")),
                &direct,
                false,
            ),
            ("loopback mapeado", Some(ip("::ffff:127.0.0.1")), &[], true),
        ];
        for (name, peer, direct, expected) in cases {
            assert_eq!(reaches_tunnel_host(*peer, direct), *expected, "{name}");
        }
    }

    #[test]
    fn merge_cookie_headers_une_os_cabecalhos_cookie() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            ("sem cookie", &[], &[]),
            ("um só fica como veio", &["a=1; b=2"], &["a=1; b=2"]),
            ("dois viram um", &["a=1", "b=2"], &["a=1; b=2"]),
            (
                "três mantêm a ordem",
                &["a=1", "b=2; c=3", "d=4"],
                &["a=1; b=2; c=3; d=4"],
            ),
            (
                "vazio no meio é descartado",
                &["a=1", "", "b=2"],
                &["a=1; b=2"],
            ),
            ("todos vazios removem o cabeçalho", &["", ""], &[]),
            ("um vazio sozinho fica como veio", &[""], &[""]),
        ];
        for (name, received, expected) in cases {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            req.insert_header("Accept", "*/*").unwrap();
            for value in *received {
                req.append_header("Cookie", *value).unwrap();
            }
            merge_cookie_headers(&mut req).unwrap();
            let seen: Vec<&str> = req
                .headers
                .get_all(http::header::COOKIE)
                .iter()
                .map(|value| value.to_str().unwrap())
                .collect();
            assert_eq!(seen, *expected, "{name}");
            assert_eq!(req.headers["accept"], "*/*", "{name}");
        }
    }

    #[test]
    fn proxy_normaliza_a_autoridade() {
        assert_eq!(normalize_host("Exemplo.COM"), "exemplo.com");
        assert_eq!(normalize_host("exemplo.com:8080"), "exemplo.com");
        assert_eq!(normalize_host("exemplo.com."), "exemplo.com");
        assert_eq!(normalize_host("exemplo.com.:443"), "exemplo.com");
        assert_eq!(normalize_host(" a.test "), "a.test");
        assert_eq!(normalize_host("[2001:DB8::1]:8443"), "2001:db8::1");
        assert_eq!(normalize_host("[::1]"), "::1");
        assert_eq!(normalize_host("127.0.0.1:80"), "127.0.0.1");
        assert_eq!(normalize_host(""), "");
    }
}
