//! Apoio dos testes de integração: sobe o binário `pms-edge` como processo filho,
//! uma gestão falsa e servidores de destino.

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, StatusCode, Version, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use pms_contract::{
    Algorithm, EDGE_SNAPSHOT_PATH, EDGE_STATUS_PATH, HealthCheck, HostAction, HttpHost, Pool,
    SCHEMA_VERSION, Snapshot, StatusReport, Target, Timeouts, TrustedProxies,
};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// Número do sinal SIGINT no Linux.
pub const SIGINT: i32 = 2;
/// Número do sinal SIGTERM no Linux.
pub const SIGTERM: i32 = 15;

unsafe extern "C" {
    /// `kill(2)` da biblioteca C: envia o sinal `sig` ao processo `pid`.
    ///
    /// Modifica o processo de destino conforme o sinal; não toca a memória do chamador.
    /// Devolve 0 no sucesso e -1 quando o processo não existe ou não pode ser sinalizado.
    safe fn kill(pid: i32, sig: i32) -> i32;
}

/// Token que a gestão falsa aceita e que a instância envia.
pub const TOKEN: &str = "token-de-teste";
/// Limite das esperas por um estado da instância.
pub const WAIT_LIMIT: Duration = Duration::from_secs(10);

/// Identificador determinístico.
pub fn uid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// Portas já entregues por [`free_port`] neste processo.
static HANDED_OUT_PORTS: Mutex<Vec<u16>> = Mutex::new(Vec::new());

/// Porta TCP livre em 127.0.0.1 no momento da chamada, nunca repetida na execução.
///
/// Registra a porta num conjunto global do processo; o acesso ao conjunto é
/// serializado, de modo que chamadas concorrentes de testes em paralelo recebem portas
/// distintas. O socket usado na sondagem é fechado antes do retorno, então outro
/// processo ainda pode tomar a porta depois dela ser entregue.
///
/// Não recebe parâmetros. Entra em pânico se o sistema não conseguir abrir um socket
/// local.
pub fn free_port() -> u16 {
    loop {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut handed_out = HANDED_OUT_PORTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !handed_out.contains(&port) {
            handed_out.push(port);
            return port;
        }
    }
}

/// Indica se `port` em 127.0.0.1 responde ao `/status` com o relatório da instância.
///
/// Abre uma conexão TCP com limite de tempo, envia uma requisição HTTP e lê a resposta;
/// não modifica estado algum além da conexão efêmera. Devolve `false` se a conexão, a
/// escrita ou a leitura falhar, se a resposta não for HTTP 200 ou se o corpo não for o
/// relatório (não contém `applied_version`).
fn admin_answers(port: u16) -> bool {
    use std::io::{Read, Write};
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(500))
    else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let request = "GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    let text = String::from_utf8_lossy(&response);
    text.starts_with("HTTP/1.1 200") && text.contains("applied_version")
}

/// Endereço em 127.0.0.1 que recusa conexões enquanto o valor devolvido viver: a
/// porta fica reservada por um socket que nunca entra em escuta.
pub fn dead_addr() -> (socket2::Socket, SocketAddr) {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    socket.bind(&any.into()).unwrap();
    let addr = socket.local_addr().unwrap().as_socket().unwrap();
    (socket, addr)
}

/// Snapshot vazio na versão pedida.
pub fn snapshot(version: i64) -> Snapshot {
    Snapshot {
        schema: SCHEMA_VERSION,
        version,
        pools: vec![],
        http_hosts: vec![],
        streams: vec![],
        certificates: vec![],
        access_lists: vec![],
        acme_http01: vec![],
        trusted_proxies: TrustedProxies::default(),
        tunnels: Vec::new(),
        tunnel_direct_cidrs: Vec::new(),
    }
}

/// Destino habilitado de peso 1.
pub fn target(address: impl ToString) -> Target {
    Target {
        address: address.to_string(),
        weight: 1,
        enabled: true,
    }
}

/// Pool round-robin sem health check e sem TLS.
pub fn pool(id: Uuid, targets: Vec<Target>) -> Pool {
    Pool {
        id,
        name: format!("pool-{}", id.as_u128()),
        algorithm: Algorithm::RoundRobin,
        targets,
        upstream_tls: None,
        health_check: HealthCheck::None,
        timeouts: Timeouts {
            connect_ms: 1000,
            read_ms: 5000,
            write_ms: 5000,
            idle_ms: 5000,
        },
        protocol: pms_contract::UpstreamProtocol::Http1,
    }
}

/// Host que encaminha os domínios a um pool, sem certificado nem lista de acesso.
pub fn proxy_host(id: Uuid, domains: &[&str], pool_id: Uuid) -> HttpHost {
    HttpHost {
        id,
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

/// Repete `probe` até devolver `Some`, por no máximo `limit`.
pub async fn wait_for<T, F, Fut>(what: &str, limit: Duration, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if let Some(value) = probe().await {
            return value;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "tempo esgotado esperando: {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

struct ManagerState {
    snapshot: watch::Sender<Option<Snapshot>>,
    reports: Mutex<Vec<StatusReport>>,
    /// `true` faz o próximo relatório com tráfego ser recusado com 500.
    fail_next_traffic: AtomicBool,
    /// Relatórios recusados com 500, em ordem de chegada.
    rejected: Mutex<Vec<StatusReport>>,
}

/// Gestão falsa: serve o snapshot atual por long-poll e guarda os relatórios recebidos.
pub struct MockManager {
    /// Base da API, para `PMS_MANAGER_URL`.
    pub url: String,
    state: Arc<ManagerState>,
    server: JoinHandle<()>,
}

impl MockManager {
    /// Sobe a gestão falsa numa porta efêmera, sem snapshot publicado.
    pub async fn start() -> Self {
        let state = Arc::new(ManagerState {
            snapshot: watch::channel(None).0,
            reports: Mutex::new(Vec::new()),
            fail_next_traffic: AtomicBool::new(false),
            rejected: Mutex::new(Vec::new()),
        });
        let app = Router::new()
            .route(EDGE_SNAPSHOT_PATH, get(serve_snapshot))
            .route(EDGE_STATUS_PATH, post(receive_status))
            .with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        MockManager { url, state, server }
    }

    /// Publica um snapshot; os long-polls em espera respondem.
    pub fn publish(&self, snapshot: Snapshot) {
        self.state.snapshot.send_replace(Some(snapshot));
    }

    /// Relatórios recebidos e aceitos com 204 até agora, em ordem de chegada.
    pub fn reports(&self) -> Vec<StatusReport> {
        self.state.reports.lock().unwrap().clone()
    }

    /// Faz a gestão falsa recusar com 500 o próximo relatório que trouxer tráfego; o
    /// relatório recusado vai para [`MockManager::rejected`], não para
    /// [`MockManager::reports`].
    pub fn fail_next_traffic_report(&self) {
        self.state.fail_next_traffic.store(true, Ordering::SeqCst);
    }

    /// Relatórios recusados com 500 até agora, em ordem de chegada.
    pub fn rejected(&self) -> Vec<StatusReport> {
        self.state.rejected.lock().unwrap().clone()
    }

    /// Espera um relatório que satisfaça `accept`.
    pub async fn wait_report(
        &self,
        what: &str,
        accept: impl Fn(&StatusReport) -> bool,
    ) -> StatusReport {
        wait_for(what, WAIT_LIMIT, || async {
            self.reports().into_iter().rev().find(|r| accept(r))
        })
        .await
    }

    /// Derruba a gestão falsa; a porta deixa de aceitar conexões.
    pub async fn stop(self) {
        self.server.abort();
        let _ = self.server.await;
    }
}

fn authorized(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {TOKEN}"))
}

/// Responde o long-poll de snapshot como a gestão: devolve o snapshot publicado quando a
/// versão dele é maior que `have` (ausente vale -1) e, sem um, espera até `wait`
/// segundos antes de responder 304.
///
/// Não modifica o estado da gestão falsa.
async fn serve_snapshot(
    State(state): State<Arc<ManagerState>>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let have: i64 = query.get("have").and_then(|v| v.parse().ok()).unwrap_or(-1);
    let wait: u64 = query.get("wait").and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut rx = state.snapshot.subscribe();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
    loop {
        let newer = rx
            .borrow_and_update()
            .clone()
            .filter(|snapshot| snapshot.version > have);
        if let Some(snapshot) = newer {
            return axum::Json(snapshot).into_response();
        }
        if tokio::time::timeout_at(deadline, rx.changed())
            .await
            .is_err()
        {
            return StatusCode::NOT_MODIFIED.into_response();
        }
    }
}

async fn receive_status(
    State(state): State<Arc<ManagerState>>,
    headers: HeaderMap,
    axum::Json(report): axum::Json<StatusReport>,
) -> StatusCode {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED;
    }
    if !report.traffic.is_empty()
        && state
            .fail_next_traffic
            .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    {
        state.rejected.lock().unwrap().push(report);
        return StatusCode::INTERNAL_SERVER_ERROR;
    }
    state.reports.lock().unwrap().push(report);
    StatusCode::NO_CONTENT
}

/// Instância `pms-edge` rodando como processo filho; morre junto com o valor.
pub struct Edge {
    child: Child,
    /// Porta do proxy HTTP em 127.0.0.1.
    pub http_port: u16,
    /// Porta do proxy HTTPS em 127.0.0.1.
    pub https_port: u16,
    /// Porta de `/healthz` e `/status` em 127.0.0.1.
    pub admin_port: u16,
    /// Porta de `/metrics` em 127.0.0.1.
    pub metrics_port: u16,
    client: reqwest::Client,
}

impl Edge {
    /// Sobe a instância com portas efêmeras e o diretório de estado dado, e só a devolve
    /// quando as quatro portas aceitam conexões, o processo iniciado segue vivo e a porta
    /// de admin responde `/status` com o relatório da instância.
    ///
    /// As portas vêm de [`free_port`] e são escolhidas antes de o processo abri-las; se
    /// outro processo tomar uma delas nesse intervalo, a conferência falha, o processo é
    /// morto e a partida é refeita com portas novas, até três vezes. A instância sobe com
    /// uma thread por serviço, qualquer que seja o número de CPUs da máquina.
    ///
    /// Inicia processos filhos e, em cada tentativa malsucedida, mata o filho dela.
    ///
    /// # Panics
    /// Se o binário não puder ser iniciado ou se nenhuma das três tentativas passar na
    /// conferência.
    pub fn spawn(manager_url: &str, state_dir: &Path) -> Self {
        Self::spawn_with_env(manager_url, state_dir, &[])
    }

    /// Igual a [`Edge::spawn`], com variáveis de ambiente a mais; uma variável de
    /// `extra_env` com o mesmo nome de uma das definidas por [`Edge::spawn`] a substitui.
    pub fn spawn_with_env(manager_url: &str, state_dir: &Path, extra_env: &[(&str, &str)]) -> Self {
        for _ in 0..3 {
            let ports = [free_port(), free_port(), free_port(), free_port()];
            let mut command = Command::new(env!("CARGO_BIN_EXE_pms-edge"));
            command
                .env("PMS_MANAGER_URL", manager_url)
                .env("PMS_EDGE_TOKEN", TOKEN)
                .env("PMS_STATE_DIR", state_dir)
                .env("PMS_HTTP_LISTEN", format!("127.0.0.1:{}", ports[0]))
                .env("PMS_HTTPS_LISTEN", format!("127.0.0.1:{}", ports[1]))
                .env("PMS_ADMIN_LISTEN", format!("127.0.0.1:{}", ports[2]))
                .env("PMS_METRICS_LISTEN", format!("127.0.0.1:{}", ports[3]))
                .env("PMS_EDGE_THREADS", "1")
                .env("RUST_LOG", "error");
            for (name, value) in extra_env {
                command.env(name, value);
            }
            let mut child = command
                .spawn()
                .expect("não foi possível iniciar o pms-edge");
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let listening = loop {
                if child.try_wait().unwrap().is_some() {
                    break false;
                }
                let all_open = ports
                    .iter()
                    .all(|port| std::net::TcpStream::connect(("127.0.0.1", *port)).is_ok());
                if all_open && admin_answers(ports[2]) && child.try_wait().unwrap().is_none() {
                    break true;
                }
                if std::time::Instant::now() > deadline {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            if !listening {
                let _ = child.kill();
                let _ = child.wait();
                continue;
            }
            return Edge {
                child,
                http_port: ports[0],
                https_port: ports[1],
                admin_port: ports[2],
                metrics_port: ports[3],
                client: reqwest::Client::builder()
                    .timeout(Duration::from_secs(5))
                    .build()
                    .unwrap(),
            };
        }
        panic!("o pms-edge não abriu as quatro portas em três tentativas");
    }

    /// Envia o sinal `signal` ao processo da instância.
    ///
    /// Não espera a instância reagir. Modifica o processo filho conforme o sinal.
    ///
    /// # Panics
    /// Se o sinal não puder ser entregue.
    pub fn send_signal(&self, signal: i32) {
        assert_eq!(
            kill(self.child.id() as i32, signal),
            0,
            "não foi possível enviar o sinal {signal} ao pms-edge"
        );
    }

    /// Espera o processo da instância terminar por no máximo `limit`.
    ///
    /// Consome o status de saída do processo filho quando ele termina; depois disso o
    /// valor não deve receber mais sinais.
    ///
    /// # Returns
    /// O status de saída, ou `None` se o processo seguia vivo depois de `limit`.
    pub fn wait_exit(&mut self, limit: Duration) -> Option<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + limit;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Base do proxy HTTP.
    pub fn http_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.http_port)
    }

    /// Base do endpoint administrativo.
    pub fn admin_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.admin_port)
    }

    /// Relatório de `/status`; `None` enquanto o endpoint não responde.
    pub async fn status(&self) -> Option<StatusReport> {
        let response = self
            .client
            .get(format!("{}/status", self.admin_url()))
            .send()
            .await
            .ok()?;
        response.json().await.ok()
    }

    /// Espera `/status` satisfazer `accept`.
    pub async fn wait_status(
        &self,
        what: &str,
        accept: impl Fn(&StatusReport) -> bool,
    ) -> StatusReport {
        wait_for(what, WAIT_LIMIT, || async {
            self.status().await.filter(|r| accept(r))
        })
        .await
    }

    /// Espera `/status` indicar `applied_version == version`.
    pub async fn wait_version(&self, version: i64) -> StatusReport {
        self.wait_status(&format!("applied_version == {version}"), |r| {
            r.applied_version == version
        })
        .await
    }

    /// Status de `GET /healthz`.
    pub async fn healthz(&self) -> u16 {
        self.client
            .get(format!("{}/healthz", self.admin_url()))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    /// Texto de `/metrics`.
    pub async fn metrics(&self) -> String {
        self.client
            .get(format!("http://127.0.0.1:{}/metrics", self.metrics_port))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    }
}

impl Drop for Edge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct UpstreamState {
    name: String,
    delay: Duration,
    hits: AtomicUsize,
    last_headers: Mutex<Option<HeaderMap>>,
    last_version: Mutex<Option<Version>>,
}

/// Servidor HTTP de destino que responde o próprio nome.
pub struct Upstream {
    /// Endereço em que o servidor escuta.
    pub addr: SocketAddr,
    state: Arc<UpstreamState>,
    server: JoinHandle<()>,
}

impl Upstream {
    /// Requisições recebidas até agora.
    pub fn hits(&self) -> usize {
        self.state.hits.load(Ordering::SeqCst)
    }

    /// Cabeçalhos da última requisição recebida.
    pub fn last_headers(&self) -> HeaderMap {
        self.state
            .last_headers
            .lock()
            .unwrap()
            .clone()
            .expect("o destino não recebeu requisição")
    }

    /// Versão HTTP da última requisição recebida.
    pub fn last_version(&self) -> Version {
        self.state
            .last_version
            .lock()
            .unwrap()
            .expect("o destino não recebeu requisição")
    }

    /// Derruba o servidor; a porta deixa de aceitar conexões.
    pub async fn stop(mut self) {
        self.server.abort();
        let _ = (&mut self.server).await;
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Sobe um servidor HTTP que responde 200 com `name` em qualquer caminho; aceita HTTP/1.1
/// e HTTP/2 por conhecimento prévio.
pub async fn upstream(name: &str) -> Upstream {
    upstream_with_delay(name, Duration::ZERO).await
}

/// Igual a [`upstream`], mas cada resposta só é enviada `delay` depois de a requisição
/// chegar.
///
/// Abre uma porta efêmera em 127.0.0.1 e inicia uma tarefa que serve as requisições até
/// o valor ser derrubado.
pub async fn upstream_with_delay(name: &str, delay: Duration) -> Upstream {
    let state = Arc::new(UpstreamState {
        name: name.to_string(),
        delay,
        hits: AtomicUsize::new(0),
        last_headers: Mutex::new(None),
        last_version: Mutex::new(None),
    });
    let app = Router::new()
        .fallback(
            |State(state): State<Arc<UpstreamState>>, request: Request| async move {
                state.hits.fetch_add(1, Ordering::SeqCst);
                *state.last_headers.lock().unwrap() = Some(request.headers().clone());
                *state.last_version.lock().unwrap() = Some(request.version());
                if !state.delay.is_zero() {
                    tokio::time::sleep(state.delay).await;
                }
                state.name.clone()
            },
        )
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Upstream {
        addr,
        state,
        server,
    }
}
