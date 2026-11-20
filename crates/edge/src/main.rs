//! Binário da instância Pingora.

use std::net::SocketAddr;
use std::sync::Arc;

use pingora::apps::http_app::HttpServer;
use pingora::listeners::tls::TlsSettings;
use pingora::proxy::http_proxy_service;
use pingora::server::Server;
use pingora::server::configuration::{Opt, ServerConf};
use pingora::services::background::background_service;
use pingora::services::listening::Service;
use pms_edge::admin::AdminApp;
use pms_edge::config::EdgeConfig;
use pms_edge::metrics::Metrics;
use pms_edge::proxy::EdgeProxy;
use pms_edge::state::{Runtime, StatusBoard};
use pms_edge::streams::StreamSupervisor;
use pms_edge::sync::SyncService;
use pms_edge::tls::DynamicCert;
use pms_edge::traffic::Traffic;
use pms_edge::tunnels::TunnelSupervisor;
use tokio::sync::watch;

/// Encerra o processo com código 1 depois de registrar o motivo.
///
/// Escreve em stderr e termina o processo; não retorna.
fn fatal(context: &str, error: impl std::fmt::Display) -> ! {
    eprintln!("pms-edge: {context}: {error}");
    std::process::exit(1)
}

/// Sobe a instância: lê a configuração do ambiente, registra as métricas e roda o
/// proxy HTTP/HTTPS, a sincronização com a gestão, os streams TCP, os processos
/// `cloudflared` dos túneis, o endpoint administrativo e `/metrics` até o desligamento,
/// cada serviço com `PMS_EDGE_THREADS` threads. O tráfego medido pelo proxy é entregue
/// à gestão pela sincronização, em janelas de `PMS_EDGE_TRAFFIC_WINDOW_SECS`. Ignora o
/// arquivo de configuração passado com `-c`.
///
/// No SIGTERM as portas deixam de aceitar conexões, o processo espera
/// `PMS_EDGE_SHUTDOWN_GRACE_SECS` para as requisições em andamento terminarem, encerra
/// os serviços em até 5 s e sai com código 0. O SIGINT encerra sem a espera.
///
/// Abre as portas de escuta, inicia um processo `PMS_CLOUDFLARED_BIN` por túnel, grava
/// o snapshot em `PMS_STATE_DIR` e registra as métricas no registro global do
/// Prometheus. Termina o processo com código 1 se a configuração,
/// a configuração padrão do Pingora, o registro de métricas, o certificado padrão, o
/// TLS ou o cliente HTTP da gestão falharem na subida.
fn main() {
    env_logger::init();
    let cfg = EdgeConfig::from_env().unwrap_or_else(|e| fatal("configuração", e));

    let mut conf = ServerConf::new()
        .unwrap_or_else(|| fatal("inicialização do servidor", "configuração padrão inválida"));
    conf.threads = cfg.threads;
    conf.grace_period_seconds = Some(cfg.shutdown_grace.as_secs());
    let mut server = Server::new_with_opt_and_conf(Some(Opt::parse_args()), conf);
    server.bootstrap();

    let runtime = Arc::new(Runtime::empty());
    let board = Arc::new(StatusBoard::new(runtime.clone()));
    let metrics = Metrics::register(prometheus::default_registry())
        .unwrap_or_else(|e| fatal("registro de métricas", e));
    let (streams_tx, streams_rx) = watch::channel(Vec::new());
    let (tunnels_tx, tunnels_rx) = watch::channel(Vec::new());
    let tls_port = cfg
        .https_listen
        .parse::<SocketAddr>()
        .unwrap_or_else(|e| fatal("configuração", e))
        .port();
    let traffic = Traffic::new(cfg.traffic_window);

    let mut proxy = http_proxy_service(
        &server.configuration,
        EdgeProxy::new(runtime.clone(), metrics.clone(), traffic.clone()),
    );
    proxy.add_tcp(&cfg.http_listen);
    let dynamic_cert = DynamicCert::new(runtime.clone(), metrics.clone())
        .unwrap_or_else(|e| fatal("certificado padrão", e));
    let mut tls = TlsSettings::with_callbacks(Box::new(dynamic_cert))
        .unwrap_or_else(|e| fatal("configuração de TLS", e));
    tls.enable_h2();
    proxy.add_tls_with_settings(&cfg.https_listen, None, tls);
    server.add_service(proxy);

    let sync = SyncService::new(
        &cfg,
        board.clone(),
        streams_tx,
        tunnels_tx,
        metrics.clone(),
        traffic,
    )
    .unwrap_or_else(|e| fatal("cliente HTTP da gestão", e));
    server.add_service(background_service("sync", sync));
    server.add_service(background_service(
        "streams",
        StreamSupervisor::new(board.clone(), streams_rx, metrics.clone()),
    ));
    server.add_service(background_service(
        "tunnels",
        TunnelSupervisor::new(
            board.clone(),
            tunnels_rx,
            cfg.cloudflared_bin.clone(),
            cfg.state_dir.clone(),
            tls_port,
        ),
    ));

    let mut admin = Service::new(
        "PMS admin".to_string(),
        HttpServer::new_app(AdminApp::new(board.clone())),
    );
    admin.add_tcp(&cfg.admin_listen);
    server.add_service(admin);

    let mut prom = pingora_prometheus::prometheus_http_service();
    prom.add_tcp(&cfg.metrics_listen);
    server.add_service(prom);

    server.run_forever()
}
