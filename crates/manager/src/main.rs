//! Binário do servidor de gestão.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use pms_manager::acme::worker;
use pms_manager::api::edges;
use pms_manager::config::Config;
use pms_manager::{AppState, acme, auth, build_router, db, traffic, tunnel};
use sqlx::PgPool;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

/// Quanto o processo espera o worker ACME e o trabalho de túneis terminarem depois do
/// aviso de desligamento: o prazo da limpeza do desafio ([`worker::CLEANUP_TIMEOUT`]) mais
/// 10 s.
const WORKER_STOP_TIMEOUT: Duration =
    worker::CLEANUP_TIMEOUT.saturating_add(Duration::from_secs(10));

/// Sobe o servidor de gestão e só retorna quando ele é desligado.
///
/// Instala o provedor de criptografia do rustls, lê a configuração do ambiente, aplica as
/// migrações no banco, cria o primeiro admin e as instâncias de bootstrap quando
/// configurados, inicia a limpeza horária de sessões, a poda horária do tráfego, o
/// acompanhamento da versão de configuração, o worker ACME e o trabalho de túneis, abre a
/// porta de `PMS_LISTEN` e atende até receber SIGTERM ou Ctrl-C. Então avisa os dois
/// trabalhos, para de aceitar conexões, espera as conexões abertas terminarem e espera os
/// dois trabalhos por até [`WORKER_STOP_TIMEOUT`]; se o prazo vencer, registra um aviso e
/// os leases em curso vencem sozinhos.
///
/// # Errors
/// Variável de ambiente inválida, banco inacessível, migração com falha ou porta ocupada.
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    pms_manager::install_crypto_provider();
    tracing_subscriber::fmt::init();
    let cfg = Arc::new(Config::from_env()?);

    let pool = db::connect(&cfg.database_url, cfg.db_max_connections)
        .await
        .context("conexão com o PostgreSQL")?;
    db::migrate(&pool).await.context("migrações")?;

    if let Some(admin) = &cfg.bootstrap_admin
        && auth::bootstrap_admin(&pool, admin)
            .await
            .context("bootstrap do admin")?
    {
        tracing::info!(email = %admin.email, "primeiro admin criado");
    }
    let created = edges::bootstrap(&pool, &cfg.bootstrap_edges)
        .await
        .context("bootstrap das instâncias")?;
    if !created.is_empty() {
        tracing::info!(edges = ?created, "instâncias criadas pelo bootstrap");
    }
    tokio::spawn(session_cleanup(pool.clone()));
    tokio::spawn(traffic_prune(pool.clone()));

    let state = AppState::start(pool, cfg.clone())
        .await
        .context("preparação do estado")?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker = acme::spawn_worker(&state, shutdown_rx.clone());
    let tunnels = tunnel::spawn_worker(&state, shutdown_rx);
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .with_context(|| format!("abertura de {}", cfg.listen))?;
    tracing::info!(listen = %cfg.listen, "servidor de gestão no ar");
    axum::serve(listener, build_router(state))
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        })
        .await
        .context("servidor HTTP")?;
    if tokio::time::timeout(WORKER_STOP_TIMEOUT, async { tokio::join!(worker, tunnels) })
        .await
        .is_err()
    {
        tracing::warn!(
            "o worker ACME ou o trabalho de túneis não terminou no prazo; o lease em curso vence sozinho"
        );
    }
    Ok(())
}

/// Completa no primeiro SIGTERM ou Ctrl-C (SIGINT) recebido pelo processo.
///
/// Instala os tratadores dos dois sinais no processo. Um sinal cujo tratador não pôde ser
/// instalado tem o erro registrado no log e é ignorado; se nenhum dos dois pôde ser
/// instalado, nunca completa.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "não foi possível escutar o Ctrl-C");
            std::future::pending::<()>().await;
        }
    };
    let terminate = async {
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "não foi possível escutar o SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

/// Apaga as sessões vencidas a cada hora, enquanto o processo viver.
///
/// Remove linhas de `sessions`; uma falha é registrada no log e a próxima passada tenta de
/// novo.
async fn session_cleanup(pool: PgPool) {
    let mut ticker = tokio::time::interval(Duration::from_secs(3600));
    loop {
        ticker.tick().await;
        match auth::delete_expired_sessions(&pool).await {
            Ok(removed) => tracing::debug!(removed, "sessões vencidas apagadas"),
            Err(err) => tracing::warn!(error = %err, "falha ao apagar sessões vencidas"),
        }
    }
}

/// Poda o tráfego mais antigo que a retenção a cada [`traffic::PRUNE_INTERVAL`], enquanto
/// o processo viver.
///
/// Remove linhas de `edge_traffic` por [`traffic::prune`], que exclui podas simultâneas de
/// outras cópias; uma falha é registrada no log e a próxima passada tenta de novo.
async fn traffic_prune(pool: PgPool) {
    let mut ticker = tokio::time::interval(traffic::PRUNE_INTERVAL);
    loop {
        ticker.tick().await;
        match traffic::prune(&pool).await {
            Ok(removed) => tracing::debug!(removed, "tráfego antigo apagado"),
            Err(err) => tracing::warn!(error = %err, "falha ao apagar o tráfego antigo"),
        }
    }
}
