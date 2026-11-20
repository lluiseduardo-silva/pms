//! Servidor de gestão: API da interface, API das instâncias e acesso ao PostgreSQL, que é
//! a fonte da verdade da configuração.

pub mod acme;
pub mod api;
pub mod audit;
pub mod auth;
pub mod certs;
pub mod config;
pub mod crypto;
pub mod db;
pub mod edge_api;
pub mod error;
pub mod notify;
pub mod snapshot;
pub mod traffic;
pub mod tunnel;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{any, get};
use sqlx::PgPool;
use tokio::sync::watch;
use tower_http::services::{ServeDir, ServeFile};

use crate::config::Config;
use crate::error::ApiError;
use crate::snapshot::SnapshotCache;

/// Estado compartilhado por todas as rotas de uma cópia do servidor de gestão.
///
/// Clonar é barato: os campos são contadores de referência para os mesmos recursos.
#[derive(Clone)]
pub struct AppState {
    /// Pool de conexões com o PostgreSQL.
    pub db: PgPool,
    /// Configuração lida do ambiente.
    pub cfg: Arc<Config>,
    /// Maior versão de configuração vista por esta cópia; nunca diminui.
    pub version_rx: watch::Receiver<i64>,
    /// Cache do snapshot serializado desta cópia.
    pub snapshots: Arc<SnapshotCache>,
}

impl AppState {
    /// Monta o estado de uma cópia do servidor sobre um banco já migrado.
    ///
    /// Inicia a tarefa de [`notify::spawn`], que ocupa uma conexão do pool e vive até o
    /// estado e todos os seus clones serem soltos. Não altera dados do banco.
    ///
    /// # Arguments
    /// * `db` - Pool criado por [`db::connect`].
    /// * `cfg` - Configuração do processo.
    ///
    /// # Returns
    /// O estado pronto para [`build_router`].
    ///
    /// # Errors
    /// Erro do banco ao ler a versão de configuração inicial.
    pub async fn start(db: PgPool, cfg: Arc<Config>) -> Result<Self, sqlx::Error> {
        let version_rx = notify::spawn(db.clone()).await?;
        Ok(Self {
            db,
            cfg,
            version_rx,
            snapshots: Arc::new(SnapshotCache::new()),
        })
    }
}

/// Instala o `ring` como provedor de criptografia do rustls para o processo.
///
/// Altera o estado global do rustls; chamar de novo, ou depois de outro provedor já
/// instalado, não muda nada.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Prazo da consulta ao banco feita por `/readyz`.
const READY_TIMEOUT: Duration = Duration::from_secs(2);

/// Responde `/readyz`: consulta o banco com `SELECT 1` dentro de [`READY_TIMEOUT`].
///
/// Não altera dados do banco; ocupa uma conexão do pool durante a consulta.
///
/// # Returns
/// 200 com `ok\n` quando o banco respondeu; 503 com `banco indisponível\n` quando a
/// consulta falhou ou não terminou no prazo.
async fn ready(State(state): State<AppState>) -> (StatusCode, &'static str) {
    match tokio::time::timeout(READY_TIMEOUT, sqlx::query("SELECT 1").execute(&state.db)).await {
        Ok(Ok(_)) => (StatusCode::OK, "ok\n"),
        Ok(Err(_)) | Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "banco indisponível\n"),
    }
}

/// Monta o roteador HTTP completo do servidor de gestão.
///
/// Não modifica o banco; consome `state`, que passa a pertencer ao roteador.
///
/// # Arguments
/// * `state` - Estado compartilhado pelas rotas.
///
/// # Returns
/// Roteador com a API da interface em `/api/v1`, a API das instâncias em `/edge/v1` e as
/// rotas de saúde, que não exigem sessão: `/healthz` responde 200 com `ok\n` enquanto o
/// processo atende, e `/readyz` responde 200 com `ok\n` quando o banco responde em até 2 s,
/// senão 503. Caminho desconhecido sob `/api` ou `/edge` responde 404 no formato de erro
/// da API. Os demais caminhos servem os arquivos de `PMS_WEB_DIR`, caindo em
/// `index.html`; sem `PMS_WEB_DIR`, respondem 404 no formato de erro da API.
pub fn build_router(state: AppState) -> Router {
    let not_found = || async { ApiError::NotFound };
    let router = Router::new()
        .nest("/api/v1", api::router(&state))
        .merge(edge_api::router())
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/readyz", get(ready))
        .route("/api", any(not_found))
        .route("/api/{*rest}", any(not_found))
        .route("/edge", any(not_found))
        .route("/edge/{*rest}", any(not_found));
    let router = match &state.cfg.web_dir {
        Some(dir) => router
            .fallback_service(ServeDir::new(dir).fallback(ServeFile::new(dir.join("index.html")))),
        None => router.fallback(not_found),
    };
    router.with_state(state)
}
