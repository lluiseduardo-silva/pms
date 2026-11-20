//! Visão geral: versão de configuração, instâncias, contagens e certificados a vencer.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::AppState;
use crate::api::edges::{self, EdgeOut};
use crate::error::ApiError;

/// Maior número de certificados listados em `certificates_expiring`.
pub const MAX_EXPIRING: i64 = 100;

/// Quantidade de entidades cadastradas.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Counts {
    /// Hosts HTTP, habilitados ou não.
    pub http_hosts: i64,
    /// Pools.
    pub pools: i64,
    /// Streams, habilitados ou não.
    pub streams: i64,
    /// Certificados, em qualquer estado.
    pub certificates: i64,
}

/// Certificado ativo que vence em menos de 30 dias.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ExpiringCertificate {
    /// Identificador do certificado.
    pub id: Uuid,
    /// Nome do certificado.
    pub name: String,
    /// Fim da validade.
    pub not_after: DateTime<Utc>,
}

/// Resposta de `GET overview`.
#[derive(Debug, Serialize)]
pub struct Overview {
    /// Versão de configuração atual.
    pub config_version: i64,
    /// Todas as instâncias, em ordem de nome.
    pub edges: Vec<EdgeOut>,
    /// Contagens de entidades.
    pub counts: Counts,
    /// Certificados ativos que vencem em menos de 30 dias, do mais próximo ao mais
    /// distante, limitados a [`MAX_EXPIRING`].
    pub certificates_expiring: Vec<ExpiringCertificate>,
}

/// Monta a visão geral.
///
/// Não modifica o banco. Executa três consultas, qualquer que seja o volume; contagens,
/// vencimentos e `online` são calculados no banco, pelo relógio dele.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn overview(pool: &PgPool) -> Result<Overview, ApiError> {
    let mut conn = pool.acquire().await?;
    let (config_version, http_hosts, pools, streams, certificates): (i64, i64, i64, i64, i64) =
        sqlx::query_as(
            "SELECT (SELECT version FROM config_state), (SELECT count(*) FROM http_hosts), \
                    (SELECT count(*) FROM pools), (SELECT count(*) FROM streams), \
                    (SELECT count(*) FROM certificates)",
        )
        .fetch_one(&mut *conn)
        .await?;
    let edges = edges::fetch_all(&mut conn).await?;
    let certificates_expiring: Vec<ExpiringCertificate> = sqlx::query_as(
        "SELECT id, name, not_after FROM certificates \
         WHERE status = 'active' AND not_after < now() + interval '30 days' \
         ORDER BY not_after, id LIMIT $1",
    )
    .bind(MAX_EXPIRING)
    .fetch_all(&mut *conn)
    .await?;
    Ok(Overview {
        config_version,
        edges,
        counts: Counts {
            http_hosts,
            pools,
            streams,
            certificates,
        },
        certificates_expiring,
    })
}

/// `GET overview`.
async fn handler(State(state): State<AppState>) -> Result<Json<Overview>, ApiError> {
    overview(&state.db).await.map(Json)
}

/// Rotas da visão geral. Não modifica estado.
///
/// # Returns
/// Roteador com `GET /overview`.
pub fn routes() -> Router<AppState> {
    Router::new().route("/overview", get(handler))
}
