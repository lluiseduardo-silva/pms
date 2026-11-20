//! API consumida pelas instâncias: long-poll do snapshot e envio do relatório de estado.

use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use pms_contract::{EDGE_SNAPSHOT_PATH, EDGE_STATUS_PATH, StatusReport, TrafficWindow};
use serde::Deserialize;
use sqlx::types::Json as SqlJson;
use tokio::time::Instant;
use uuid::Uuid;

use crate::api::{ApiJson, ApiQuery, BODY_LIMIT};
use crate::error::ApiError;
use crate::{AppState, crypto, traffic};

/// Maior espera aceita no long-poll, em segundos.
pub const MAX_WAIT_SECS: u64 = 30;

/// Instância autenticada pelo token do cabeçalho `Authorization: Bearer`.
pub struct EdgeAuth {
    /// Identificador da instância.
    pub id: Uuid,
}

impl FromRequestParts<AppState> for EdgeAuth {
    type Rejection = ApiError;

    /// Confere o token contra `edges.token_hash` (SHA-256), sem modificar a requisição
    /// nem o banco.
    ///
    /// Responde [`ApiError::Unauthorized`] sem cabeçalho ou com token desconhecido, e
    /// [`ApiError::Forbidden`] para instância desabilitada.
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .ok_or(ApiError::Unauthorized)?;
        let row: Option<(Uuid, bool)> =
            sqlx::query_as("SELECT id, disabled FROM edges WHERE token_hash = $1")
                .bind(&crypto::sha256(token.as_bytes())[..])
                .fetch_optional(&state.db)
                .await?;
        match row {
            None => Err(ApiError::Unauthorized),
            Some((_, true)) => Err(ApiError::Forbidden),
            Some((id, false)) => Ok(Self { id }),
        }
    }
}

/// Query string de `GET /edge/v1/snapshot`.
#[derive(Deserialize)]
struct SnapshotQuery {
    /// Versão que a instância já tem; ausente pede o snapshot atual sem esperar.
    have: Option<i64>,
    /// Segundos de espera por uma versão mais nova, de 0 a [`MAX_WAIT_SECS`]; valores
    /// maiores são reduzidos ao máximo. Ausente não espera.
    wait: Option<u64>,
}

/// `GET /edge/v1/snapshot?have=&wait=`: long-poll do snapshot.
///
/// Não altera dados; pode preencher o cache de snapshot desta cópia.
///
/// # Returns
/// 200 com o snapshot em JSON assim que a versão de configuração for maior que `have`;
/// 304 sem corpo quando o prazo de `wait` termina antes disso.
///
/// # Errors
/// Os do extrator [`EdgeAuth`]; os de [`crate::snapshot::SnapshotCache::at_least`].
async fn snapshot(
    State(state): State<AppState>,
    _edge: EdgeAuth,
    ApiQuery(query): ApiQuery<SnapshotQuery>,
) -> Result<Response, ApiError> {
    let have = query.have.unwrap_or(-1);
    let deadline = Instant::now() + Duration::from_secs(query.wait.unwrap_or(0).min(MAX_WAIT_SECS));
    let mut rx = state.version_rx.clone();
    loop {
        let current = *rx.borrow_and_update();
        if current > have {
            let cached = state
                .snapshots
                .at_least(&state.db, &state.cfg.master_key, current)
                .await?;
            let headers = [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "no-store"),
            ];
            return Ok((headers, cached.json.clone()).into_response());
        }
        tokio::select! {
            changed = rx.changed() => {
                if changed.is_err() {
                    return Err(ApiError::Unavailable(
                        "acompanhamento da versão de configuração encerrado".to_owned(),
                    ));
                }
            }
            () = tokio::time::sleep_until(deadline) => return Ok(StatusCode::NOT_MODIFIED.into_response()),
        }
    }
}

/// Maior número de janelas de tráfego aceito num relatório.
pub const MAX_TRAFFIC_WINDOWS: usize = 10;

/// `POST /edge/v1/status`: recebe o relatório de estado de uma instância.
///
/// Numa transação: grava ou substitui a linha da instância em `edge_status`, com
/// `received_at` pelo relógio do banco e o relatório sem o campo `traffic`, e grava as
/// janelas de tráfego recebidas com [`traffic::record`]. A linha de `edge_status` tem um
/// único escritor (a própria instância): o último relatório vence. As janelas são
/// entregues ao menos uma vez; reentregar uma janela já gravada não a duplica.
///
/// # Returns
/// 204.
///
/// # Errors
/// Os do extrator [`EdgeAuth`]; [`ApiError::Validation`] com corpo que não é um
/// `StatusReport`, em `traffic` com mais de [`MAX_TRAFFIC_WINDOWS`] janelas, ou em
/// `traffic.{i}.hosts.{j}.total_ms`/`upstream_ms` com histograma de tamanho diferente de
/// [`traffic::HISTOGRAM_LEN`]; erro do banco traduzido. Em qualquer erro, o relatório
/// anterior permanece e nenhuma janela do envio é gravada.
async fn status(
    State(state): State<AppState>,
    edge: EdgeAuth,
    ApiJson(mut report): ApiJson<StatusReport>,
) -> Result<StatusCode, ApiError> {
    let windows = std::mem::take(&mut report.traffic);
    validate_traffic(&windows)?;
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO edge_status (edge_id, applied_version, report) VALUES ($1, $2, $3) \
         ON CONFLICT (edge_id) DO UPDATE SET applied_version = EXCLUDED.applied_version, \
           report = EXCLUDED.report, received_at = now()",
    )
    .bind(edge.id)
    .bind(report.applied_version)
    .bind(SqlJson(&report))
    .execute(&mut *tx)
    .await?;
    traffic::record(&mut tx, edge.id, &windows).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Confere os limites das janelas de tráfego de um relatório. Não modifica o argumento.
///
/// # Errors
/// [`ApiError::Validation`] em `traffic` com mais de [`MAX_TRAFFIC_WINDOWS`] janelas, ou no
/// primeiro histograma com tamanho diferente de [`traffic::HISTOGRAM_LEN`].
fn validate_traffic(windows: &[TrafficWindow]) -> Result<(), ApiError> {
    if windows.len() > MAX_TRAFFIC_WINDOWS {
        return Err(ApiError::field(
            "traffic",
            format!("no máximo {MAX_TRAFFIC_WINDOWS} janelas"),
        ));
    }
    for (i, window) in windows.iter().enumerate() {
        for (j, host) in window.hosts.iter().enumerate() {
            for (name, histogram) in [
                ("total_ms", &host.total_ms),
                ("upstream_ms", &host.upstream_ms),
            ] {
                if histogram.len() != traffic::HISTOGRAM_LEN {
                    return Err(ApiError::field(
                        &format!("traffic.{i}.hosts.{j}.{name}"),
                        format!("precisa ter {} posições", traffic::HISTOGRAM_LEN),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Monta as rotas consumidas pelas instâncias, nos caminhos definidos em `pms-contract`.
///
/// Não modifica estado.
///
/// # Returns
/// Roteador com `GET` em [`EDGE_SNAPSHOT_PATH`] e `POST` em [`EDGE_STATUS_PATH`], corpo
/// limitado a 1 MiB.
pub fn router() -> Router<AppState> {
    Router::new()
        .route(EDGE_SNAPSHOT_PATH, get(snapshot))
        .route(EDGE_STATUS_PATH, post(status))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}
