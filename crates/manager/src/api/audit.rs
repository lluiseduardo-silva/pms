//! Rota de consulta da trilha de auditoria.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;

use crate::AppState;
use crate::api::ApiQuery;
use crate::audit::{self, AuditOut};
use crate::db::{Page, PageQuery};
use crate::error::ApiError;

/// Query string de `GET audit`.
#[derive(Deserialize)]
struct AuditQuery {
    /// Restringe a um tipo de entidade.
    entity_type: Option<String>,
    /// Restringe a uma entidade.
    entity_id: Option<String>,
    /// Tamanho da página.
    limit: Option<u32>,
    /// Cursor da página anterior.
    cursor: Option<String>,
}

/// `GET audit?entity_type=&entity_id=`: página de eventos, do mais recente para o mais
/// antigo. Não modifica nada.
///
/// # Errors
/// [`ApiError::Validation`] com cursor inválido; erro do banco traduzido.
async fn list(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<AuditQuery>,
) -> Result<Json<Page<AuditOut>>, ApiError> {
    let page = PageQuery {
        limit: query.limit,
        cursor: query.cursor,
    }
    .resolve()?;
    let filter = |value: &Option<String>| value.clone().filter(|v| !v.is_empty());
    let (entity_type, entity_id) = (filter(&query.entity_type), filter(&query.entity_id));
    audit::list(
        &state.db,
        entity_type.as_deref(),
        entity_id.as_deref(),
        &page,
    )
    .await
    .map(Json)
}

/// Rotas de auditoria. Não modifica estado.
///
/// # Returns
/// Roteador com `GET /audit`.
pub fn routes() -> Router<AppState> {
    Router::new().route("/audit", get(list))
}
