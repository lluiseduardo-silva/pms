//! Painel de desempenho: série e totais do tráfego atendido pelas instâncias.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use uuid::Uuid;

use crate::AppState;
use crate::api::ApiQuery;
use crate::error::ApiError;
use crate::traffic::{self, TrafficFilter, TrafficOut, TrafficRange};

/// Query string de `GET traffic`, como chega.
#[derive(Debug, Deserialize)]
pub struct TrafficQuery {
    /// Intervalo: `1h`, `6h`, `24h` ou `7d`; obrigatório.
    pub range: Option<String>,
    /// Host a filtrar; ausente ou vazio soma todos.
    pub host: Option<String>,
    /// Instância a filtrar (UUID); ausente ou vazio soma todas.
    pub edge_id: Option<String>,
}

impl TrafficQuery {
    /// Valida os parâmetros e monta o filtro. Não modifica a instância.
    ///
    /// # Returns
    /// O filtro, com host e instância vazios tratados como ausentes.
    ///
    /// # Errors
    /// [`ApiError::Validation`] em `range` ausente ou fora da lista, e em `edge_id` que não
    /// é UUID.
    pub fn resolve(&self) -> Result<TrafficFilter, ApiError> {
        let range = self
            .range
            .as_deref()
            .and_then(TrafficRange::parse)
            .ok_or_else(|| ApiError::field("range", "precisa ser 1h, 6h, 24h ou 7d"))?;
        let host = self
            .host
            .as_deref()
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .map(str::to_owned);
        let edge_id = match self.edge_id.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(text) => Some(
                text.parse::<Uuid>()
                    .map_err(|_| ApiError::field("edge_id", "identificador inválido"))?,
            ),
        };
        Ok(TrafficFilter {
            range,
            host,
            edge_id,
        })
    }
}

/// `GET traffic?range=&host=&edge_id=`: lido por qualquer sessão; não altera dados.
///
/// # Errors
/// Os de [`TrafficQuery::resolve`] e de [`traffic::query`].
async fn handler(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<TrafficQuery>,
) -> Result<Json<TrafficOut>, ApiError> {
    let filter = query.resolve()?;
    traffic::query(&state.db, &filter).await.map(Json)
}

/// Rotas do painel de desempenho. Não modifica estado.
///
/// # Returns
/// Roteador com `GET /traffic`.
pub fn routes() -> Router<AppState> {
    Router::new().route("/traffic", get(handler))
}
