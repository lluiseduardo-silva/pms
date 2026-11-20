//! API da interface (`/api/v1`): rotas, guardas e extratores com erro no formato da API.

pub mod access_lists;
pub mod audit;
pub mod certificates;
pub mod dns_credentials;
pub mod edges;
pub mod http_hosts;
pub mod overview;
pub mod pools;
pub mod settings;
pub mod streams;
pub mod traffic;
pub mod tunnels;
pub mod users;

use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::request::Parts;
use axum::middleware::from_fn_with_state;
use axum::routing::post;
use serde::de::DeserializeOwned;

use crate::error::ApiError;
use crate::{AppState, auth};

/// Maior corpo aceito pelas rotas da API, em bytes (1 MiB).
pub const BODY_LIMIT: usize = 1024 * 1024;

/// Corpo JSON de uma requisição; a falha de leitura sai no formato de erro da API.
pub struct ApiJson<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for ApiJson<T> {
    type Rejection = ApiError;

    /// Lê e desserializa o corpo, consumindo a requisição.
    ///
    /// Responde [`ApiError::UnsupportedMediaType`] sem `Content-Type: application/json` e
    /// [`ApiError::Validation`] com JSON malformado, campo ausente ou de tipo errado, ou
    /// corpo acima do limite.
    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(request, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(JsonRejection::MissingJsonContentType(_)) => Err(ApiError::UnsupportedMediaType),
            Err(rejection) => Err(ApiError::validation(rejection.body_text())),
        }
    }
}

/// Parâmetros do caminho; valor que não casa com o tipo responde 404.
pub struct ApiPath<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned + Send> FromRequestParts<S> for ApiPath<T> {
    type Rejection = ApiError;

    /// Lê os parâmetros do caminho sem modificar a requisição; responde
    /// [`ApiError::NotFound`] quando não casam com `T` (um `id` que não é UUID, por exemplo).
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(value)| Self(value))
            .map_err(|_| ApiError::NotFound)
    }
}

/// Parâmetros da query string; a falha de leitura sai no formato de erro da API.
pub struct ApiQuery<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for ApiQuery<T> {
    type Rejection = ApiError;

    /// Lê a query string sem modificar a requisição; responde [`ApiError::Validation`]
    /// quando um parâmetro não casa com `T`.
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(value)| Self(value))
            .map_err(|rejection| ApiError::validation(rejection.body_text()))
    }
}

/// Monta as rotas de `/api/v1`.
///
/// Não modifica o banco nem o argumento.
///
/// # Arguments
/// * `state` - Estado usado pelos guardas de sessão.
///
/// # Returns
/// Roteador em que `auth/login` é pública, `auth/logout` e `auth/me` exigem sessão, e as
/// demais rotas exigem sessão e, para escrita, perfil `admin`. Caminho desconhecido
/// responde 404 no formato de erro da API.
pub fn router(state: &AppState) -> Router<AppState> {
    let resources = Router::new()
        .merge(users::routes())
        .merge(audit::routes())
        .merge(pools::routes())
        .merge(access_lists::routes())
        .merge(certificates::routes())
        .merge(dns_credentials::routes())
        .merge(http_hosts::routes())
        .merge(streams::routes())
        .merge(settings::routes())
        .merge(edges::routes())
        .merge(overview::routes())
        .merge(traffic::routes())
        .merge(tunnels::routes())
        .layer(from_fn_with_state(
            state.clone(),
            auth::require_session_admin_writes,
        ));
    let session =
        auth::session_routes().layer(from_fn_with_state(state.clone(), auth::require_session));
    Router::new()
        .merge(resources)
        .merge(session)
        .route("/auth/login", post(auth::login))
        .fallback(|| async { ApiError::NotFound })
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

/// Maior nome de entidade aceito, em caracteres.
pub const MAX_NAME_LEN: usize = 100;

/// Normaliza e valida o nome de uma entidade. Não modifica o argumento.
///
/// # Arguments
/// * `name` - Nome como digitado.
///
/// # Returns
/// O nome sem espaços nas pontas.
///
/// # Errors
/// [`ApiError::Validation`] no campo `name` quando vazio ou com mais de [`MAX_NAME_LEN`]
/// caracteres.
pub fn validate_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_LEN {
        return Err(ApiError::field(
            "name",
            format!("o nome precisa ter de 1 a {MAX_NAME_LEN} caracteres"),
        ));
    }
    Ok(name.to_owned())
}

/// Exige a versão de linha numa edição. Não modifica o argumento.
///
/// # Arguments
/// * `row_version` - Valor de `row_version` enviado pelo cliente.
///
/// # Returns
/// A versão informada.
///
/// # Errors
/// [`ApiError::Validation`] no campo `row_version` quando ausente.
pub fn require_row_version(row_version: Option<i32>) -> Result<i32, ApiError> {
    row_version.ok_or_else(|| ApiError::field("row_version", "obrigatório na edição"))
}

/// Erro de edição com versão de linha desatualizada. Não modifica nada.
///
/// # Returns
/// [`ApiError::Conflict`] pedindo que o cliente recarregue o registro.
pub fn stale_row() -> ApiError {
    ApiError::Conflict(
        "o registro foi alterado por outra sessão; recarregue e tente de novo".to_owned(),
    )
}

/// Converte um inteiro lido do banco para o tipo do contrato. Não modifica os argumentos.
///
/// # Arguments
/// * `value` - Valor da coluna.
/// * `column` - Nome da coluna, para a mensagem de erro.
///
/// # Errors
/// [`ApiError::Internal`] quando o valor não cabe no tipo de destino, o que indica uma
/// linha fora das restrições do esquema.
pub fn from_db<T: TryFrom<i32>>(value: i32, column: &str) -> Result<T, ApiError> {
    T::try_from(value).map_err(|_| {
        ApiError::internal(anyhow::anyhow!(
            "valor fora do intervalo em {column}: {value}"
        ))
    })
}

/// Valida que um inteiro da entrada está num intervalo e o converte para a coluna.
/// Não modifica os argumentos.
///
/// # Arguments
/// * `field` - Nome do campo na entrada, para o erro.
/// * `value` - Valor recebido.
/// * `min` - Menor valor aceito.
/// * `max` - Maior valor aceito.
///
/// # Errors
/// [`ApiError::Validation`] no campo `field` quando fora de `min..=max`.
pub fn in_range(field: &str, value: u32, min: u32, max: u32) -> Result<i32, ApiError> {
    i32::try_from(value)
        .ok()
        .filter(|_| (min..=max).contains(&value))
        .ok_or_else(|| ApiError::field(field, format!("precisa estar entre {min} e {max}")))
}
