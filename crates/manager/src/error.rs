//! Erro da API e sua tradução para resposta HTTP em JSON.

use std::collections::BTreeMap;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// Falha de uma operação da API, com o código que a interface recebe.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// A entrada viola uma regra de validação; responde 422 `validation`.
    #[error("{message}")]
    Validation {
        /// Resumo do problema.
        message: String,
        /// Mensagem por campo da entrada; vazio quando o problema não é de um campo.
        fields: BTreeMap<String, String>,
    },
    /// O corpo de uma requisição de escrita não é `application/json`; responde 415
    /// `validation`.
    #[error("Content-Type precisa ser application/json")]
    UnsupportedMediaType,
    /// Não há sessão ou token válido; responde 401 `unauthorized`.
    #[error("autenticação necessária")]
    Unauthorized,
    /// A identidade não tem permissão para a operação; responde 403 `forbidden`.
    #[error("operação não permitida para este perfil")]
    Forbidden,
    /// O recurso não existe; responde 404 `not_found`.
    #[error("recurso não encontrado")]
    NotFound,
    /// A operação colide com o estado atual (valor único repetido, versão de linha
    /// desatualizada, último admin); responde 409 `conflict`.
    #[error("{0}")]
    Conflict(String),
    /// O recurso é referenciado por outro e não pode ser removido; responde 409 `in_use`.
    #[error("{0}")]
    InUse(String),
    /// O banco não atendeu a tempo (bloqueio, deadlock, pool esgotado); responde 503
    /// `unavailable`.
    #[error("{0}")]
    Unavailable(String),
    /// Falha inesperada; responde 500 `internal` sem expor o detalhe, que vai para o log.
    #[error("erro interno")]
    Internal(#[source] anyhow::Error),
}

impl ApiError {
    /// Cria um erro de validação de um único campo.
    ///
    /// Não modifica os argumentos.
    ///
    /// # Arguments
    /// * `field` - Nome do campo na entrada JSON.
    /// * `message` - O que há de errado com o valor.
    ///
    /// # Returns
    /// [`ApiError::Validation`] com `fields` contendo só esse campo.
    pub fn field(field: &str, message: impl Into<String>) -> Self {
        let message = message.into();
        Self::Validation {
            message: format!("{field}: {message}"),
            fields: BTreeMap::from([(field.to_owned(), message)]),
        }
    }

    /// Cria um erro de validação que não pertence a um campo.
    ///
    /// Não modifica o argumento.
    ///
    /// # Arguments
    /// * `message` - Descrição do problema.
    ///
    /// # Returns
    /// [`ApiError::Validation`] com `fields` vazio.
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Validation {
            message: message.into(),
            fields: BTreeMap::new(),
        }
    }

    /// Embrulha uma falha inesperada.
    ///
    /// Não modifica o argumento.
    ///
    /// # Arguments
    /// * `err` - Causa, registrada no log quando a resposta é montada.
    ///
    /// # Returns
    /// [`ApiError::Internal`].
    pub fn internal(err: impl Into<anyhow::Error>) -> Self {
        Self::Internal(err.into())
    }

    /// Código do erro no corpo da resposta.
    ///
    /// Não modifica a instância.
    ///
    /// # Returns
    /// Um de `validation`, `unauthorized`, `forbidden`, `not_found`, `conflict`,
    /// `in_use`, `unavailable`, `internal`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Validation { .. } | Self::UnsupportedMediaType => "validation",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict(_) => "conflict",
            Self::InUse(_) => "in_use",
            Self::Unavailable(_) => "unavailable",
            Self::Internal(_) => "internal",
        }
    }

    /// Status HTTP da resposta.
    ///
    /// Não modifica a instância.
    ///
    /// # Returns
    /// O status correspondente à variante.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Validation { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict(_) | Self::InUse(_) => StatusCode::CONFLICT,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl From<sqlx::Error> for ApiError {
    /// Traduz um erro do banco pelo SQLSTATE: `23505` vira `conflict`; `23001` (exclusão
    /// barrada por chave estrangeira `ON DELETE RESTRICT`) e `23503` (demais violações de
    /// chave estrangeira) viram `in_use`; `23514` vira `validation`; `55P03` e `40P01` viram
    /// `unavailable` (o deadlock é registrado no log); pool esgotado vira `unavailable`; o
    /// resto vira
    /// `internal`. Não modifica nada além de escrever no log.
    fn from(err: sqlx::Error) -> Self {
        if matches!(err, sqlx::Error::PoolTimedOut) {
            return Self::Unavailable("banco de dados ocupado; tente novamente".to_owned());
        }
        let Some(db) = err.as_database_error() else {
            return Self::Internal(err.into());
        };
        let constraint = db.constraint().unwrap_or("").to_owned();
        match db.code().as_deref() {
            Some("23505") => Self::Conflict(format!("valor já em uso ({constraint})")),
            Some("23001" | "23503") => Self::InUse(format!(
                "o registro é referenciado por outro e não pode ser removido ({constraint})"
            )),
            Some("23514") => Self::validation(format!("valor fora do permitido ({constraint})")),
            Some("55P03") => Self::Unavailable(
                "tempo de espera por bloqueio esgotado; tente novamente".to_owned(),
            ),
            Some("40P01") => {
                tracing::error!(error = %err, "deadlock detectado pelo banco");
                Self::Unavailable("conflito de bloqueio no banco; tente novamente".to_owned())
            }
            _ => Self::Internal(err.into()),
        }
    }
}

impl IntoResponse for ApiError {
    /// Monta `{ "error": { "code", "message", "fields"? } }` com o status da variante.
    /// Registra no log a causa de [`ApiError::Internal`]; não modifica mais nada.
    fn into_response(self) -> Response {
        if let Self::Internal(cause) = &self {
            tracing::error!(error = ?cause, "erro interno");
        }
        let mut error = json!({ "code": self.code(), "message": self.to_string() });
        if let Self::Validation { fields, .. } = &self
            && !fields.is_empty()
        {
            error["fields"] = json!(fields);
        }
        (self.status(), Json(json!({ "error": error }))).into_response()
    }
}
