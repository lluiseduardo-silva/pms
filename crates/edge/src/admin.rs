//! Endpoint administrativo da instância, somente leitura.

use std::sync::Arc;

use async_trait::async_trait;
use http::{Method, Response, StatusCode, header};
use pingora::apps::http_app::ServeHttp;
use pingora::protocols::http::ServerSession;

use crate::state::StatusBoard;

/// Aplicação HTTP que responde `/healthz` e `/status`.
pub struct AdminApp {
    board: Arc<StatusBoard>,
}

impl AdminApp {
    /// Cria a aplicação.
    ///
    /// # Arguments
    /// * `board` - Fonte do relatório de estado.
    pub fn new(board: Arc<StatusBoard>) -> Self {
        AdminApp { board }
    }

    /// Decide a resposta de uma requisição.
    ///
    /// Não modifica a instância.
    ///
    /// # Arguments
    /// * `method` - Método da requisição.
    /// * `path` - Caminho da requisição, sem query.
    ///
    /// # Returns
    /// Status, tipo de conteúdo e corpo:
    /// * `GET /healthz`: 200 `ok` com snapshot aplicado, 503 antes do primeiro;
    /// * `GET /status`: 200 com o relatório de estado em JSON;
    /// * outro método nesses caminhos: 405; outro caminho: 404.
    fn route(&self, method: &Method, path: &str) -> (StatusCode, &'static str, Vec<u8>) {
        const TEXT: &str = "text/plain; charset=utf-8";
        if !matches!(path, "/healthz" | "/status") {
            return (
                StatusCode::NOT_FOUND,
                TEXT,
                b"n\xc3\xa3o encontrado\n".to_vec(),
            );
        }
        if method != Method::GET {
            return (
                StatusCode::METHOD_NOT_ALLOWED,
                TEXT,
                b"m\xc3\xa9todo n\xc3\xa3o permitido\n".to_vec(),
            );
        }
        if path == "/healthz" {
            return if self.board.runtime().version().is_some() {
                (StatusCode::OK, TEXT, b"ok\n".to_vec())
            } else {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    TEXT,
                    b"sem snapshot aplicado\n".to_vec(),
                )
            };
        }
        match serde_json::to_vec(&self.board.report()) {
            Ok(body) => (StatusCode::OK, "application/json", body),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                TEXT,
                format!("falha ao serializar o relatório: {e}\n").into_bytes(),
            ),
        }
    }
}

#[async_trait]
impl ServeHttp for AdminApp {
    async fn response(&self, http_session: &mut ServerSession) -> Response<Vec<u8>> {
        let req = http_session.req_header();
        let (status, content_type, body) = self.route(&req.method, req.uri.path());
        let length = body.len();
        let mut response = Response::new(body);
        *response.status_mut() = status;
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static(content_type),
        );
        headers.insert(header::CONTENT_LENGTH, header::HeaderValue::from(length));
        response
    }
}
