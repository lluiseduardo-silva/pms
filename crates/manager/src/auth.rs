//! Autenticação da interface: senhas com Argon2id, sessões por cookie e guarda de perfil.

use std::sync::OnceLock;

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::api::ApiJson;
use crate::audit::{self, Actor, AuditAction, AuditEntry};
use crate::config::BootstrapAdmin;
use crate::error::ApiError;
use crate::{AppState, crypto};

/// Nome do cookie de sessão.
pub const SESSION_COOKIE: &str = "pms_session";
/// Duração da sessão, em segundos (12 horas); o prazo gravado no banco usa o mesmo valor.
pub const SESSION_MAX_AGE_SECS: u32 = 43_200;
/// Menor senha aceita, em caracteres.
pub const MIN_PASSWORD_LEN: usize = 12;

/// Perfil de um usuário da interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Lê e altera tudo.
    Admin,
    /// Só lê.
    Viewer,
}

impl Role {
    /// Texto gravado em `users.role`. Não modifica a instância.
    ///
    /// # Returns
    /// `admin` ou `viewer`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Viewer => "viewer",
        }
    }
}

impl TryFrom<String> for Role {
    type Error = String;

    /// Lê o valor de `users.role`; falha com o valor recebido quando não é um perfil.
    /// Consome o argumento.
    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "admin" => Ok(Self::Admin),
            "viewer" => Ok(Self::Viewer),
            _ => Err(format!("perfil desconhecido: {value}")),
        }
    }
}

/// Usuário da interface, como a API o devolve; não carrega o hash da senha.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct User {
    /// Identificador estável.
    pub id: Uuid,
    /// E-mail em minúsculas; identifica o usuário no login.
    pub email: String,
    /// Perfil.
    #[sqlx(try_from = "String")]
    pub role: Role,
    /// `true` impede o login e invalida as sessões abertas.
    pub disabled: bool,
    /// Momento da criação, pelo relógio do banco.
    pub created_at: DateTime<Utc>,
}

impl User {
    /// Autor de auditoria correspondente a este usuário. Não modifica a instância.
    ///
    /// # Returns
    /// Autor com o `id` e o e-mail do usuário.
    pub fn actor(&self) -> Actor {
        Actor {
            user_id: Some(self.id),
            label: self.email.clone(),
        }
    }
}

/// Sessão autenticada da requisição atual, colocada nas extensões pelos guardas
/// [`require_session`] e [`require_session_admin_writes`].
#[derive(Debug, Clone)]
pub struct CurrentUser {
    /// Usuário dono da sessão.
    pub user: User,
    /// SHA-256 do token da sessão, chave de `sessions`.
    pub token_hash: [u8; 32],
}

impl<S: Send + Sync> FromRequestParts<S> for CurrentUser {
    type Rejection = ApiError;

    /// Lê a sessão colocada pelo guarda; responde 401 em rota sem guarda. Não modifica a
    /// requisição.
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<CurrentUser>()
            .cloned()
            .ok_or(ApiError::Unauthorized)
    }
}

/// Calcula o hash Argon2id de uma senha, fora das threads do runtime assíncrono.
///
/// Consome o argumento; não modifica mais nada.
///
/// # Arguments
/// * `password` - Senha em texto puro.
///
/// # Returns
/// O hash no formato PHC, com sal aleatório.
///
/// # Errors
/// [`ApiError::Internal`] se o cálculo falhar ou a tarefa for cancelada.
pub async fn hash_password(password: String) -> Result<String, ApiError> {
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(password.as_bytes())
            .map(|hash| hash.to_string())
            .map_err(|e| ApiError::internal(anyhow::anyhow!("argon2: {e}")))
    })
    .await
    .map_err(ApiError::internal)?
}

/// Confere uma senha contra um hash PHC, fora das threads do runtime assíncrono.
///
/// Consome os argumentos; não modifica mais nada.
///
/// # Arguments
/// * `password` - Senha em texto puro.
/// * `hash` - Hash no formato PHC.
///
/// # Returns
/// `true` quando a senha confere; `false` quando não confere ou o hash é ilegível.
///
/// # Errors
/// [`ApiError::Internal`] se a tarefa for cancelada.
pub async fn verify_password(password: String, hash: String) -> Result<bool, ApiError> {
    tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash)
            .map(|parsed| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok()
            })
            .unwrap_or(false)
    })
    .await
    .map_err(ApiError::internal)
}

/// Valida o tamanho de uma senha nova. Não modifica o argumento.
///
/// # Arguments
/// * `password` - Senha em texto puro.
///
/// # Errors
/// [`ApiError::Validation`] no campo `password` com menos de [`MIN_PASSWORD_LEN`]
/// caracteres.
pub fn validate_password(password: &str) -> Result<(), ApiError> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(ApiError::field(
            "password",
            format!("a senha precisa de ao menos {MIN_PASSWORD_LEN} caracteres"),
        ));
    }
    Ok(())
}

/// Extrai o token de sessão dos cabeçalhos `Cookie`. Não modifica o argumento.
///
/// # Returns
/// O valor do cookie [`SESSION_COOKIE`]; `None` quando ausente ou vazio.
fn session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, value)| *name == SESSION_COOKIE && !value.is_empty())
        .map(|(_, value)| value)
}

/// Monta o cabeçalho `Set-Cookie` da sessão. Não modifica os argumentos.
///
/// # Arguments
/// * `token` - Valor do cookie; vazio para apagá-lo.
/// * `max_age` - Validade em segundos; zero apaga o cookie no navegador.
/// * `secure` - Inclui o atributo `Secure`.
///
/// # Errors
/// [`ApiError::Internal`] se o token tiver caractere inválido em cabeçalho.
fn session_cookie(token: &str, max_age: u32, secure: bool) -> Result<HeaderValue, ApiError> {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"
    ))
    .map_err(ApiError::internal)
}

/// Carrega a sessão válida da requisição. Não modifica a requisição nem o banco.
///
/// # Errors
/// [`ApiError::Unauthorized`] sem cookie, com sessão inexistente ou vencida (pelo relógio
/// do banco), ou com usuário desabilitado; erro do banco traduzido.
async fn load_session(state: &AppState, headers: &HeaderMap) -> Result<CurrentUser, ApiError> {
    let token = session_token(headers).ok_or(ApiError::Unauthorized)?;
    let token_hash = crypto::sha256(token.as_bytes());
    let user: Option<User> = sqlx::query_as(
        "SELECT u.id, u.email, u.role, u.disabled, u.created_at \
         FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.token_hash = $1 AND s.expires_at > now() AND NOT u.disabled",
    )
    .bind(&token_hash[..])
    .fetch_optional(&state.db)
    .await?;
    let user = user.ok_or(ApiError::Unauthorized)?;
    Ok(CurrentUser { user, token_hash })
}

/// Diz se a requisição só lê. Não modifica o argumento.
fn is_read(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
}

/// Exige `Content-Type: application/json` em requisições de escrita. Não modifica o
/// argumento.
///
/// # Errors
/// [`ApiError::UnsupportedMediaType`] quando o método não é de leitura e o tipo é outro.
fn require_json_on_write(request: &Request) -> Result<(), ApiError> {
    if is_read(request.method()) {
        return Ok(());
    }
    let is_json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));
    if is_json {
        Ok(())
    } else {
        Err(ApiError::UnsupportedMediaType)
    }
}

/// Guarda das rotas que qualquer usuário autenticado pode chamar.
///
/// Coloca [`CurrentUser`] nas extensões da requisição antes de repassá-la. Não modifica o
/// banco.
///
/// # Errors
/// [`ApiError::Unauthorized`] sem sessão válida; [`ApiError::UnsupportedMediaType`] em
/// escrita sem `Content-Type: application/json`.
pub async fn require_session(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let current = load_session(&state, request.headers()).await?;
    require_json_on_write(&request)?;
    request.extensions_mut().insert(current);
    Ok(next.run(request).await)
}

/// Guarda das rotas de recursos: leitura para qualquer usuário autenticado, escrita só
/// para o perfil `admin`.
///
/// Coloca [`CurrentUser`] nas extensões da requisição antes de repassá-la. Não modifica o
/// banco.
///
/// # Errors
/// [`ApiError::Unauthorized`] sem sessão válida; [`ApiError::Forbidden`] em escrita por
/// perfil que não é `admin`; [`ApiError::UnsupportedMediaType`] em escrita sem
/// `Content-Type: application/json`.
pub async fn require_session_admin_writes(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let current = load_session(&state, request.headers()).await?;
    if !is_read(request.method()) && current.user.role != Role::Admin {
        return Err(ApiError::Forbidden);
    }
    require_json_on_write(&request)?;
    request.extensions_mut().insert(current);
    Ok(next.run(request).await)
}

/// Corpo de `POST auth/login`.
#[derive(Deserialize)]
pub struct LoginInput {
    /// E-mail do usuário; maiúsculas e espaços nas pontas são ignorados.
    pub email: String,
    /// Senha em texto puro.
    pub password: String,
}

/// Hash usado quando o e-mail não existe, para que a resposta custe o mesmo que a de uma
/// senha errada. Calcula o hash na primeira chamada e o guarda pelo resto do processo.
fn dummy_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        Argon2::default()
            .hash_password(b"senha-que-ninguem-usa")
            .map(|h| h.to_string())
            .unwrap_or_default()
    })
}

/// `POST auth/login`: abre uma sessão.
///
/// Grava a sessão (SHA-256 do token, prazo de 12 horas pelo relógio do banco) e um evento
/// `login` na auditoria, na mesma transação.
///
/// # Returns
/// 204 com `Set-Cookie` da sessão.
///
/// # Errors
/// [`ApiError::Unauthorized`] com e-mail desconhecido, senha errada ou usuário
/// desabilitado; erro do banco traduzido, caso em que nenhuma sessão é criada.
pub async fn login(
    State(state): State<AppState>,
    ApiJson(input): ApiJson<LoginInput>,
) -> Result<Response, ApiError> {
    let email = input.email.trim().to_lowercase();
    let row: Option<(Uuid, String, bool)> =
        sqlx::query_as("SELECT id, password_hash, disabled FROM users WHERE email = $1")
            .bind(&email)
            .fetch_optional(&state.db)
            .await?;
    let hash = match &row {
        Some((_, hash, _)) => hash.clone(),
        None => tokio::task::spawn_blocking(|| dummy_hash().to_owned())
            .await
            .map_err(ApiError::internal)?,
    };
    let password_ok = verify_password(input.password, hash).await?;
    let user_id = match row {
        Some((id, _, false)) if password_ok => id,
        _ => return Err(ApiError::Unauthorized),
    };

    let token = crypto::new_token();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, expires_at) \
         VALUES ($1, $2, now() + make_interval(secs => $3))",
    )
    .bind(&crypto::sha256(token.as_bytes())[..])
    .bind(user_id)
    .bind(f64::from(SESSION_MAX_AGE_SECS))
    .execute(&mut *tx)
    .await?;
    let actor = Actor {
        user_id: Some(user_id),
        label: email,
    };
    let entry = AuditEntry::new(
        AuditAction::Login,
        "user",
        user_id,
        None::<&()>,
        None::<&()>,
    )?;
    audit::record(&mut tx, &actor, None, &[entry]).await?;
    tx.commit().await?;

    let cookie = session_cookie(&token, SESSION_MAX_AGE_SECS, state.cfg.cookie_secure)?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response())
}

/// `POST auth/logout`: encerra a sessão atual.
///
/// Apaga a linha da sessão em `sessions`.
///
/// # Returns
/// 204 com `Set-Cookie` que apaga o cookie no navegador.
///
/// # Errors
/// Erro do banco traduzido; a sessão permanece.
async fn logout(State(state): State<AppState>, current: CurrentUser) -> Result<Response, ApiError> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(&current.token_hash[..])
        .execute(&state.db)
        .await?;
    let cookie = session_cookie("", 0, state.cfg.cookie_secure)?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response())
}

/// `GET auth/me`: devolve o usuário da sessão. Não modifica nada.
async fn me(current: CurrentUser) -> Json<User> {
    Json(current.user)
}

/// Rotas de sessão que exigem autenticação mas não perfil (`auth/logout`, `auth/me`).
///
/// Não modifica estado.
///
/// # Returns
/// Roteador a ser coberto por [`require_session`].
pub fn session_routes() -> Router<AppState> {
    Router::new()
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me))
}

/// Apaga as sessões vencidas pelo relógio do banco.
///
/// Remove linhas de `sessions`. Não modifica o argumento.
///
/// # Arguments
/// * `pool` - Pool do banco.
///
/// # Returns
/// Quantidade de sessões apagadas.
///
/// # Errors
/// Erro do banco; nenhuma sessão é apagada.
pub async fn delete_expired_sessions(pool: &PgPool) -> Result<u64, sqlx::Error> {
    sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
        .execute(pool)
        .await
        .map(|done| done.rows_affected())
}

/// Cria o primeiro admin quando a tabela `users` está vazia.
///
/// Insere no máximo uma linha em `users` e um evento de auditoria, na mesma transação. A
/// condição e a inserção são um único comando, e o e-mail é único no banco: duas cópias
/// subindo juntas criam um só usuário.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `admin` - E-mail e senha do admin a criar.
///
/// # Returns
/// `true` quando o usuário foi criado; `false` quando já havia algum usuário.
///
/// # Errors
/// [`ApiError::Validation`] se a senha tiver menos de [`MIN_PASSWORD_LEN`] caracteres ou
/// o e-mail não tiver `@`; erro do banco traduzido, caso em que nada é criado.
pub async fn bootstrap_admin(pool: &PgPool, admin: &BootstrapAdmin) -> Result<bool, ApiError> {
    validate_password(&admin.password)?;
    if !admin.email.contains('@') {
        return Err(ApiError::field("email", "e-mail inválido"));
    }
    let hash = hash_password(admin.password.clone()).await?;
    let mut tx = pool.begin().await?;
    let created: Option<User> = sqlx::query_as(
        "INSERT INTO users (email, password_hash, role) \
         SELECT $1, $2, 'admin' WHERE NOT EXISTS (SELECT 1 FROM users) \
         ON CONFLICT (email) DO NOTHING \
         RETURNING id, email, role, disabled, created_at",
    )
    .bind(&admin.email)
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(user) = created else {
        return Ok(false);
    };
    let entry = AuditEntry::create("user", user.id, &user)?;
    audit::record(&mut tx, &Actor::system("bootstrap"), None, &[entry]).await?;
    tx.commit().await?;
    Ok(true)
}
