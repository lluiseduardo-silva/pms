//! Credenciais de provedores DNS usadas no desafio DNS-01; o segredo fica cifrado.

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::api::{ApiJson, ApiPath, ApiQuery, require_row_version, stale_row, validate_name};
use crate::audit::{self, Actor, AuditEntry};
use crate::auth::CurrentUser;
use crate::db::{Page, PageParams, PageQuery};
use crate::error::ApiError;
use crate::{AppState, crypto};

/// Contexto autenticado da cifra de `dns_credentials.secret_enc`.
pub const SECRET_AAD: &str = "dns_credentials.secret_enc";

/// Credencial como a API a devolve: sem o segredo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct DnsCredentialOut {
    /// Identificador estável.
    pub id: Uuid,
    /// Nome único.
    pub name: String,
    /// `cloudflare` ou `route53`.
    pub provider: String,
    /// Momento da criação, pelo relógio do banco.
    pub created_at: DateTime<Utc>,
    /// Versão da linha.
    pub row_version: i32,
}

/// Segredo de um provedor DNS, na forma em que é cifrado (JSON) e usado pelos adaptadores.
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DnsSecret {
    /// Token de API da Cloudflare.
    Cloudflare {
        /// Token com permissão de edição de DNS na zona.
        api_token: String,
    },
    /// Chave de acesso da AWS para o Route 53.
    Route53 {
        /// Identificador da chave de acesso.
        access_key_id: String,
        /// Chave secreta.
        secret_access_key: String,
    },
}

/// Corpo de `POST dns-credentials` e `PUT dns-credentials/{id}`.
#[derive(Clone, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum DnsCredentialInput {
    /// Credencial da Cloudflare.
    Cloudflare {
        /// Nome único, de 1 a 100 caracteres.
        name: String,
        /// Segredo do provedor.
        secret: CloudflareSecret,
        /// Versão da linha lida pelo cliente; obrigatória no `PUT`, ignorada no `POST`.
        #[serde(default)]
        row_version: Option<i32>,
    },
    /// Credencial do Route 53.
    #[serde(rename = "route53")]
    Route53 {
        /// Nome único, de 1 a 100 caracteres.
        name: String,
        /// Segredo do provedor.
        secret: Route53Secret,
        /// Versão da linha lida pelo cliente; obrigatória no `PUT`, ignorada no `POST`.
        #[serde(default)]
        row_version: Option<i32>,
    },
}

/// Segredo da Cloudflare no corpo da requisição.
#[derive(Clone, Deserialize)]
pub struct CloudflareSecret {
    /// Token de API.
    pub api_token: String,
}

/// Segredo do Route 53 no corpo da requisição.
#[derive(Clone, Deserialize)]
pub struct Route53Secret {
    /// Identificador da chave de acesso.
    pub access_key_id: String,
    /// Chave secreta.
    pub secret_access_key: String,
}

/// Entrada validada.
struct Validated {
    name: String,
    provider: &'static str,
    secret: DnsSecret,
    row_version: Option<i32>,
}

/// Valida a entrada. Não modifica o argumento.
///
/// # Errors
/// [`ApiError::Validation`] em `name` com nome inválido, ou em `secret.api_token`,
/// `secret.access_key_id` ou `secret.secret_access_key` com o campo do segredo vazio.
fn validate(input: &DnsCredentialInput) -> Result<Validated, ApiError> {
    let filled = |value: &str| !value.trim().is_empty();
    let (name, provider, secret, row_version) = match input {
        DnsCredentialInput::Cloudflare {
            name,
            secret,
            row_version,
        } => {
            if !filled(&secret.api_token) {
                return Err(ApiError::field("secret.api_token", "obrigatório"));
            }
            let secret = DnsSecret::Cloudflare {
                api_token: secret.api_token.trim().to_owned(),
            };
            (name, "cloudflare", secret, row_version)
        }
        DnsCredentialInput::Route53 {
            name,
            secret,
            row_version,
        } => {
            if !filled(&secret.access_key_id) {
                return Err(ApiError::field("secret.access_key_id", "obrigatório"));
            }
            if !filled(&secret.secret_access_key) {
                return Err(ApiError::field("secret.secret_access_key", "obrigatório"));
            }
            let secret = DnsSecret::Route53 {
                access_key_id: secret.access_key_id.trim().to_owned(),
                secret_access_key: secret.secret_access_key.trim().to_owned(),
            };
            (name, "route53", secret, row_version)
        }
    };
    Ok(Validated {
        name: validate_name(name)?,
        provider,
        secret,
        row_version: *row_version,
    })
}

/// Cifra o segredo para gravação. Não modifica os argumentos.
///
/// # Errors
/// [`ApiError::Internal`] se a serialização ou a cifra falhar.
fn seal_secret(key: &[u8; 32], secret: &DnsSecret) -> Result<Vec<u8>, ApiError> {
    let plain = serde_json::to_vec(secret).map_err(ApiError::internal)?;
    crypto::seal(key, SECRET_AAD, &plain).map_err(ApiError::internal)
}

/// Lê e decifra o segredo de uma credencial.
///
/// Não modifica o banco nem os argumentos. Executa uma consulta.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `key` - Chave mestra.
/// * `id` - Credencial.
///
/// # Returns
/// O provedor (`cloudflare` ou `route53`) e o segredo.
///
/// # Errors
/// [`ApiError::NotFound`] se a credencial não existe; [`ApiError::Internal`] se o segredo
/// não puder ser decifrado com a chave; erro do banco traduzido.
pub async fn load_secret(
    pool: &PgPool,
    key: &[u8; 32],
    id: Uuid,
) -> Result<(String, DnsSecret), ApiError> {
    let row: Option<(String, Vec<u8>)> =
        sqlx::query_as("SELECT provider, secret_enc FROM dns_credentials WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    let (provider, sealed) = row.ok_or(ApiError::NotFound)?;
    let plain = crypto::open(key, SECRET_AAD, &sealed).map_err(ApiError::internal)?;
    let secret = serde_json::from_slice(&plain).map_err(ApiError::internal)?;
    Ok((provider, secret))
}

/// Lista credenciais em ordem de nome.
///
/// Não modifica o banco. Executa uma consulta.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `page` - Paginação; o cursor é o nome do último item da página anterior.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn list(pool: &PgPool, page: &PageParams) -> Result<Page<DnsCredentialOut>, ApiError> {
    let rows: Vec<DnsCredentialOut> = sqlx::query_as(
        "SELECT id, name, provider, created_at, row_version FROM dns_credentials \
         WHERE ($1::text IS NULL OR name > $1) ORDER BY name LIMIT $2",
    )
    .bind(&page.after)
    .bind(page.fetch_limit())
    .fetch_all(pool)
    .await?;
    Ok(Page::from_rows(rows, page, |c| c.name.clone()))
}

/// Cria uma credencial DNS.
///
/// Insere em `dns_credentials` com o segredo cifrado e grava a auditoria, numa transação.
/// Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `key` - Chave mestra.
/// * `actor` - Autor da mutação.
/// * `input` - Dados da credencial; `row_version` é ignorado.
///
/// # Returns
/// A credencial criada, sem o segredo.
///
/// # Errors
/// [`ApiError::Validation`] com entrada inválida; [`ApiError::Conflict`] com nome já
/// usado; erro do banco traduzido. Em qualquer erro nada é criado.
pub async fn create(
    pool: &PgPool,
    key: &[u8; 32],
    actor: &Actor,
    input: &DnsCredentialInput,
) -> Result<DnsCredentialOut, ApiError> {
    let v = validate(input)?;
    let sealed = seal_secret(key, &v.secret)?;
    let mut tx = pool.begin().await?;
    let out: DnsCredentialOut = sqlx::query_as(
        "INSERT INTO dns_credentials (name, provider, secret_enc) VALUES ($1, $2, $3) \
         RETURNING id, name, provider, created_at, row_version",
    )
    .bind(&v.name)
    .bind(v.provider)
    .bind(&sealed)
    .fetch_one(&mut *tx)
    .await?;
    let entry = AuditEntry::create("dns_credential", out.id, &out)?;
    audit::record(&mut tx, actor, None, &[entry]).await?;
    tx.commit().await?;
    Ok(out)
}

/// Substitui nome, provedor e segredo de uma credencial.
///
/// Atualiza `dns_credentials` (incrementando `row_version`) e grava a auditoria, numa
/// transação. A gravação só acontece se o `row_version` da entrada for o atual. Não
/// modifica os argumentos.
///
/// # Errors
/// [`ApiError::Validation`] com entrada inválida ou, em `row_version`, quando a entrada
/// não traz `row_version`; [`ApiError::NotFound`] se a credencial
/// não existe; [`ApiError::Conflict`] com `row_version` desatualizado ou nome já usado;
/// erro do banco traduzido. Em qualquer erro nada é alterado.
pub async fn update(
    pool: &PgPool,
    key: &[u8; 32],
    actor: &Actor,
    id: Uuid,
    input: &DnsCredentialInput,
) -> Result<DnsCredentialOut, ApiError> {
    let v = validate(input)?;
    let row_version = require_row_version(v.row_version)?;
    let sealed = seal_secret(key, &v.secret)?;
    let mut tx = pool.begin().await?;
    let before: DnsCredentialOut = sqlx::query_as(
        "SELECT id, name, provider, created_at, row_version FROM dns_credentials \
         WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    let after: Option<DnsCredentialOut> = sqlx::query_as(
        "UPDATE dns_credentials SET name = $3, provider = $4, secret_enc = $5, \
                                    row_version = row_version + 1 \
         WHERE id = $1 AND row_version = $2 \
         RETURNING id, name, provider, created_at, row_version",
    )
    .bind(id)
    .bind(row_version)
    .bind(&v.name)
    .bind(v.provider)
    .bind(&sealed)
    .fetch_optional(&mut *tx)
    .await?;
    let after = after.ok_or_else(stale_row)?;
    let entry = AuditEntry::update("dns_credential", id, &before, &after)?;
    audit::record(&mut tx, actor, None, &[entry]).await?;
    tx.commit().await?;
    Ok(after)
}

/// Remove uma credencial DNS.
///
/// Apaga de `dns_credentials` e grava a auditoria, numa transação. Não modifica os
/// argumentos.
///
/// # Errors
/// [`ApiError::NotFound`] se a credencial não existe; [`ApiError::InUse`] se algum
/// certificado a referencia; erro do banco traduzido. Em qualquer erro nada é removido.
pub async fn delete(pool: &PgPool, actor: &Actor, id: Uuid) -> Result<(), ApiError> {
    let mut tx = pool.begin().await?;
    let before: DnsCredentialOut = sqlx::query_as(
        "DELETE FROM dns_credentials WHERE id = $1 \
         RETURNING id, name, provider, created_at, row_version",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    let entry = AuditEntry::delete("dns_credential", id, &before)?;
    audit::record(&mut tx, actor, None, &[entry]).await?;
    tx.commit().await?;
    Ok(())
}

/// `GET dns-credentials`.
async fn list_handler(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<DnsCredentialOut>>, ApiError> {
    list(&state.db, &query.resolve()?).await.map(Json)
}

/// `POST dns-credentials`.
async fn create_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiJson(input): ApiJson<DnsCredentialInput>,
) -> Result<(StatusCode, Json<DnsCredentialOut>), ApiError> {
    let out = create(
        &state.db,
        &state.cfg.master_key,
        &current.user.actor(),
        &input,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// `PUT dns-credentials/{id}`.
async fn update_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<DnsCredentialInput>,
) -> Result<Json<DnsCredentialOut>, ApiError> {
    update(
        &state.db,
        &state.cfg.master_key,
        &current.user.actor(),
        id,
        &input,
    )
    .await
    .map(Json)
}

/// `DELETE dns-credentials/{id}`.
async fn delete_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    delete(&state.db, &current.user.actor(), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Rotas de credenciais DNS. Não modifica estado.
///
/// # Returns
/// Roteador com `GET/POST /dns-credentials` e `PUT/DELETE /dns-credentials/{id}`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/dns-credentials", get(list_handler).post(create_handler))
        .route(
            "/dns-credentials/{id}",
            put(update_handler).delete(delete_handler),
        )
}
