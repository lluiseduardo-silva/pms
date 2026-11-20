//! Certificados: envio de certificado próprio, cadastro de certificado ACME e renovação.

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::{self, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use pms_contract::normalize_domain;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::api::{ApiJson, ApiPath, ApiQuery, validate_name};
use crate::audit::{self, Actor, AuditEntry};
use crate::auth::CurrentUser;
use crate::db::{ConfigTx, Page, PageParams, PageQuery};
use crate::error::ApiError;
use crate::{AppState, certs, crypto};

/// Contexto autenticado da cifra de `certificates.private_key_enc`.
pub const PRIVATE_KEY_AAD: &str = "certificates.private_key_enc";
/// Maior corpo aceito pelas rotas de certificados, em bytes (4 MiB).
pub const BODY_LIMIT: usize = 4 * 1024 * 1024;
/// Maior número de domínios de um certificado.
pub const MAX_DOMAINS: usize = 100;

/// Certificado como a API o devolve: sem a cadeia e sem a chave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct CertificateOut {
    /// Identificador estável.
    pub id: Uuid,
    /// Nome único.
    pub name: String,
    /// `acme` ou `custom`.
    pub source: String,
    /// Domínios cobertos, normalizados.
    pub domains: Vec<String>,
    /// `http-01` ou `dns-01`; `None` em certificado `custom`.
    pub challenge: Option<String>,
    /// Credencial DNS usada no desafio `dns-01`.
    pub dns_credential_id: Option<Uuid>,
    /// `pending` até a primeira emissão; `active` quando há cadeia e chave.
    pub status: String,
    /// Início da validade.
    pub not_before: Option<DateTime<Utc>>,
    /// Fim da validade.
    pub not_after: Option<DateTime<Utc>>,
    /// A partir de quando a renovação é tentada.
    pub renew_after: Option<DateTime<Utc>>,
    /// Tentativas de emissão seguidas que falharam.
    pub attempts: i32,
    /// Momento da próxima tentativa de emissão.
    pub next_attempt_at: DateTime<Utc>,
    /// Erro da última tentativa de emissão.
    pub last_error: Option<String>,
    /// Versão da linha.
    pub row_version: i32,
}

/// Desafio ACME de um certificado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Challenge {
    /// Validação por HTTP na porta 80 das instâncias.
    #[serde(rename = "http-01")]
    Http01,
    /// Validação por registro TXT no provedor DNS.
    #[serde(rename = "dns-01")]
    Dns01,
}

/// Corpo de `POST certificates`.
#[derive(Clone, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum CertificateCreate {
    /// Certificado próprio, enviado com a chave.
    Custom {
        /// Nome único, de 1 a 100 caracteres.
        name: String,
        /// Cadeia em PEM, folha primeiro.
        cert_chain_pem: String,
        /// Chave privada da folha, em PEM.
        private_key_pem: String,
    },
    /// Certificado a emitir por ACME.
    Acme {
        /// Nome único, de 1 a 100 caracteres.
        name: String,
        /// Domínios a cobrir; curinga exige `dns-01`.
        domains: Vec<String>,
        /// Desafio usado na validação.
        challenge: Challenge,
        /// Credencial DNS; obrigatória com `dns-01`, recusada com `http-01`.
        #[serde(default)]
        dns_credential_id: Option<Uuid>,
    },
}

/// Colunas de `certificates` lidas por [`CertificateOut`], na ordem do `SELECT`.
macro_rules! certificate_columns {
    () => {
        "id, name, source, domains, challenge, dns_credential_id, status, not_before, not_after, \
         renew_after, attempts, next_attempt_at, last_error, row_version"
    };
}

/// Lê um certificado na conexão dada.
///
/// Não altera dados. Executa uma consulta.
///
/// # Returns
/// `None` quando o certificado não existe.
///
/// # Errors
/// Erro do banco.
pub async fn fetch(
    conn: &mut PgConnection,
    id: Uuid,
) -> Result<Option<CertificateOut>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        certificate_columns!(),
        " FROM certificates WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// Lista certificados em ordem de nome.
///
/// Não modifica o banco. Executa uma consulta.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `page` - Paginação; o cursor é o nome do último item da página anterior.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn list(pool: &PgPool, page: &PageParams) -> Result<Page<CertificateOut>, ApiError> {
    let rows: Vec<CertificateOut> = sqlx::query_as(concat!(
        "SELECT ",
        certificate_columns!(),
        " FROM certificates WHERE ($1::text IS NULL OR name > $1) ORDER BY name LIMIT $2"
    ))
    .bind(&page.after)
    .bind(page.fetch_limit())
    .fetch_all(pool)
    .await?;
    Ok(Page::from_rows(rows, page, |c| c.name.clone()))
}

/// Lê um certificado.
///
/// Não modifica o banco.
///
/// # Errors
/// [`ApiError::NotFound`] se não existe; erro do banco traduzido.
pub async fn get(pool: &PgPool, id: Uuid) -> Result<CertificateOut, ApiError> {
    let mut conn = pool.acquire().await?;
    fetch(&mut conn, id).await?.ok_or(ApiError::NotFound)
}

/// Cria um certificado próprio (`active`) ou cadastra um certificado ACME (`pending`).
///
/// Numa transação de configuração: insere em `certificates` (com a chave privada cifrada,
/// no caso `custom`), grava a auditoria e avança a versão de configuração. Não modifica
/// os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `key` - Chave mestra.
/// * `actor` - Autor da mutação.
/// * `input` - Dados do certificado.
///
/// # Returns
/// O certificado criado. No caso `custom`, `domains` vem dos nomes DNS da folha.
///
/// # Errors
/// [`ApiError::Validation`] quando: a cadeia ou a chave são ilegíveis, a chave não é a da
/// folha, a folha não tem nome DNS ou já venceu (pelo relógio do banco); os domínios são
/// inválidos, repetidos ou fora de 1 a 100; há curinga sem `dns-01`; `dns-01` vem sem
/// credencial ou com credencial inexistente; `http-01` vem com credencial.
/// [`ApiError::Conflict`] com nome já usado; erro do banco traduzido. Em qualquer erro
/// nada é criado e a versão não avança.
pub async fn create(
    pool: &PgPool,
    key: &[u8; 32],
    actor: &Actor,
    input: &CertificateCreate,
) -> Result<CertificateOut, ApiError> {
    match input {
        CertificateCreate::Custom {
            name,
            cert_chain_pem,
            private_key_pem,
        } => {
            let name = validate_name(name)?;
            let leaf = certs::leaf_info(cert_chain_pem)
                .map_err(|e| ApiError::field("cert_chain_pem", e.to_string()))?;
            certs::check_key_matches(cert_chain_pem, private_key_pem).map_err(|e| match e {
                certs::CertError::BadChainPem => ApiError::field("cert_chain_pem", e.to_string()),
                other => ApiError::field("private_key_pem", other.to_string()),
            })?;
            let sealed = crypto::seal(key, PRIVATE_KEY_AAD, private_key_pem.as_bytes())
                .map_err(ApiError::internal)?;

            let mut tx = ConfigTx::begin(pool, actor).await?;
            let (id, still_valid): (Uuid, bool) = sqlx::query_as(
                "INSERT INTO certificates (name, source, domains, status, cert_chain_pem, \
                   private_key_enc, not_before, not_after) \
                 VALUES ($1, 'custom', $2, 'active', $3, $4, $5, $6) \
                 RETURNING id, not_after > now()",
            )
            .bind(&name)
            .bind(&leaf.domains)
            .bind(cert_chain_pem)
            .bind(&sealed)
            .bind(leaf.not_before)
            .bind(leaf.not_after)
            .fetch_one(tx.conn())
            .await?;
            if !still_valid {
                return Err(ApiError::field("cert_chain_pem", "o certificado já venceu"));
            }
            finish_create(tx, id).await
        }
        CertificateCreate::Acme {
            name,
            domains,
            challenge,
            dns_credential_id,
        } => {
            let name = validate_name(name)?;
            let domains = normalize_domains(domains, MAX_DOMAINS)?;
            let challenge_text = match (challenge, dns_credential_id) {
                (Challenge::Http01, None) => "http-01",
                (Challenge::Http01, Some(_)) => {
                    return Err(ApiError::field(
                        "dns_credential_id",
                        "só se aplica ao desafio dns-01",
                    ));
                }
                (Challenge::Dns01, Some(_)) => "dns-01",
                (Challenge::Dns01, None) => {
                    return Err(ApiError::field(
                        "dns_credential_id",
                        "obrigatório com o desafio dns-01",
                    ));
                }
            };
            if *challenge == Challenge::Http01 && domains.iter().any(|d| d.starts_with("*.")) {
                return Err(ApiError::field(
                    "challenge",
                    "domínio curinga exige o desafio dns-01",
                ));
            }

            let mut tx = ConfigTx::begin(pool, actor).await?;
            if let Some(credential) = dns_credential_id {
                let exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM dns_credentials WHERE id = $1)",
                )
                .bind(credential)
                .fetch_one(tx.conn())
                .await?;
                if !exists {
                    return Err(ApiError::field(
                        "dns_credential_id",
                        "credencial DNS inexistente",
                    ));
                }
            }
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO certificates (name, source, domains, challenge, dns_credential_id, status) \
                 VALUES ($1, 'acme', $2, $3, $4, 'pending') RETURNING id",
            )
            .bind(&name)
            .bind(&domains)
            .bind(challenge_text)
            .bind(dns_credential_id)
            .fetch_one(tx.conn())
            .await?;
            finish_create(tx, id).await
        }
    }
}

/// Lê o certificado recém-inserido, registra a auditoria e efetiva a transação.
///
/// Consome a transação: grava em `audit_log` e avança a versão de configuração.
///
/// # Errors
/// Erro do banco traduzido; a transação inteira é desfeita.
async fn finish_create(mut tx: ConfigTx, id: Uuid) -> Result<CertificateOut, ApiError> {
    let out = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    tx.audit(AuditEntry::create("certificate", id, &out)?);
    tx.commit().await?;
    Ok(out)
}

/// Normaliza uma lista de domínios e recusa repetição. Não modifica os argumentos.
///
/// # Arguments
/// * `domains` - Nomes como digitados.
/// * `max` - Maior quantidade aceita.
///
/// # Returns
/// Os nomes normalizados por [`normalize_domain`], na ordem da entrada.
///
/// # Errors
/// [`ApiError::Validation`] no campo `domains` com lista vazia, acima de `max`, nome
/// inválido ou nome repetido.
pub fn normalize_domains(domains: &[String], max: usize) -> Result<Vec<String>, ApiError> {
    if domains.is_empty() || domains.len() > max {
        return Err(ApiError::field(
            "domains",
            format!("informe de 1 a {max} domínios"),
        ));
    }
    let mut normalized: Vec<String> = Vec::with_capacity(domains.len());
    for domain in domains {
        let name = normalize_domain(domain)
            .map_err(|e| ApiError::field("domains", format!("{domain}: {e}")))?;
        if normalized.contains(&name) {
            return Err(ApiError::field(
                "domains",
                format!("domínio repetido: {name}"),
            ));
        }
        normalized.push(name);
    }
    Ok(normalized)
}

/// Remove um certificado e, por cascata, seus desafios HTTP-01 pendentes.
///
/// Numa transação de configuração: apaga de `certificates`, grava a auditoria e avança a
/// versão de configuração. Não modifica os argumentos.
///
/// # Errors
/// [`ApiError::NotFound`] se o certificado não existe; [`ApiError::InUse`] se algum host
/// o referencia; erro do banco traduzido. Em qualquer erro nada é removido e a versão não
/// avança.
pub async fn delete(pool: &PgPool, actor: &Actor, id: Uuid) -> Result<(), ApiError> {
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    sqlx::query("DELETE FROM certificates WHERE id = $1")
        .bind(id)
        .execute(tx.conn())
        .await?;
    tx.audit(AuditEntry::delete("certificate", id, &before)?);
    tx.commit().await?;
    Ok(())
}

/// Pede a emissão imediata de um certificado ACME.
///
/// Numa transação: põe `next_attempt_at` e `renew_after` em `now()`, zera `attempts`,
/// incrementa `row_version` e grava a auditoria. Não altera o snapshot nem a versão de
/// configuração. Não modifica os argumentos.
///
/// # Returns
/// O certificado depois da alteração.
///
/// # Errors
/// [`ApiError::NotFound`] se o certificado não existe; [`ApiError::Validation`] se ele é
/// `custom`; erro do banco traduzido. Em qualquer erro nada é alterado.
pub async fn renew(pool: &PgPool, actor: &Actor, id: Uuid) -> Result<CertificateOut, ApiError> {
    let mut tx = pool.begin().await?;
    let before: CertificateOut = sqlx::query_as(concat!(
        "SELECT ",
        certificate_columns!(),
        " FROM certificates WHERE id = $1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    if before.source != "acme" {
        return Err(ApiError::validation(
            "só certificados ACME podem ser renovados",
        ));
    }
    let after: CertificateOut = sqlx::query_as(concat!(
        "UPDATE certificates SET next_attempt_at = now(), renew_after = now(), attempts = 0, \
           row_version = row_version + 1 WHERE id = $1 RETURNING ",
        certificate_columns!()
    ))
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let entry = AuditEntry::update("certificate", id, &before, &after)?;
    audit::record(&mut tx, actor, None, &[entry]).await?;
    tx.commit().await?;
    Ok(after)
}

/// `GET certificates`.
async fn list_handler(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<CertificateOut>>, ApiError> {
    list(&state.db, &query.resolve()?).await.map(Json)
}

/// `POST certificates`.
async fn create_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiJson(input): ApiJson<CertificateCreate>,
) -> Result<(StatusCode, Json<CertificateOut>), ApiError> {
    let out = create(
        &state.db,
        &state.cfg.master_key,
        &current.user.actor(),
        &input,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// `GET certificates/{id}`.
async fn get_handler(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CertificateOut>, ApiError> {
    get(&state.db, id).await.map(Json)
}

/// `DELETE certificates/{id}`.
async fn delete_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    delete(&state.db, &current.user.actor(), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST certificates/{id}/renew`.
async fn renew_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CertificateOut>, ApiError> {
    renew(&state.db, &current.user.actor(), id).await.map(Json)
}

/// Rotas de certificados, com limite de corpo de [`BODY_LIMIT`]. Não modifica estado.
///
/// # Returns
/// Roteador com `GET/POST /certificates`, `GET/DELETE /certificates/{id}` e
/// `POST /certificates/{id}/renew`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/certificates",
            routing::get(list_handler).post(create_handler),
        )
        .route(
            "/certificates/{id}",
            routing::get(get_handler).delete(delete_handler),
        )
        .route("/certificates/{id}/renew", post(renew_handler))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}
