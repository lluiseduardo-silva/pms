//! Configurações globais: ACME, proxies confiáveis e acesso direto aos hosts de túnel.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use pms_contract::TrustedProxies;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};

use crate::AppState;
use crate::acme::cloudflare;
use crate::api::ApiJson;
use crate::api::access_lists::normalize_cidr;
use crate::audit::{self, Actor, AuditEntry};
use crate::auth::CurrentUser;
use crate::db::ConfigTx;
use crate::error::ApiError;

/// Maior número de redes aceito na lista de proxies confiáveis.
pub const MAX_TRUSTED_CIDRS: usize = 200;
/// Maior número de redes aceito na lista de acesso direto aos hosts de túnel.
pub const MAX_TUNNEL_ACCESS_CIDRS: usize = 200;

/// Redes que alcançam os hosts publicados por túnel sem passar pelo túnel
/// (`GET`/`PUT settings/tunnel-access`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelAccess {
    /// Redes em CIDR, na ordem gravada; vazio deixa só o próprio computador da instância.
    pub cidrs: Vec<String>,
}

/// Diretório ACME do Let's Encrypt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcmeDirectory {
    /// Ambiente de testes, com limites folgados e certificados não confiáveis.
    Staging,
    /// Ambiente de produção.
    Production,
}

/// Configurações do ACME (`GET`/`PUT settings/acme`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeSettings {
    /// Diretório usado nas emissões.
    pub directory: AcmeDirectory,
    /// E-mail de contato da conta ACME; vazio quando não configurado.
    pub contact_email: String,
}

/// Lê as configurações do ACME na conexão dada.
///
/// Não altera dados. Executa uma consulta.
///
/// # Errors
/// [`ApiError::Internal`] se uma das chaves faltar em `settings` ou tiver valor de tipo
/// inesperado; erro do banco traduzido.
pub async fn fetch_acme(conn: &mut PgConnection) -> Result<AcmeSettings, ApiError> {
    let rows: Vec<(String, Value)> = sqlx::query_as(
        "SELECT key, value FROM settings WHERE key IN ('acme_directory', 'acme_contact_email')",
    )
    .fetch_all(conn)
    .await?;
    let value_of = |key: &str| {
        rows.iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .ok_or_else(|| ApiError::internal(anyhow::anyhow!("configuração ausente: {key}")))
    };
    Ok(AcmeSettings {
        directory: serde_json::from_value(value_of("acme_directory")?)
            .map_err(ApiError::internal)?,
        contact_email: serde_json::from_value(value_of("acme_contact_email")?)
            .map_err(ApiError::internal)?,
    })
}

/// Lê as configurações do ACME.
///
/// Não modifica o banco.
///
/// # Errors
/// Os de [`fetch_acme`].
pub async fn get_acme(pool: &PgPool) -> Result<AcmeSettings, ApiError> {
    let mut conn = pool.acquire().await?;
    fetch_acme(&mut conn).await
}

/// Grava as configurações do ACME.
///
/// Numa transação: sobrescreve as duas chaves em `settings` e grava a auditoria. Não há
/// versão de linha: entre duas gravações simultâneas, a última vence. Não modifica os
/// argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `input` - Novo estado; `contact_email` vazio é aceito.
///
/// # Returns
/// O estado gravado, com o e-mail sem espaços nas pontas.
///
/// # Errors
/// [`ApiError::Validation`] com e-mail não vazio sem `@`; erro do banco traduzido. Em
/// qualquer erro nada é alterado.
pub async fn put_acme(
    pool: &PgPool,
    actor: &Actor,
    input: &AcmeSettings,
) -> Result<AcmeSettings, ApiError> {
    let after = AcmeSettings {
        directory: input.directory,
        contact_email: input.contact_email.trim().to_owned(),
    };
    let email = &after.contact_email;
    if !email.is_empty() && (!email.contains('@') || email.contains(char::is_whitespace)) {
        return Err(ApiError::field("contact_email", "e-mail inválido"));
    }
    let mut tx = pool.begin().await?;
    let before = fetch_acme(&mut tx).await?;
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ('acme_directory', $1), ('acme_contact_email', $2) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(serde_json::to_value(after.directory).map_err(ApiError::internal)?)
    .bind(Value::String(after.contact_email.clone()))
    .execute(&mut *tx)
    .await?;
    let entry = AuditEntry::update("settings", "acme", &before, &after)?;
    audit::record(&mut tx, actor, None, &[entry]).await?;
    tx.commit().await?;
    Ok(after)
}

/// `GET settings/acme`.
async fn get_handler(State(state): State<AppState>) -> Result<Json<AcmeSettings>, ApiError> {
    get_acme(&state.db).await.map(Json)
}

/// `PUT settings/acme`.
async fn put_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiJson(input): ApiJson<AcmeSettings>,
) -> Result<Json<AcmeSettings>, ApiError> {
    put_acme(&state.db, &current.user.actor(), &input)
        .await
        .map(Json)
}

/// Lê a configuração de proxies confiáveis na conexão dada.
///
/// Não altera dados. Executa uma consulta.
///
/// # Returns
/// As redes, na ordem gravada, e o cabeçalho de origem do endereço do cliente.
///
/// # Errors
/// [`ApiError::Internal`] se uma das chaves faltar em `settings` ou tiver valor de tipo
/// inesperado; erro do banco traduzido.
pub async fn fetch_trusted_proxies(conn: &mut PgConnection) -> Result<TrustedProxies, ApiError> {
    let rows: Vec<(String, Value)> = sqlx::query_as(
        "SELECT key, value FROM settings WHERE key IN ('trusted_proxy_cidrs', 'trusted_proxy_header')",
    )
    .fetch_all(conn)
    .await?;
    let value_of = |key: &str| {
        rows.iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .ok_or_else(|| ApiError::internal(anyhow::anyhow!("configuração ausente: {key}")))
    };
    Ok(TrustedProxies {
        cidrs: serde_json::from_value(value_of("trusted_proxy_cidrs")?)
            .map_err(ApiError::internal)?,
        header: serde_json::from_value(value_of("trusted_proxy_header")?)
            .map_err(ApiError::internal)?,
    })
}

/// Grava a configuração de proxies confiáveis.
///
/// Numa [`ConfigTx`]: avança a versão de configuração, sobrescreve as chaves
/// `trusted_proxy_cidrs` e `trusted_proxy_header` em `settings` e grava a auditoria; o
/// snapshot da versão nova leva a configuração às instâncias. Entre duas gravações
/// simultâneas a última vence: a [`ConfigTx`] as põe em fila. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `input` - Novo estado; `cidrs` vazio desliga o recurso.
///
/// # Returns
/// O estado gravado, com cada rede normalizada (bits de host zerados; IP sem prefixo vira
/// a rede de um endereço).
///
/// # Errors
/// [`ApiError::Validation`] em `cidrs` com mais de [`MAX_TRUSTED_CIDRS`] redes, ou em
/// `cidrs.{índice}` com a primeira rede que não é IP nem CIDR; os de
/// [`fetch_trusted_proxies`]; erro do banco traduzido, inclusive `55P03` vindo de
/// [`ConfigTx::begin`]. Em qualquer erro nada é alterado.
pub async fn put_trusted_proxies(
    pool: &PgPool,
    actor: &Actor,
    input: &TrustedProxies,
) -> Result<TrustedProxies, ApiError> {
    let cidrs = normalize_cidrs(&input.cidrs, MAX_TRUSTED_CIDRS)?;
    let after = TrustedProxies {
        cidrs,
        header: input.header,
    };
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch_trusted_proxies(tx.conn()).await?;
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ('trusted_proxy_cidrs', $1), ('trusted_proxy_header', $2) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(serde_json::to_value(&after.cidrs).map_err(ApiError::internal)?)
    .bind(serde_json::to_value(after.header).map_err(ApiError::internal)?)
    .execute(tx.conn())
    .await?;
    tx.audit(AuditEntry::update(
        "settings",
        "trusted_proxies",
        &before,
        &after,
    )?);
    tx.commit().await?;
    Ok(after)
}

/// Normaliza uma lista de redes da entrada. Não modifica os argumentos.
///
/// # Arguments
/// * `cidrs` - Redes como digitadas, em CIDR ou IP sem prefixo.
/// * `max` - Maior quantidade aceita.
///
/// # Returns
/// As redes na ordem da entrada, com os bits de host zerados; IP sem prefixo vira a rede
/// de um endereço.
///
/// # Errors
/// [`ApiError::Validation`] em `cidrs` com mais de `max` redes, ou em `cidrs.{índice}`
/// com a primeira rede que não é IP nem CIDR.
fn normalize_cidrs(cidrs: &[String], max: usize) -> Result<Vec<String>, ApiError> {
    if cidrs.len() > max {
        return Err(ApiError::field("cidrs", format!("no máximo {max} redes")));
    }
    cidrs
        .iter()
        .enumerate()
        .map(|(index, cidr)| {
            normalize_cidr(cidr).ok_or_else(|| {
                ApiError::field(&format!("cidrs.{index}"), format!("CIDR inválido: {cidr}"))
            })
        })
        .collect()
}

/// Lê as redes de acesso direto aos hosts de túnel na conexão dada.
///
/// Não altera dados. Executa uma consulta.
///
/// # Returns
/// As redes, na ordem gravada.
///
/// # Errors
/// [`ApiError::Internal`] se a chave `tunnel_direct_cidrs` faltar em `settings` ou não for
/// uma lista de textos; erro do banco traduzido.
pub async fn fetch_tunnel_access(conn: &mut PgConnection) -> Result<TunnelAccess, ApiError> {
    let value: Option<Value> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'tunnel_direct_cidrs'")
            .fetch_optional(conn)
            .await?;
    let value = value.ok_or_else(|| {
        ApiError::internal(anyhow::anyhow!("configuração ausente: tunnel_direct_cidrs"))
    })?;
    Ok(TunnelAccess {
        cidrs: serde_json::from_value(value).map_err(ApiError::internal)?,
    })
}

/// Grava as redes de acesso direto aos hosts de túnel.
///
/// Numa [`ConfigTx`]: avança a versão de configuração, sobrescreve a chave
/// `tunnel_direct_cidrs` em `settings` e grava a auditoria (`settings`, `tunnel_access`);
/// o snapshot da versão nova leva as redes às instâncias. Entre duas gravações simultâneas
/// a última vence: a [`ConfigTx`] as põe em fila. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `input` - Novo estado; `cidrs` vazio deixa só o próprio computador da instância.
///
/// # Returns
/// O estado gravado, com cada rede normalizada como em [`put_trusted_proxies`].
///
/// # Errors
/// [`ApiError::Validation`] em `cidrs` com mais de [`MAX_TUNNEL_ACCESS_CIDRS`] redes, ou
/// em `cidrs.{índice}` com a primeira rede inválida; os de [`fetch_tunnel_access`]; erro
/// do banco traduzido, inclusive `55P03` vindo de [`ConfigTx::begin`]. Em qualquer erro
/// nada é alterado.
pub async fn put_tunnel_access(
    pool: &PgPool,
    actor: &Actor,
    input: &TunnelAccess,
) -> Result<TunnelAccess, ApiError> {
    let after = TunnelAccess {
        cidrs: normalize_cidrs(&input.cidrs, MAX_TUNNEL_ACCESS_CIDRS)?,
    };
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch_tunnel_access(tx.conn()).await?;
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ('tunnel_direct_cidrs', $1) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(serde_json::to_value(&after.cidrs).map_err(ApiError::internal)?)
    .execute(tx.conn())
    .await?;
    tx.audit(AuditEntry::update(
        "settings",
        "tunnel_access",
        &before,
        &after,
    )?);
    tx.commit().await?;
    Ok(after)
}

/// `GET settings/tunnel-access`.
async fn get_tunnel_access_handler(
    State(state): State<AppState>,
) -> Result<Json<TunnelAccess>, ApiError> {
    let mut conn = state.db.acquire().await?;
    fetch_tunnel_access(&mut conn).await.map(Json)
}

/// `PUT settings/tunnel-access`.
async fn put_tunnel_access_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiJson(input): ApiJson<TunnelAccess>,
) -> Result<Json<TunnelAccess>, ApiError> {
    put_tunnel_access(&state.db, &current.user.actor(), &input)
        .await
        .map(Json)
}

/// `GET settings/trusted-proxies`.
async fn get_trusted_handler(
    State(state): State<AppState>,
) -> Result<Json<TrustedProxies>, ApiError> {
    let mut conn = state.db.acquire().await?;
    fetch_trusted_proxies(&mut conn).await.map(Json)
}

/// `PUT settings/trusted-proxies`.
async fn put_trusted_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiJson(input): ApiJson<TrustedProxies>,
) -> Result<Json<TrustedProxies>, ApiError> {
    put_trusted_proxies(&state.db, &current.user.actor(), &input)
        .await
        .map(Json)
}

/// Corpo de `GET settings/trusted-proxies/cloudflare`.
#[derive(Debug, Serialize)]
pub struct SuggestedCidrs {
    /// Redes publicadas pela Cloudflare, IPv4 seguidas das IPv6.
    pub cidrs: Vec<String>,
}

/// `GET settings/trusted-proxies/cloudflare`: faixas publicadas pela Cloudflare, para a
/// interface preencher o formulário.
///
/// Faz uma chamada à API pública da Cloudflare ([`cloudflare::API_BASE`]); não grava
/// nada.
///
/// # Errors
/// [`ApiError::Internal`] se o cliente HTTP não puder ser criado; os de
/// [`cloudflare::cloudflare_ranges`].
async fn cloudflare_handler() -> Result<Json<SuggestedCidrs>, ApiError> {
    let http = reqwest::Client::builder()
        .build()
        .map_err(ApiError::internal)?;
    let cidrs = cloudflare::cloudflare_ranges(&http, cloudflare::API_BASE).await?;
    Ok(Json(SuggestedCidrs { cidrs }))
}

/// Rotas de configurações. Não modifica estado.
///
/// # Returns
/// Roteador com `GET/PUT /settings/acme`, `GET/PUT /settings/trusted-proxies`,
/// `GET /settings/trusted-proxies/cloudflare` e `GET/PUT /settings/tunnel-access`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/settings/acme", get(get_handler).put(put_handler))
        .route(
            "/settings/trusted-proxies",
            get(get_trusted_handler).put(put_trusted_handler),
        )
        .route(
            "/settings/trusted-proxies/cloudflare",
            get(cloudflare_handler),
        )
        .route(
            "/settings/tunnel-access",
            get(get_tunnel_access_handler).put(put_tunnel_access_handler),
        )
}
