//! Streams TCP: uma porta de escuta encaminhada a um pool.

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::AppState;
use crate::api::{
    ApiJson, ApiPath, ApiQuery, from_db, require_row_version, stale_row, validate_name,
};
use crate::audit::{Actor, AuditEntry};
use crate::auth::CurrentUser;
use crate::db::{ConfigTx, Page, PageParams, PageQuery};
use crate::error::ApiError;

/// Stream como a API o devolve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StreamOut {
    /// Identificador estável.
    pub id: Uuid,
    /// Nome único.
    pub name: String,
    /// Porta em que as instâncias escutam; única entre os streams.
    pub listen_port: u16,
    /// Pool de destino.
    pub pool_id: Uuid,
    /// `false` mantém o cadastro fora do snapshot.
    pub enabled: bool,
    /// Versão da linha, exigida na edição.
    pub row_version: i32,
}

/// Corpo de `POST streams` e `PUT streams/{id}`.
#[derive(Debug, Clone, Deserialize)]
pub struct StreamInput {
    /// Nome único, de 1 a 100 caracteres.
    pub name: String,
    /// Porta de escuta, de 1 a 65535, fora das portas reservadas.
    pub listen_port: u16,
    /// Pool de destino; precisa existir.
    pub pool_id: Uuid,
    /// `false` mantém o cadastro fora do snapshot; ausente vale `true`.
    #[serde(default = "enabled_default")]
    pub enabled: bool,
    /// Versão da linha lida pelo cliente; obrigatória no `PUT`, ignorada no `POST`.
    #[serde(default)]
    pub row_version: Option<i32>,
}

/// Valor de `enabled` quando o campo não vem na entrada.
fn enabled_default() -> bool {
    true
}

/// Linha de `streams`.
#[derive(sqlx::FromRow)]
struct StreamRow {
    id: Uuid,
    name: String,
    listen_port: i32,
    pool_id: Uuid,
    enabled: bool,
    row_version: i32,
}

impl StreamRow {
    /// Converte a linha no tipo de saída. Consome a instância.
    ///
    /// # Errors
    /// [`ApiError::Internal`] com porta fora das restrições do esquema.
    fn into_out(self) -> Result<StreamOut, ApiError> {
        Ok(StreamOut {
            id: self.id,
            name: self.name,
            listen_port: from_db(self.listen_port, "streams.listen_port")?,
            pool_id: self.pool_id,
            enabled: self.enabled,
            row_version: self.row_version,
        })
    }
}

/// Valida nome e porta. Não modifica os argumentos.
///
/// # Returns
/// O nome normalizado.
///
/// # Errors
/// [`ApiError::Validation`] com nome inválido, porta zero ou porta reservada.
fn validate(input: &StreamInput, reserved_ports: &[u16]) -> Result<String, ApiError> {
    let name = validate_name(&input.name)?;
    if input.listen_port == 0 {
        return Err(ApiError::field(
            "listen_port",
            "precisa estar entre 1 e 65535",
        ));
    }
    if reserved_ports.contains(&input.listen_port) {
        return Err(ApiError::field(
            "listen_port",
            format!("a porta {} é reservada para HTTP/HTTPS", input.listen_port),
        ));
    }
    Ok(name)
}

/// Confere, dentro da transação de configuração, que o pool de destino existe. Não altera
/// dados.
///
/// # Errors
/// [`ApiError::Validation`] no campo `pool_id` quando o pool não existe; erro do banco
/// traduzido.
async fn ensure_pool(conn: &mut PgConnection, pool_id: Uuid) -> Result<(), ApiError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pools WHERE id = $1)")
        .bind(pool_id)
        .fetch_one(conn)
        .await?;
    if exists {
        Ok(())
    } else {
        Err(ApiError::field("pool_id", "pool inexistente"))
    }
}

/// Lê um stream na conexão dada.
///
/// Não altera dados. Executa uma consulta.
///
/// # Returns
/// `None` quando o stream não existe.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn fetch(conn: &mut PgConnection, id: Uuid) -> Result<Option<StreamOut>, ApiError> {
    let row: Option<StreamRow> = sqlx::query_as(
        "SELECT id, name, listen_port, pool_id, enabled, row_version FROM streams WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?;
    row.map(StreamRow::into_out).transpose()
}

/// Lê os streams habilitados, em ordem de `id`.
///
/// Não altera dados. Executa uma consulta.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn fetch_enabled(conn: &mut PgConnection) -> Result<Vec<StreamOut>, ApiError> {
    let rows: Vec<StreamRow> = sqlx::query_as(
        "SELECT id, name, listen_port, pool_id, enabled, row_version FROM streams \
         WHERE enabled ORDER BY id",
    )
    .fetch_all(conn)
    .await?;
    rows.into_iter().map(StreamRow::into_out).collect()
}

/// Lista streams em ordem de nome.
///
/// Não modifica o banco. Executa uma consulta.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `page` - Paginação; o cursor é o nome do último item da página anterior.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn list(pool: &PgPool, page: &PageParams) -> Result<Page<StreamOut>, ApiError> {
    let rows: Vec<StreamRow> = sqlx::query_as(
        "SELECT id, name, listen_port, pool_id, enabled, row_version FROM streams \
         WHERE ($1::text IS NULL OR name > $1) ORDER BY name LIMIT $2",
    )
    .bind(&page.after)
    .bind(page.fetch_limit())
    .fetch_all(pool)
    .await?;
    let items = rows
        .into_iter()
        .map(StreamRow::into_out)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Page::from_rows(items, page, |s| s.name.clone()))
}

/// Lê um stream.
///
/// Não modifica o banco.
///
/// # Errors
/// [`ApiError::NotFound`] se não existe; erro do banco traduzido.
pub async fn get(pool: &PgPool, id: Uuid) -> Result<StreamOut, ApiError> {
    let mut conn = pool.acquire().await?;
    fetch(&mut conn, id).await?.ok_or(ApiError::NotFound)
}

/// Cria um stream.
///
/// Numa transação de configuração: insere em `streams`, grava a auditoria e avança a
/// versão de configuração. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `reserved_ports` - Portas recusadas para streams.
/// * `actor` - Autor da mutação.
/// * `input` - Dados do stream; `row_version` é ignorado.
///
/// # Returns
/// O stream criado.
///
/// # Errors
/// [`ApiError::Validation`] com nome inválido, porta reservada ou pool inexistente;
/// [`ApiError::Conflict`] com nome ou porta já usados; erro do banco traduzido. Em
/// qualquer erro nada é criado e a versão não avança.
pub async fn create(
    pool: &PgPool,
    reserved_ports: &[u16],
    actor: &Actor,
    input: &StreamInput,
) -> Result<StreamOut, ApiError> {
    let name = validate(input, reserved_ports)?;
    let mut tx = ConfigTx::begin(pool, actor).await?;
    ensure_pool(tx.conn(), input.pool_id).await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO streams (name, listen_port, pool_id, enabled) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(&name)
    .bind(i32::from(input.listen_port))
    .bind(input.pool_id)
    .bind(input.enabled)
    .fetch_one(tx.conn())
    .await?;
    let out = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    tx.audit(AuditEntry::create("stream", id, &out)?);
    tx.commit().await?;
    Ok(out)
}

/// Altera um stream.
///
/// Numa transação de configuração: atualiza `streams` (incrementando `row_version`),
/// grava a auditoria e avança a versão de configuração. Não modifica os argumentos.
///
/// # Errors
/// [`ApiError::Validation`] com entrada inválida, sem `row_version` ou com pool
/// inexistente; [`ApiError::NotFound`] se o stream não existe; [`ApiError::Conflict`] com
/// `row_version` desatualizado, nome ou porta já usados; erro do banco traduzido. Em
/// qualquer erro nada é alterado e a versão não avança.
pub async fn update(
    pool: &PgPool,
    reserved_ports: &[u16],
    actor: &Actor,
    id: Uuid,
    input: &StreamInput,
) -> Result<StreamOut, ApiError> {
    let name = validate(input, reserved_ports)?;
    let row_version = require_row_version(input.row_version)?;
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    ensure_pool(tx.conn(), input.pool_id).await?;
    let updated = sqlx::query(
        "UPDATE streams SET name = $3, listen_port = $4, pool_id = $5, enabled = $6, \
                            row_version = row_version + 1 \
         WHERE id = $1 AND row_version = $2",
    )
    .bind(id)
    .bind(row_version)
    .bind(&name)
    .bind(i32::from(input.listen_port))
    .bind(input.pool_id)
    .bind(input.enabled)
    .execute(tx.conn())
    .await?;
    if updated.rows_affected() == 0 {
        return Err(stale_row());
    }
    let after = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    tx.audit(AuditEntry::update("stream", id, &before, &after)?);
    tx.commit().await?;
    Ok(after)
}

/// Remove um stream.
///
/// Numa transação de configuração: apaga de `streams`, grava a auditoria e avança a
/// versão de configuração. Não modifica os argumentos.
///
/// # Errors
/// [`ApiError::NotFound`] se o stream não existe; erro do banco traduzido. Em qualquer
/// erro nada é removido e a versão não avança.
pub async fn delete(pool: &PgPool, actor: &Actor, id: Uuid) -> Result<(), ApiError> {
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    sqlx::query("DELETE FROM streams WHERE id = $1")
        .bind(id)
        .execute(tx.conn())
        .await?;
    tx.audit(AuditEntry::delete("stream", id, &before)?);
    tx.commit().await?;
    Ok(())
}

/// `GET streams`.
async fn list_handler(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<StreamOut>>, ApiError> {
    list(&state.db, &query.resolve()?).await.map(Json)
}

/// `POST streams`.
async fn create_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiJson(input): ApiJson<StreamInput>,
) -> Result<(StatusCode, Json<StreamOut>), ApiError> {
    let out = create(
        &state.db,
        &state.cfg.reserved_ports,
        &current.user.actor(),
        &input,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// `GET streams/{id}`.
async fn get_handler(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<StreamOut>, ApiError> {
    get(&state.db, id).await.map(Json)
}

/// `PUT streams/{id}`.
async fn update_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<StreamInput>,
) -> Result<Json<StreamOut>, ApiError> {
    update(
        &state.db,
        &state.cfg.reserved_ports,
        &current.user.actor(),
        id,
        &input,
    )
    .await
    .map(Json)
}

/// `DELETE streams/{id}`.
async fn delete_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    delete(&state.db, &current.user.actor(), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Rotas de streams. Não modifica estado.
///
/// # Returns
/// Roteador com `GET/POST /streams` e `GET/PUT/DELETE /streams/{id}`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/streams", routing::get(list_handler).post(create_handler))
        .route(
            "/streams/{id}",
            routing::get(get_handler)
                .put(update_handler)
                .delete(delete_handler),
        )
}
