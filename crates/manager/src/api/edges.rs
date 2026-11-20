//! Instâncias Pingora cadastradas: token de acesso, bloqueio e último relatório de estado.

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{self, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::api::{ApiJson, ApiPath, ApiQuery, validate_name};
use crate::audit::{self, Actor, AuditEntry};
use crate::auth::CurrentUser;
use crate::config::BootstrapEdge;
use crate::db::{Page, PageParams, PageQuery};
use crate::error::ApiError;
use crate::{AppState, crypto};

/// Instância como a API a devolve: sem o token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct EdgeOut {
    /// Identificador estável.
    pub id: Uuid,
    /// Nome único.
    pub name: String,
    /// `true` recusa o token da instância.
    pub disabled: bool,
    /// Momento do cadastro, pelo relógio do banco.
    pub created_at: DateTime<Utc>,
    /// `true` quando o último relatório chegou há menos de 30 segundos, pelo relógio do
    /// banco.
    pub online: bool,
    /// Versão de snapshot em uso no último relatório; `None` se nunca reportou.
    pub applied_version: Option<i64>,
    /// Momento do último relatório; `None` se nunca reportou.
    pub last_seen_at: Option<DateTime<Utc>>,
}

/// Instância acompanhada do token em texto puro, devolvida só na criação e na rotação.
#[derive(Debug, Serialize)]
pub struct EdgeWithToken {
    /// Dados da instância.
    #[serde(flatten)]
    pub edge: EdgeOut,
    /// Token a configurar na instância; não pode ser lido de novo.
    pub token: String,
}

/// Corpo de `POST edges`.
#[derive(Deserialize)]
pub struct EdgeCreate {
    /// Nome único, de 1 a 100 caracteres.
    pub name: String,
}

/// Corpo de `PATCH edges/{id}`.
#[derive(Deserialize)]
pub struct EdgePatch {
    /// `true` passa a recusar o token da instância.
    pub disabled: bool,
}

/// Último relatório de estado de uma instância (`GET edges/{id}/status`).
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct EdgeStatus {
    /// Momento em que o relatório chegou, pelo relógio do banco.
    pub received_at: DateTime<Utc>,
    /// O relatório, como enviado pela instância.
    pub report: Value,
}

/// `SELECT` de [`EdgeOut`] sem cláusula `WHERE`.
macro_rules! edge_select {
    () => {
        "SELECT e.id, e.name, e.disabled, e.created_at, \
                COALESCE(s.received_at > now() - interval '30 seconds', false) AS online, \
                s.applied_version, s.received_at AS last_seen_at \
         FROM edges e LEFT JOIN edge_status s ON s.edge_id = e.id"
    };
}

/// Lê uma instância na conexão dada.
///
/// Não altera dados. Executa uma consulta.
///
/// # Returns
/// `None` quando a instância não existe.
///
/// # Errors
/// Erro do banco.
async fn fetch(conn: &mut PgConnection, id: Uuid) -> Result<Option<EdgeOut>, sqlx::Error> {
    sqlx::query_as(concat!(edge_select!(), " WHERE e.id = $1"))
        .bind(id)
        .fetch_optional(conn)
        .await
}

/// Lê todas as instâncias, em ordem de nome.
///
/// Não altera dados. Executa uma consulta.
///
/// # Errors
/// Erro do banco.
pub async fn fetch_all(conn: &mut PgConnection) -> Result<Vec<EdgeOut>, sqlx::Error> {
    sqlx::query_as(concat!(edge_select!(), " ORDER BY e.name"))
        .fetch_all(conn)
        .await
}

/// Lista instâncias em ordem de nome.
///
/// Não modifica o banco. Executa uma consulta.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `page` - Paginação; o cursor é o nome do último item da página anterior.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn list(pool: &PgPool, page: &PageParams) -> Result<Page<EdgeOut>, ApiError> {
    let rows: Vec<EdgeOut> = sqlx::query_as(concat!(
        edge_select!(),
        " WHERE ($1::text IS NULL OR e.name > $1) ORDER BY e.name LIMIT $2"
    ))
    .bind(&page.after)
    .bind(page.fetch_limit())
    .fetch_all(pool)
    .await?;
    Ok(Page::from_rows(rows, page, |e| e.name.clone()))
}

/// Cadastra uma instância e gera seu token.
///
/// Insere em `edges` (guardando só o SHA-256 do token) e grava a auditoria, numa
/// transação. Não modifica os argumentos.
///
/// # Returns
/// A instância e o token em texto puro.
///
/// # Errors
/// [`ApiError::Validation`] com nome inválido; [`ApiError::Conflict`] com nome já usado;
/// erro do banco traduzido. Em qualquer erro nada é criado.
pub async fn create(
    pool: &PgPool,
    actor: &Actor,
    input: &EdgeCreate,
) -> Result<EdgeWithToken, ApiError> {
    let name = validate_name(&input.name)?;
    let token = crypto::new_token();
    let mut tx = pool.begin().await?;
    let id: Uuid =
        sqlx::query_scalar("INSERT INTO edges (name, token_hash) VALUES ($1, $2) RETURNING id")
            .bind(&name)
            .bind(&crypto::sha256(token.as_bytes())[..])
            .fetch_one(&mut *tx)
            .await?;
    let edge = fetch(&mut tx, id).await?.ok_or(ApiError::NotFound)?;
    audit::record(
        &mut tx,
        actor,
        None,
        &[AuditEntry::create("edge", id, &edge)?],
    )
    .await?;
    tx.commit().await?;
    Ok(EdgeWithToken { edge, token })
}

/// Bloqueia ou desbloqueia uma instância.
///
/// Atualiza `edges.disabled` e grava a auditoria, numa transação. Não modifica os
/// argumentos.
///
/// # Errors
/// [`ApiError::NotFound`] se a instância não existe; erro do banco traduzido. Em qualquer
/// erro nada é alterado.
pub async fn update(
    pool: &PgPool,
    actor: &Actor,
    id: Uuid,
    input: &EdgePatch,
) -> Result<EdgeOut, ApiError> {
    let mut tx = pool.begin().await?;
    let before = lock(&mut tx, id).await?;
    sqlx::query("UPDATE edges SET disabled = $2 WHERE id = $1")
        .bind(id)
        .bind(input.disabled)
        .execute(&mut *tx)
        .await?;
    let after = fetch(&mut tx, id).await?.ok_or(ApiError::NotFound)?;
    audit::record(
        &mut tx,
        actor,
        None,
        &[AuditEntry::update("edge", id, &before, &after)?],
    )
    .await?;
    tx.commit().await?;
    Ok(after)
}

/// Bloqueia a linha da instância até o fim da transação e devolve seu estado. Não altera
/// dados.
///
/// # Errors
/// [`ApiError::NotFound`] se a instância não existe; erro do banco traduzido.
async fn lock(conn: &mut PgConnection, id: Uuid) -> Result<EdgeOut, ApiError> {
    let locked: Option<Uuid> = sqlx::query_scalar("SELECT id FROM edges WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
    locked.ok_or(ApiError::NotFound)?;
    fetch(conn, id).await?.ok_or(ApiError::NotFound)
}

/// Troca o token de uma instância; o token anterior deixa de valer no commit.
///
/// Atualiza `edges.token_hash` e grava a auditoria, numa transação. Não modifica os
/// argumentos.
///
/// # Returns
/// A instância e o novo token em texto puro.
///
/// # Errors
/// [`ApiError::NotFound`] se a instância não existe; erro do banco traduzido. Em qualquer
/// erro o token anterior continua valendo.
pub async fn rotate_token(
    pool: &PgPool,
    actor: &Actor,
    id: Uuid,
) -> Result<EdgeWithToken, ApiError> {
    let token = crypto::new_token();
    let mut tx = pool.begin().await?;
    let edge = lock(&mut tx, id).await?;
    sqlx::query("UPDATE edges SET token_hash = $2 WHERE id = $1")
        .bind(id)
        .bind(&crypto::sha256(token.as_bytes())[..])
        .execute(&mut *tx)
        .await?;
    audit::record(
        &mut tx,
        actor,
        None,
        &[AuditEntry::update("edge", id, &edge, &edge)?],
    )
    .await?;
    tx.commit().await?;
    Ok(EdgeWithToken { edge, token })
}

/// Remove uma instância e, por cascata, seu último relatório.
///
/// Apaga de `edges` e grava a auditoria, numa transação. Não modifica os argumentos.
///
/// # Errors
/// [`ApiError::NotFound`] se a instância não existe; erro do banco traduzido. Em qualquer
/// erro nada é removido.
pub async fn delete(pool: &PgPool, actor: &Actor, id: Uuid) -> Result<(), ApiError> {
    let mut tx = pool.begin().await?;
    let before = lock(&mut tx, id).await?;
    sqlx::query("DELETE FROM edges WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit::record(
        &mut tx,
        actor,
        None,
        &[AuditEntry::delete("edge", id, &before)?],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Lê o último relatório de estado de uma instância.
///
/// Não modifica o banco. Executa uma consulta.
///
/// # Errors
/// [`ApiError::NotFound`] se a instância não existe ou nunca reportou; erro do banco
/// traduzido.
pub async fn status(pool: &PgPool, id: Uuid) -> Result<EdgeStatus, ApiError> {
    sqlx::query_as("SELECT received_at, report FROM edge_status WHERE edge_id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or(ApiError::NotFound)
}

/// Cria as instâncias de `PMS_BOOTSTRAP_EDGES` que ainda não existem.
///
/// Num único comando, insere em `edges` as instâncias cujo nome e cujo token ainda não
/// estão cadastrados; as demais ficam como estão. Grava a auditoria das criadas na mesma
/// transação. Duas cópias subindo juntas criam cada instância uma só vez.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `edges` - Nome e token em texto puro de cada instância.
///
/// # Returns
/// Nomes das instâncias criadas nesta chamada.
///
/// # Errors
/// Erro do banco traduzido; nada é criado.
pub async fn bootstrap(pool: &PgPool, edges: &[BootstrapEdge]) -> Result<Vec<String>, ApiError> {
    if edges.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<&str> = edges.iter().map(|e| e.name.as_str()).collect();
    let hashes: Vec<Vec<u8>> = edges
        .iter()
        .map(|e| crypto::sha256(e.token.as_bytes()).to_vec())
        .collect();
    let mut tx = pool.begin().await?;
    let created: Vec<(Uuid, String)> = sqlx::query_as(
        "INSERT INTO edges (name, token_hash) \
         SELECT b.name, b.token_hash FROM unnest($1::text[], $2::bytea[]) AS b(name, token_hash) \
         ON CONFLICT DO NOTHING RETURNING id, name",
    )
    .bind(&names)
    .bind(&hashes)
    .fetch_all(&mut *tx)
    .await?;
    let entries = created
        .iter()
        .map(|(id, name)| {
            AuditEntry::create("edge", id, &serde_json::json!({ "id": id, "name": name }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    audit::record(&mut tx, &Actor::system("bootstrap"), None, &entries).await?;
    tx.commit().await?;
    Ok(created.into_iter().map(|(_, name)| name).collect())
}

/// `GET edges`.
async fn list_handler(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<EdgeOut>>, ApiError> {
    list(&state.db, &query.resolve()?).await.map(Json)
}

/// `POST edges`.
async fn create_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiJson(input): ApiJson<EdgeCreate>,
) -> Result<(StatusCode, Json<EdgeWithToken>), ApiError> {
    let out = create(&state.db, &current.user.actor(), &input).await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// `PATCH edges/{id}`.
async fn update_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<EdgePatch>,
) -> Result<Json<EdgeOut>, ApiError> {
    update(&state.db, &current.user.actor(), id, &input)
        .await
        .map(Json)
}

/// `DELETE edges/{id}`.
async fn delete_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    delete(&state.db, &current.user.actor(), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST edges/{id}/rotate-token`.
async fn rotate_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<EdgeWithToken>, ApiError> {
    rotate_token(&state.db, &current.user.actor(), id)
        .await
        .map(Json)
}

/// `GET edges/{id}/status`.
async fn status_handler(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<EdgeStatus>, ApiError> {
    status(&state.db, id).await.map(Json)
}

/// Rotas de instâncias. Não modifica estado.
///
/// # Returns
/// Roteador com `GET/POST /edges`, `PATCH/DELETE /edges/{id}`,
/// `POST /edges/{id}/rotate-token` e `GET /edges/{id}/status`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/edges", routing::get(list_handler).post(create_handler))
        .route("/edges/{id}", patch(update_handler).delete(delete_handler))
        .route("/edges/{id}/rotate-token", post(rotate_handler))
        .route("/edges/{id}/status", routing::get(status_handler))
}
