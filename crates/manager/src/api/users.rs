//! Usuários da interface.

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, patch};
use axum::{Json, Router};
use serde::Deserialize;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::AppState;
use crate::api::{ApiJson, ApiPath, ApiQuery};
use crate::audit::{self, Actor, AuditEntry};
use crate::auth::{self, CurrentUser, Role, User};
use crate::db::{Page, PageParams, PageQuery};
use crate::error::ApiError;

/// Corpo de `POST users`.
#[derive(Deserialize)]
pub struct UserCreate {
    /// E-mail; maiúsculas e espaços nas pontas são ignorados.
    pub email: String,
    /// Senha com ao menos [`auth::MIN_PASSWORD_LEN`] caracteres.
    pub password: String,
    /// Perfil.
    pub role: Role,
}

/// Corpo de `PATCH users/{id}`; campo ausente mantém o valor atual.
#[derive(Deserialize)]
pub struct UserPatch {
    /// Novo perfil.
    pub role: Option<Role>,
    /// Novo estado de bloqueio.
    pub disabled: Option<bool>,
    /// Nova senha, com ao menos [`auth::MIN_PASSWORD_LEN`] caracteres.
    pub password: Option<String>,
}

/// Bloqueia as linhas dos admins ativos, em ordem de `id`, até o fim da transação.
///
/// Toda mutação de `users` começa por aqui: duas mutações simultâneas ficam em fila, e a
/// segunda enxerga o resultado da primeira ao contar os admins. Não altera dados.
///
/// # Errors
/// Erro do banco, inclusive o esgotamento do `lock_timeout`.
async fn lock_active_admins(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT id FROM users WHERE role = 'admin' AND NOT disabled ORDER BY id FOR UPDATE")
        .fetch_all(conn)
        .await
        .map(|_| ())
}

/// Recusa a transação que deixaria o sistema sem admin ativo. Não altera dados.
///
/// # Errors
/// [`ApiError::Conflict`] quando não resta admin ativo; erro do banco traduzido.
async fn ensure_admin_remains(conn: &mut PgConnection) -> Result<(), ApiError> {
    let admins: i64 =
        sqlx::query_scalar("SELECT count(*) FROM users WHERE role = 'admin' AND NOT disabled")
            .fetch_one(conn)
            .await?;
    if admins == 0 {
        return Err(ApiError::Conflict(
            "a operação deixaria o sistema sem nenhum admin ativo".to_owned(),
        ));
    }
    Ok(())
}

/// Normaliza e valida um e-mail. Não modifica o argumento.
///
/// # Returns
/// O e-mail em minúsculas, sem espaços nas pontas.
///
/// # Errors
/// [`ApiError::Validation`] no campo `email` sem `@`, com espaço ou com mais de 254
/// caracteres.
fn normalize_email(email: &str) -> Result<String, ApiError> {
    let email = email.trim().to_lowercase();
    let valid = email.len() <= 254
        && !email.contains(char::is_whitespace)
        && email
            .split_once('@')
            .is_some_and(|(user, domain)| !user.is_empty() && !domain.is_empty());
    if valid {
        Ok(email)
    } else {
        Err(ApiError::field("email", "e-mail inválido"))
    }
}

/// Lista usuários em ordem de e-mail.
///
/// Não modifica o banco nem os argumentos. Executa uma consulta.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `page` - Paginação; o cursor é o e-mail do último item da página anterior.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn list(pool: &PgPool, page: &PageParams) -> Result<Page<User>, ApiError> {
    let rows: Vec<User> = sqlx::query_as(
        "SELECT id, email, role, disabled, created_at FROM users \
         WHERE ($1::text IS NULL OR email > $1) ORDER BY email LIMIT $2",
    )
    .bind(&page.after)
    .bind(page.fetch_limit())
    .fetch_all(pool)
    .await?;
    Ok(Page::from_rows(rows, page, |u| u.email.clone()))
}

/// Cria um usuário.
///
/// Insere em `users` e grava um evento de auditoria, numa transação. Não modifica os
/// argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `input` - Dados do usuário.
///
/// # Returns
/// O usuário criado.
///
/// # Errors
/// [`ApiError::Validation`] com e-mail ou senha inválidos; [`ApiError::Conflict`] com
/// e-mail já cadastrado; erro do banco traduzido. Em qualquer erro nada é criado.
pub async fn create(pool: &PgPool, actor: &Actor, input: UserCreate) -> Result<User, ApiError> {
    let email = normalize_email(&input.email)?;
    auth::validate_password(&input.password)?;
    let hash = auth::hash_password(input.password).await?;

    let mut tx = pool.begin().await?;
    lock_active_admins(&mut tx).await?;
    let user: User = sqlx::query_as(
        "INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3) \
         RETURNING id, email, role, disabled, created_at",
    )
    .bind(&email)
    .bind(&hash)
    .bind(input.role.as_str())
    .fetch_one(&mut *tx)
    .await?;
    ensure_admin_remains(&mut tx).await?;
    audit::record(
        &mut tx,
        actor,
        None,
        &[AuditEntry::create("user", user.id, &user)?],
    )
    .await?;
    tx.commit().await?;
    Ok(user)
}

/// Altera perfil, bloqueio ou senha de um usuário.
///
/// Atualiza `users`, apaga as sessões do usuário quando ele é bloqueado ou troca de senha,
/// e grava um evento de auditoria, tudo numa transação. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `id` - Usuário a alterar.
/// * `input` - Campos a alterar.
///
/// # Returns
/// O usuário depois da alteração.
///
/// # Errors
/// [`ApiError::Validation`] com senha curta; [`ApiError::NotFound`] se o usuário não
/// existe; [`ApiError::Conflict`] se a alteração deixaria o sistema sem admin ativo; erro
/// do banco traduzido. Em qualquer erro nada é alterado.
pub async fn update(
    pool: &PgPool,
    actor: &Actor,
    id: Uuid,
    input: UserPatch,
) -> Result<User, ApiError> {
    let hash = match input.password {
        Some(password) => {
            auth::validate_password(&password)?;
            Some(auth::hash_password(password).await?)
        }
        None => None,
    };

    let mut tx = pool.begin().await?;
    lock_active_admins(&mut tx).await?;
    let before: User = sqlx::query_as(
        "SELECT id, email, role, disabled, created_at FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    let after: User = sqlx::query_as(
        "UPDATE users SET role = COALESCE($2, role), disabled = COALESCE($3, disabled), \
                          password_hash = COALESCE($4, password_hash) \
         WHERE id = $1 RETURNING id, email, role, disabled, created_at",
    )
    .bind(id)
    .bind(input.role.map(Role::as_str))
    .bind(input.disabled)
    .bind(&hash)
    .fetch_one(&mut *tx)
    .await?;
    ensure_admin_remains(&mut tx).await?;
    if after.disabled || hash.is_some() {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    audit::record(
        &mut tx,
        actor,
        None,
        &[AuditEntry::update("user", id, &before, &after)?],
    )
    .await?;
    tx.commit().await?;
    Ok(after)
}

/// Remove um usuário e, por cascata, suas sessões.
///
/// Apaga de `users` e grava um evento de auditoria, numa transação. Não modifica os
/// argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `id` - Usuário a remover.
///
/// # Errors
/// [`ApiError::NotFound`] se o usuário não existe; [`ApiError::Conflict`] se a remoção
/// deixaria o sistema sem admin ativo; erro do banco traduzido. Em qualquer erro nada é
/// removido.
pub async fn delete(pool: &PgPool, actor: &Actor, id: Uuid) -> Result<(), ApiError> {
    let mut tx = pool.begin().await?;
    lock_active_admins(&mut tx).await?;
    let before: User = sqlx::query_as(
        "DELETE FROM users WHERE id = $1 RETURNING id, email, role, disabled, created_at",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    ensure_admin_remains(&mut tx).await?;
    audit::record(
        &mut tx,
        actor,
        None,
        &[AuditEntry::delete("user", id, &before)?],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// `GET users`.
async fn list_handler(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<User>>, ApiError> {
    list(&state.db, &query.resolve()?).await.map(Json)
}

/// `POST users`.
async fn create_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiJson(input): ApiJson<UserCreate>,
) -> Result<(StatusCode, Json<User>), ApiError> {
    let user = create(&state.db, &current.user.actor(), input).await?;
    Ok((StatusCode::CREATED, Json(user)))
}

/// `PATCH users/{id}`.
async fn update_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<UserPatch>,
) -> Result<Json<User>, ApiError> {
    update(&state.db, &current.user.actor(), id, input)
        .await
        .map(Json)
}

/// `DELETE users/{id}`.
async fn delete_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    delete(&state.db, &current.user.actor(), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Rotas de usuários. Não modifica estado.
///
/// # Returns
/// Roteador com `GET/POST /users` e `PATCH/DELETE /users/{id}`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/users", get(list_handler).post(create_handler))
        .route("/users/{id}", patch(update_handler).delete(delete_handler))
}
