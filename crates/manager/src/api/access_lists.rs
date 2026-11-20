//! Listas de acesso: regras de IP e usuários de autenticação básica.

use std::collections::HashMap;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing;
use axum::{Json, Router};
use futures::future::try_join_all;
use ipnet::IpNet;
use pms_contract::{IpAction, IpRule, Satisfy};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::api::{ApiJson, ApiPath, ApiQuery, require_row_version, stale_row, validate_name};
use crate::audit::{Actor, AuditEntry};
use crate::auth::CurrentUser;
use crate::db::{ConfigTx, Page, PageParams, PageQuery};
use crate::error::ApiError;
use crate::{AppState, auth};

/// Maior número de regras de IP e de usuários de uma lista.
pub const MAX_ITEMS: usize = 100;

/// Usuário de uma lista de acesso como a API o devolve: sem a senha.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BasicUserOut {
    /// Nome de usuário.
    pub username: String,
}

/// Lista de acesso como a API a devolve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccessListOut {
    /// Identificador estável.
    pub id: Uuid,
    /// Nome único.
    pub name: String,
    /// Como combinar a verificação de IP com a de credencial.
    pub satisfy: Satisfy,
    /// Regras de IP, na ordem de avaliação.
    pub ip_rules: Vec<IpRule>,
    /// Usuários aceitos, em ordem de nome.
    pub basic_users: Vec<BasicUserOut>,
    /// Versão da linha, exigida na edição.
    pub row_version: i32,
}

/// Usuário no corpo de `POST`/`PUT access-lists`.
#[derive(Clone, Deserialize)]
pub struct BasicUserInput {
    /// Nome de usuário, sem `:`.
    pub username: String,
    /// Senha nova; ausente mantém a senha que o usuário já tem na lista.
    #[serde(default)]
    pub password: Option<String>,
}

/// Corpo de `POST access-lists` e `PUT access-lists/{id}`.
#[derive(Clone, Deserialize)]
pub struct AccessListInput {
    /// Nome único, de 1 a 100 caracteres.
    pub name: String,
    /// Como combinar a verificação de IP com a de credencial.
    pub satisfy: Satisfy,
    /// Regras de IP, na ordem de avaliação.
    #[serde(default)]
    pub ip_rules: Vec<IpRule>,
    /// Usuários aceitos; a lista enviada substitui a atual.
    #[serde(default)]
    pub basic_users: Vec<BasicUserInput>,
    /// Versão da linha lida pelo cliente; obrigatória no `PUT`, ignorada no `POST`.
    #[serde(default)]
    pub row_version: Option<i32>,
}

/// Entrada validada, já nos tipos das colunas.
struct Validated {
    name: String,
    satisfy: &'static str,
    rule_actions: Vec<&'static str>,
    rule_cidrs: Vec<String>,
    /// Usuários na ordem da entrada; a senha é `None` para manter a atual.
    users: Vec<(String, Option<String>)>,
}

/// Normaliza uma rede em notação CIDR; um IP sem prefixo vira a rede de um endereço.
/// Não modifica o argumento.
///
/// # Arguments
/// * `cidr` - Rede ou endereço como digitado; espaços nas pontas são ignorados.
///
/// # Returns
/// A rede com os bits de host zerados; `None` quando o texto não é um IP nem um CIDR.
pub(crate) fn normalize_cidr(cidr: &str) -> Option<String> {
    let cidr = cidr.trim();
    cidr.parse::<IpNet>()
        .ok()
        .or_else(|| cidr.parse::<std::net::IpAddr>().ok().map(IpNet::from))
        .map(|net| net.trunc().to_string())
}

/// Valida a entrada e a converte para os tipos das colunas. Não modifica o argumento.
///
/// # Errors
/// [`ApiError::Validation`] nomeando o primeiro campo inválido.
fn validate(input: &AccessListInput) -> Result<Validated, ApiError> {
    let name = validate_name(&input.name)?;
    if input.ip_rules.len() > MAX_ITEMS {
        return Err(ApiError::field(
            "ip_rules",
            format!("no máximo {MAX_ITEMS} regras"),
        ));
    }
    if input.basic_users.len() > MAX_ITEMS {
        return Err(ApiError::field(
            "basic_users",
            format!("no máximo {MAX_ITEMS} usuários"),
        ));
    }
    let mut rule_actions = Vec::new();
    let mut rule_cidrs = Vec::new();
    for (index, rule) in input.ip_rules.iter().enumerate() {
        let cidr = normalize_cidr(&rule.cidr).ok_or_else(|| {
            ApiError::field(
                &format!("ip_rules.{index}.cidr"),
                format!("CIDR inválido: {}", rule.cidr),
            )
        })?;
        rule_cidrs.push(cidr);
        rule_actions.push(match rule.action {
            IpAction::Allow => "allow",
            IpAction::Deny => "deny",
        });
    }
    let mut users: Vec<(String, Option<String>)> = Vec::new();
    for (index, user) in input.basic_users.iter().enumerate() {
        let username_field = format!("basic_users.{index}.username");
        let username = user.username.trim();
        if username.is_empty() || username.contains(':') || username.chars().count() > 100 {
            return Err(ApiError::field(
                &username_field,
                format!("nome de usuário inválido: {:?}", user.username),
            ));
        }
        if users.iter().any(|(existing, _)| existing == username) {
            return Err(ApiError::field(
                &username_field,
                format!("usuário repetido: {username}"),
            ));
        }
        if user.password.as_deref() == Some("") {
            return Err(ApiError::field(
                &format!("basic_users.{index}.password"),
                format!("senha vazia para {username}"),
            ));
        }
        users.push((username.to_owned(), user.password.clone()));
    }
    Ok(Validated {
        name,
        satisfy: match input.satisfy {
            Satisfy::All => "all",
            Satisfy::Any => "any",
        },
        rule_actions,
        rule_cidrs,
        users,
    })
}

/// Calcula, fora de qualquer transação, o hash das senhas novas da entrada.
///
/// Consome poder de processamento em threads de bloqueio; não modifica os argumentos nem
/// o banco.
///
/// # Returns
/// Hash por nome de usuário, só para quem veio com senha.
///
/// # Errors
/// [`ApiError::Internal`] se algum cálculo falhar.
async fn hash_new_passwords(v: &Validated) -> Result<HashMap<String, String>, ApiError> {
    let jobs = v.users.iter().filter_map(|(username, password)| {
        password.clone().map(|password| {
            let username = username.clone();
            async move { Ok::<_, ApiError>((username, auth::hash_password(password).await?)) }
        })
    });
    Ok(try_join_all(jobs).await?.into_iter().collect())
}

/// Linha de `access_lists`.
#[derive(sqlx::FromRow)]
struct ListRow {
    id: Uuid,
    name: String,
    satisfy: String,
    row_version: i32,
}

/// Lê o texto de `satisfy`. Não modifica o argumento.
///
/// # Errors
/// [`ApiError::Internal`] com valor fora das restrições do esquema.
pub(crate) fn parse_satisfy(value: &str) -> Result<Satisfy, ApiError> {
    match value {
        "all" => Ok(Satisfy::All),
        "any" => Ok(Satisfy::Any),
        other => Err(ApiError::internal(anyhow::anyhow!(
            "satisfy desconhecido: {other}"
        ))),
    }
}

/// Lê o texto de `action` de uma regra. Não modifica o argumento.
///
/// # Errors
/// [`ApiError::Internal`] com valor fora das restrições do esquema.
pub(crate) fn parse_ip_action(value: &str) -> Result<IpAction, ApiError> {
    match value {
        "allow" => Ok(IpAction::Allow),
        "deny" => Ok(IpAction::Deny),
        other => Err(ApiError::internal(anyhow::anyhow!(
            "ação de IP desconhecida: {other}"
        ))),
    }
}

/// Junta linhas de lista com suas regras e usuários, preservando a ordem das linhas.
///
/// Não altera dados. Executa duas consultas, qualquer que seja o número de listas.
async fn assemble(
    conn: &mut PgConnection,
    rows: Vec<ListRow>,
) -> Result<Vec<AccessListOut>, ApiError> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let rules: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT access_list_id, action, cidr::text FROM access_list_rules \
         WHERE access_list_id = ANY($1) ORDER BY access_list_id, position",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?;
    let users: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT access_list_id, username FROM access_list_users \
         WHERE access_list_id = ANY($1) ORDER BY access_list_id, username",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?;

    let mut rules_by: HashMap<Uuid, Vec<IpRule>> = HashMap::new();
    for (list_id, action, cidr) in rules {
        rules_by.entry(list_id).or_default().push(IpRule {
            action: parse_ip_action(&action)?,
            cidr,
        });
    }
    let mut users_by: HashMap<Uuid, Vec<BasicUserOut>> = HashMap::new();
    for (list_id, username) in users {
        users_by
            .entry(list_id)
            .or_default()
            .push(BasicUserOut { username });
    }
    rows.into_iter()
        .map(|row| {
            Ok(AccessListOut {
                satisfy: parse_satisfy(&row.satisfy)?,
                ip_rules: rules_by.remove(&row.id).unwrap_or_default(),
                basic_users: users_by.remove(&row.id).unwrap_or_default(),
                id: row.id,
                name: row.name,
                row_version: row.row_version,
            })
        })
        .collect()
}

/// Lê uma lista com regras e usuários na conexão dada.
///
/// Não altera dados. Executa três consultas.
///
/// # Returns
/// `None` quando a lista não existe.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn fetch(conn: &mut PgConnection, id: Uuid) -> Result<Option<AccessListOut>, ApiError> {
    let row: Option<ListRow> =
        sqlx::query_as("SELECT id, name, satisfy, row_version FROM access_lists WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(assemble(conn, vec![row]).await?.pop()),
    }
}

/// Lista as listas de acesso em ordem de nome.
///
/// Não modifica o banco. Executa três consultas, qualquer que seja o tamanho da página.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `page` - Paginação; o cursor é o nome do último item da página anterior.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn list(pool: &PgPool, page: &PageParams) -> Result<Page<AccessListOut>, ApiError> {
    let mut conn = pool.acquire().await?;
    let rows: Vec<ListRow> = sqlx::query_as(
        "SELECT id, name, satisfy, row_version FROM access_lists \
         WHERE ($1::text IS NULL OR name > $1) ORDER BY name LIMIT $2",
    )
    .bind(&page.after)
    .bind(page.fetch_limit())
    .fetch_all(&mut *conn)
    .await?;
    let items = assemble(&mut conn, rows).await?;
    Ok(Page::from_rows(items, page, |l| l.name.clone()))
}

/// Lê uma lista de acesso.
///
/// Não modifica o banco.
///
/// # Errors
/// [`ApiError::NotFound`] se não existe; erro do banco traduzido.
pub async fn get(pool: &PgPool, id: Uuid) -> Result<AccessListOut, ApiError> {
    let mut conn = pool.acquire().await?;
    fetch(&mut conn, id).await?.ok_or(ApiError::NotFound)
}

/// Substitui as regras e os usuários de uma lista dentro da transação corrente.
///
/// Apaga e reinsere as linhas de `access_list_rules` e `access_list_users` da lista. Um
/// usuário sem senha nova fica com o hash que tinha antes da substituição.
///
/// # Errors
/// [`ApiError::Validation`] em `basic_users.{índice}.password` quando um usuário sem senha
/// nova não existia na lista; o índice é a posição do usuário em `v.users`, que segue a
/// ordem da entrada. Erro do banco traduzido.
async fn replace_children(
    conn: &mut PgConnection,
    id: Uuid,
    v: &Validated,
    new_hashes: &HashMap<String, String>,
) -> Result<(), ApiError> {
    let current: HashMap<String, String> = sqlx::query_as(
        "DELETE FROM access_list_users WHERE access_list_id = $1 RETURNING username, password_hash",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .collect();
    let mut usernames = Vec::with_capacity(v.users.len());
    let mut hashes = Vec::with_capacity(v.users.len());
    for (index, (username, _)) in v.users.iter().enumerate() {
        let hash = new_hashes
            .get(username)
            .or_else(|| current.get(username))
            .ok_or_else(|| {
                ApiError::field(
                    &format!("basic_users.{index}.password"),
                    format!("senha obrigatória para o usuário novo {username}"),
                )
            })?;
        usernames.push(username.clone());
        hashes.push(hash.clone());
    }
    sqlx::query(
        "INSERT INTO access_list_users (access_list_id, username, password_hash) \
         SELECT $1, u.username, u.password_hash \
         FROM unnest($2::text[], $3::text[]) AS u(username, password_hash)",
    )
    .bind(id)
    .bind(&usernames)
    .bind(&hashes)
    .execute(&mut *conn)
    .await?;

    sqlx::query("DELETE FROM access_list_rules WHERE access_list_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO access_list_rules (access_list_id, position, action, cidr) \
         SELECT $1, r.position::int4, r.action, r.cidr::cidr \
         FROM unnest($2::text[], $3::text[]) WITH ORDINALITY AS r(action, cidr, position)",
    )
    .bind(id)
    .bind(&v.rule_actions)
    .bind(&v.rule_cidrs)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Cria uma lista de acesso.
///
/// Calcula os hashes das senhas antes de abrir a transação. Numa transação de
/// configuração: insere a lista, as regras e os usuários, grava a auditoria e avança a
/// versão de configuração. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `input` - Dados da lista; todo usuário precisa de senha; `row_version` é ignorado.
///
/// # Returns
/// A lista criada.
///
/// # Errors
/// [`ApiError::Validation`] com entrada inválida ou usuário sem senha;
/// [`ApiError::Conflict`] com nome já usado; erro do banco traduzido. Em qualquer erro
/// nada é criado e a versão não avança.
pub async fn create(
    pool: &PgPool,
    actor: &Actor,
    input: &AccessListInput,
) -> Result<AccessListOut, ApiError> {
    let v = validate(input)?;
    let hashes = hash_new_passwords(&v).await?;
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let id: Uuid =
        sqlx::query_scalar("INSERT INTO access_lists (name, satisfy) VALUES ($1, $2) RETURNING id")
            .bind(&v.name)
            .bind(v.satisfy)
            .fetch_one(tx.conn())
            .await?;
    replace_children(tx.conn(), id, &v, &hashes).await?;
    let out = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    tx.audit(AuditEntry::create("access_list", id, &out)?);
    tx.commit().await?;
    Ok(out)
}

/// Altera uma lista de acesso e substitui suas regras e usuários.
///
/// Calcula os hashes das senhas novas antes de abrir a transação. Numa transação de
/// configuração: atualiza a lista (incrementando `row_version`), substitui regras e
/// usuários, grava a auditoria e avança a versão de configuração. Não modifica os
/// argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `id` - Lista a alterar.
/// * `input` - Novo estado; usuário sem senha mantém a atual; `row_version` é obrigatório.
///
/// # Returns
/// A lista depois da alteração.
///
/// # Errors
/// [`ApiError::Validation`] com entrada inválida, sem `row_version` ou com usuário novo
/// sem senha; [`ApiError::NotFound`] se a lista não existe; [`ApiError::Conflict`] com
/// `row_version` desatualizado ou nome já usado; erro do banco traduzido. Em qualquer
/// erro nada é alterado e a versão não avança.
pub async fn update(
    pool: &PgPool,
    actor: &Actor,
    id: Uuid,
    input: &AccessListInput,
) -> Result<AccessListOut, ApiError> {
    let v = validate(input)?;
    let row_version = require_row_version(input.row_version)?;
    let hashes = hash_new_passwords(&v).await?;
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    let updated = sqlx::query(
        "UPDATE access_lists SET name = $3, satisfy = $4, row_version = row_version + 1 \
         WHERE id = $1 AND row_version = $2",
    )
    .bind(id)
    .bind(row_version)
    .bind(&v.name)
    .bind(v.satisfy)
    .execute(tx.conn())
    .await?;
    if updated.rows_affected() == 0 {
        return Err(stale_row());
    }
    replace_children(tx.conn(), id, &v, &hashes).await?;
    let after = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    tx.audit(AuditEntry::update("access_list", id, &before, &after)?);
    tx.commit().await?;
    Ok(after)
}

/// Remove uma lista de acesso e, por cascata, suas regras e usuários.
///
/// Numa transação de configuração: apaga a lista, grava a auditoria e avança a versão de
/// configuração. Não modifica os argumentos.
///
/// # Errors
/// [`ApiError::NotFound`] se a lista não existe; [`ApiError::InUse`] se algum host a
/// referencia; erro do banco traduzido. Em qualquer erro nada é removido e a versão não
/// avança.
pub async fn delete(pool: &PgPool, actor: &Actor, id: Uuid) -> Result<(), ApiError> {
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    sqlx::query("DELETE FROM access_lists WHERE id = $1")
        .bind(id)
        .execute(tx.conn())
        .await?;
    tx.audit(AuditEntry::delete("access_list", id, &before)?);
    tx.commit().await?;
    Ok(())
}

/// `GET access-lists`.
async fn list_handler(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<AccessListOut>>, ApiError> {
    list(&state.db, &query.resolve()?).await.map(Json)
}

/// `POST access-lists`.
async fn create_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiJson(input): ApiJson<AccessListInput>,
) -> Result<(StatusCode, Json<AccessListOut>), ApiError> {
    let out = create(&state.db, &current.user.actor(), &input).await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// `GET access-lists/{id}`.
async fn get_handler(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<AccessListOut>, ApiError> {
    get(&state.db, id).await.map(Json)
}

/// `PUT access-lists/{id}`.
async fn update_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<AccessListInput>,
) -> Result<Json<AccessListOut>, ApiError> {
    update(&state.db, &current.user.actor(), id, &input)
        .await
        .map(Json)
}

/// `DELETE access-lists/{id}`.
async fn delete_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    delete(&state.db, &current.user.actor(), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Rotas de listas de acesso. Não modifica estado.
///
/// # Returns
/// Roteador com `GET/POST /access-lists` e `GET/PUT/DELETE /access-lists/{id}`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/access-lists",
            routing::get(list_handler).post(create_handler),
        )
        .route(
            "/access-lists/{id}",
            routing::get(get_handler)
                .put(update_handler)
                .delete(delete_handler),
        )
}
