//! Túneis da Cloudflare: cadastro, remoção, pedido de sincronização e confirmação da
//! troca do DNS de um nome, com os nomes públicos e os conectores de cada túnel.

use std::collections::HashMap;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{self, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use pms_contract::normalize_domain;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::AppState;
use crate::api::{ApiJson, ApiPath, ApiQuery, validate_name};
use crate::audit::{self, Actor, AuditEntry};
use crate::auth::CurrentUser;
use crate::db::{ConfigTx, Page, PageParams, PageQuery};
use crate::error::ApiError;

/// Um registro de endereço encontrado num nome à espera de confirmação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundRecord {
    /// Tipo do registro (`A`, `AAAA` ou `CNAME`).
    #[serde(rename = "type")]
    pub kind: String,
    /// Conteúdo do registro.
    pub content: String,
    /// `true` quando o registro passa pelo proxy da Cloudflare.
    pub proxied: bool,
}

/// Um nome público de um túnel e o estado do seu DNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostnameOut {
    /// Nome público, em minúsculas.
    pub hostname: String,
    /// `pending`, `needs_confirmation`, `applied` ou `restoring`.
    pub state: String,
    /// Erro da última tentativa de ajustar o DNS do nome; `None` se a última deu certo.
    pub last_error: Option<String>,
    /// Registros encontrados no nome; preenchido só em `needs_confirmation`, vazio nos
    /// demais estados.
    pub found: Vec<FoundRecord>,
    /// `true` quando o nome está publicado há mais que a carência e o host passa a ser
    /// atendido só pelo túnel; `false` enquanto o host ainda atende pela porta aberta.
    pub exclusive: bool,
}

/// Um nome que saiu do túnel e continua na lista de nomes dele até o fim da carência.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DrainOut {
    /// Nome público, em minúsculas.
    pub hostname: String,
    /// Momento, pelo relógio do banco, em que o nome sai da lista de nomes do túnel.
    pub until: DateTime<Utc>,
}

/// O processo `cloudflared` de um túnel numa instância, como a instância o relatou.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectorOut {
    /// Instância que relatou o processo.
    pub edge_id: Uuid,
    /// Nome da instância.
    pub edge_name: String,
    /// `true` quando o processo estava em execução no último relatório.
    pub running: bool,
    /// Motivo da última parada ou falha relatada; `None` se nunca falhou.
    pub last_error: Option<String>,
}

/// Túnel como a API o devolve: sem o token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TunnelOut {
    /// Identificador estável.
    pub id: Uuid,
    /// Nome único.
    pub name: String,
    /// Credencial DNS da Cloudflare usada pelo túnel.
    pub dns_credential_id: Uuid,
    /// `pending` sem túnel na Cloudflare ou sem token; `active` com token; `deleting`
    /// depois do pedido de remoção.
    pub state: String,
    /// Identificador do túnel na Cloudflare; `None` antes da criação.
    pub cf_tunnel_id: Option<Uuid>,
    /// Estado na Cloudflare (`inactive`, `healthy`, `degraded`, `down`); `None` antes da
    /// primeira leitura.
    pub cf_status: Option<String>,
    /// Sincronizações seguidas que falharam.
    pub attempts: i32,
    /// Momento da próxima sincronização.
    pub next_attempt_at: DateTime<Utc>,
    /// Erro da última sincronização; `None` se a última deu certo.
    pub last_error: Option<String>,
    /// Nomes públicos: os já registrados no DNS e os dos hosts habilitados que ainda não
    /// foram, em ordem alfabética.
    pub hostnames: Vec<HostnameOut>,
    /// Nomes em escoamento, em ordem alfabética.
    pub draining: Vec<DrainOut>,
    /// Processos `cloudflared` relatados pelas instâncias, em ordem de nome da instância.
    pub connectors: Vec<ConnectorOut>,
    /// Versão da linha.
    pub row_version: i32,
    /// Momento da criação, pelo relógio do banco.
    pub created_at: DateTime<Utc>,
}

/// Colunas de `tunnels` lidas por [`TunnelRow`], na ordem do `SELECT`.
macro_rules! tunnel_columns {
    () => {
        "t.id, t.name, t.dns_credential_id, (t.token_enc IS NOT NULL) AS has_token, t.deleting, \
         t.cf_tunnel_id, t.cf_status, t.attempts, t.next_attempt_at, t.last_error, t.row_version, \
         t.created_at"
    };
}

/// Linha de `tunnels`, sem o token.
#[derive(sqlx::FromRow)]
pub(crate) struct TunnelRow {
    id: Uuid,
    name: String,
    dns_credential_id: Uuid,
    has_token: bool,
    deleting: bool,
    cf_tunnel_id: Option<Uuid>,
    cf_status: Option<String>,
    attempts: i32,
    next_attempt_at: DateTime<Utc>,
    last_error: Option<String>,
    row_version: i32,
    created_at: DateTime<Utc>,
}

/// Linha da consulta de nomes públicos de [`assemble`].
#[derive(sqlx::FromRow)]
struct HostnameRow {
    tunnel_id: Uuid,
    hostname: String,
    state: String,
    last_error: Option<String>,
    found: Option<Value>,
    exclusive: bool,
}

/// Linha da consulta de escoamentos de [`assemble`].
#[derive(sqlx::FromRow)]
struct DrainRow {
    tunnel_id: Uuid,
    hostname: String,
    until: DateTime<Utc>,
}

/// Linha da consulta de conectores de [`assemble`].
#[derive(sqlx::FromRow)]
struct ConnectorRow {
    tunnel_id: Uuid,
    edge_id: Uuid,
    edge_name: String,
    running: bool,
    last_error: Option<String>,
}

/// Junta linhas de túnel com seus nomes públicos, seus escoamentos e seus conectores,
/// preservando a ordem das linhas.
///
/// Não altera dados. Executa três consultas, qualquer que seja o número de túneis: os
/// nomes de `tunnel_dns` mais os domínios dos hosts habilitados que apontam para o túnel e
/// ainda não estão lá (como `pending`, sem `exclusive`); os nomes de `tunnel_drains`; e
/// os processos relatados em `edge_status.report->'tunnels'`.
///
/// # Errors
/// Erro do banco traduzido; [`ApiError::Internal`] quando `tunnel_dns.found` não tem o
/// formato de [`FoundRecord`].
pub(crate) async fn assemble(
    conn: &mut PgConnection,
    rows: Vec<TunnelRow>,
) -> Result<Vec<TunnelOut>, ApiError> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let id_texts: Vec<String> = ids.iter().map(Uuid::to_string).collect();
    let hostname_rows: Vec<HostnameRow> = sqlx::query_as(
        "SELECT tunnel_id, hostname, state, last_error, found, exclusive FROM tunnel_dns \
           WHERE tunnel_id = ANY($1) \
         UNION ALL \
         SELECT h.tunnel_id, d.domain, 'pending', NULL::text, NULL::jsonb, false \
           FROM http_hosts h JOIN http_host_domains d ON d.host_id = h.id \
           WHERE h.tunnel_id = ANY($1) AND h.enabled \
             AND NOT EXISTS (SELECT 1 FROM tunnel_dns n \
                             WHERE n.hostname = d.domain AND n.tunnel_id = h.tunnel_id) \
         ORDER BY 1, 2",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?;
    let drain_rows: Vec<DrainRow> = sqlx::query_as(
        "SELECT tunnel_id, hostname, until FROM tunnel_drains WHERE tunnel_id = ANY($1) \
         ORDER BY tunnel_id, hostname",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?;
    let connector_rows: Vec<ConnectorRow> = sqlx::query_as(
        "SELECT (p->>'tunnel_id')::uuid AS tunnel_id, e.id AS edge_id, e.name AS edge_name, \
           COALESCE((p->>'running')::boolean, false) AS running, p->>'last_error' AS last_error \
         FROM edge_status s JOIN edges e ON e.id = s.edge_id \
         CROSS JOIN LATERAL jsonb_array_elements( \
           CASE WHEN jsonb_typeof(s.report->'tunnels') = 'array' \
                THEN s.report->'tunnels' ELSE '[]'::jsonb END) AS p \
         WHERE p->>'tunnel_id' = ANY($1::text[]) \
         ORDER BY e.name, e.id",
    )
    .bind(&id_texts)
    .fetch_all(conn)
    .await?;

    let mut hostnames_by: HashMap<Uuid, Vec<HostnameOut>> = HashMap::new();
    for row in hostname_rows {
        let found = if row.state == "needs_confirmation" {
            match row.found {
                Some(value) => serde_json::from_value(value).map_err(|e| {
                    ApiError::internal(anyhow::anyhow!(
                        "tunnel_dns.found de {} ilegível: {e}",
                        row.hostname
                    ))
                })?,
                None => Vec::new(),
            }
        } else {
            Vec::new()
        };
        hostnames_by
            .entry(row.tunnel_id)
            .or_default()
            .push(HostnameOut {
                hostname: row.hostname,
                state: row.state,
                last_error: row.last_error,
                found,
                exclusive: row.exclusive,
            });
    }
    let mut drains_by: HashMap<Uuid, Vec<DrainOut>> = HashMap::new();
    for row in drain_rows {
        drains_by.entry(row.tunnel_id).or_default().push(DrainOut {
            hostname: row.hostname,
            until: row.until,
        });
    }
    let mut connectors_by: HashMap<Uuid, Vec<ConnectorOut>> = HashMap::new();
    for row in connector_rows {
        connectors_by
            .entry(row.tunnel_id)
            .or_default()
            .push(ConnectorOut {
                edge_id: row.edge_id,
                edge_name: row.edge_name,
                running: row.running,
                last_error: row.last_error,
            });
    }
    Ok(rows
        .into_iter()
        .map(|row| {
            let state = if row.deleting {
                "deleting"
            } else if row.has_token {
                "active"
            } else {
                "pending"
            };
            TunnelOut {
                id: row.id,
                name: row.name,
                dns_credential_id: row.dns_credential_id,
                state: state.to_owned(),
                cf_tunnel_id: row.cf_tunnel_id,
                cf_status: row.cf_status,
                attempts: row.attempts,
                next_attempt_at: row.next_attempt_at,
                last_error: row.last_error,
                hostnames: hostnames_by.remove(&row.id).unwrap_or_default(),
                draining: drains_by.remove(&row.id).unwrap_or_default(),
                connectors: connectors_by.remove(&row.id).unwrap_or_default(),
                row_version: row.row_version,
                created_at: row.created_at,
            }
        })
        .collect())
}

/// Lê um túnel com seus nomes públicos, seus escoamentos e seus conectores na conexão
/// dada.
///
/// Não altera dados. Executa quatro consultas.
///
/// # Returns
/// `None` quando o túnel não existe.
///
/// # Errors
/// Os de [`assemble`].
pub async fn fetch(conn: &mut PgConnection, id: Uuid) -> Result<Option<TunnelOut>, ApiError> {
    let row: Option<TunnelRow> = sqlx::query_as(concat!(
        "SELECT ",
        tunnel_columns!(),
        " FROM tunnels t WHERE t.id = $1"
    ))
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(assemble(conn, vec![row]).await?.pop()),
    }
}

/// Corpo de `POST tunnels`.
#[derive(Debug, Clone, Deserialize)]
pub struct TunnelCreate {
    /// Nome único, de 1 a 100 caracteres.
    pub name: String,
    /// Credencial DNS da Cloudflare usada pelo túnel.
    pub dns_credential_id: Uuid,
}

/// Corpo de `POST tunnels/{id}/dns/confirm`.
#[derive(Debug, Clone, Deserialize)]
pub struct DnsConfirm {
    /// Nome público em `needs_confirmation` cujos registros serão trocados pelo do túnel.
    pub hostname: String,
}

/// Lista túneis em ordem de nome, inclusive os em remoção.
///
/// Não modifica o banco. Executa quatro consultas, qualquer que seja o tamanho da página.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `page` - Paginação; o cursor é o nome do último item da página anterior.
///
/// # Errors
/// Os de [`assemble`].
pub async fn list(pool: &PgPool, page: &PageParams) -> Result<Page<TunnelOut>, ApiError> {
    let mut conn = pool.acquire().await?;
    let rows: Vec<TunnelRow> = sqlx::query_as(concat!(
        "SELECT ",
        tunnel_columns!(),
        " FROM tunnels t WHERE ($1::text IS NULL OR t.name > $1) ORDER BY t.name LIMIT $2"
    ))
    .bind(&page.after)
    .bind(page.fetch_limit())
    .fetch_all(&mut *conn)
    .await?;
    let items = assemble(&mut conn, rows).await?;
    Ok(Page::from_rows(items, page, |t| t.name.clone()))
}

/// Lê um túnel.
///
/// Não modifica o banco.
///
/// # Errors
/// [`ApiError::NotFound`] se não existe; os de [`fetch`].
pub async fn get(pool: &PgPool, id: Uuid) -> Result<TunnelOut, ApiError> {
    let mut conn = pool.acquire().await?;
    fetch(&mut conn, id).await?.ok_or(ApiError::NotFound)
}

/// Cadastra um túnel, que o trabalho de túneis cria na Cloudflare quando algum host
/// habilitado apontar para ele.
///
/// Numa transação de configuração: insere em `tunnels`, grava a auditoria `create` de
/// `tunnel` e avança a versão de configuração. Não modifica os argumentos.
///
/// # Returns
/// O túnel criado, em `pending`.
///
/// # Errors
/// [`ApiError::Validation`] em `name` fora da regra de [`validate_name`] e em
/// `dns_credential_id` com credencial inexistente ou de outro provedor;
/// [`ApiError::Conflict`] com nome já usado; erro do banco traduzido. Em qualquer erro
/// nada é criado e a versão não avança.
pub async fn create(
    pool: &PgPool,
    actor: &Actor,
    input: &TunnelCreate,
) -> Result<TunnelOut, ApiError> {
    let name = validate_name(&input.name)?;
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let provider: Option<String> =
        sqlx::query_scalar("SELECT provider FROM dns_credentials WHERE id = $1")
            .bind(input.dns_credential_id)
            .fetch_optional(tx.conn())
            .await?;
    match provider.as_deref() {
        None => {
            return Err(ApiError::field(
                "dns_credential_id",
                "credencial DNS inexistente",
            ));
        }
        Some("cloudflare") => {}
        Some(_) => {
            return Err(ApiError::field(
                "dns_credential_id",
                "o túnel exige uma credencial da Cloudflare",
            ));
        }
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO tunnels (name, dns_credential_id) VALUES ($1, $2) RETURNING id",
    )
    .bind(&name)
    .bind(input.dns_credential_id)
    .fetch_one(tx.conn())
    .await?;
    let out = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    tx.audit(AuditEntry::create("tunnel", id, &out)?);
    tx.commit().await?;
    Ok(out)
}

/// Pede a remoção de um túnel; o trabalho de túneis restaura o DNS dos nomes, apaga o
/// túnel na Cloudflare e só então a linha.
///
/// Numa transação de configuração: põe o túnel em remoção, adianta a próxima
/// sincronização para agora, incrementa `row_version`, grava a auditoria `update` de
/// `tunnel` e avança a versão de configuração. Um túnel já em remoção não é alterado. Não
/// modifica os argumentos.
///
/// # Errors
/// [`ApiError::NotFound`] se o túnel não existe; [`ApiError::InUse`] enquanto algum host
/// aponta para ele; erro do banco traduzido. Em qualquer erro nada é alterado e a versão
/// não avança.
pub async fn delete(pool: &PgPool, actor: &Actor, id: Uuid) -> Result<(), ApiError> {
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    let in_use: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM http_hosts WHERE tunnel_id = $1)")
            .bind(id)
            .fetch_one(tx.conn())
            .await?;
    if in_use {
        return Err(ApiError::InUse(
            "o túnel publica hosts; tire os hosts do túnel antes de removê-lo".to_owned(),
        ));
    }
    if before.state == "deleting" {
        return Ok(());
    }
    sqlx::query(
        "UPDATE tunnels SET deleting = true, next_attempt_at = now(),            row_version = row_version + 1 WHERE id = $1",
    )
    .bind(id)
    .execute(tx.conn())
    .await?;
    let after = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    tx.audit(AuditEntry::update("tunnel", id, &before, &after)?);
    tx.commit().await?;
    Ok(())
}

/// Bloqueia a linha do túnel até o fim da transação, na ordem `tunnels` → `tunnel_dns`.
///
/// Não altera dados.
///
/// # Errors
/// [`ApiError::NotFound`] se o túnel não existe; erro do banco traduzido.
async fn lock_tunnel(conn: &mut PgConnection, id: Uuid) -> Result<(), ApiError> {
    sqlx::query_scalar::<_, Uuid>("SELECT id FROM tunnels WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or(ApiError::NotFound)
        .map(|_| ())
}

/// Adianta a próxima sincronização do túnel para agora.
///
/// Numa transação: põe `next_attempt_at` em `now()` e grava a auditoria `update` de
/// `tunnel`. Não altera o snapshot nem a versão de configuração. Não modifica os
/// argumentos.
///
/// # Returns
/// O túnel depois da alteração.
///
/// # Errors
/// [`ApiError::NotFound`] se o túnel não existe; erro do banco traduzido. Em qualquer
/// erro nada é alterado.
pub async fn sync(pool: &PgPool, actor: &Actor, id: Uuid) -> Result<TunnelOut, ApiError> {
    let mut tx = pool.begin().await?;
    lock_tunnel(&mut tx, id).await?;
    let before = fetch(&mut tx, id).await?.ok_or(ApiError::NotFound)?;
    sqlx::query("UPDATE tunnels SET next_attempt_at = now() WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let after = fetch(&mut tx, id).await?.ok_or(ApiError::NotFound)?;
    let entry = AuditEntry::update("tunnel", id, &before, &after)?;
    audit::record(&mut tx, actor, None, &[entry]).await?;
    tx.commit().await?;
    Ok(after)
}

/// Autoriza a troca dos registros encontrados num nome pelo `CNAME` do túnel.
///
/// Numa transação, bloqueando o túnel antes do nome: marca o nome como confirmado e o
/// devolve a `pending`, sem `found` nem erro; adianta a próxima sincronização para agora;
/// grava a auditoria `update` de `tunnel`. A troca acontece na sincronização seguinte. Não
/// altera o snapshot nem a versão de configuração. Não modifica os argumentos.
///
/// # Returns
/// O túnel depois da alteração.
///
/// # Errors
/// [`ApiError::NotFound`] se o túnel não existe; [`ApiError::Validation`] em `hostname`
/// com nome inválido ou que não está em `needs_confirmation` neste túnel; erro do banco
/// traduzido. Em qualquer erro nada é alterado.
pub async fn confirm_dns(
    pool: &PgPool,
    actor: &Actor,
    id: Uuid,
    input: &DnsConfirm,
) -> Result<TunnelOut, ApiError> {
    let hostname = normalize_domain(&input.hostname)
        .map_err(|e| ApiError::field("hostname", e.to_string()))?;
    let mut tx = pool.begin().await?;
    lock_tunnel(&mut tx, id).await?;
    let before = fetch(&mut tx, id).await?.ok_or(ApiError::NotFound)?;
    let confirmed = sqlx::query(
        "UPDATE tunnel_dns SET confirmed = true, state = 'pending', found = NULL,            last_error = NULL          WHERE hostname = $1 AND tunnel_id = $2 AND state = 'needs_confirmation'",
    )
    .bind(&hostname)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    if confirmed.rows_affected() == 0 {
        return Err(ApiError::field(
            "hostname",
            format!("{hostname} não está aguardando confirmação neste túnel"),
        ));
    }
    sqlx::query("UPDATE tunnels SET next_attempt_at = now() WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let after = fetch(&mut tx, id).await?.ok_or(ApiError::NotFound)?;
    let entry = AuditEntry::update("tunnel", id, &before, &after)?;
    audit::record(&mut tx, actor, None, &[entry]).await?;
    tx.commit().await?;
    Ok(after)
}

/// `GET tunnels`.
async fn list_handler(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<TunnelOut>>, ApiError> {
    list(&state.db, &query.resolve()?).await.map(Json)
}

/// `POST tunnels`.
async fn create_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiJson(input): ApiJson<TunnelCreate>,
) -> Result<(StatusCode, Json<TunnelOut>), ApiError> {
    let out = create(&state.db, &current.user.actor(), &input).await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// `GET tunnels/{id}`.
async fn get_handler(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<TunnelOut>, ApiError> {
    get(&state.db, id).await.map(Json)
}

/// `DELETE tunnels/{id}`.
async fn delete_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    delete(&state.db, &current.user.actor(), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST tunnels/{id}/sync`.
async fn sync_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<TunnelOut>, ApiError> {
    sync(&state.db, &current.user.actor(), id).await.map(Json)
}

/// `POST tunnels/{id}/dns/confirm`.
async fn confirm_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<DnsConfirm>,
) -> Result<Json<TunnelOut>, ApiError> {
    confirm_dns(&state.db, &current.user.actor(), id, &input)
        .await
        .map(Json)
}

/// Rotas de túneis. Não modifica estado.
///
/// # Returns
/// Roteador com `GET/POST /tunnels`, `GET/DELETE /tunnels/{id}`,
/// `POST /tunnels/{id}/sync` e `POST /tunnels/{id}/dns/confirm`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tunnels", routing::get(list_handler).post(create_handler))
        .route(
            "/tunnels/{id}",
            routing::get(get_handler).delete(delete_handler),
        )
        .route("/tunnels/{id}/sync", post(sync_handler))
        .route("/tunnels/{id}/dns/confirm", post(confirm_handler))
}
