//! Trilha de auditoria: quem fez o quê, em qual entidade, com o estado antes e depois.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::db::{Page, PageParams};
use crate::error::ApiError;

/// Autor de uma mutação.
#[derive(Debug, Clone)]
pub struct Actor {
    /// Usuário autenticado; `None` quando o autor é um processo interno.
    pub user_id: Option<Uuid>,
    /// Nome gravado em `audit_log.actor`: o e-mail do usuário ou `system:<nome>`.
    pub label: String,
}

impl Actor {
    /// Cria o autor de um processo interno.
    ///
    /// Não modifica o argumento.
    ///
    /// # Arguments
    /// * `name` - Nome do processo, sem prefixo (`acme`, `bootstrap`).
    ///
    /// # Returns
    /// Autor sem usuário, com rótulo `system:<name>`.
    pub fn system(name: &str) -> Self {
        Self {
            user_id: None,
            label: format!("system:{name}"),
        }
    }
}

/// Tipo de evento auditado; os valores são os aceitos por `audit_log.action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditAction {
    /// Entidade criada.
    Create,
    /// Entidade alterada.
    Update,
    /// Entidade removida.
    Delete,
    /// Sessão aberta por um usuário.
    Login,
    /// Primeira emissão de um certificado ACME.
    Issue,
    /// Renovação de um certificado ACME.
    Renew,
}

impl AuditAction {
    /// Texto gravado em `audit_log.action`. Não modifica a instância.
    ///
    /// # Returns
    /// `create`, `update`, `delete`, `login`, `issue` ou `renew`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Login => "login",
            Self::Issue => "issue",
            Self::Renew => "renew",
        }
    }
}

/// Um evento a gravar na trilha de auditoria.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    /// Tipo de evento.
    pub action: AuditAction,
    /// Tipo da entidade afetada (`pool`, `http_host`, `user`, ...).
    pub entity_type: &'static str,
    /// Identificador da entidade afetada.
    pub entity_id: String,
    /// Estado antes do evento, no formato de saída da API; `None` em criações.
    pub before: Option<Value>,
    /// Estado depois do evento, no formato de saída da API; `None` em remoções.
    pub after: Option<Value>,
}

impl AuditEntry {
    /// Monta um evento a partir dos estados de saída da API, que nunca contêm segredo.
    ///
    /// Não modifica os argumentos.
    ///
    /// # Arguments
    /// * `action` - Tipo de evento.
    /// * `entity_type` - Tipo da entidade afetada.
    /// * `entity_id` - Identificador da entidade afetada.
    /// * `before` - Estado anterior; `None` quando não existia.
    /// * `after` - Estado posterior; `None` quando deixou de existir.
    ///
    /// # Returns
    /// O evento pronto para [`record`].
    ///
    /// # Errors
    /// [`ApiError::Internal`] se um dos estados não puder ser convertido em JSON.
    pub fn new<B: Serialize, A: Serialize>(
        action: AuditAction,
        entity_type: &'static str,
        entity_id: impl ToString,
        before: Option<&B>,
        after: Option<&A>,
    ) -> Result<Self, ApiError> {
        Ok(Self {
            action,
            entity_type,
            entity_id: entity_id.to_string(),
            before: before
                .map(serde_json::to_value)
                .transpose()
                .map_err(ApiError::internal)?,
            after: after
                .map(serde_json::to_value)
                .transpose()
                .map_err(ApiError::internal)?,
        })
    }

    /// Evento de criação: sem estado anterior. Não modifica os argumentos.
    ///
    /// # Arguments
    /// * `entity_type` - Tipo da entidade criada.
    /// * `entity_id` - Identificador da entidade criada.
    /// * `after` - Estado de saída da entidade criada.
    ///
    /// # Errors
    /// [`ApiError::Internal`] se o estado não puder ser convertido em JSON.
    pub fn create<A: Serialize>(
        entity_type: &'static str,
        entity_id: impl ToString,
        after: &A,
    ) -> Result<Self, ApiError> {
        Self::new(
            AuditAction::Create,
            entity_type,
            entity_id,
            None::<&()>,
            Some(after),
        )
    }

    /// Evento de alteração. Não modifica os argumentos.
    ///
    /// # Arguments
    /// * `entity_type` - Tipo da entidade alterada.
    /// * `entity_id` - Identificador da entidade alterada.
    /// * `before` - Estado de saída antes da alteração.
    /// * `after` - Estado de saída depois da alteração.
    ///
    /// # Errors
    /// [`ApiError::Internal`] se um dos estados não puder ser convertido em JSON.
    pub fn update<B: Serialize, A: Serialize>(
        entity_type: &'static str,
        entity_id: impl ToString,
        before: &B,
        after: &A,
    ) -> Result<Self, ApiError> {
        Self::new(
            AuditAction::Update,
            entity_type,
            entity_id,
            Some(before),
            Some(after),
        )
    }

    /// Evento de remoção: sem estado posterior. Não modifica os argumentos.
    ///
    /// # Arguments
    /// * `entity_type` - Tipo da entidade removida.
    /// * `entity_id` - Identificador da entidade removida.
    /// * `before` - Estado de saída antes da remoção.
    ///
    /// # Errors
    /// [`ApiError::Internal`] se o estado não puder ser convertido em JSON.
    pub fn delete<B: Serialize>(
        entity_type: &'static str,
        entity_id: impl ToString,
        before: &B,
    ) -> Result<Self, ApiError> {
        Self::new(
            AuditAction::Delete,
            entity_type,
            entity_id,
            Some(before),
            None::<&()>,
        )
    }
}

/// Grava eventos na trilha de auditoria.
///
/// Insere uma linha em `audit_log` por evento, na conexão dada: quando ela está numa
/// transação, as linhas só passam a existir no commit. Não modifica os argumentos.
///
/// # Arguments
/// * `conn` - Conexão, normalmente a da transação que fez a mutação.
/// * `actor` - Autor dos eventos.
/// * `config_version` - Versão de configuração produzida pela mutação; `None` quando ela
///   não altera o snapshot.
/// * `entries` - Eventos a gravar, na ordem.
///
/// # Errors
/// Erro do banco; os eventos anteriores ao que falhou já foram inseridos na transação.
pub async fn record(
    conn: &mut PgConnection,
    actor: &Actor,
    config_version: Option<i64>,
    entries: &[AuditEntry],
) -> Result<(), sqlx::Error> {
    for entry in entries {
        sqlx::query(
            "INSERT INTO audit_log \
               (user_id, actor, action, entity_type, entity_id, config_version, before, after) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(actor.user_id)
        .bind(&actor.label)
        .bind(entry.action.as_str())
        .bind(entry.entity_type)
        .bind(&entry.entity_id)
        .bind(config_version)
        .bind(&entry.before)
        .bind(&entry.after)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Um evento da trilha de auditoria, como a API o devolve.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct AuditOut {
    /// Número sequencial do evento.
    pub id: i64,
    /// Momento do evento, pelo relógio do banco.
    pub at: DateTime<Utc>,
    /// Autor: e-mail do usuário ou `system:<nome>`.
    pub actor: String,
    /// Tipo de evento.
    pub action: String,
    /// Tipo da entidade afetada.
    pub entity_type: String,
    /// Identificador da entidade afetada.
    pub entity_id: String,
    /// Versão de configuração produzida; `None` quando o evento não altera o snapshot.
    pub config_version: Option<i64>,
    /// Estado anterior.
    pub before: Option<Value>,
    /// Estado posterior.
    pub after: Option<Value>,
}

/// Lista eventos de auditoria, do mais recente para o mais antigo.
///
/// Não modifica o banco nem os argumentos. Executa uma consulta.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `entity_type` - Restringe a um tipo de entidade; `None` não filtra.
/// * `entity_id` - Restringe a uma entidade; `None` não filtra.
/// * `page` - Paginação; o cursor é o `id` do último evento da página anterior.
///
/// # Returns
/// A página pedida, em ordem decrescente de `id`.
///
/// # Errors
/// [`ApiError::Validation`] se o cursor não for um `id`; erro do banco traduzido.
pub async fn list(
    pool: &PgPool,
    entity_type: Option<&str>,
    entity_id: Option<&str>,
    page: &PageParams,
) -> Result<Page<AuditOut>, ApiError> {
    let before_id = page
        .after
        .as_deref()
        .map(|c| {
            c.parse::<i64>()
                .map_err(|_| ApiError::field("cursor", "cursor inválido"))
        })
        .transpose()?;
    let rows: Vec<AuditOut> = sqlx::query_as(
        "SELECT id, at, actor, action, entity_type, entity_id, config_version, before, after \
         FROM audit_log \
         WHERE ($1::text IS NULL OR entity_type = $1) \
           AND ($2::text IS NULL OR entity_id = $2) \
           AND ($3::bigint IS NULL OR id < $3) \
         ORDER BY id DESC LIMIT $4",
    )
    .bind(entity_type)
    .bind(entity_id)
    .bind(before_id)
    .bind(page.fetch_limit())
    .fetch_all(pool)
    .await?;
    Ok(Page::from_rows(rows, page, |e| e.id.to_string()))
}
