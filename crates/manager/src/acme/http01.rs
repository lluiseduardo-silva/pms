//! Desafio HTTP-01: publicação das respostas pelo snapshot e espera pelas instâncias.

use std::time::Duration;

use serde_json::json;
use sqlx::PgPool;
use tokio::time::Instant;
use uuid::Uuid;

use crate::audit::{Actor, AuditAction, AuditEntry};
use crate::db::ConfigTx;

/// Intervalo entre duas consultas ao estado das instâncias.
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Espera padrão para as instâncias aplicarem a versão publicada.
pub const DEFAULT_WAIT: Duration = Duration::from_secs(60);

/// Resposta que as instâncias servem em `/.well-known/acme-challenge/<token>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http01Response {
    /// Token do desafio, último segmento do caminho.
    pub token: String,
    /// Corpo da resposta.
    pub key_authorization: String,
}

/// Motivo pelo qual as respostas HTTP-01 não ficaram disponíveis para a CA.
#[derive(Debug, thiserror::Error)]
pub enum Http01Error {
    /// O banco falhou ao gravar as respostas ou ao consultar as instâncias.
    #[error("armazenamento: {0}")]
    Storage(#[from] sqlx::Error),
    /// Ao fim da espera, nenhuma instância habilitada tinha relatório nos últimos 30 s.
    #[error("nenhuma instância online")]
    NoneOnline,
    /// Ao fim da espera, alguma instância online ainda não tinha aplicado a versão.
    #[error("instâncias não aplicaram a versão {version}")]
    NotApplied {
        /// Versão de configuração que carrega as respostas.
        version: i64,
    },
}

/// Publica as respostas no snapshot e espera todas as instâncias online aplicarem.
///
/// Numa transação de configuração com o autor `system:acme`: grava as respostas em
/// `acme_http01` (uma resposta com token já existente substitui a anterior), grava um
/// evento de auditoria `acme_http01` com a versão publicada e avança a versão de
/// configuração. Depois consulta `edge_status` a cada [`POLL_INTERVAL`] até que
/// toda instância habilitada com relatório nos últimos 30 s, pelo relógio do banco, tenha
/// `applied_version` igual ou maior que a versão publicada. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `certificate_id` - Certificado dono das respostas.
/// * `responses` - Respostas a publicar; não vazio.
/// * `wait` - Espera máxima pelas instâncias.
///
/// # Returns
/// A versão de configuração que carrega as respostas.
///
/// # Errors
/// [`Http01Error::Storage`] em erro do banco; se foi na gravação, nada é publicado e a
/// versão não avança. [`Http01Error::NoneOnline`] e [`Http01Error::NotApplied`] quando a
/// espera termina; as respostas permanecem publicadas até [`clear`].
pub async fn publish(
    pool: &PgPool,
    certificate_id: Uuid,
    responses: &[Http01Response],
    wait: Duration,
) -> Result<i64, Http01Error> {
    let tokens: Vec<&str> = responses.iter().map(|r| r.token.as_str()).collect();
    let key_authorizations: Vec<&str> = responses
        .iter()
        .map(|r| r.key_authorization.as_str())
        .collect();
    let mut tx = ConfigTx::begin(pool, &Actor::system("acme")).await?;
    sqlx::query(
        "INSERT INTO acme_http01 (token, key_authorization, certificate_id) \
         SELECT r.token, r.key_authorization, $3 \
         FROM unnest($1::text[], $2::text[]) AS r(token, key_authorization) \
         ON CONFLICT (token) DO UPDATE SET key_authorization = EXCLUDED.key_authorization, \
           certificate_id = EXCLUDED.certificate_id",
    )
    .bind(&tokens)
    .bind(&key_authorizations)
    .bind(certificate_id)
    .execute(tx.conn())
    .await?;
    tx.audit(AuditEntry {
        action: AuditAction::Create,
        entity_type: "acme_http01",
        entity_id: certificate_id.to_string(),
        before: None,
        after: Some(json!({ "tokens": tokens })),
    });
    let version = tx.commit().await?;

    let deadline = Instant::now() + wait;
    loop {
        let (applied, online): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE s.applied_version >= $1), count(*) \
             FROM edges e JOIN edge_status s ON s.edge_id = e.id \
             WHERE NOT e.disabled AND s.received_at > now() - interval '30 seconds'",
        )
        .bind(version)
        .fetch_one(pool)
        .await?;
        if online > 0 && applied == online {
            return Ok(version);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(if online == 0 {
                Http01Error::NoneOnline
            } else {
                Http01Error::NotApplied { version }
            });
        }
        tokio::time::sleep(POLL_INTERVAL.min(deadline - now)).await;
    }
}

/// Remove do snapshot as respostas HTTP-01 de um certificado.
///
/// Numa transação de configuração com o autor `system:acme`: apaga as linhas de
/// `acme_http01` do certificado, grava um evento de auditoria `acme_http01` com a versão
/// publicada e avança a versão de configuração. Quando não há linha a apagar, a transação
/// é desfeita e a versão não avança. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `certificate_id` - Certificado dono das respostas.
///
/// # Returns
/// `true` quando alguma resposta foi removida.
///
/// # Errors
/// Erro do banco; nada é removido e a versão não avança.
pub async fn clear(pool: &PgPool, certificate_id: Uuid) -> Result<bool, sqlx::Error> {
    let mut tx = ConfigTx::begin(pool, &Actor::system("acme")).await?;
    let removed = sqlx::query("DELETE FROM acme_http01 WHERE certificate_id = $1")
        .bind(certificate_id)
        .execute(tx.conn())
        .await?
        .rows_affected();
    if removed == 0 {
        return Ok(false);
    }
    tx.audit(AuditEntry {
        action: AuditAction::Delete,
        entity_type: "acme_http01",
        entity_id: certificate_id.to_string(),
        before: Some(json!({ "removed": removed })),
        after: None,
    });
    tx.commit().await?;
    Ok(true)
}
