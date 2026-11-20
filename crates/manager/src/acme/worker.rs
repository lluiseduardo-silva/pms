//! Worker ACME: reivindica certificados vencidos por lease, chama o emissor e grava o
//! resultado.

use std::time::Duration;

use sqlx::PgPool;
use tokio::sync::watch;
use uuid::Uuid;

use crate::acme::{ChallengeKind, IssueError, Issued, Issuer, Job, Published};
use crate::api::certificates;
use crate::audit::{Actor, AuditAction, AuditEntry};
use crate::db::ConfigTx;
use crate::error::ApiError;

/// Duração do lease de uma tentativa, em segundos.
///
/// É maior que [`ISSUE_TIMEOUT`] somado a [`CLEANUP_TIMEOUT`]: uma tentativa termina a
/// limpeza antes de outro worker poder reivindicar o mesmo certificado.
pub const LEASE_SECS: u32 = 600;
/// Prazo de uma emissão.
pub const ISSUE_TIMEOUT: Duration = Duration::from_secs(480);
/// Prazo da limpeza que segue cada emissão.
pub const CLEANUP_TIMEOUT: Duration = Duration::from_secs(90);
/// Menor e maior intervalo, em milissegundos, entre duas passadas do worker (15 s ± 5 s).
pub const TICK_MILLIS: (u64, u64) = (10_000, 20_000);
/// Maior tamanho, em caracteres, do texto gravado em `certificates.last_error`.
pub const MAX_ERROR_CHARS: usize = 2000;

/// O que aconteceu ao gravar o resultado de uma tentativa.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finish {
    /// O resultado foi gravado e o lease, solto.
    Recorded,
    /// O certificado não está mais sob o lease da tentativa (vencido e reivindicado por
    /// outro worker, ou certificado removido); nada foi alterado.
    LeaseLost,
}

/// Linha devolvida pela reivindicação, antes de virar [`Job`].
#[derive(sqlx::FromRow)]
struct ClaimedRow {
    id: Uuid,
    name: String,
    domains: Vec<String>,
    challenge: Option<String>,
    dns_credential_id: Option<Uuid>,
    status: String,
}

impl ClaimedRow {
    /// Converte a linha em [`Job`]. Consome a instância.
    ///
    /// # Errors
    /// [`sqlx::Error::Decode`] se a combinação de `challenge` e `dns_credential_id` violar
    /// as restrições de `certificates`.
    fn into_job(self) -> Result<Job, sqlx::Error> {
        let challenge = match (self.challenge.as_deref(), self.dns_credential_id) {
            (Some("http-01"), _) => ChallengeKind::Http01,
            (Some("dns-01"), Some(credential_id)) => ChallengeKind::Dns01 { credential_id },
            (other, _) => {
                return Err(sqlx::Error::Decode(
                    format!("certificado {} com desafio inesperado: {other:?}", self.id).into(),
                ));
            }
        };
        Ok(Job {
            id: self.id,
            name: self.name,
            domains: self.domains,
            challenge,
            renewal: self.status != "pending",
        })
    }
}

/// Reivindica, sem esperar por linhas bloqueadas, o certificado ACME vencido há mais tempo.
///
/// Num único comando: escolhe um certificado `acme` com `next_attempt_at` vencido, que
/// esteja `pending` ou com `renew_after` vencido e sem lease em vigor, pulando linhas
/// bloqueadas por outra transação, e grava nele `lease_owner` e `lease_until`. Todos os
/// prazos usam o relógio do banco. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `attempt_id` - Identificador desta tentativa, gravado como dono do lease.
/// * `lease_secs` - Duração do lease em segundos, contada a partir de agora.
///
/// # Returns
/// O certificado reivindicado; `None` quando nenhum está disponível.
///
/// # Errors
/// Erro do banco; [`sqlx::Error::Decode`] se a linha violar as restrições do esquema, caso
/// em que o lease gravado permanece até vencer.
pub async fn claim_one(
    pool: &PgPool,
    attempt_id: Uuid,
    lease_secs: u32,
) -> Result<Option<Job>, sqlx::Error> {
    let row: Option<ClaimedRow> = sqlx::query_as(
        "UPDATE certificates SET lease_owner = $1, lease_until = now() + make_interval(secs => $2) \
         WHERE id = ( \
           SELECT id FROM certificates \
           WHERE source = 'acme' AND next_attempt_at <= now() \
             AND (status = 'pending' OR renew_after <= now()) \
             AND (lease_until IS NULL OR lease_until < now()) \
           ORDER BY next_attempt_at, id \
           FOR UPDATE SKIP LOCKED LIMIT 1) \
         RETURNING id, name, domains, challenge, dns_credential_id, status",
    )
    .bind(attempt_id)
    .bind(f64::from(lease_secs))
    .fetch_optional(pool)
    .await?;
    row.map(ClaimedRow::into_job).transpose()
}

/// Grava o certificado emitido, desde que a tentativa ainda seja dona do lease.
///
/// Numa transação de configuração com o autor `system:acme`: põe o certificado `active`
/// com a cadeia, a chave cifrada e a validade; marca a renovação para quando restar um
/// terço da validade; zera `attempts` e `last_error`; solta o lease; incrementa
/// `row_version`; grava a auditoria (`issue` na primeira emissão, `renew` nas seguintes) e
/// avança a versão de configuração. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `job` - Certificado reivindicado.
/// * `attempt_id` - Identificador usado em [`claim_one`].
/// * `issued` - Resultado da emissão.
///
/// # Returns
/// [`Finish::Recorded`] quando gravou; [`Finish::LeaseLost`] quando o lease não é mais
/// desta tentativa, caso em que nada é alterado e a versão não avança.
///
/// # Errors
/// Erro do banco traduzido; nada é alterado e a versão não avança.
pub async fn finish_ok(
    pool: &PgPool,
    job: &Job,
    attempt_id: Uuid,
    issued: &Issued,
) -> Result<Finish, ApiError> {
    let mut tx = ConfigTx::begin(pool, &Actor::system("acme")).await?;
    let Some(before) = certificates::fetch(tx.conn(), job.id).await? else {
        return Ok(Finish::LeaseLost);
    };
    let updated = sqlx::query(
        "UPDATE certificates SET status = 'active', cert_chain_pem = $3, private_key_enc = $4, \
           not_before = $5::timestamptz, not_after = $6::timestamptz, \
           renew_after = $6::timestamptz - ($6::timestamptz - $5::timestamptz) / 3, \
           attempts = 0, last_error = NULL, next_attempt_at = now(), \
           lease_owner = NULL, lease_until = NULL, row_version = row_version + 1 \
         WHERE id = $1 AND lease_owner = $2",
    )
    .bind(job.id)
    .bind(attempt_id)
    .bind(&issued.chain_pem)
    .bind(&issued.private_key_enc)
    .bind(issued.not_before)
    .bind(issued.not_after)
    .execute(tx.conn())
    .await?;
    if updated.rows_affected() == 0 {
        return Ok(Finish::LeaseLost);
    }
    let after = certificates::fetch(tx.conn(), job.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let action = if job.renewal {
        AuditAction::Renew
    } else {
        AuditAction::Issue
    };
    tx.audit(AuditEntry::new(
        action,
        "certificate",
        job.id,
        Some(&before),
        Some(&after),
    )?);
    tx.commit().await?;
    Ok(Finish::Recorded)
}

/// Grava a falha de uma tentativa, desde que ela ainda seja dona do lease.
///
/// Num único comando: incrementa `attempts`, grava `last_error` (limitado a
/// [`MAX_ERROR_CHARS`] caracteres), adia `next_attempt_at` em 5 minutos dobrados a cada
/// falha seguida, até o teto de 24 horas, e solta o lease. Não altera o snapshot nem a
/// versão de configuração. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `job` - Certificado reivindicado.
/// * `attempt_id` - Identificador usado em [`claim_one`].
/// * `error` - Causa da falha.
///
/// # Returns
/// [`Finish::Recorded`] quando gravou; [`Finish::LeaseLost`] quando o lease não é mais
/// desta tentativa, caso em que nada é alterado.
///
/// # Errors
/// Erro do banco; nada é alterado.
pub async fn finish_err(
    pool: &PgPool,
    job: &Job,
    attempt_id: Uuid,
    error: &IssueError,
) -> Result<Finish, sqlx::Error> {
    let message: String = error.to_string().chars().take(MAX_ERROR_CHARS).collect();
    // O expoente é limitado a 10 (5 min × 1024 já passa do teto de 24 h): sem o limite, a
    // multiplicação estoura o intervalo representável a partir de 35 falhas seguidas.
    let updated = sqlx::query(
        "UPDATE certificates SET attempts = attempts + 1, last_error = $3, \
           next_attempt_at = now() + LEAST(interval '5 minutes' * power(2, LEAST(attempts, 10)), \
                                           interval '24 hours'), \
           lease_owner = NULL, lease_until = NULL \
         WHERE id = $1 AND lease_owner = $2",
    )
    .bind(job.id)
    .bind(attempt_id)
    .bind(message)
    .execute(pool)
    .await?;
    Ok(if updated.rows_affected() == 0 {
        Finish::LeaseLost
    } else {
        Finish::Recorded
    })
}

/// Solta o lease de uma tentativa interrompida, desde que ela ainda seja a dona.
///
/// Atualiza a linha do certificado: zera `lease_owner` e `lease_until`. Não altera
/// `attempts`, `last_error` nem `next_attempt_at`, nem o snapshot ou a versão de
/// configuração. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `job` - Certificado reivindicado.
/// * `attempt_id` - Identificador usado em [`claim_one`].
///
/// # Returns
/// [`Finish::Recorded`] quando soltou; [`Finish::LeaseLost`] quando o lease já era de
/// outra tentativa.
///
/// # Errors
/// Erro do banco; a linha fica como estava e o lease vence sozinho.
pub async fn release(pool: &PgPool, job: &Job, attempt_id: Uuid) -> Result<Finish, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE certificates SET lease_owner = NULL, lease_until = NULL \
         WHERE id = $1 AND lease_owner = $2",
    )
    .bind(job.id)
    .bind(attempt_id)
    .execute(pool)
    .await?;
    Ok(if updated.rows_affected() == 0 {
        Finish::LeaseLost
    } else {
        Finish::Recorded
    })
}

/// Completa quando o aviso de desligamento vale `true`; nunca completa se o emissor do
/// aviso for descartado antes disso. Não modifica estado.
async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    if shutdown.wait_for(|stop| *stop).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Processa, um por vez, todos os certificados disponíveis para reivindicação.
///
/// O mesmo que [`run_due_until`] com um aviso de desligamento que nunca chega.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `issuer` - Emissor usado em todas as tentativas.
///
/// # Returns
/// Quantos certificados foram reivindicados nesta passada.
///
/// # Errors
/// Erro do banco ao reivindicar; os certificados já processados permanecem como ficaram.
pub async fn run_due(pool: &PgPool, issuer: &dyn Issuer) -> Result<usize, sqlx::Error> {
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
    run_due_until(pool, issuer, &mut shutdown_rx).await
}

/// Processa, um por vez, os certificados disponíveis para reivindicação até não restar
/// nenhum ou o aviso de desligamento chegar.
///
/// Para cada certificado reivindicado com lease de [`LEASE_SECS`]: chama
/// [`Issuer::issue`] com prazo de [`ISSUE_TIMEOUT`], sempre chama [`Issuer::cleanup`] com
/// prazo de [`CLEANUP_TIMEOUT`] e grava o resultado com [`finish_ok`] ou [`finish_err`].
/// Falha de limpeza ou de gravação vai para o log e não interrompe a passada; um resultado
/// não gravado deixa o lease vencer, e o certificado volta a ficar disponível. Não
/// reivindica nada depois que o aviso chega. Se o aviso chega durante uma emissão, a
/// emissão é abandonada, a limpeza roda, o lease é solto com [`release`] sem contar
/// falha, e a função retorna. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `issuer` - Emissor usado em todas as tentativas.
/// * `shutdown` - Aviso de desligamento; `true` encerra a passada.
///
/// # Returns
/// Quantos certificados foram reivindicados nesta passada, incluindo o interrompido.
///
/// # Errors
/// Erro do banco ao reivindicar; os certificados já processados permanecem como ficaram.
async fn run_due_until(
    pool: &PgPool,
    issuer: &dyn Issuer,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<usize, sqlx::Error> {
    let mut claimed = 0;
    loop {
        if *shutdown.borrow() {
            return Ok(claimed);
        }
        let attempt_id = Uuid::new_v4();
        let Some(job) = claim_one(pool, attempt_id, LEASE_SECS).await? else {
            return Ok(claimed);
        };
        claimed += 1;

        let mut published = Published::default();
        let outcome = tokio::select! {
            result = tokio::time::timeout(ISSUE_TIMEOUT, issuer.issue(&job, &mut published)) => Some(match result {
                Ok(result) => result,
                Err(_) => Err(IssueError::Timeout(ISSUE_TIMEOUT.as_secs())),
            }),
            () = stopped(shutdown) => None,
        };
        match tokio::time::timeout(CLEANUP_TIMEOUT, issuer.cleanup(&job, &published)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::warn!(certificate = %job.id, error = %err, "limpeza do desafio ACME falhou")
            }
            Err(_) => {
                tracing::warn!(certificate = %job.id, "limpeza do desafio ACME não terminou no prazo")
            }
        }

        let Some(result) = outcome else {
            match release(pool, &job, attempt_id).await {
                Ok(Finish::Recorded) => {
                    tracing::info!(certificate = %job.id, "emissão interrompida pelo desligamento; lease solto");
                }
                Ok(Finish::LeaseLost) => {
                    tracing::warn!(certificate = %job.id, "emissão interrompida pelo desligamento; lease já perdido");
                }
                Err(err) => {
                    tracing::error!(certificate = %job.id, error = %err, "falha ao soltar o lease; ele vence sozinho");
                }
            }
            return Ok(claimed);
        };

        match result {
            Ok(issued) => match finish_ok(pool, &job, attempt_id, &issued).await {
                Ok(Finish::Recorded) => {
                    tracing::info!(certificate = %job.id, name = %job.name, renewal = job.renewal, "certificado emitido");
                }
                Ok(Finish::LeaseLost) => {
                    tracing::warn!(certificate = %job.id, "lease perdido; certificado emitido descartado");
                }
                Err(err) => {
                    tracing::error!(certificate = %job.id, error = ?err, "falha ao gravar o certificado emitido");
                }
            },
            Err(issue_err) => {
                tracing::warn!(certificate = %job.id, name = %job.name, error = %issue_err, "emissão falhou");
                match finish_err(pool, &job, attempt_id, &issue_err).await {
                    Ok(Finish::Recorded) => {}
                    Ok(Finish::LeaseLost) => {
                        tracing::warn!(certificate = %job.id, "lease perdido; falha não gravada");
                    }
                    Err(err) => {
                        tracing::error!(certificate = %job.id, error = %err, "falha ao gravar o erro da emissão");
                    }
                }
            }
        }
    }
}

/// Laço do worker: uma passada de [`run_due_until`] a cada intervalo sorteado em
/// [`TICK_MILLIS`], até o aviso de desligamento chegar.
///
/// Altera o banco e os sistemas externos só através de [`run_due_until`]. Um erro de
/// reivindicação vai para o log e a passada seguinte tenta de novo. Retorna quando o aviso
/// de desligamento chega: durante a espera entre passadas, de imediato; durante uma
/// passada, depois que ela limpa o desafio e solta o lease da tentativa em curso. Se o
/// emissor do aviso for descartado sem enviar `true`, não retorna.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `issuer` - Emissor usado em todas as tentativas.
/// * `shutdown` - Aviso de desligamento; `true` encerra o laço.
pub async fn run(pool: &PgPool, issuer: &dyn Issuer, mut shutdown: watch::Receiver<bool>) {
    loop {
        if let Err(err) = run_due_until(pool, issuer, &mut shutdown).await {
            tracing::warn!(error = %err, "passada do worker ACME falhou");
        }
        if *shutdown.borrow() {
            return;
        }
        let millis = rand::random_range(TICK_MILLIS.0..=TICK_MILLIS.1);
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(millis)) => {}
            () = stopped(&mut shutdown) => return,
        }
    }
}
