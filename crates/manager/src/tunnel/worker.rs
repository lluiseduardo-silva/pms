//! Trabalho de túneis: reivindica túneis vencidos por lease e leva a Cloudflare ao estado
//! que o banco descreve (túnel, token, nomes públicos e DNS de cada nome).
//!
//! Ordem de bloqueio de toda escrita deste módulo e das rotas que tocam as mesmas tabelas:
//! `config_state` → `tunnels` → `tunnel_dns` → `tunnel_drains`. Nenhuma transação fica aberta durante uma
//! chamada à Cloudflare: cada escrita é um comando único, ou uma [`ConfigTx`] aberta
//! depois da chamada.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::watch;
use uuid::Uuid;

use crate::api::tunnels;
use crate::audit::{Actor, AuditEntry};
use crate::crypto;
use crate::db::ConfigTx;
use crate::tunnel::{
    CF_STATUSES, TOKEN_AAD, TunnelApi, TunnelApiSource, TunnelError, cname_body, cname_target,
    creatable, found_summary, ingress_hash, is_cname_to, same_record,
};

/// Duração do lease de uma passada, em segundos; maior que [`PASS_TIMEOUT`], de modo que
/// uma passada termina antes de outro trabalhador poder reivindicar o mesmo túnel.
pub const LEASE_SECS: u32 = 300;
/// Prazo total de uma passada sobre um túnel.
pub const PASS_TIMEOUT: Duration = Duration::from_secs(240);
/// Intervalo, em segundos, até a próxima passada depois de uma passada bem-sucedida.
pub const RESYNC_SECS: u32 = 30;
/// Menor e maior intervalo, em milissegundos, entre duas rodadas do trabalho (5 s ± 1 s).
pub const TICK_MILLIS: (u64, u64) = (4_000, 6_000);
/// Maior tamanho, em caracteres, do texto gravado em `last_error`.
pub const MAX_ERROR_CHARS: usize = 2000;
/// Autor gravado na auditoria das escritas do trabalho.
pub const ACTOR: &str = "tunnels";

/// O que aconteceu ao gravar o resultado de uma passada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finish {
    /// O resultado foi gravado e o lease, solto; ou o túnel foi removido pela passada.
    Recorded,
    /// O túnel não está mais sob o lease da passada; nada foi alterado.
    LeaseLost,
}

/// Resultado de uma passada que terminou sem erro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// O túnel está sincronizado.
    Synced {
        /// Estado lido na Cloudflare, se for um dos de [`CF_STATUSES`].
        cf_status: Option<String>,
    },
    /// O túnel estava em remoção e foi apagado da Cloudflare e do banco.
    Removed,
    /// O túnel está em remoção, os nomes já foram restaurados, e ele espera o fim dos
    /// escoamentos para ser apagado.
    Draining {
        /// Estado lido na Cloudflare, se for um dos de [`CF_STATUSES`].
        cf_status: Option<String>,
    },
}

/// Túnel reivindicado para uma passada, como o banco o tinha no momento da reivindicação.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ClaimedTunnel {
    /// Identificador do túnel.
    pub id: Uuid,
    /// Credencial DNS da Cloudflare do túnel.
    pub dns_credential_id: Uuid,
    /// Conta da Cloudflare; `None` antes da criação.
    pub account_id: Option<String>,
    /// Túnel na Cloudflare; `None` antes da criação.
    pub cf_tunnel_id: Option<Uuid>,
    /// `true` quando o token já está gravado.
    pub has_token: bool,
    /// Resumo da última lista de nomes gravada na Cloudflare.
    pub ingress_hash: Option<String>,
    /// `true` quando a remoção foi pedida.
    pub deleting: bool,
    /// `next_attempt_at` no momento da reivindicação; um valor maior no fim da passada
    /// indica um pedido de nova passada feito durante ela.
    pub claimed_next_attempt_at: DateTime<Utc>,
}

/// Linha de `tunnel_dns` lida no começo do ajuste de DNS.
#[derive(Debug, Clone, sqlx::FromRow)]
struct DnsRow {
    hostname: String,
    state: String,
    confirmed: bool,
    zone_id: Option<String>,
    record_id: Option<String>,
    exclusive: bool,
    previous: Option<Value>,
}

/// Condição das escritas em `tunnel_dns`: a linha do nome `$1`, do túnel `$2`, com o túnel
/// sob o lease `$3`.
macro_rules! dns_guard {
    () => {
        " WHERE hostname = $1 AND tunnel_id = $2 \
          AND EXISTS (SELECT 1 FROM tunnels WHERE id = $2 AND lease_owner = $3)"
    };
}

/// Reivindica, sem esperar por linhas bloqueadas, o túnel vencido há mais tempo.
///
/// Num único comando: escolhe um túnel com `next_attempt_at` vencido e sem lease em vigor,
/// pulando linhas bloqueadas por outra transação, e grava nele `lease_owner` e
/// `lease_until`. Todos os prazos usam o relógio do banco. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `owner` - Identificador desta passada, gravado como dono do lease.
/// * `lease_secs` - Duração do lease em segundos, contada a partir de agora.
///
/// # Returns
/// O túnel reivindicado; `None` quando nenhum está disponível.
///
/// # Errors
/// Erro do banco; nada é alterado.
pub async fn claim_one(
    pool: &PgPool,
    owner: Uuid,
    lease_secs: u32,
) -> Result<Option<ClaimedTunnel>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE tunnels SET lease_owner = $1, lease_until = now() + make_interval(secs => $2) \
         WHERE id = ( \
           SELECT id FROM tunnels \
           WHERE next_attempt_at <= now() AND (lease_until IS NULL OR lease_until < now()) \
           ORDER BY next_attempt_at, id \
           FOR UPDATE SKIP LOCKED LIMIT 1) \
         RETURNING id, dns_credential_id, account_id, cf_tunnel_id, \
           (token_enc IS NOT NULL) AS has_token, ingress_hash, deleting, \
           next_attempt_at AS claimed_next_attempt_at",
    )
    .bind(owner)
    .bind(f64::from(lease_secs))
    .fetch_optional(pool)
    .await
}

/// Domínios dos hosts habilitados que apontam para o túnel, em ordem crescente de bytes.
///
/// A ordem é a de [`Ord`] de [`String`], a mesma que `binary_search` pressupõe; a
/// ordenação do banco segue o agrupamento da base e pode diferir dela. Não altera dados.
/// Executa uma consulta.
///
/// # Errors
/// Erro do banco.
async fn wanted_hostnames(pool: &PgPool, tunnel_id: Uuid) -> Result<Vec<String>, sqlx::Error> {
    let mut domains: Vec<String> = sqlx::query_scalar(
        "SELECT d.domain FROM http_host_domains d JOIN http_hosts h ON h.id = d.host_id \
         WHERE h.tunnel_id = $1 AND h.enabled",
    )
    .bind(tunnel_id)
    .fetch_all(pool)
    .await?;
    domains.sort_unstable();
    Ok(domains)
}

/// Exige que um comando guardado pelo lease tenha alterado alguma linha. Não modifica nada.
///
/// # Errors
/// [`TunnelError::LeaseLost`] quando nenhuma linha foi alterada.
fn require_lease(result: sqlx::postgres::PgQueryResult) -> Result<(), TunnelError> {
    if result.rows_affected() == 0 {
        Err(TunnelError::LeaseLost)
    } else {
        Ok(())
    }
}

/// Executa uma passada sobre um túnel reivindicado.
///
/// Com D = domínios dos hosts habilitados que apontam para o túnel:
///
/// 1. em remoção, restaura o DNS de todos os nomes, encerra as conexões e apaga o túnel na
///    Cloudflare, e apaga a linha numa [`ConfigTx`] com auditoria `delete`;
/// 2. com D não vazio e sem túnel na Cloudflare, adota o túnel `pms-<id>` da conta da zona
///    do primeiro nome de D, ou o cria, e grava conta e túnel; sem token, lê o token,
///    cifra-o e o grava numa [`ConfigTx`] com auditoria `update`, o que o leva às
///    instâncias;
/// 3. restaura cada nome do túnel fora de D, ou já em `restoring`: grava o escoamento do
///    nome publicado, apaga o `CNAME` do túnel, recria os registros de `previous`
///    ausentes e apaga a linha (ver [`restore`]);
/// 4. apaga os escoamentos vencidos (ver [`clean_drains`]);
/// 5. se a lista L = D mais os nomes em escoamento difere da última gravada, substitui a
///    lista de nomes do túnel por L;
/// 6. cria em `pending` a linha de `tunnel_dns` de cada nome de D que não tem linha em
///    nenhum túnel, e ajusta o DNS de cada nome do túnel em `pending` que está em D:
///    publica o `CNAME` do túnel, adota o que já existe, ou, com registros de outro
///    destino, grava-os em `found` e passa a `needs_confirmation`; confirmado, grava os
///    registros em `previous` antes de apagá-los e de publicar o `CNAME`;
/// 7. passa a `exclusive`, numa [`ConfigTx`] com auditoria `update`, os nomes `applied`
///    há mais que `grace_secs` segundos (ver [`promote`]);
/// 8. lê o estado do túnel na Cloudflare.
///
/// Todo estado que decide o próximo passo é gravado antes do efeito na Cloudflare, e cada
/// passo é repetível depois de uma interrupção. Cada escrita confere que o lease ainda é
/// de `owner`. A falha no DNS de um nome é gravada em `tunnel_dns.last_error` e não impede
/// os outros nomes; a passada então termina com a primeira dessas falhas. Não modifica os
/// argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `key` - Chave mestra que cifra o token.
/// * `api` - Cliente da Cloudflare da credencial do túnel.
/// * `tunnel` - Túnel reivindicado.
/// * `owner` - Dono do lease, usado em [`claim_one`].
/// * `grace_secs` - Carência das trocas de DNS, em segundos.
///
/// # Returns
/// [`Outcome::Synced`] com o estado na Cloudflare; em remoção, [`Outcome::Removed`] ou
/// [`Outcome::Draining`].
///
/// # Errors
/// [`TunnelError::LeaseLost`] se o lease deixar de ser de `owner`, sem nenhuma escrita
/// depois disso; os demais [`TunnelError`] com a primeira falha. O que foi gravado e feito
/// na Cloudflare até a falha permanece, e a passada seguinte continua dali.
pub async fn sync(
    pool: &PgPool,
    key: &[u8; 32],
    api: &dyn TunnelApi,
    tunnel: &ClaimedTunnel,
    owner: Uuid,
    grace_secs: u32,
) -> Result<Outcome, TunnelError> {
    if tunnel.deleting {
        return remove(pool, api, tunnel, owner, grace_secs).await;
    }
    let wanted = wanted_hostnames(pool, tunnel.id).await?;
    let mut account_id = tunnel.account_id.clone();
    let mut cf_tunnel_id = tunnel.cf_tunnel_id;
    if let (Some(first), None) = (wanted.first(), cf_tunnel_id) {
        let (account, created) = create(pool, api, tunnel.id, first, owner).await?;
        account_id = Some(account);
        cf_tunnel_id = Some(created);
    }
    let (Some(account), Some(cf)) = (account_id, cf_tunnel_id) else {
        return Ok(Outcome::Synced { cf_status: None });
    };
    if !tunnel.has_token {
        store_token(pool, key, api, tunnel.id, &account, cf, owner).await?;
    }
    let target = cname_target(cf);
    let mut first_error: Option<TunnelError> = None;
    for row in dns_rows(pool, tunnel.id).await? {
        if row.state == "restoring" || wanted.binary_search(&row.hostname).is_err() {
            let result = restore(pool, api, tunnel.id, &target, &row, owner, grace_secs).await;
            note_error(
                pool,
                tunnel.id,
                &row.hostname,
                owner,
                result,
                &mut first_error,
            )
            .await?;
        }
    }
    clean_drains(pool, tunnel.id, owner).await?;

    let mut listed = wanted.clone();
    listed.extend(drain_names(pool, tunnel.id).await?);
    listed.sort_unstable();
    listed.dedup();
    let hash = ingress_hash(&listed);
    if tunnel.ingress_hash.as_deref() != Some(hash.as_str()) {
        api.put_ingress(&account, cf, &listed).await?;
        require_lease(
            sqlx::query("UPDATE tunnels SET ingress_hash = $3 WHERE id = $1 AND lease_owner = $2")
                .bind(tunnel.id)
                .bind(owner)
                .bind(&hash)
                .execute(pool)
                .await?,
        )?;
    }

    sqlx::query(
        "INSERT INTO tunnel_dns (hostname, tunnel_id, state) \
         SELECT h, $1, 'pending' FROM unnest($2::text[]) AS h \
         WHERE EXISTS (SELECT 1 FROM tunnels WHERE id = $1 AND lease_owner = $3) \
         ON CONFLICT (hostname) DO NOTHING",
    )
    .bind(tunnel.id)
    .bind(&wanted)
    .bind(owner)
    .execute(pool)
    .await?;
    for row in dns_rows(pool, tunnel.id).await? {
        if row.state == "pending" && wanted.binary_search(&row.hostname).is_ok() {
            let result = apply(pool, api, tunnel.id, &target, &row, owner).await;
            note_error(
                pool,
                tunnel.id,
                &row.hostname,
                owner,
                result,
                &mut first_error,
            )
            .await?;
        }
    }
    promote(pool, tunnel.id, grace_secs, owner).await?;

    let cf_status = api
        .tunnel_status(&account, cf)
        .await?
        .filter(|status| CF_STATUSES.contains(&status.as_str()));
    match first_error {
        Some(err) => Err(err),
        None => Ok(Outcome::Synced { cf_status }),
    }
}

/// Registra o resultado do ajuste de DNS de um nome.
///
/// Com erro diferente de [`TunnelError::LeaseLost`], grava o texto em
/// `tunnel_dns.last_error` (se a linha ainda é do túnel e o lease ainda é de `owner`) e o
/// guarda em `first_error` quando ainda vazio. Não grava nada em caso de sucesso.
///
/// # Errors
/// [`TunnelError::LeaseLost`] recebido em `result`; erro do banco ao gravar.
async fn note_error(
    pool: &PgPool,
    tunnel_id: Uuid,
    hostname: &str,
    owner: Uuid,
    result: Result<(), TunnelError>,
    first_error: &mut Option<TunnelError>,
) -> Result<(), TunnelError> {
    match result {
        Ok(()) => Ok(()),
        Err(TunnelError::LeaseLost) => Err(TunnelError::LeaseLost),
        Err(err) => {
            let message = truncated(&err);
            sqlx::query(concat!(
                "UPDATE tunnel_dns SET last_error = $4",
                dns_guard!()
            ))
            .bind(hostname)
            .bind(tunnel_id)
            .bind(owner)
            .bind(message)
            .execute(pool)
            .await?;
            first_error.get_or_insert(err);
            Ok(())
        }
    }
}

/// Nomes em escoamento do túnel, em ordem crescente de bytes.
///
/// Não altera dados. Executa uma consulta.
///
/// # Errors
/// Erro do banco.
async fn drain_names(pool: &PgPool, tunnel_id: Uuid) -> Result<Vec<String>, sqlx::Error> {
    let mut names: Vec<String> =
        sqlx::query_scalar("SELECT hostname FROM tunnel_drains WHERE tunnel_id = $1")
            .bind(tunnel_id)
            .fetch_all(pool)
            .await?;
    names.sort_unstable();
    Ok(names)
}

/// Apaga os escoamentos vencidos do túnel.
///
/// Sem nenhum vencido, não grava nada. Com algum, numa [`ConfigTx`] com o autor
/// `system:tunnels` e com a linha do túnel bloqueada: apaga as linhas de `tunnel_drains`
/// do túnel com `until` no passado pelo relógio do banco, grava a auditoria `update` de
/// `tunnel` e avança a versão de configuração, o que tira das instâncias o túnel que só
/// estava no snapshot pelos escoamentos. Não modifica os argumentos.
///
/// # Errors
/// [`TunnelError::LeaseLost`] se o lease não é mais de `owner`; erro do banco. Em
/// qualquer erro nada é apagado e a versão não avança.
async fn clean_drains(pool: &PgPool, tunnel_id: Uuid, owner: Uuid) -> Result<(), TunnelError> {
    let due: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM tunnel_drains WHERE tunnel_id = $1 AND until <= now())",
    )
    .bind(tunnel_id)
    .fetch_one(pool)
    .await?;
    if !due {
        return Ok(());
    }
    let mut tx = ConfigTx::begin(pool, &Actor::system(ACTOR)).await?;
    lock_leased(tx.conn(), tunnel_id, owner).await?;
    let before = tunnels::fetch(tx.conn(), tunnel_id)
        .await?
        .ok_or(TunnelError::LeaseLost)?;
    let cleaned = sqlx::query("DELETE FROM tunnel_drains WHERE tunnel_id = $1 AND until <= now()")
        .bind(tunnel_id)
        .execute(tx.conn())
        .await?;
    if cleaned.rows_affected() == 0 {
        return Ok(());
    }
    let after = tunnels::fetch(tx.conn(), tunnel_id)
        .await?
        .ok_or(TunnelError::LeaseLost)?;
    tx.audit(AuditEntry::update("tunnel", tunnel_id, &before, &after)?);
    tx.commit().await?;
    Ok(())
}

/// Passa a linha do nome a `restoring` e grava o seu escoamento, numa única [`ConfigTx`].
///
/// Com o autor `system:tunnels` e com a linha do túnel bloqueada: muda o estado da linha
/// de `tunnel_dns`, grava em `tunnel_drains` o nome com `until` = agora + `grace_secs`
/// segundos pelo relógio do banco (mantendo um `until` maior já gravado), grava a
/// auditoria `update` de `tunnel` e avança a versão de configuração. Não modifica os
/// argumentos.
///
/// # Errors
/// [`TunnelError::LeaseLost`] se o lease não é mais de `owner` ou a linha não é mais do
/// túnel; erro do banco. Em qualquer erro nada é gravado e a versão não avança.
async fn begin_drain(
    pool: &PgPool,
    tunnel_id: Uuid,
    hostname: &str,
    owner: Uuid,
    grace_secs: u32,
) -> Result<(), TunnelError> {
    let mut tx = ConfigTx::begin(pool, &Actor::system(ACTOR)).await?;
    lock_leased(tx.conn(), tunnel_id, owner).await?;
    let before = tunnels::fetch(tx.conn(), tunnel_id)
        .await?
        .ok_or(TunnelError::LeaseLost)?;
    require_lease(
        sqlx::query(concat!(
            "UPDATE tunnel_dns SET state = 'restoring'",
            dns_guard!()
        ))
        .bind(hostname)
        .bind(tunnel_id)
        .bind(owner)
        .execute(tx.conn())
        .await?,
    )?;
    sqlx::query(
        "INSERT INTO tunnel_drains (tunnel_id, hostname, until) \
         VALUES ($1, $2, now() + make_interval(secs => $3)) \
         ON CONFLICT (tunnel_id, hostname) \
         DO UPDATE SET until = GREATEST(tunnel_drains.until, EXCLUDED.until)",
    )
    .bind(tunnel_id)
    .bind(hostname)
    .bind(f64::from(grace_secs))
    .execute(tx.conn())
    .await?;
    let after = tunnels::fetch(tx.conn(), tunnel_id)
        .await?
        .ok_or(TunnelError::LeaseLost)?;
    tx.audit(AuditEntry::update("tunnel", tunnel_id, &before, &after)?);
    tx.commit().await?;
    Ok(())
}

/// Linhas de `tunnel_dns` do túnel, em ordem de nome.
///
/// Não altera dados. Executa uma consulta.
///
/// # Errors
/// Erro do banco.
async fn dns_rows(pool: &PgPool, tunnel_id: Uuid) -> Result<Vec<DnsRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT hostname, state, confirmed, zone_id, record_id, exclusive, previous \
         FROM tunnel_dns WHERE tunnel_id = $1 ORDER BY hostname",
    )
    .bind(tunnel_id)
    .fetch_all(pool)
    .await
}

/// Adota ou cria o túnel `pms-<tunnel_id>` na conta da zona de `first_hostname` e grava a
/// conta e o túnel na linha.
///
/// Cria o túnel na Cloudflare só se não houver um com esse nome; atualiza `account_id` e
/// `cf_tunnel_id` de `tunnels`. Não modifica os argumentos.
///
/// # Returns
/// A conta e o identificador do túnel na Cloudflare.
///
/// # Errors
/// Falha da Cloudflare; [`TunnelError::LeaseLost`] se o lease não é mais de `owner`, caso
/// em que um túnel criado fica para ser adotado pela próxima passada.
async fn create(
    pool: &PgPool,
    api: &dyn TunnelApi,
    tunnel_id: Uuid,
    first_hostname: &str,
    owner: Uuid,
) -> Result<(String, Uuid), TunnelError> {
    let (_zone, account) = api.zone_and_account(first_hostname).await?;
    let name = format!("pms-{tunnel_id}");
    let cf = match api.find_tunnel(&account, &name).await? {
        Some(existing) => existing,
        None => api.create_tunnel(&account, &name).await?,
    };
    require_lease(
        sqlx::query(
            "UPDATE tunnels SET account_id = $3, cf_tunnel_id = $4 \
             WHERE id = $1 AND lease_owner = $2",
        )
        .bind(tunnel_id)
        .bind(owner)
        .bind(&account)
        .bind(cf)
        .execute(pool)
        .await?,
    )?;
    Ok((account, cf))
}

/// Lê o token do túnel na Cloudflare e o grava cifrado.
///
/// Depois da chamada, numa [`ConfigTx`] com o autor `system:tunnels`: grava `token_enc`
/// (cifrado com [`TOKEN_AAD`]), incrementa `row_version`, grava a auditoria `update` de
/// `tunnel` (sem o token) e avança a versão de configuração. Não modifica os argumentos.
///
/// # Errors
/// Falha da Cloudflare ou da cifra; [`TunnelError::LeaseLost`] se o lease não é mais de
/// `owner`; erro do banco. Em qualquer erro o token não é gravado e a versão não avança.
async fn store_token(
    pool: &PgPool,
    key: &[u8; 32],
    api: &dyn TunnelApi,
    tunnel_id: Uuid,
    account: &str,
    cf: Uuid,
    owner: Uuid,
) -> Result<(), TunnelError> {
    let sealed = {
        let token = api.tunnel_token(account, cf).await?;
        crypto::seal(key, TOKEN_AAD, token.as_bytes())?
    };
    let mut tx = ConfigTx::begin(pool, &Actor::system(ACTOR)).await?;
    let before = tunnels::fetch(tx.conn(), tunnel_id)
        .await?
        .ok_or(TunnelError::LeaseLost)?;
    require_lease(
        sqlx::query(
            "UPDATE tunnels SET token_enc = $3, row_version = row_version + 1 \
             WHERE id = $1 AND lease_owner = $2",
        )
        .bind(tunnel_id)
        .bind(owner)
        .bind(&sealed)
        .execute(tx.conn())
        .await?,
    )?;
    let after = tunnels::fetch(tx.conn(), tunnel_id)
        .await?
        .ok_or(TunnelError::LeaseLost)?;
    tx.audit(AuditEntry::update("tunnel", tunnel_id, &before, &after)?);
    tx.commit().await?;
    Ok(())
}

/// Bloqueia a linha do túnel até o fim da transação, desde que o lease seja de `owner`.
///
/// Não altera dados.
///
/// # Errors
/// [`TunnelError::LeaseLost`] quando o túnel não existe ou o lease não é de `owner`; erro
/// do banco.
async fn lock_leased(
    conn: &mut sqlx::PgConnection,
    tunnel_id: Uuid,
    owner: Uuid,
) -> Result<(), TunnelError> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM tunnels WHERE id = $1 AND lease_owner = $2 FOR UPDATE",
    )
    .bind(tunnel_id)
    .bind(owner)
    .fetch_optional(conn)
    .await?
    .map(|_| ())
    .ok_or(TunnelError::LeaseLost)
}

/// Condição SQL dos nomes do túnel `$1` prontos para a promoção a `exclusive`: publicados
/// há mais que a carência de `$2` segundos, pelo relógio do banco.
macro_rules! promotable {
    () => {
        " tunnel_id = $1 AND state = 'applied' AND NOT exclusive \
          AND applied_at <= now() - make_interval(secs => $2)"
    };
}

/// Passa a `exclusive` os nomes do túnel publicados há mais que `grace_secs` segundos.
///
/// Sem nenhum nome pronto, não grava nada. Com algum, numa [`ConfigTx`] com o autor
/// `system:tunnels` e com a linha do túnel bloqueada: marca `exclusive` em cada nome
/// `applied` cujo `applied_at` tem mais que a carência, grava a auditoria `update` de
/// `tunnel` e avança a versão de configuração, o que leva o `tunnel_id` dos hosts cujos
/// domínios ficaram todos `exclusive` às instâncias. Um nome é promovido uma única vez.
/// Não modifica os argumentos.
///
/// # Errors
/// [`TunnelError::LeaseLost`] se o lease não é mais de `owner`; erro do banco. Em
/// qualquer erro nada é promovido e a versão não avança.
async fn promote(
    pool: &PgPool,
    tunnel_id: Uuid,
    grace_secs: u32,
    owner: Uuid,
) -> Result<(), TunnelError> {
    let due: bool = sqlx::query_scalar(concat!(
        "SELECT EXISTS (SELECT 1 FROM tunnel_dns WHERE",
        promotable!(),
        ")"
    ))
    .bind(tunnel_id)
    .bind(f64::from(grace_secs))
    .fetch_one(pool)
    .await?;
    if !due {
        return Ok(());
    }
    let mut tx = ConfigTx::begin(pool, &Actor::system(ACTOR)).await?;
    lock_leased(tx.conn(), tunnel_id, owner).await?;
    let before = tunnels::fetch(tx.conn(), tunnel_id)
        .await?
        .ok_or(TunnelError::LeaseLost)?;
    let promoted = sqlx::query(concat!(
        "UPDATE tunnel_dns SET exclusive = true WHERE",
        promotable!()
    ))
    .bind(tunnel_id)
    .bind(f64::from(grace_secs))
    .execute(tx.conn())
    .await?;
    if promoted.rows_affected() == 0 {
        return Ok(());
    }
    let after = tunnels::fetch(tx.conn(), tunnel_id)
        .await?
        .ok_or(TunnelError::LeaseLost)?;
    tx.audit(AuditEntry::update("tunnel", tunnel_id, &before, &after)?);
    tx.commit().await?;
    Ok(())
}

/// Zona do nome da linha: a gravada, ou a encontrada na Cloudflare e gravada antes de
/// qualquer registro ser criado.
///
/// Pode atualizar `tunnel_dns.zone_id`. Não modifica os argumentos.
///
/// # Errors
/// Falha da Cloudflare; [`TunnelError::LeaseLost`]; erro do banco.
async fn zone_of(
    pool: &PgPool,
    api: &dyn TunnelApi,
    tunnel_id: Uuid,
    row: &DnsRow,
    owner: Uuid,
) -> Result<String, TunnelError> {
    if let Some(zone) = &row.zone_id {
        return Ok(zone.clone());
    }
    let (zone, _account) = api.zone_and_account(&row.hostname).await?;
    require_lease(
        sqlx::query(concat!("UPDATE tunnel_dns SET zone_id = $4", dns_guard!()))
            .bind(&row.hostname)
            .bind(tunnel_id)
            .bind(owner)
            .bind(&zone)
            .execute(pool)
            .await?,
    )?;
    Ok(zone)
}

/// Grava o nome como publicado pelo `CNAME` `record_id`.
///
/// Atualiza a linha de `tunnel_dns`: `applied`, com `record_id`, `applied_at` no relógio
/// do banco, sem `found` e sem erro. Não altera `exclusive`.
///
/// # Errors
/// [`TunnelError::LeaseLost`]; erro do banco.
async fn mark_applied(
    pool: &PgPool,
    tunnel_id: Uuid,
    hostname: &str,
    record_id: &str,
    owner: Uuid,
) -> Result<(), TunnelError> {
    require_lease(
        sqlx::query(concat!(
            "UPDATE tunnel_dns SET state = 'applied', record_id = $4, applied_at = now(), \
             found = NULL, last_error = NULL",
            dns_guard!()
        ))
        .bind(hostname)
        .bind(tunnel_id)
        .bind(owner)
        .bind(record_id)
        .execute(pool)
        .await?,
    )
}

/// Ajusta o DNS de um nome em `pending` para o túnel (passo 6 de [`sync`]).
///
/// Lê os registros de endereço do nome. Sem nenhum, cria o `CNAME` para `target`. Com o
/// `CNAME` para `target`, adota-o. Com outros registros e sem confirmação, grava-os em
/// `found` e passa a `needs_confirmation`, sem apagar nada. Com confirmação, grava-os em
/// `previous` (mantendo um `previous` já gravado), apaga-os e cria o `CNAME`. Termina em
/// `applied` nos casos de publicação. Não modifica os argumentos.
///
/// # Errors
/// Falha da Cloudflare; [`TunnelError::LeaseLost`]; erro do banco. O que já foi gravado e
/// apagado permanece, e a repetição chega ao mesmo fim.
async fn apply(
    pool: &PgPool,
    api: &dyn TunnelApi,
    tunnel_id: Uuid,
    target: &str,
    row: &DnsRow,
    owner: Uuid,
) -> Result<(), TunnelError> {
    let zone = zone_of(pool, api, tunnel_id, row, owner).await?;
    let records = api.address_records(&zone, &row.hostname).await?;
    if let Some(own) = records.iter().find(|r| is_cname_to(r, target)) {
        let id = own["id"].as_str().unwrap_or_default().to_owned();
        return mark_applied(pool, tunnel_id, &row.hostname, &id, owner).await;
    }
    if !records.is_empty() {
        if !row.confirmed {
            return require_lease(
                sqlx::query(concat!(
                    "UPDATE tunnel_dns SET state = 'needs_confirmation', found = $4, \
                     last_error = NULL",
                    dns_guard!()
                ))
                .bind(&row.hostname)
                .bind(tunnel_id)
                .bind(owner)
                .bind(found_summary(&records))
                .execute(pool)
                .await?,
            );
        }
        require_lease(
            sqlx::query(concat!(
                "UPDATE tunnel_dns SET previous = COALESCE(previous, $4)",
                dns_guard!()
            ))
            .bind(&row.hostname)
            .bind(tunnel_id)
            .bind(owner)
            .bind(Value::Array(records.clone()))
            .execute(pool)
            .await?,
        )?;
        for record in &records {
            if let Some(id) = record["id"].as_str() {
                api.delete_record(&zone, id).await?;
            }
        }
    }
    let id = api
        .create_record(&zone, &cname_body(&row.hostname, target))
        .await?;
    mark_applied(pool, tunnel_id, &row.hostname, &id, owner).await
}

/// Devolve um nome do túnel ao DNS anterior e apaga a sua linha (passo 3 de [`sync`]).
///
/// Passa a linha a `restoring`; se o nome chegou a ser publicado (`record_id` gravado ou
/// `exclusive`), faz isso com [`begin_drain`], que grava o escoamento de `grace_secs`
/// segundos antes de qualquer efeito na Cloudflare. Depois, se o nome tem zona gravada,
/// apaga todo `CNAME` para `target` presente no nome (o de `record_id` entre eles) e
/// recria, sem os campos de leitura, cada registro de `previous` cujo tipo e conteúdo não
/// estejam presentes; por fim apaga a linha de `tunnel_dns`. Uma linha que já estava em
/// `restoring` não grava novo escoamento. Não modifica os argumentos.
///
/// # Errors
/// Falha da Cloudflare; [`TunnelError::LeaseLost`]; erro do banco. A linha fica em
/// `restoring`, e a repetição chega ao mesmo fim.
async fn restore(
    pool: &PgPool,
    api: &dyn TunnelApi,
    tunnel_id: Uuid,
    target: &str,
    row: &DnsRow,
    owner: Uuid,
    grace_secs: u32,
) -> Result<(), TunnelError> {
    if row.state != "restoring" && (row.exclusive || row.record_id.is_some()) {
        begin_drain(pool, tunnel_id, &row.hostname, owner, grace_secs).await?;
    } else if row.state != "restoring" {
        require_lease(
            sqlx::query(concat!(
                "UPDATE tunnel_dns SET state = 'restoring'",
                dns_guard!()
            ))
            .bind(&row.hostname)
            .bind(tunnel_id)
            .bind(owner)
            .execute(pool)
            .await?,
        )?;
    }
    if let Some(zone) = &row.zone_id {
        let mut present = Vec::new();
        for record in api.address_records(zone, &row.hostname).await? {
            match record["id"].as_str() {
                Some(id) if is_cname_to(&record, target) => api.delete_record(zone, id).await?,
                _ => present.push(record),
            }
        }
        let previous = row
            .previous
            .as_ref()
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for record in previous {
            if present.iter().any(|p| same_record(p, &record)) {
                continue;
            }
            api.create_record(zone, &creatable(&record)).await?;
            present.push(record);
        }
    }
    require_lease(
        sqlx::query(concat!("DELETE FROM tunnel_dns", dns_guard!()))
            .bind(&row.hostname)
            .bind(tunnel_id)
            .bind(owner)
            .execute(pool)
            .await?,
    )
}

/// Remove um túnel em remoção (passo 1 de [`sync`]).
///
/// Restaura cada nome do túnel com [`restore`], o que grava o escoamento dos nomes
/// publicados, e apaga os escoamentos vencidos com [`clean_drains`]. Enquanto resta
/// escoamento, lê o estado do túnel na Cloudflare e para aí, sem apagar nada. Sem
/// escoamento, encerra as conexões e apaga o túnel na Cloudflare, se ele chegou a ser
/// criado, e, numa [`ConfigTx`] com o autor `system:tunnels`, apaga a linha de `tunnels`,
/// grava a auditoria `delete` de `tunnel` e avança a versão de configuração. Não modifica
/// os argumentos.
///
/// # Returns
/// [`Outcome::Draining`] enquanto resta escoamento; [`Outcome::Removed`] quando o túnel
/// foi apagado.
///
/// # Errors
/// Falha da Cloudflare; [`TunnelError::LeaseLost`]; erro do banco. O que foi feito até a
/// falha permanece, e a repetição chega ao mesmo fim.
async fn remove(
    pool: &PgPool,
    api: &dyn TunnelApi,
    tunnel: &ClaimedTunnel,
    owner: Uuid,
    grace_secs: u32,
) -> Result<Outcome, TunnelError> {
    if let Some(cf) = tunnel.cf_tunnel_id {
        let target = cname_target(cf);
        for row in &dns_rows(pool, tunnel.id).await? {
            restore(pool, api, tunnel.id, &target, row, owner, grace_secs).await?;
        }
    }
    clean_drains(pool, tunnel.id, owner).await?;
    if !drain_names(pool, tunnel.id).await?.is_empty() {
        let cf_status = match (&tunnel.account_id, tunnel.cf_tunnel_id) {
            (Some(account), Some(cf)) => api
                .tunnel_status(account, cf)
                .await?
                .filter(|status| CF_STATUSES.contains(&status.as_str())),
            _ => None,
        };
        return Ok(Outcome::Draining { cf_status });
    }
    if let (Some(account), Some(cf)) = (&tunnel.account_id, tunnel.cf_tunnel_id) {
        api.cleanup_connections(account, cf).await?;
        api.delete_tunnel(account, cf).await?;
    }
    let mut tx = ConfigTx::begin(pool, &Actor::system(ACTOR)).await?;
    let before = tunnels::fetch(tx.conn(), tunnel.id)
        .await?
        .ok_or(TunnelError::LeaseLost)?;
    require_lease(
        sqlx::query("DELETE FROM tunnels WHERE id = $1 AND lease_owner = $2")
            .bind(tunnel.id)
            .bind(owner)
            .execute(tx.conn())
            .await?,
    )?;
    tx.audit(AuditEntry::delete("tunnel", tunnel.id, &before)?);
    tx.commit().await?;
    Ok(Outcome::Removed)
}

/// Texto de um erro limitado a [`MAX_ERROR_CHARS`] caracteres. Não modifica o argumento.
fn truncated(err: &TunnelError) -> String {
    err.to_string().chars().take(MAX_ERROR_CHARS).collect()
}

/// Expressão SQL do próximo `next_attempt_at` de uma passada concluída: mantém um valor
/// gravado depois da reivindicação (`$3`), senão usa `fallback`.
macro_rules! next_attempt {
    ($fallback:literal) => {
        concat!(
            "next_attempt_at = CASE WHEN next_attempt_at > $3 THEN next_attempt_at ELSE ",
            $fallback,
            " END"
        )
    };
}

/// Grava o sucesso de uma passada, desde que ela ainda seja dona do lease.
///
/// Num único comando: zera `attempts` e `last_error`, grava `cf_status`, marca a próxima
/// passada (ou mantém um pedido de nova passada feito durante esta) e solta o lease. A
/// próxima passada é, para um túnel em remoção, o maior `until` dos seus escoamentos; para
/// os demais, o menor entre daqui a [`RESYNC_SECS`] segundos, o próximo prazo de promoção
/// a `exclusive` de um nome do túnel (`applied_at` + `grace_secs`) e o menor `until` dos
/// seus escoamentos. Nunca antes de daqui a um segundo; todos pelo relógio do banco. Não altera o snapshot nem a versão
/// de configuração. Não modifica os argumentos.
///
/// # Returns
/// [`Finish::Recorded`] quando gravou; [`Finish::LeaseLost`] quando o lease não é mais da
/// passada, caso em que nada é alterado.
///
/// # Errors
/// Erro do banco; nada é alterado.
pub async fn finish_ok(
    pool: &PgPool,
    tunnel: &ClaimedTunnel,
    owner: Uuid,
    cf_status: Option<&str>,
    grace_secs: u32,
) -> Result<Finish, sqlx::Error> {
    let updated = sqlx::query(concat!(
        "UPDATE tunnels SET attempts = 0, last_error = NULL, cf_status = $4, ",
        next_attempt!(
            "GREATEST(now() + interval '1 second', CASE WHEN deleting \
               THEN (SELECT max(until) FROM tunnel_drains WHERE tunnel_id = $1) \
               ELSE LEAST(now() + make_interval(secs => $5), \
                 (SELECT min(applied_at) + make_interval(secs => $6) FROM tunnel_dns \
                  WHERE tunnel_id = $1 AND state = 'applied' AND NOT exclusive), \
                 (SELECT min(until) FROM tunnel_drains WHERE tunnel_id = $1)) END)"
        ),
        ", lease_owner = NULL, lease_until = NULL WHERE id = $1 AND lease_owner = $2"
    ))
    .bind(tunnel.id)
    .bind(owner)
    .bind(tunnel.claimed_next_attempt_at)
    .bind(cf_status)
    .bind(f64::from(RESYNC_SECS))
    .bind(f64::from(grace_secs))
    .execute(pool)
    .await?;
    Ok(if updated.rows_affected() == 0 {
        Finish::LeaseLost
    } else {
        Finish::Recorded
    })
}

/// Grava a falha de uma passada, desde que ela ainda seja dona do lease.
///
/// Num único comando: incrementa `attempts`, grava `last_error` (limitado a
/// [`MAX_ERROR_CHARS`] caracteres), adia `next_attempt_at` em 5 minutos dobrados a cada
/// falha seguida, até o teto de 24 horas (ou mantém um pedido de nova passada feito
/// durante esta), e solta o lease. Não altera o snapshot nem a versão de configuração.
/// Não modifica os argumentos.
///
/// # Returns
/// [`Finish::Recorded`] quando gravou; [`Finish::LeaseLost`] quando o lease não é mais da
/// passada, caso em que nada é alterado.
///
/// # Errors
/// Erro do banco; nada é alterado.
pub async fn finish_err(
    pool: &PgPool,
    tunnel: &ClaimedTunnel,
    owner: Uuid,
    error: &TunnelError,
) -> Result<Finish, sqlx::Error> {
    // O expoente é limitado a 10 (5 min × 1024 já passa do teto de 24 h): sem o limite, a
    // multiplicação estoura o intervalo representável a partir de 35 falhas seguidas.
    let updated = sqlx::query(concat!(
        "UPDATE tunnels SET attempts = attempts + 1, last_error = $4, ",
        next_attempt!(
            "now() + LEAST(interval '5 minutes' * power(2, LEAST(attempts, 10)), \
             interval '24 hours')"
        ),
        ", lease_owner = NULL, lease_until = NULL WHERE id = $1 AND lease_owner = $2"
    ))
    .bind(tunnel.id)
    .bind(owner)
    .bind(tunnel.claimed_next_attempt_at)
    .bind(truncated(error))
    .execute(pool)
    .await?;
    Ok(if updated.rows_affected() == 0 {
        Finish::LeaseLost
    } else {
        Finish::Recorded
    })
}

/// Solta o lease de uma passada interrompida, desde que ela ainda seja a dona.
///
/// Zera `lease_owner` e `lease_until` da linha. Não altera `attempts`, `last_error` nem
/// `next_attempt_at`, nem o snapshot ou a versão de configuração. Não modifica os
/// argumentos.
///
/// # Returns
/// [`Finish::Recorded`] quando soltou; [`Finish::LeaseLost`] quando o lease já era de
/// outra passada.
///
/// # Errors
/// Erro do banco; a linha fica como estava e o lease vence sozinho.
pub async fn release(
    pool: &PgPool,
    tunnel: &ClaimedTunnel,
    owner: Uuid,
) -> Result<Finish, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE tunnels SET lease_owner = NULL, lease_until = NULL \
         WHERE id = $1 AND lease_owner = $2",
    )
    .bind(tunnel.id)
    .bind(owner)
    .execute(pool)
    .await?;
    Ok(if updated.rows_affected() == 0 {
        Finish::LeaseLost
    } else {
        Finish::Recorded
    })
}

/// Monta o cliente da credencial do túnel e executa [`sync`] com prazo de
/// [`PASS_TIMEOUT`].
///
/// Os efeitos são os de [`sync`], com a carência `grace_secs` em segundos. Não modifica os
/// argumentos.
///
/// # Errors
/// Os de [`TunnelApiSource::api`] e de [`sync`]; [`TunnelError::Timeout`] quando o prazo
/// vence, com o que já foi feito permanecendo.
pub async fn attempt(
    pool: &PgPool,
    key: &[u8; 32],
    source: &dyn TunnelApiSource,
    tunnel: &ClaimedTunnel,
    owner: Uuid,
    grace_secs: u32,
) -> Result<Outcome, TunnelError> {
    let api = source.api(tunnel.dns_credential_id).await?;
    let pass = sync(pool, key, &*api, tunnel, owner, grace_secs);
    match tokio::time::timeout(PASS_TIMEOUT, pass).await {
        Ok(result) => result,
        Err(_) => Err(TunnelError::Timeout(PASS_TIMEOUT.as_secs())),
    }
}

/// Grava o resultado de uma passada com [`finish_ok`] ou [`finish_err`] e o registra no
/// log.
///
/// Não grava nada quando o túnel foi removido ou o lease foi perdido. `grace_secs` é a
/// carência, em segundos, repassada a [`finish_ok`]. Não modifica os argumentos.
///
/// # Returns
/// [`Finish::Recorded`] quando gravou ou o túnel foi removido; [`Finish::LeaseLost`]
/// quando o lease não é mais da passada.
///
/// # Errors
/// Erro do banco ao gravar; nada é alterado e o lease vence sozinho.
pub async fn record(
    pool: &PgPool,
    tunnel: &ClaimedTunnel,
    owner: Uuid,
    result: &Result<Outcome, TunnelError>,
    grace_secs: u32,
) -> Result<Finish, sqlx::Error> {
    match result {
        Ok(Outcome::Removed) => {
            tracing::info!(tunnel = %tunnel.id, "túnel removido");
            Ok(Finish::Recorded)
        }
        Ok(Outcome::Synced { cf_status } | Outcome::Draining { cf_status }) => {
            finish_ok(pool, tunnel, owner, cf_status.as_deref(), grace_secs).await
        }
        Err(TunnelError::LeaseLost) => {
            tracing::warn!(tunnel = %tunnel.id, "lease do túnel perdido; passada descartada");
            Ok(Finish::LeaseLost)
        }
        Err(err) => {
            tracing::warn!(tunnel = %tunnel.id, error = %err, "sincronização do túnel falhou");
            finish_err(pool, tunnel, owner, err).await
        }
    }
}

/// Executa uma passada sobre um túnel já reivindicado e grava o resultado: [`attempt`]
/// seguido de [`record`], com a carência `grace_secs` em segundos.
///
/// Os efeitos são os das duas funções. Não modifica os argumentos.
///
/// # Returns
/// O mesmo que [`record`].
///
/// # Errors
/// Erro do banco ao gravar o resultado.
pub async fn process(
    pool: &PgPool,
    key: &[u8; 32],
    source: &dyn TunnelApiSource,
    tunnel: &ClaimedTunnel,
    owner: Uuid,
    grace_secs: u32,
) -> Result<Finish, sqlx::Error> {
    let result = attempt(pool, key, source, tunnel, owner, grace_secs).await;
    record(pool, tunnel, owner, &result, grace_secs).await
}

/// Completa quando o aviso de desligamento vale `true`; nunca completa se o emissor do
/// aviso for descartado antes disso. Não modifica estado.
async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    if shutdown.wait_for(|stop| *stop).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Processa, um por vez, todos os túneis disponíveis para reivindicação.
///
/// O mesmo que [`run_due_until`] com um aviso de desligamento que nunca chega, com a
/// carência `grace_secs` em segundos.
///
/// # Returns
/// Quantos túneis foram reivindicados nesta rodada.
///
/// # Errors
/// Erro do banco ao reivindicar; os túneis já processados permanecem como ficaram.
pub async fn run_due(
    pool: &PgPool,
    key: &[u8; 32],
    source: &dyn TunnelApiSource,
    grace_secs: u32,
) -> Result<usize, sqlx::Error> {
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
    run_due_until(pool, key, source, grace_secs, &mut shutdown_rx).await
}

/// Processa, um por vez, os túneis disponíveis para reivindicação até não restar nenhum ou
/// o aviso de desligamento chegar.
///
/// Cada túnel é reivindicado com lease de [`LEASE_SECS`] e processado por [`attempt`]; o
/// resultado é gravado por [`record`]. Falha de gravação vai para o log e não interrompe a
/// rodada; o lease vence sozinho. Se o aviso chega durante uma passada, ela é abandonada,
/// o lease é solto com [`release`] sem contar falha, e a função retorna. `grace_secs` é a
/// carência das trocas de DNS, em segundos. Não modifica os argumentos.
///
/// # Returns
/// Quantos túneis foram reivindicados, incluindo o interrompido.
///
/// # Errors
/// Erro do banco ao reivindicar; os túneis já processados permanecem como ficaram.
async fn run_due_until(
    pool: &PgPool,
    key: &[u8; 32],
    source: &dyn TunnelApiSource,
    grace_secs: u32,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<usize, sqlx::Error> {
    let mut claimed = 0;
    loop {
        if *shutdown.borrow() {
            return Ok(claimed);
        }
        let owner = Uuid::new_v4();
        let Some(tunnel) = claim_one(pool, owner, LEASE_SECS).await? else {
            return Ok(claimed);
        };
        claimed += 1;
        let outcome = tokio::select! {
            result = attempt(pool, key, source, &tunnel, owner, grace_secs) => Some(result),
            () = stopped(shutdown) => None,
        };
        let Some(result) = outcome else {
            match release(pool, &tunnel, owner).await {
                Ok(_) => {
                    tracing::info!(tunnel = %tunnel.id, "passada interrompida pelo desligamento")
                }
                Err(err) => {
                    tracing::error!(tunnel = %tunnel.id, error = %err, "falha ao soltar o lease; ele vence sozinho");
                }
            }
            return Ok(claimed);
        };
        if let Err(err) = record(pool, &tunnel, owner, &result, grace_secs).await {
            tracing::error!(tunnel = %tunnel.id, error = %err, "falha ao gravar o resultado da passada");
        }
    }
}

/// Laço do trabalho de túneis: uma rodada de [`run_due_until`] a cada intervalo sorteado
/// em [`TICK_MILLIS`], até o aviso de desligamento chegar.
///
/// Altera o banco e a Cloudflare só através de [`run_due_until`]. Um erro de reivindicação
/// vai para o log e a rodada seguinte tenta de novo. Retorna quando o aviso chega: durante
/// a espera, de imediato; durante uma passada, depois de soltar o lease. Se o emissor do
/// aviso for descartado sem enviar `true`, não retorna.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `key` - Chave mestra que cifra os tokens.
/// * `source` - Fonte do cliente da Cloudflare de cada credencial.
/// * `grace_secs` - Carência das trocas de DNS, em segundos.
/// * `shutdown` - Aviso de desligamento; `true` encerra o laço.
pub async fn run(
    pool: &PgPool,
    key: &[u8; 32],
    source: &dyn TunnelApiSource,
    grace_secs: u32,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        if let Err(err) = run_due_until(pool, key, source, grace_secs, &mut shutdown).await {
            tracing::warn!(error = %err, "rodada do trabalho de túneis falhou");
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
