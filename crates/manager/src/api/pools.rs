//! Pools de destinos: cadastro, drenagem de destino e saúde reportada pelas instâncias.

use std::collections::HashMap;
use std::net::IpAddr;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{self, patch};
use axum::{Json, Router};
use pms_contract::{
    Algorithm, HcParams, HealthCheck, Target, Timeouts, UpstreamProtocol, UpstreamTls,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::AppState;
use crate::api::{
    ApiJson, ApiPath, ApiQuery, from_db, in_range, require_row_version, stale_row, validate_name,
};
use crate::audit::{Actor, AuditEntry};
use crate::auth::CurrentUser;
use crate::db::{ConfigTx, Page, PageParams, PageQuery};
use crate::error::ApiError;

/// Maior número de destinos de um pool.
pub const MAX_TARGETS: usize = 100;

/// Pool como a API o devolve e como entra no snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PoolOut {
    /// Identificador estável.
    pub id: Uuid,
    /// Nome único.
    pub name: String,
    /// Algoritmo de escolha do destino.
    pub algorithm: Algorithm,
    /// Destinos, em ordem de endereço; nunca vazio.
    pub targets: Vec<Target>,
    /// TLS na conexão com o destino; `None` conecta em texto puro.
    pub upstream_tls: Option<UpstreamTls>,
    /// Verificação ativa de saúde.
    pub health_check: HealthCheck,
    /// Limites de tempo da conexão com o destino.
    pub timeouts: Timeouts,
    /// Protocolo usado com os destinos.
    pub protocol: UpstreamProtocol,
    /// Versão da linha, exigida na edição.
    pub row_version: i32,
}

/// Corpo de `POST pools` e `PUT pools/{id}`.
#[derive(Debug, Clone, Deserialize)]
pub struct PoolInput {
    /// Nome único, de 1 a 100 caracteres.
    pub name: String,
    /// Algoritmo de escolha do destino.
    pub algorithm: Algorithm,
    /// Destinos; ao menos um, sem endereço repetido.
    pub targets: Vec<Target>,
    /// TLS na conexão com o destino; ausente ou `null` conecta em texto puro.
    #[serde(default)]
    pub upstream_tls: Option<UpstreamTls>,
    /// Verificação ativa de saúde.
    pub health_check: HealthCheck,
    /// Limites de tempo da conexão com o destino.
    pub timeouts: Timeouts,
    /// Protocolo usado com os destinos; ausente vale HTTP/1.1.
    #[serde(default)]
    pub protocol: UpstreamProtocol,
    /// Versão da linha lida pelo cliente; obrigatória no `PUT`, ignorada no `POST`.
    #[serde(default)]
    pub row_version: Option<i32>,
}

/// Corpo de `PATCH pools/{id}/targets`.
#[derive(Debug, Deserialize)]
pub struct TargetPatch {
    /// Endereço do destino, como cadastrado.
    pub address: String,
    /// `false` drena o destino; `true` o reativa.
    pub enabled: bool,
}

/// Saúde de um pool vista por cada instância.
#[derive(Debug, Serialize)]
pub struct PoolHealth {
    /// Um item por instância cadastrada, em ordem de nome.
    pub edges: Vec<EdgePoolHealth>,
}

/// Saúde de um pool vista por uma instância.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct EdgePoolHealth {
    /// Instância que reportou.
    pub edge_id: Uuid,
    /// Nome da instância.
    pub edge_name: String,
    /// `true` quando o último relatório chegou há menos de 30 segundos.
    pub online: bool,
    /// Destinos do pool no último relatório; vazio quando a instância nunca reportou ou
    /// não usa o pool.
    #[sqlx(json)]
    pub backends: Vec<pms_contract::BackendStatus>,
}

/// Colunas de `pools` lidas por [`PoolRow`], na ordem do `SELECT`.
macro_rules! pool_columns {
    () => {
        "id, name, algorithm, upstream_tls, upstream_sni, upstream_verify, hc_kind, hc_path, \
         hc_host, hc_expect_status, hc_interval_secs, hc_timeout_ms, hc_fail_threshold, \
         hc_success_threshold, connect_timeout_ms, read_timeout_ms, write_timeout_ms, \
         idle_timeout_ms, upstream_protocol, row_version"
    };
}

/// Linha de `pools`.
#[derive(sqlx::FromRow)]
struct PoolRow {
    id: Uuid,
    name: String,
    algorithm: String,
    upstream_tls: bool,
    upstream_sni: Option<String>,
    upstream_verify: bool,
    hc_kind: String,
    hc_path: String,
    hc_host: String,
    hc_expect_status: i32,
    hc_interval_secs: i32,
    hc_timeout_ms: i32,
    hc_fail_threshold: i32,
    hc_success_threshold: i32,
    connect_timeout_ms: i32,
    read_timeout_ms: i32,
    write_timeout_ms: i32,
    idle_timeout_ms: i32,
    upstream_protocol: String,
    row_version: i32,
}

impl PoolRow {
    /// Converte a linha e seus destinos no tipo de saída. Consome os argumentos.
    ///
    /// # Errors
    /// [`ApiError::Internal`] quando a linha tem valor fora das restrições do esquema.
    fn into_out(self, targets: Vec<Target>) -> Result<PoolOut, ApiError> {
        let algorithm = match self.algorithm.as_str() {
            "round_robin" => Algorithm::RoundRobin,
            "random" => Algorithm::Random,
            "ip_hash" => Algorithm::IpHash,
            other => {
                return Err(ApiError::internal(anyhow::anyhow!(
                    "algoritmo desconhecido: {other}"
                )));
            }
        };
        let params = HcParams {
            interval_secs: from_db(self.hc_interval_secs, "hc_interval_secs")?,
            timeout_ms: from_db(self.hc_timeout_ms, "hc_timeout_ms")?,
            fail_threshold: from_db(self.hc_fail_threshold, "hc_fail_threshold")?,
            success_threshold: from_db(self.hc_success_threshold, "hc_success_threshold")?,
        };
        let health_check = match self.hc_kind.as_str() {
            "none" => HealthCheck::None,
            "tcp" => HealthCheck::Tcp { params },
            "http" => HealthCheck::Http {
                params,
                path: self.hc_path,
                host: self.hc_host,
                expect_status: from_db(self.hc_expect_status, "hc_expect_status")?,
            },
            other => {
                return Err(ApiError::internal(anyhow::anyhow!(
                    "health check desconhecido: {other}"
                )));
            }
        };
        let protocol = match self.upstream_protocol.as_str() {
            "http1" => UpstreamProtocol::Http1,
            "http2" => UpstreamProtocol::Http2,
            other => {
                return Err(ApiError::internal(anyhow::anyhow!(
                    "protocolo desconhecido: {other}"
                )));
            }
        };
        Ok(PoolOut {
            id: self.id,
            name: self.name,
            algorithm,
            targets,
            upstream_tls: match (self.upstream_tls, self.upstream_sni) {
                (true, Some(sni)) => Some(UpstreamTls {
                    sni,
                    verify: self.upstream_verify,
                }),
                _ => None,
            },
            health_check,
            timeouts: Timeouts {
                connect_ms: from_db(self.connect_timeout_ms, "connect_timeout_ms")?,
                read_ms: from_db(self.read_timeout_ms, "read_timeout_ms")?,
                write_ms: from_db(self.write_timeout_ms, "write_timeout_ms")?,
                idle_ms: from_db(self.idle_timeout_ms, "idle_timeout_ms")?,
            },
            protocol,
            row_version: self.row_version,
        })
    }
}

/// Entrada validada, já nos tipos das colunas.
struct Validated {
    name: String,
    algorithm: &'static str,
    upstream_tls: bool,
    upstream_sni: Option<String>,
    upstream_verify: bool,
    hc_kind: &'static str,
    hc_path: String,
    hc_host: String,
    hc_expect_status: i32,
    hc_interval_secs: i32,
    hc_timeout_ms: i32,
    hc_fail_threshold: i32,
    hc_success_threshold: i32,
    connect_ms: i32,
    read_ms: i32,
    write_ms: i32,
    idle_ms: i32,
    upstream_protocol: &'static str,
    addresses: Vec<String>,
    weights: Vec<i32>,
    enabled: Vec<bool>,
}

/// Diz se `host` é um nome DNS com rótulos `a-z0-9-`. Não modifica o argumento.
fn is_dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// Normaliza e valida o endereço de um destino. Não modifica o argumento.
///
/// # Arguments
/// * `address` - `host:porta`; `host` é um IPv4, um IPv6 entre colchetes ou um nome DNS.
///
/// # Returns
/// O endereço em minúsculas, sem espaços nas pontas.
///
/// # Errors
/// Mensagem descrevendo o problema quando o formato, o host ou a porta são inválidos.
pub fn normalize_target_address(address: &str) -> Result<String, String> {
    let address = address.trim().to_ascii_lowercase();
    let (host, port) = address
        .rsplit_once(':')
        .ok_or_else(|| "esperado host:porta".to_owned())?;
    if !port.parse::<u16>().is_ok_and(|p| p > 0) {
        return Err("porta precisa estar entre 1 e 65535".to_owned());
    }
    let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => v6.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()),
        None => host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4()) || is_dns_name(host),
    };
    if !host_ok {
        return Err(
            "host precisa ser um IP ou um nome DNS com rótulos a-z, 0-9 e hífen".to_owned(),
        );
    }
    Ok(address)
}

/// Valida a entrada e a converte para os tipos das colunas. Não modifica o argumento.
///
/// # Errors
/// [`ApiError::Validation`] com a chave do primeiro campo inválido no formato de caminho
/// (`targets.0.address`, `health_check.params.timeout_ms`); `targets` quando a quantidade
/// de destinos está fora do limite.
fn validate(input: &PoolInput) -> Result<Validated, ApiError> {
    let name = validate_name(&input.name)?;
    if input.targets.is_empty() || input.targets.len() > MAX_TARGETS {
        return Err(ApiError::field(
            "targets",
            format!("o pool precisa de 1 a {MAX_TARGETS} destinos"),
        ));
    }
    let (mut addresses, mut weights, mut enabled) = (Vec::new(), Vec::new(), Vec::new());
    for (index, target) in input.targets.iter().enumerate() {
        let address_field = format!("targets.{index}.address");
        let address = normalize_target_address(&target.address).map_err(|reason| {
            ApiError::field(&address_field, format!("{}: {reason}", target.address))
        })?;
        if addresses.contains(&address) {
            return Err(ApiError::field(
                &address_field,
                format!("destino repetido: {address}"),
            ));
        }
        weights.push(in_range(
            &format!("targets.{index}.weight"),
            u32::from(target.weight),
            1,
            1000,
        )?);
        addresses.push(address);
        enabled.push(target.enabled);
    }
    let (upstream_tls, upstream_sni, upstream_verify) = match &input.upstream_tls {
        None => (false, None, true),
        Some(tls) => {
            let sni = tls.sni.trim().to_ascii_lowercase();
            if !is_dns_name(&sni) {
                return Err(ApiError::field(
                    "upstream_tls.sni",
                    "precisa ser um nome DNS",
                ));
            }
            (true, Some(sni), tls.verify)
        }
    };
    let none_params = HcParams {
        interval_secs: 5,
        timeout_ms: 2000,
        fail_threshold: 2,
        success_threshold: 1,
    };
    let (hc_kind, params, hc_path, hc_host, expect_status) = match &input.health_check {
        HealthCheck::None => ("none", &none_params, "/".to_owned(), String::new(), 200),
        HealthCheck::Tcp { params } => ("tcp", params, "/".to_owned(), String::new(), 200),
        HealthCheck::Http {
            params,
            path,
            host,
            expect_status,
        } => {
            if !path.starts_with('/') || path.contains(char::is_whitespace) {
                return Err(ApiError::field(
                    "health_check.path",
                    "precisa começar com / e não ter espaços",
                ));
            }
            if host.contains(char::is_whitespace) {
                return Err(ApiError::field("health_check.host", "não pode ter espaços"));
            }
            (
                "http",
                params,
                path.clone(),
                host.clone(),
                u32::from(*expect_status),
            )
        }
    };
    Ok(Validated {
        name,
        algorithm: match input.algorithm {
            Algorithm::RoundRobin => "round_robin",
            Algorithm::Random => "random",
            Algorithm::IpHash => "ip_hash",
        },
        upstream_tls,
        upstream_sni,
        upstream_verify,
        hc_kind,
        hc_path,
        hc_host,
        hc_expect_status: in_range("health_check.expect_status", expect_status, 100, 599)?,
        hc_interval_secs: in_range(
            "health_check.params.interval_secs",
            params.interval_secs,
            1,
            3600,
        )?,
        hc_timeout_ms: in_range(
            "health_check.params.timeout_ms",
            params.timeout_ms,
            100,
            60_000,
        )?,
        hc_fail_threshold: in_range(
            "health_check.params.fail_threshold",
            params.fail_threshold,
            1,
            100,
        )?,
        hc_success_threshold: in_range(
            "health_check.params.success_threshold",
            params.success_threshold,
            1,
            100,
        )?,
        connect_ms: in_range(
            "timeouts.connect_ms",
            input.timeouts.connect_ms,
            100,
            600_000,
        )?,
        read_ms: in_range("timeouts.read_ms", input.timeouts.read_ms, 100, 3_600_000)?,
        write_ms: in_range("timeouts.write_ms", input.timeouts.write_ms, 100, 3_600_000)?,
        idle_ms: in_range("timeouts.idle_ms", input.timeouts.idle_ms, 100, 3_600_000)?,
        upstream_protocol: match input.protocol {
            UpstreamProtocol::Http1 => "http1",
            UpstreamProtocol::Http2 => "http2",
        },
        addresses,
        weights,
        enabled,
    })
}

/// Lê os destinos de um conjunto de pools, agrupados por pool e em ordem de endereço.
///
/// Não altera dados. Executa uma consulta, qualquer que seja o número de pools.
///
/// # Errors
/// Erro do banco traduzido; [`ApiError::Internal`] com peso fora do intervalo.
async fn targets_of(
    conn: &mut PgConnection,
    ids: &[Uuid],
) -> Result<HashMap<Uuid, Vec<Target>>, ApiError> {
    let rows: Vec<(Uuid, String, i32, bool)> = sqlx::query_as(
        "SELECT pool_id, address, weight, enabled FROM pool_targets \
         WHERE pool_id = ANY($1) ORDER BY pool_id, address",
    )
    .bind(ids)
    .fetch_all(conn)
    .await?;
    let mut by_pool: HashMap<Uuid, Vec<Target>> = HashMap::new();
    for (pool_id, address, weight, enabled) in rows {
        by_pool.entry(pool_id).or_default().push(Target {
            address,
            weight: from_db(weight, "pool_targets.weight")?,
            enabled,
        });
    }
    Ok(by_pool)
}

/// Junta linhas de pool com seus destinos, preservando a ordem das linhas.
///
/// Não altera dados. Executa uma consulta para os destinos.
async fn assemble(conn: &mut PgConnection, rows: Vec<PoolRow>) -> Result<Vec<PoolOut>, ApiError> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let mut targets = targets_of(conn, &ids).await?;
    rows.into_iter()
        .map(|row| {
            let own = targets.remove(&row.id).unwrap_or_default();
            row.into_out(own)
        })
        .collect()
}

/// Lê um pool com seus destinos na conexão dada.
///
/// Não altera dados. Executa duas consultas.
///
/// # Returns
/// `None` quando o pool não existe.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn fetch(conn: &mut PgConnection, id: Uuid) -> Result<Option<PoolOut>, ApiError> {
    let row: Option<PoolRow> = sqlx::query_as(concat!(
        "SELECT ",
        pool_columns!(),
        " FROM pools WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(assemble(conn, vec![row]).await?.pop()),
    }
}

/// Lê os pools referenciados pela ação ou por uma regra de algum host habilitado, ou por
/// algum stream habilitado, em ordem de `id`.
///
/// Não altera dados. Executa duas consultas, qualquer que seja o número de pools.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn fetch_referenced(conn: &mut PgConnection) -> Result<Vec<PoolOut>, ApiError> {
    let rows: Vec<PoolRow> = sqlx::query_as(concat!(
        "SELECT ",
        pool_columns!(),
        " FROM pools WHERE id IN (SELECT pool_id FROM http_hosts WHERE enabled AND pool_id IS NOT NULL \
                                  UNION SELECT r.pool_id FROM http_host_rules r JOIN http_hosts h ON h.id = r.host_id \
                                        WHERE h.enabled AND r.pool_id IS NOT NULL \
                                  UNION SELECT pool_id FROM streams WHERE enabled) ORDER BY id"
    ))
    .fetch_all(&mut *conn)
    .await?;
    assemble(conn, rows).await
}

/// Lista pools em ordem de nome.
///
/// Não modifica o banco. Executa duas consultas, qualquer que seja o tamanho da página.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `page` - Paginação; o cursor é o nome do último item da página anterior.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn list(pool: &PgPool, page: &PageParams) -> Result<Page<PoolOut>, ApiError> {
    let mut conn = pool.acquire().await?;
    let rows: Vec<PoolRow> = sqlx::query_as(concat!(
        "SELECT ",
        pool_columns!(),
        " FROM pools WHERE ($1::text IS NULL OR name > $1) ORDER BY name LIMIT $2"
    ))
    .bind(&page.after)
    .bind(page.fetch_limit())
    .fetch_all(&mut *conn)
    .await?;
    let items = assemble(&mut conn, rows).await?;
    Ok(Page::from_rows(items, page, |p| p.name.clone()))
}

/// Lê um pool.
///
/// Não modifica o banco.
///
/// # Errors
/// [`ApiError::NotFound`] se não existe; erro do banco traduzido.
pub async fn get(pool: &PgPool, id: Uuid) -> Result<PoolOut, ApiError> {
    let mut conn = pool.acquire().await?;
    fetch(&mut conn, id).await?.ok_or(ApiError::NotFound)
}

/// Substitui todos os destinos de um pool dentro da transação corrente.
///
/// Apaga e reinsere as linhas de `pool_targets` do pool. Não modifica os argumentos.
async fn replace_targets(
    conn: &mut PgConnection,
    id: Uuid,
    v: &Validated,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM pool_targets WHERE pool_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO pool_targets (pool_id, address, weight, enabled) \
         SELECT $1, t.address, t.weight, t.enabled \
         FROM unnest($2::text[], $3::int4[], $4::bool[]) AS t(address, weight, enabled)",
    )
    .bind(id)
    .bind(&v.addresses)
    .bind(&v.weights)
    .bind(&v.enabled)
    .execute(conn)
    .await?;
    Ok(())
}

/// Cria um pool com seus destinos.
///
/// Numa transação de configuração: insere em `pools` e `pool_targets`, grava a auditoria
/// e avança a versão de configuração. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `input` - Dados do pool; `row_version` é ignorado.
///
/// # Returns
/// O pool criado.
///
/// # Errors
/// [`ApiError::Validation`] com entrada inválida; [`ApiError::Conflict`] com nome já
/// usado; erro do banco traduzido. Em qualquer erro nada é criado e a versão não avança.
pub async fn create(pool: &PgPool, actor: &Actor, input: &PoolInput) -> Result<PoolOut, ApiError> {
    let v = validate(input)?;
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO pools (name, algorithm, upstream_tls, upstream_sni, upstream_verify, hc_kind, \
           hc_path, hc_host, hc_expect_status, hc_interval_secs, hc_timeout_ms, hc_fail_threshold, \
           hc_success_threshold, connect_timeout_ms, read_timeout_ms, write_timeout_ms, idle_timeout_ms, \
           upstream_protocol) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18) \
         RETURNING id",
    )
    .bind(&v.name)
    .bind(v.algorithm)
    .bind(v.upstream_tls)
    .bind(&v.upstream_sni)
    .bind(v.upstream_verify)
    .bind(v.hc_kind)
    .bind(&v.hc_path)
    .bind(&v.hc_host)
    .bind(v.hc_expect_status)
    .bind(v.hc_interval_secs)
    .bind(v.hc_timeout_ms)
    .bind(v.hc_fail_threshold)
    .bind(v.hc_success_threshold)
    .bind(v.connect_ms)
    .bind(v.read_ms)
    .bind(v.write_ms)
    .bind(v.idle_ms)
    .bind(v.upstream_protocol)
    .fetch_one(tx.conn())
    .await?;
    replace_targets(tx.conn(), id, &v).await?;
    let out = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    tx.audit(AuditEntry::create("pool", id, &out)?);
    tx.commit().await?;
    Ok(out)
}

/// Altera um pool e substitui todos os seus destinos.
///
/// Numa transação de configuração: atualiza `pools` (incrementando `row_version`),
/// substitui `pool_targets`, grava a auditoria e avança a versão de configuração. Não
/// modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `id` - Pool a alterar.
/// * `input` - Novo estado; `row_version` é obrigatório e precisa ser o valor atual.
///
/// # Returns
/// O pool depois da alteração.
///
/// # Errors
/// [`ApiError::Validation`] com entrada inválida ou sem `row_version`;
/// [`ApiError::NotFound`] se o pool não existe; [`ApiError::Conflict`] com `row_version`
/// desatualizado ou nome já usado; erro do banco traduzido. Em qualquer erro nada é
/// alterado e a versão não avança.
pub async fn update(
    pool: &PgPool,
    actor: &Actor,
    id: Uuid,
    input: &PoolInput,
) -> Result<PoolOut, ApiError> {
    let v = validate(input)?;
    let row_version = require_row_version(input.row_version)?;
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    let updated = sqlx::query(
        "UPDATE pools SET name = $3, algorithm = $4, upstream_tls = $5, upstream_sni = $6, \
           upstream_verify = $7, hc_kind = $8, hc_path = $9, hc_host = $10, hc_expect_status = $11, \
           hc_interval_secs = $12, hc_timeout_ms = $13, hc_fail_threshold = $14, \
           hc_success_threshold = $15, connect_timeout_ms = $16, read_timeout_ms = $17, \
           write_timeout_ms = $18, idle_timeout_ms = $19, upstream_protocol = $20, \
           row_version = row_version + 1 \
         WHERE id = $1 AND row_version = $2",
    )
    .bind(id)
    .bind(row_version)
    .bind(&v.name)
    .bind(v.algorithm)
    .bind(v.upstream_tls)
    .bind(&v.upstream_sni)
    .bind(v.upstream_verify)
    .bind(v.hc_kind)
    .bind(&v.hc_path)
    .bind(&v.hc_host)
    .bind(v.hc_expect_status)
    .bind(v.hc_interval_secs)
    .bind(v.hc_timeout_ms)
    .bind(v.hc_fail_threshold)
    .bind(v.hc_success_threshold)
    .bind(v.connect_ms)
    .bind(v.read_ms)
    .bind(v.write_ms)
    .bind(v.idle_ms)
    .bind(v.upstream_protocol)
    .execute(tx.conn())
    .await?;
    if updated.rows_affected() == 0 {
        return Err(stale_row());
    }
    replace_targets(tx.conn(), id, &v).await?;
    let after = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    tx.audit(AuditEntry::update("pool", id, &before, &after)?);
    tx.commit().await?;
    Ok(after)
}

/// Lê a saúde de um pool no último relatório de cada instância.
///
/// Não modifica o banco. Executa duas consultas, qualquer que seja o número de
/// instâncias; `online` é avaliado pelo relógio do banco.
///
/// # Errors
/// [`ApiError::NotFound`] se o pool não existe; erro do banco traduzido.
pub async fn health(pool: &PgPool, id: Uuid) -> Result<PoolHealth, ApiError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pools WHERE id = $1)")
        .bind(id)
        .fetch_one(pool)
        .await?;
    if !exists {
        return Err(ApiError::NotFound);
    }
    let edges: Vec<EdgePoolHealth> = sqlx::query_as(
        "SELECT e.id AS edge_id, e.name AS edge_name, \
                COALESCE(s.received_at > now() - interval '30 seconds', false) AS online, \
                COALESCE((SELECT p -> 'backends' FROM jsonb_array_elements(s.report -> 'pools') p \
                           WHERE p ->> 'pool_id' = $1 LIMIT 1), '[]'::jsonb) AS backends \
         FROM edges e LEFT JOIN edge_status s ON s.edge_id = e.id \
         ORDER BY e.name",
    )
    .bind(id.to_string())
    .fetch_all(pool)
    .await?;
    Ok(PoolHealth { edges })
}

/// Remove um pool e, por cascata, seus destinos.
///
/// Numa transação de configuração: apaga de `pools`, grava a auditoria e avança a versão
/// de configuração. Não modifica os argumentos.
///
/// # Errors
/// [`ApiError::NotFound`] se o pool não existe; [`ApiError::InUse`] se algum host, regra
/// de host ou stream o referencia; erro do banco traduzido. Em qualquer erro nada é removido e a
/// versão não avança.
pub async fn delete(pool: &PgPool, actor: &Actor, id: Uuid) -> Result<(), ApiError> {
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    sqlx::query("DELETE FROM pools WHERE id = $1")
        .bind(id)
        .execute(tx.conn())
        .await?;
    tx.audit(AuditEntry::delete("pool", id, &before)?);
    tx.commit().await?;
    Ok(())
}

/// Drena ou reativa um destino de um pool.
///
/// Numa transação de configuração: altera `pool_targets.enabled`, incrementa o
/// `row_version` do pool, grava a auditoria e avança a versão de configuração. Não
/// modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `id` - Pool dono do destino.
/// * `patch` - Endereço do destino e o novo estado.
///
/// # Returns
/// O pool depois da alteração.
///
/// # Errors
/// [`ApiError::NotFound`] se o pool ou o destino não existe; erro do banco traduzido. Em
/// qualquer erro nada é alterado e a versão não avança.
pub async fn set_target_enabled(
    pool: &PgPool,
    actor: &Actor,
    id: Uuid,
    patch: &TargetPatch,
) -> Result<PoolOut, ApiError> {
    let address = patch.address.trim().to_ascii_lowercase();
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    let updated =
        sqlx::query("UPDATE pool_targets SET enabled = $3 WHERE pool_id = $1 AND address = $2")
            .bind(id)
            .bind(&address)
            .bind(patch.enabled)
            .execute(tx.conn())
            .await?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    sqlx::query("UPDATE pools SET row_version = row_version + 1 WHERE id = $1")
        .bind(id)
        .execute(tx.conn())
        .await?;
    let after = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    tx.audit(AuditEntry::update("pool", id, &before, &after)?);
    tx.commit().await?;
    Ok(after)
}

/// `GET pools`.
async fn list_handler(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<PoolOut>>, ApiError> {
    list(&state.db, &query.resolve()?).await.map(Json)
}

/// `POST pools`.
async fn create_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiJson(input): ApiJson<PoolInput>,
) -> Result<(StatusCode, Json<PoolOut>), ApiError> {
    let out = create(&state.db, &current.user.actor(), &input).await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// `GET pools/{id}`.
async fn get_handler(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<PoolOut>, ApiError> {
    get(&state.db, id).await.map(Json)
}

/// `PUT pools/{id}`.
async fn update_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<PoolInput>,
) -> Result<Json<PoolOut>, ApiError> {
    update(&state.db, &current.user.actor(), id, &input)
        .await
        .map(Json)
}

/// `DELETE pools/{id}`.
async fn delete_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    delete(&state.db, &current.user.actor(), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PATCH pools/{id}/targets`.
async fn target_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<TargetPatch>,
) -> Result<Json<PoolOut>, ApiError> {
    set_target_enabled(&state.db, &current.user.actor(), id, &input)
        .await
        .map(Json)
}

/// `GET pools/{id}/health`.
async fn health_handler(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<PoolHealth>, ApiError> {
    health(&state.db, id).await.map(Json)
}

/// Rotas de pools. Não modifica estado.
///
/// # Returns
/// Roteador com `GET/POST /pools`, `GET/PUT/DELETE /pools/{id}`,
/// `PATCH /pools/{id}/targets` e `GET /pools/{id}/health`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/pools", routing::get(list_handler).post(create_handler))
        .route(
            "/pools/{id}",
            routing::get(get_handler)
                .put(update_handler)
                .delete(delete_handler),
        )
        .route("/pools/{id}/targets", patch(target_handler))
        .route("/pools/{id}/health", routing::get(health_handler))
}
