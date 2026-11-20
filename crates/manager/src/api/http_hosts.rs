//! Hosts HTTP: conjuntos de domínios com proxy para um pool ou redirecionamento.

use std::collections::HashMap;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use pms_contract::{HostAction, PathMatchKind, PathRule, domain_matches};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::AppState;
use crate::api::certificates::normalize_domains;
use crate::api::{ApiJson, ApiPath, ApiQuery, from_db, require_row_version, stale_row};
use crate::audit::{Actor, AuditEntry};
use crate::auth::CurrentUser;
use crate::db::{ConfigTx, Page, PageParams, PageQuery};
use crate::error::ApiError;

/// Maior número de domínios de um host.
pub const MAX_DOMAINS: usize = 50;

/// Maior número de regras por caminho de um host.
pub const MAX_RULES: usize = 50;

/// Maior comprimento, em caracteres, do caminho de uma regra e do destino de um
/// redirecionamento.
pub const MAX_PATH_LEN: usize = 2048;

/// Host como a API o devolve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HttpHostOut {
    /// Identificador estável.
    pub id: Uuid,
    /// Domínios atendidos, normalizados, em ordem alfabética; nunca vazio.
    pub domains: Vec<String>,
    /// O que fazer com a requisição.
    pub action: HostAction,
    /// Certificado servido para os domínios.
    pub certificate_id: Option<Uuid>,
    /// Redireciona HTTP para HTTPS.
    pub force_https: bool,
    /// Envia `Strict-Transport-Security` nas respostas HTTPS.
    pub hsts: bool,
    /// Lista de acesso aplicada antes da ação.
    pub access_list_id: Option<Uuid>,
    /// Túnel que publica o host; `None` publica pela porta aberta.
    pub tunnel_id: Option<Uuid>,
    /// Regras por caminho, na ordem de avaliação; a primeira que casa define a ação e,
    /// sem nenhuma, vale `action`.
    pub rules: Vec<PathRule>,
    /// `false` mantém o cadastro fora do snapshot.
    pub enabled: bool,
    /// Versão da linha, exigida na edição.
    pub row_version: i32,
    /// Momento da criação, pelo relógio do banco.
    pub created_at: DateTime<Utc>,
    /// Momento da última alteração, pelo relógio do banco.
    pub updated_at: DateTime<Utc>,
}

/// Corpo de `POST http-hosts` e `PUT http-hosts/{id}`.
#[derive(Debug, Clone, Deserialize)]
pub struct HttpHostInput {
    /// De 1 a 50 domínios, sem repetição; cada domínio pertence a um único host.
    pub domains: Vec<String>,
    /// O que fazer com a requisição.
    pub action: HostAction,
    /// Certificado servido; cada domínio do host precisa ser coberto por ele.
    #[serde(default)]
    pub certificate_id: Option<Uuid>,
    /// Redireciona HTTP para HTTPS; exige certificado.
    #[serde(default)]
    pub force_https: bool,
    /// Envia `Strict-Transport-Security`; exige `force_https`.
    #[serde(default)]
    pub hsts: bool,
    /// Lista de acesso aplicada antes da ação.
    #[serde(default)]
    pub access_list_id: Option<Uuid>,
    /// Túnel que publica o host, só pela Cloudflare; ausente ou `null` publica pela porta
    /// aberta. Recusado com domínio curinga e com túnel em remoção.
    #[serde(default)]
    pub tunnel_id: Option<Uuid>,
    /// Até 50 regras por caminho, na ordem de avaliação, sem par (`match_kind`, `path`)
    /// repetido; ausente vale nenhuma.
    #[serde(default)]
    pub rules: Vec<PathRule>,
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

/// Colunas de `http_hosts` lidas por [`HostRow`], na ordem do `SELECT`.
macro_rules! host_columns {
    () => {
        "h.id, h.kind, h.pool_id, h.preserve_host, h.redirect_target, h.redirect_status, \
         h.redirect_preserve_path, h.certificate_id, h.force_https, h.hsts, h.access_list_id, \
         h.tunnel_id, h.enabled, h.row_version, h.created_at, h.updated_at"
    };
}

/// Linha de `http_hosts`.
#[derive(sqlx::FromRow)]
struct HostRow {
    id: Uuid,
    kind: String,
    pool_id: Option<Uuid>,
    preserve_host: bool,
    redirect_target: Option<String>,
    redirect_status: Option<i32>,
    redirect_preserve_path: bool,
    certificate_id: Option<Uuid>,
    force_https: bool,
    hsts: bool,
    access_list_id: Option<Uuid>,
    tunnel_id: Option<Uuid>,
    enabled: bool,
    row_version: i32,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// Monta a ação a partir das colunas de ação de `http_hosts` ou `http_host_rules`.
///
/// Não modifica nada; consome `redirect_target`.
///
/// # Arguments
/// * `owner` - Descrição da linha, usada só na mensagem de erro.
/// * `kind` - Coluna `kind`.
/// * `pool_id` - Coluna `pool_id`.
/// * `preserve_host` - Coluna `preserve_host`.
/// * `redirect_target` - Coluna `redirect_target`.
/// * `redirect_status` - Coluna `redirect_status`.
/// * `redirect_preserve_path` - Coluna `redirect_preserve_path`.
///
/// # Errors
/// [`ApiError::Internal`] quando as colunas violam as restrições do esquema.
fn action_from_columns(
    owner: &dyn std::fmt::Display,
    kind: &str,
    pool_id: Option<Uuid>,
    preserve_host: bool,
    redirect_target: Option<String>,
    redirect_status: Option<i32>,
    redirect_preserve_path: bool,
) -> Result<HostAction, ApiError> {
    match (kind, pool_id, redirect_target, redirect_status) {
        ("proxy", Some(pool_id), _, _) => Ok(HostAction::Proxy {
            pool_id,
            preserve_host,
        }),
        ("redirect", _, Some(target), Some(status)) => Ok(HostAction::Redirect {
            target,
            status: from_db(status, "redirect_status")?,
            preserve_path: redirect_preserve_path,
        }),
        (kind, ..) => Err(ApiError::internal(anyhow::anyhow!(
            "{owner} inconsistente (kind = {kind})"
        ))),
    }
}

impl HostRow {
    /// Converte a linha, seus domínios e suas regras no tipo de saída. Consome os
    /// argumentos.
    ///
    /// # Errors
    /// [`ApiError::Internal`] quando a linha viola as restrições do esquema.
    fn into_out(self, domains: Vec<String>, rules: Vec<PathRule>) -> Result<HttpHostOut, ApiError> {
        let action = action_from_columns(
            &format_args!("host {}", self.id),
            &self.kind,
            self.pool_id,
            self.preserve_host,
            self.redirect_target,
            self.redirect_status,
            self.redirect_preserve_path,
        )?;
        Ok(HttpHostOut {
            id: self.id,
            domains,
            action,
            certificate_id: self.certificate_id,
            force_https: self.force_https,
            hsts: self.hsts,
            access_list_id: self.access_list_id,
            tunnel_id: self.tunnel_id,
            rules,
            enabled: self.enabled,
            row_version: self.row_version,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// Linha de `http_host_rules`.
#[derive(sqlx::FromRow)]
struct RuleRow {
    host_id: Uuid,
    position: i32,
    match_kind: String,
    path: String,
    kind: String,
    pool_id: Option<Uuid>,
    preserve_host: bool,
    redirect_target: Option<String>,
    redirect_status: Option<i32>,
    redirect_preserve_path: bool,
}

impl RuleRow {
    /// Converte a linha numa regra. Consome a linha.
    ///
    /// # Errors
    /// [`ApiError::Internal`] quando a linha viola as restrições do esquema.
    fn into_rule(self) -> Result<PathRule, ApiError> {
        let match_kind = match self.match_kind.as_str() {
            "exact" => PathMatchKind::Exact,
            "prefix" => PathMatchKind::Prefix,
            other => {
                return Err(ApiError::internal(anyhow::anyhow!(
                    "regra {} do host {}: comparação desconhecida: {other}",
                    self.position,
                    self.host_id
                )));
            }
        };
        let action = action_from_columns(
            &format_args!("regra {} do host {}", self.position, self.host_id),
            &self.kind,
            self.pool_id,
            self.preserve_host,
            self.redirect_target,
            self.redirect_status,
            self.redirect_preserve_path,
        )?;
        Ok(PathRule {
            match_kind,
            path: self.path,
            action,
        })
    }
}

/// Ação validada, já nos tipos das colunas de ação de `http_hosts` e `http_host_rules`.
struct ValidatedAction {
    kind: &'static str,
    pool_id: Option<Uuid>,
    preserve_host: bool,
    redirect_target: Option<String>,
    redirect_status: Option<i32>,
    redirect_preserve_path: bool,
}

/// Regra validada, já nos tipos das colunas de `http_host_rules`.
struct ValidatedRule {
    match_kind: &'static str,
    path: String,
    action: ValidatedAction,
}

/// Entrada validada, já nos tipos das colunas.
struct Validated {
    domains: Vec<String>,
    action: ValidatedAction,
    rules: Vec<ValidatedRule>,
}

/// Diz se `c` é proibido em caminhos e destinos: espaço em branco ou caractere de
/// controle. Não modifica nada.
fn is_forbidden_char(c: char) -> bool {
    c.is_whitespace() || c.is_control()
}

/// Valida o destino de um redirecionamento: `http(s)://autoridade` com caminho opcional
/// iniciado por `/`, ou só um caminho iniciado por `/` e não por `//`; até
/// [`MAX_PATH_LEN`] caracteres, sem espaço nem caractere de controle. Não modifica o
/// argumento.
///
/// # Returns
/// `None` quando o destino é inválido; `Some(true)` quando ele tem caminho (todo destino
/// só de caminho tem), `Some(false)` quando é só `http(s)://autoridade`.
fn redirect_target_has_path(target: &str) -> Option<bool> {
    if target.is_empty()
        || target.chars().count() > MAX_PATH_LEN
        || target.chars().any(is_forbidden_char)
    {
        return None;
    }
    if target.starts_with('/') {
        return (!target.starts_with("//")).then_some(true);
    }
    let rest = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))?;
    let (authority, path) = match rest.find('/') {
        Some(slash) => rest.split_at(slash),
        None => (rest, ""),
    };
    let authority_ok = !authority.is_empty()
        && authority.len() <= 255
        && !authority.starts_with(':')
        && authority
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    authority_ok.then_some(!path.is_empty())
}

/// Valida uma ação e a converte para os tipos das colunas. Não modifica os argumentos.
///
/// # Arguments
/// * `prefix` - Caminho do campo da ação na entrada (`action` ou `rules.{i}.action`),
///   usado nas chaves de erro.
/// * `action` - Ação a validar.
///
/// # Errors
/// [`ApiError::Validation`] em `{prefix}.target` com destino inválido, em
/// `{prefix}.status` com status diferente de 301, 302, 307 e 308, e em
/// `{prefix}.preserve_path` com `preserve_path` verdadeiro e destino com caminho.
fn validate_action(prefix: &str, action: &HostAction) -> Result<ValidatedAction, ApiError> {
    Ok(match action {
        HostAction::Proxy {
            pool_id,
            preserve_host,
        } => ValidatedAction {
            kind: "proxy",
            pool_id: Some(*pool_id),
            preserve_host: *preserve_host,
            redirect_target: None,
            redirect_status: None,
            redirect_preserve_path: true,
        },
        HostAction::Redirect {
            target,
            status,
            preserve_path,
        } => {
            let target = target.trim();
            let Some(has_path) = redirect_target_has_path(target) else {
                return Err(ApiError::field(
                    &format!("{prefix}.target"),
                    format!(
                        "precisa ser http(s)://autoridade, com caminho opcional iniciado por /, \
                         ou só um caminho iniciado por / (não //); sem espaços, até \
                         {MAX_PATH_LEN} caracteres"
                    ),
                ));
            };
            if !matches!(status, 301 | 302 | 307 | 308) {
                return Err(ApiError::field(
                    &format!("{prefix}.status"),
                    "precisa ser 301, 302, 307 ou 308",
                ));
            }
            if *preserve_path && has_path {
                return Err(ApiError::field(
                    &format!("{prefix}.preserve_path"),
                    "só pode ser verdadeiro com destino sem caminho",
                ));
            }
            ValidatedAction {
                kind: "redirect",
                pool_id: None,
                preserve_host: true,
                redirect_target: Some(target.to_owned()),
                redirect_status: Some(i32::from(*status)),
                redirect_preserve_path: *preserve_path,
            }
        }
    })
}

/// Valida as regras por caminho e as converte para os tipos das colunas. Não modifica o
/// argumento.
///
/// # Errors
/// [`ApiError::Validation`] em `rules` com mais de [`MAX_RULES`] regras; em
/// `rules.{i}.path` com caminho que não começa com `/`, passa de [`MAX_PATH_LEN`]
/// caracteres ou tem espaço, controle, `?` ou `#`, ou com par (`match_kind`, `path`) já
/// usado por uma regra anterior; os de [`validate_action`] com prefixo
/// `rules.{i}.action`.
fn validate_rules(rules: &[PathRule]) -> Result<Vec<ValidatedRule>, ApiError> {
    if rules.len() > MAX_RULES {
        return Err(ApiError::field(
            "rules",
            format!("o host aceita no máximo {MAX_RULES} regras"),
        ));
    }
    let mut out: Vec<ValidatedRule> = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        let path_field = format!("rules.{index}.path");
        let path = &rule.path;
        if !path.starts_with('/')
            || path.chars().count() > MAX_PATH_LEN
            || path
                .chars()
                .any(|c| is_forbidden_char(c) || matches!(c, '?' | '#'))
        {
            return Err(ApiError::field(
                &path_field,
                format!(
                    "precisa começar com /, ter até {MAX_PATH_LEN} caracteres e não ter \
                     espaços, ? nem #"
                ),
            ));
        }
        let match_kind = match rule.match_kind {
            PathMatchKind::Exact => "exact",
            PathMatchKind::Prefix => "prefix",
        };
        if out
            .iter()
            .any(|prev| prev.match_kind == match_kind && prev.path == *path)
        {
            return Err(ApiError::field(
                &path_field,
                "outra regra do host já usa a mesma comparação e o mesmo caminho",
            ));
        }
        let action = validate_action(&format!("rules.{index}.action"), &rule.action)?;
        out.push(ValidatedRule {
            match_kind,
            path: path.clone(),
            action,
        });
    }
    Ok(out)
}

/// Valida a entrada e a converte para os tipos das colunas. Não modifica o argumento.
///
/// # Errors
/// [`ApiError::Validation`] em `domains`; em `tunnel_id` quando o host tem túnel e algum
/// domínio curinga; os de [`validate_action`] com prefixo `action`; os de
/// [`validate_rules`].
fn validate(input: &HttpHostInput) -> Result<Validated, ApiError> {
    let domains = normalize_domains(&input.domains, MAX_DOMAINS)?;
    if input.tunnel_id.is_some() && domains.iter().any(|d| d.starts_with("*.")) {
        return Err(ApiError::field(
            "tunnel_id",
            "host com domínio curinga não pode ser publicado por túnel",
        ));
    }
    let action = validate_action("action", &input.action)?;
    let rules = validate_rules(&input.rules)?;
    Ok(Validated {
        domains,
        action,
        rules,
    })
}

/// Confere, dentro da transação de configuração, que as entidades referenciadas (pool da
/// ação, pools das regras, certificado, lista de acesso e túnel) existem, que o túnel não
/// está em remoção e que o certificado cobre todos os domínios. Não altera dados. Executa
/// uma consulta, qualquer que seja o número de regras.
///
/// # Errors
/// [`ApiError::Validation`] no campo da referência inexistente (`action.pool_id`,
/// `rules.{i}.action.pool_id` da primeira regra com pool inexistente, `access_list_id`,
/// `tunnel_id`, `certificate_id`), em `tunnel_id` com túnel em remoção, ou em
/// `certificate_id` quando algum domínio do host não casa com nenhum domínio do
/// certificado; erro do banco traduzido.
async fn check_references(
    conn: &mut PgConnection,
    input: &HttpHostInput,
    v: &Validated,
) -> Result<(), ApiError> {
    let rule_pools: Vec<Uuid> = v.rules.iter().filter_map(|r| r.action.pool_id).collect();
    let (pool_ok, cert_domains, access_list_ok, missing_rule_pools, tunnel_ok): (
        bool,
        Option<Vec<String>>,
        bool,
        Vec<Uuid>,
        bool,
    ) = sqlx::query_as(
        "SELECT ($1::uuid IS NULL OR EXISTS (SELECT 1 FROM pools WHERE id = $1)), \
            (SELECT domains FROM certificates WHERE id = $2), \
            ($3::uuid IS NULL OR EXISTS (SELECT 1 FROM access_lists WHERE id = $3)), \
            ARRAY(SELECT u FROM unnest($4::uuid[]) AS u \
                  WHERE NOT EXISTS (SELECT 1 FROM pools WHERE id = u)), \
            ($5::uuid IS NULL OR EXISTS (SELECT 1 FROM tunnels WHERE id = $5 AND NOT deleting))",
    )
    .bind(v.action.pool_id)
    .bind(input.certificate_id)
    .bind(input.access_list_id)
    .bind(&rule_pools)
    .bind(input.tunnel_id)
    .fetch_one(conn)
    .await?;
    if !pool_ok {
        return Err(ApiError::field("action.pool_id", "pool inexistente"));
    }
    let missing_rule = v.rules.iter().position(|r| {
        r.action
            .pool_id
            .is_some_and(|id| missing_rule_pools.contains(&id))
    });
    if let Some(index) = missing_rule {
        return Err(ApiError::field(
            &format!("rules.{index}.action.pool_id"),
            "pool inexistente",
        ));
    }
    if !access_list_ok {
        return Err(ApiError::field(
            "access_list_id",
            "lista de acesso inexistente",
        ));
    }
    if !tunnel_ok {
        return Err(ApiError::field(
            "tunnel_id",
            "túnel inexistente ou em remoção",
        ));
    }
    if input.certificate_id.is_some() {
        let cert_domains = cert_domains
            .ok_or_else(|| ApiError::field("certificate_id", "certificado inexistente"))?;
        let uncovered = v.domains.iter().find(|domain| {
            !cert_domains
                .iter()
                .any(|pattern| domain_matches(pattern, domain))
        });
        if let Some(domain) = uncovered {
            return Err(ApiError::field(
                "certificate_id",
                format!("o certificado não cobre o domínio {domain}"),
            ));
        }
    }
    Ok(())
}

/// Junta linhas de host com seus domínios e suas regras, preservando a ordem das linhas.
///
/// Não altera dados. Executa duas consultas, qualquer que seja o número de hosts.
///
/// # Errors
/// Erro do banco traduzido; [`ApiError::Internal`] quando uma linha viola as restrições do
/// esquema.
async fn assemble(
    conn: &mut PgConnection,
    rows: Vec<HostRow>,
) -> Result<Vec<HttpHostOut>, ApiError> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let domains: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT host_id, domain FROM http_host_domains WHERE host_id = ANY($1) ORDER BY host_id, domain",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?;
    let rule_rows: Vec<RuleRow> = sqlx::query_as(
        "SELECT host_id, position, match_kind, path, kind, pool_id, preserve_host, \
           redirect_target, redirect_status, redirect_preserve_path \
         FROM http_host_rules WHERE host_id = ANY($1) ORDER BY host_id, position",
    )
    .bind(&ids)
    .fetch_all(conn)
    .await?;
    let mut by_host: HashMap<Uuid, Vec<String>> = HashMap::new();
    for (host_id, domain) in domains {
        by_host.entry(host_id).or_default().push(domain);
    }
    let mut rules_by_host: HashMap<Uuid, Vec<PathRule>> = HashMap::new();
    for rule in rule_rows {
        let host_id = rule.host_id;
        rules_by_host
            .entry(host_id)
            .or_default()
            .push(rule.into_rule()?);
    }
    rows.into_iter()
        .map(|row| {
            let own = by_host.remove(&row.id).unwrap_or_default();
            let rules = rules_by_host.remove(&row.id).unwrap_or_default();
            row.into_out(own, rules)
        })
        .collect()
}

/// Lê um host com seus domínios e suas regras na conexão dada.
///
/// Não altera dados. Executa três consultas.
///
/// # Returns
/// `None` quando o host não existe.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn fetch(conn: &mut PgConnection, id: Uuid) -> Result<Option<HttpHostOut>, ApiError> {
    let row: Option<HostRow> = sqlx::query_as(concat!(
        "SELECT ",
        host_columns!(),
        " FROM http_hosts h WHERE h.id = $1"
    ))
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(assemble(conn, vec![row]).await?.pop()),
    }
}

/// Lê os hosts habilitados, com domínios e regras, em ordem de `id`.
///
/// Não altera dados. Executa três consultas, qualquer que seja o número de hosts.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn fetch_enabled(conn: &mut PgConnection) -> Result<Vec<HttpHostOut>, ApiError> {
    let rows: Vec<HostRow> = sqlx::query_as(concat!(
        "SELECT ",
        host_columns!(),
        " FROM http_hosts h WHERE h.enabled ORDER BY h.id"
    ))
    .fetch_all(&mut *conn)
    .await?;
    assemble(conn, rows).await
}

/// Lista hosts em ordem do primeiro domínio de cada um.
///
/// Não modifica o banco. Executa três consultas, qualquer que seja o tamanho da página.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `page` - Paginação; o cursor é o primeiro domínio do último item da página anterior.
///
/// # Errors
/// Erro do banco traduzido.
pub async fn list(pool: &PgPool, page: &PageParams) -> Result<Page<HttpHostOut>, ApiError> {
    let mut conn = pool.acquire().await?;
    let rows: Vec<HostRow> = sqlx::query_as(concat!(
        "SELECT ",
        host_columns!(),
        " FROM http_hosts h \
          JOIN (SELECT host_id, min(domain) AS first_domain FROM http_host_domains GROUP BY host_id) d \
            ON d.host_id = h.id \
          WHERE ($1::text IS NULL OR d.first_domain > $1) ORDER BY d.first_domain LIMIT $2"
    ))
    .bind(&page.after)
    .bind(page.fetch_limit())
    .fetch_all(&mut *conn)
    .await?;
    let items = assemble(&mut conn, rows).await?;
    Ok(Page::from_rows(items, page, |h| {
        h.domains.first().cloned().unwrap_or_default()
    }))
}

/// Lê um host.
///
/// Não modifica o banco.
///
/// # Errors
/// [`ApiError::NotFound`] se não existe; erro do banco traduzido.
pub async fn get(pool: &PgPool, id: Uuid) -> Result<HttpHostOut, ApiError> {
    let mut conn = pool.acquire().await?;
    fetch(&mut conn, id).await?.ok_or(ApiError::NotFound)
}

/// Substitui os domínios de um host dentro da transação corrente.
///
/// Apaga e reinsere as linhas de `http_host_domains` do host.
async fn replace_domains(
    conn: &mut PgConnection,
    id: Uuid,
    domains: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM http_host_domains WHERE host_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO http_host_domains (domain, host_id) SELECT d, $1 FROM unnest($2::text[]) AS d",
    )
    .bind(id)
    .bind(domains)
    .execute(conn)
    .await?;
    Ok(())
}

/// Substitui as regras de um host dentro da transação corrente.
///
/// Apaga as linhas de `http_host_rules` do host e insere as novas numa instrução, com
/// `position` igual ao índice em `rules`. Não modifica os argumentos.
///
/// # Errors
/// Erro do banco; `23503` quando um pool referenciado deixou de existir. Em erro, a
/// transação precisa ser desfeita.
async fn replace_rules(
    conn: &mut PgConnection,
    id: Uuid,
    rules: &[ValidatedRule],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM http_host_rules WHERE host_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    if rules.is_empty() {
        return Ok(());
    }
    let positions: Vec<i32> = (0..rules.len())
        .map(|i| i32::try_from(i).unwrap_or(i32::MAX))
        .collect();
    let match_kinds: Vec<&str> = rules.iter().map(|r| r.match_kind).collect();
    let paths: Vec<&str> = rules.iter().map(|r| r.path.as_str()).collect();
    let kinds: Vec<&str> = rules.iter().map(|r| r.action.kind).collect();
    let pool_ids: Vec<Option<Uuid>> = rules.iter().map(|r| r.action.pool_id).collect();
    let preserve_hosts: Vec<bool> = rules.iter().map(|r| r.action.preserve_host).collect();
    let targets: Vec<Option<&str>> = rules
        .iter()
        .map(|r| r.action.redirect_target.as_deref())
        .collect();
    let statuses: Vec<Option<i32>> = rules.iter().map(|r| r.action.redirect_status).collect();
    let preserve_paths: Vec<bool> = rules
        .iter()
        .map(|r| r.action.redirect_preserve_path)
        .collect();
    sqlx::query(
        "INSERT INTO http_host_rules (host_id, position, match_kind, path, kind, pool_id, \
           preserve_host, redirect_target, redirect_status, redirect_preserve_path) \
         SELECT $1, r.position, r.match_kind, r.path, r.kind, r.pool_id, r.preserve_host, \
           r.redirect_target, r.redirect_status, r.redirect_preserve_path \
         FROM unnest($2::int4[], $3::text[], $4::text[], $5::text[], $6::uuid[], $7::bool[], \
           $8::text[], $9::int4[], $10::bool[]) \
           AS r(position, match_kind, path, kind, pool_id, preserve_host, redirect_target, \
             redirect_status, redirect_preserve_path)",
    )
    .bind(id)
    .bind(&positions)
    .bind(&match_kinds)
    .bind(&paths)
    .bind(&kinds)
    .bind(&pool_ids)
    .bind(&preserve_hosts)
    .bind(&targets)
    .bind(&statuses)
    .bind(&preserve_paths)
    .execute(conn)
    .await?;
    Ok(())
}

/// Adianta para agora a próxima sincronização dos túneis dados, para a mudança de um host
/// chegar à Cloudflare sem esperar o intervalo.
///
/// Atualiza `tunnels.next_attempt_at` na transação corrente, depois das linhas de host; não
/// faz nada sem túnel. Não modifica o argumento.
///
/// # Errors
/// Erro do banco; a transação precisa ser desfeita.
async fn wake_tunnels(conn: &mut PgConnection, ids: &[Option<Uuid>]) -> Result<(), sqlx::Error> {
    let mut ids: Vec<Uuid> = ids.iter().flatten().copied().collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE tunnels SET next_attempt_at = now() WHERE id = ANY($1) AND next_attempt_at > now()",
    )
    .bind(&ids)
    .execute(conn)
    .await?;
    Ok(())
}

/// Cria um host.
///
/// Numa transação de configuração: insere em `http_hosts`, `http_host_domains` e
/// `http_host_rules`, adianta a sincronização do túnel do host, grava a auditoria e avança
/// a versão de configuração. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `input` - Dados do host; `row_version` é ignorado.
///
/// # Returns
/// O host criado.
///
/// # Errors
/// [`ApiError::Validation`] com domínio inválido ou repetido na entrada, ação inválida,
/// regra inválida ou repetida, mais de 50 regras, referência inexistente (inclusive o
/// pool de uma regra), túnel em remoção, túnel com domínio curinga, certificado que não
/// cobre os domínios, `force_https` sem certificado ou `hsts` sem `force_https`; [`ApiError::Conflict`] quando um domínio já
/// pertence a outro host; erro do banco traduzido. Em qualquer erro nada é criado e a
/// versão não avança.
pub async fn create(
    pool: &PgPool,
    actor: &Actor,
    input: &HttpHostInput,
) -> Result<HttpHostOut, ApiError> {
    let v = validate(input)?;
    let mut tx = ConfigTx::begin(pool, actor).await?;
    check_references(tx.conn(), input, &v).await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO http_hosts (kind, pool_id, preserve_host, redirect_target, redirect_status, \
           redirect_preserve_path, certificate_id, force_https, hsts, access_list_id, enabled, \
           tunnel_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id",
    )
    .bind(v.action.kind)
    .bind(v.action.pool_id)
    .bind(v.action.preserve_host)
    .bind(&v.action.redirect_target)
    .bind(v.action.redirect_status)
    .bind(v.action.redirect_preserve_path)
    .bind(input.certificate_id)
    .bind(input.force_https)
    .bind(input.hsts)
    .bind(input.access_list_id)
    .bind(input.enabled)
    .bind(input.tunnel_id)
    .fetch_one(tx.conn())
    .await?;
    replace_domains(tx.conn(), id, &v.domains).await?;
    replace_rules(tx.conn(), id, &v.rules).await?;
    wake_tunnels(tx.conn(), &[input.tunnel_id]).await?;
    let out = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    tx.audit(AuditEntry::create("http_host", id, &out)?);
    tx.commit().await?;
    Ok(out)
}

/// Altera um host e substitui seus domínios e suas regras.
///
/// Numa transação de configuração: atualiza `http_hosts` (incrementando `row_version` e
/// pondo `updated_at` em `now()`), substitui `http_host_domains` e `http_host_rules`,
/// adianta a sincronização do túnel anterior e do novo, grava a auditoria e avança a
/// versão de configuração. Não modifica os argumentos.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `actor` - Autor da mutação.
/// * `id` - Host a alterar.
/// * `input` - Novo estado; `row_version` é obrigatório e precisa ser o valor atual.
///
/// # Returns
/// O host depois da alteração.
///
/// # Errors
/// Os de [`create`], mais [`ApiError::Validation`] sem `row_version`,
/// [`ApiError::NotFound`] se o host não existe e [`ApiError::Conflict`] com `row_version`
/// desatualizado. Em qualquer erro nada é alterado e a versão não avança.
pub async fn update(
    pool: &PgPool,
    actor: &Actor,
    id: Uuid,
    input: &HttpHostInput,
) -> Result<HttpHostOut, ApiError> {
    let v = validate(input)?;
    let row_version = require_row_version(input.row_version)?;
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    check_references(tx.conn(), input, &v).await?;
    let updated = sqlx::query(
        "UPDATE http_hosts SET kind = $3, pool_id = $4, preserve_host = $5, redirect_target = $6, \
           redirect_status = $7, redirect_preserve_path = $8, certificate_id = $9, force_https = $10, \
           hsts = $11, access_list_id = $12, enabled = $13, tunnel_id = $14, updated_at = now(), \
           row_version = row_version + 1 \
         WHERE id = $1 AND row_version = $2",
    )
    .bind(id)
    .bind(row_version)
    .bind(v.action.kind)
    .bind(v.action.pool_id)
    .bind(v.action.preserve_host)
    .bind(&v.action.redirect_target)
    .bind(v.action.redirect_status)
    .bind(v.action.redirect_preserve_path)
    .bind(input.certificate_id)
    .bind(input.force_https)
    .bind(input.hsts)
    .bind(input.access_list_id)
    .bind(input.enabled)
    .bind(input.tunnel_id)
    .execute(tx.conn())
    .await?;
    if updated.rows_affected() == 0 {
        return Err(stale_row());
    }
    replace_domains(tx.conn(), id, &v.domains).await?;
    replace_rules(tx.conn(), id, &v.rules).await?;
    wake_tunnels(tx.conn(), &[before.tunnel_id, input.tunnel_id]).await?;
    let after = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    tx.audit(AuditEntry::update("http_host", id, &before, &after)?);
    tx.commit().await?;
    Ok(after)
}

/// Remove um host e, por cascata, seus domínios e suas regras.
///
/// Numa transação de configuração: apaga de `http_hosts`, adianta a sincronização do
/// túnel do host, grava a auditoria e avança a versão de configuração. Não modifica os
/// argumentos.
///
/// # Errors
/// [`ApiError::NotFound`] se o host não existe; erro do banco traduzido. Em qualquer erro
/// nada é removido e a versão não avança.
pub async fn delete(pool: &PgPool, actor: &Actor, id: Uuid) -> Result<(), ApiError> {
    let mut tx = ConfigTx::begin(pool, actor).await?;
    let before = fetch(tx.conn(), id).await?.ok_or(ApiError::NotFound)?;
    sqlx::query("DELETE FROM http_hosts WHERE id = $1")
        .bind(id)
        .execute(tx.conn())
        .await?;
    wake_tunnels(tx.conn(), &[before.tunnel_id]).await?;
    tx.audit(AuditEntry::delete("http_host", id, &before)?);
    tx.commit().await?;
    Ok(())
}

/// `GET http-hosts`.
async fn list_handler(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<HttpHostOut>>, ApiError> {
    list(&state.db, &query.resolve()?).await.map(Json)
}

/// `POST http-hosts`.
async fn create_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiJson(input): ApiJson<HttpHostInput>,
) -> Result<(StatusCode, Json<HttpHostOut>), ApiError> {
    let out = create(&state.db, &current.user.actor(), &input).await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// `GET http-hosts/{id}`.
async fn get_handler(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<HttpHostOut>, ApiError> {
    get(&state.db, id).await.map(Json)
}

/// `PUT http-hosts/{id}`.
async fn update_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<HttpHostInput>,
) -> Result<Json<HttpHostOut>, ApiError> {
    update(&state.db, &current.user.actor(), id, &input)
        .await
        .map(Json)
}

/// `DELETE http-hosts/{id}`.
async fn delete_handler(
    State(state): State<AppState>,
    current: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    delete(&state.db, &current.user.actor(), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Rotas de hosts HTTP. Não modifica estado.
///
/// # Returns
/// Roteador com `GET/POST /http-hosts` e `GET/PUT/DELETE /http-hosts/{id}`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/http-hosts",
            routing::get(list_handler).post(create_handler),
        )
        .route(
            "/http-hosts/{id}",
            routing::get(get_handler)
                .put(update_handler)
                .delete(delete_handler),
        )
}
