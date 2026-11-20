//! Montagem do snapshot de configuração e cache da sua forma serializada.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use axum::body::Bytes;
use pms_contract::{
    AccessList, AcmeHttp01, BasicUser, Certificate, HttpHost, IpRule, Pool, SCHEMA_VERSION,
    Snapshot, Stream, TunnelSpec,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::api::access_lists::{parse_ip_action, parse_satisfy};
use crate::api::certificates::PRIVATE_KEY_AAD;
use crate::api::{http_hosts, pools, settings, streams};
use crate::crypto;
use crate::error::ApiError;
use crate::tunnel::TOKEN_AAD;

/// Monta o snapshot completo da configuração numa versão consistente.
///
/// Abre uma transação `REPEATABLE READ READ ONLY` e executa dezesseis consultas, qualquer
/// que seja o volume de dados: versão; pools referenciados pela ação ou por uma regra de
/// host habilitado, ou por stream habilitado; destinos desses pools; hosts habilitados;
/// domínios desses hosts; regras desses hosts; hosts habilitados de túnel cujos domínios
/// estão todos `applied` e `exclusive` no túnel do host; streams habilitados;
/// certificados `active` referenciados por host habilitado; listas de acesso
/// referenciadas, suas regras e seus usuários; desafios HTTP-01; proxies confiáveis;
/// túneis com token que, fora de remoção, são referenciados por host habilitado, ou que
/// têm nome em escoamento ou nome publicado ainda em `tunnel_dns`; redes de acesso direto
/// aos hosts de túnel. Decifra as chaves privadas e os tokens dos túneis em
/// memória. Não altera dados.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `key` - Chave mestra que decifra as chaves privadas dos certificados e os tokens dos
///   túneis.
///
/// # Returns
/// O snapshot. Um host cujo certificado ainda não está `active` sai com
/// `certificate_id` vazio, de modo que toda referência do snapshot aponta para um item
/// presente nele. Um host de túnel sai com `tunnel_id` só quando todos os seus domínios
/// estão `applied` e `exclusive` no túnel do host; nos demais casos sai sem `tunnel_id`, e
/// a instância o atende pela porta aberta.
///
/// # Errors
/// [`ApiError::Internal`] se uma chave privada ou um token não puder ser decifrado ou uma
/// linha violar as restrições do esquema, inclusive uma chave de proxies confiáveis ou de
/// acesso direto ausente ou ilegível em `settings`; erro do banco traduzido.
pub async fn build_snapshot(pool: &PgPool, key: &[u8; 32]) -> Result<Snapshot, ApiError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;

    let version: i64 = sqlx::query_scalar("SELECT version FROM config_state")
        .fetch_one(&mut *tx)
        .await?;
    let pool_rows = pools::fetch_referenced(&mut tx).await?;
    let host_rows = http_hosts::fetch_enabled(&mut tx).await?;
    let exclusive_hosts: HashSet<Uuid> = sqlx::query_scalar(
        "SELECT h.id FROM http_hosts h \
         WHERE h.enabled AND h.tunnel_id IS NOT NULL \
           AND NOT EXISTS ( \
             SELECT 1 FROM http_host_domains d WHERE d.host_id = h.id \
               AND NOT EXISTS ( \
                 SELECT 1 FROM tunnel_dns n \
                 WHERE n.hostname = d.domain AND n.tunnel_id = h.tunnel_id \
                   AND n.state = 'applied' AND n.exclusive))",
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    let stream_rows = streams::fetch_enabled(&mut tx).await?;
    let cert_rows: Vec<(Uuid, String, Vec<u8>)> = sqlx::query_as(
        "SELECT id, cert_chain_pem, private_key_enc FROM certificates \
         WHERE status = 'active' \
           AND id IN (SELECT certificate_id FROM http_hosts WHERE enabled AND certificate_id IS NOT NULL) \
         ORDER BY id",
    )
    .fetch_all(&mut *tx)
    .await?;
    let list_rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, satisfy FROM access_lists \
         WHERE id IN (SELECT access_list_id FROM http_hosts WHERE enabled AND access_list_id IS NOT NULL) \
         ORDER BY id",
    )
    .fetch_all(&mut *tx)
    .await?;
    let list_ids: Vec<Uuid> = list_rows.iter().map(|(id, _)| *id).collect();
    let rule_rows: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT access_list_id, action, cidr::text FROM access_list_rules \
         WHERE access_list_id = ANY($1) ORDER BY access_list_id, position",
    )
    .bind(&list_ids)
    .fetch_all(&mut *tx)
    .await?;
    let user_rows: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT access_list_id, username, password_hash FROM access_list_users \
         WHERE access_list_id = ANY($1) ORDER BY access_list_id, username",
    )
    .bind(&list_ids)
    .fetch_all(&mut *tx)
    .await?;
    let acme_rows: Vec<(String, String)> =
        sqlx::query_as("SELECT token, key_authorization FROM acme_http01 ORDER BY token")
            .fetch_all(&mut *tx)
            .await?;
    let trusted_proxies = settings::fetch_trusted_proxies(&mut tx).await?;
    let tunnel_rows: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT id, token_enc FROM tunnels \
         WHERE token_enc IS NOT NULL \
           AND ((NOT deleting AND id IN ( \
                  SELECT tunnel_id FROM http_hosts WHERE enabled AND tunnel_id IS NOT NULL)) \
                OR id IN (SELECT tunnel_id FROM tunnel_drains) \
                OR id IN (SELECT tunnel_id FROM tunnel_dns \
                          WHERE record_id IS NOT NULL OR exclusive)) \
         ORDER BY id",
    )
    .fetch_all(&mut *tx)
    .await?;
    let tunnel_access = settings::fetch_tunnel_access(&mut tx).await?;
    tx.commit().await?;

    let mut tunnels = Vec::with_capacity(tunnel_rows.len());
    for (id, sealed) in tunnel_rows {
        let plain = crypto::open(key, TOKEN_AAD, &sealed)
            .map_err(|e| ApiError::internal(anyhow::anyhow!("token do túnel {id}: {e}")))?;
        tunnels.push(TunnelSpec {
            id,
            token: String::from_utf8(plain).map_err(ApiError::internal)?,
        });
    }

    let mut certificates = Vec::with_capacity(cert_rows.len());
    for (id, cert_chain_pem, sealed) in cert_rows {
        let plain = crypto::open(key, PRIVATE_KEY_AAD, &sealed)
            .map_err(|e| ApiError::internal(anyhow::anyhow!("chave do certificado {id}: {e}")))?;
        certificates.push(Certificate {
            id,
            cert_chain_pem,
            private_key_pem: String::from_utf8(plain).map_err(ApiError::internal)?,
        });
    }
    let active: HashSet<Uuid> = certificates.iter().map(|c| c.id).collect();

    let mut rules_by: HashMap<Uuid, Vec<IpRule>> = HashMap::new();
    for (list_id, action, cidr) in rule_rows {
        rules_by.entry(list_id).or_default().push(IpRule {
            action: parse_ip_action(&action)?,
            cidr,
        });
    }
    let mut users_by: HashMap<Uuid, Vec<BasicUser>> = HashMap::new();
    for (list_id, username, password_hash) in user_rows {
        users_by.entry(list_id).or_default().push(BasicUser {
            username,
            password_hash,
        });
    }
    let access_lists = list_rows
        .into_iter()
        .map(|(id, satisfy)| {
            Ok(AccessList {
                id,
                satisfy: parse_satisfy(&satisfy)?,
                ip_rules: rules_by.remove(&id).unwrap_or_default(),
                basic_users: users_by.remove(&id).unwrap_or_default(),
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;

    Ok(Snapshot {
        schema: SCHEMA_VERSION,
        version,
        pools: pool_rows
            .into_iter()
            .map(|p| Pool {
                id: p.id,
                name: p.name,
                algorithm: p.algorithm,
                targets: p.targets,
                upstream_tls: p.upstream_tls,
                health_check: p.health_check,
                timeouts: p.timeouts,
                protocol: p.protocol,
            })
            .collect(),
        http_hosts: host_rows
            .into_iter()
            .map(|h| HttpHost {
                id: h.id,
                domains: h.domains,
                action: h.action,
                certificate_id: h.certificate_id.filter(|id| active.contains(id)),
                force_https: h.force_https,
                hsts: h.hsts,
                access_list_id: h.access_list_id,
                rules: h.rules,
                tunnel_id: h.tunnel_id.filter(|_| exclusive_hosts.contains(&h.id)),
            })
            .collect(),
        streams: stream_rows
            .into_iter()
            .map(|s| Stream {
                id: s.id,
                listen_port: s.listen_port,
                pool_id: s.pool_id,
            })
            .collect(),
        certificates,
        access_lists,
        acme_http01: acme_rows
            .into_iter()
            .map(|(token, key_authorization)| AcmeHttp01 {
                token,
                key_authorization,
            })
            .collect(),
        trusted_proxies,
        tunnels,
        tunnel_direct_cidrs: tunnel_access.cidrs,
    })
}

/// Um snapshot já serializado.
pub struct CachedSnapshot {
    /// Versão de configuração do snapshot.
    pub version: i64,
    /// O snapshot em JSON, pronto para ser enviado às instâncias.
    pub json: Bytes,
}

/// Cache do último snapshot serializado de uma cópia do servidor de gestão.
///
/// É só um cache: a fonte da verdade é o banco, e o conteúdo pode ser reconstruído a
/// qualquer momento. O valor guardado só é substituído por um de versão maior.
#[derive(Default)]
pub struct SnapshotCache {
    current: ArcSwapOption<CachedSnapshot>,
}

impl SnapshotCache {
    /// Cria um cache vazio. Não modifica nenhum estado externo.
    pub fn new() -> Self {
        Self::default()
    }

    /// Devolve um snapshot de versão igual ou maior que `min_version`.
    ///
    /// Usa o valor em cache quando ele basta; senão reconstrói o snapshot a partir do
    /// banco e o guarda, a menos que outra tarefa já tenha guardado um de versão igual ou
    /// maior. Chamadas simultâneas podem reconstruir em paralelo; todas devolvem um
    /// snapshot válido. Não altera dados do banco.
    ///
    /// # Arguments
    /// * `pool` - Pool do banco.
    /// * `key` - Chave mestra que decifra as chaves privadas.
    /// * `min_version` - Menor versão aceita.
    ///
    /// # Returns
    /// O snapshot serializado; a versão pode ser maior que `min_version`.
    ///
    /// # Errors
    /// Os de [`build_snapshot`]; [`ApiError::Internal`] se a serialização falhar. O cache
    /// fica como estava.
    pub async fn at_least(
        &self,
        pool: &PgPool,
        key: &[u8; 32],
        min_version: i64,
    ) -> Result<Arc<CachedSnapshot>, ApiError> {
        if let Some(cached) = self.current.load_full()
            && cached.version >= min_version
        {
            return Ok(cached);
        }
        let snapshot = build_snapshot(pool, key).await?;
        let built = Arc::new(CachedSnapshot {
            version: snapshot.version,
            json: Bytes::from(serde_json::to_vec(&snapshot).map_err(ApiError::internal)?),
        });
        self.current.rcu(|current| match current {
            Some(existing) if existing.version >= built.version => Some(Arc::clone(existing)),
            _ => Some(Arc::clone(&built)),
        });
        Ok(built)
    }
}
