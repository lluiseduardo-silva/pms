//! Túneis da Cloudflare: contrato das operações na Cloudflare, fonte do cliente por
//! credencial e início do trabalho que sincroniza os túneis em segundo plano.

pub mod worker;

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::AppState;
use crate::acme::cloudflare::{self, Cloudflare, READ_ONLY_RECORD_FIELDS, TUNNEL_CNAME_SUFFIX};
use crate::acme::dns01::DnsError;
use crate::api::dns_credentials::{self, DnsSecret};
use crate::crypto::{self, CryptoError};
use crate::error::ApiError;

/// Contexto autenticado da cifra de `tunnels.token_enc`.
pub const TOKEN_AAD: &str = "tunnels.token_enc";

/// Valores aceitos em `tunnels.cf_status`.
pub const CF_STATUSES: [&str; 4] = ["inactive", "healthy", "degraded", "down"];

/// Motivo pelo qual uma sincronização de túnel falhou; o texto vai para
/// `tunnels.last_error` e `tunnel_dns.last_error` e nunca contém o token.
#[derive(Debug, thiserror::Error)]
pub enum TunnelError {
    /// A Cloudflare recusou uma chamada, respondeu algo inesperado ou não respondeu.
    #[error("{0}")]
    Api(#[from] DnsError),
    /// A credencial DNS do túnel não existe, não decifra ou não é da Cloudflare.
    #[error("credencial DNS: {0}")]
    Credential(String),
    /// O banco falhou, ou o token não pôde ser cifrado.
    #[error("armazenamento: {0}")]
    Storage(String),
    /// O túnel deixou de estar sob o lease desta tentativa; nada mais foi gravado.
    #[error("o lease do túnel foi perdido")]
    LeaseLost,
    /// A sincronização não terminou dentro do prazo de uma passada.
    #[error("a sincronização não terminou em {0} s")]
    Timeout(u64),
}

impl From<sqlx::Error> for TunnelError {
    /// Embrulha o erro do banco em [`TunnelError::Storage`]. Não modifica nada.
    fn from(err: sqlx::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<ApiError> for TunnelError {
    /// Embrulha o erro em [`TunnelError::Storage`], com a causa de [`ApiError::Internal`].
    /// Não modifica nada.
    fn from(err: ApiError) -> Self {
        match err {
            ApiError::Internal(cause) => Self::Storage(format!("{cause:#}")),
            other => Self::Storage(other.to_string()),
        }
    }
}

impl From<CryptoError> for TunnelError {
    /// Embrulha a falha de cifra em [`TunnelError::Storage`]. Não modifica nada.
    fn from(err: CryptoError) -> Self {
        Self::Storage(err.to_string())
    }
}

/// Operações na Cloudflare de que a sincronização de túneis precisa.
///
/// Toda implementação aplica um prazo a cada chamada externa.
#[async_trait]
pub trait TunnelApi: Send + Sync {
    /// Encontra a zona que contém `name` e a conta dona dela. Não altera a Cloudflare.
    ///
    /// # Returns
    /// O identificador da zona e o da conta.
    ///
    /// # Errors
    /// [`DnsError::ZoneNotFound`], [`DnsError::AccountNotFound`] ou falha da chamada.
    async fn zone_and_account(&self, name: &str) -> Result<(String, String), DnsError>;

    /// Lista, inteiros, os registros `A`, `AAAA` e `CNAME` de `name` na zona. Não altera
    /// a Cloudflare.
    ///
    /// # Errors
    /// Falha da chamada.
    async fn address_records(&self, zone_id: &str, name: &str) -> Result<Vec<Value>, DnsError>;

    /// Cria um registro com o corpo dado e devolve o seu identificador.
    ///
    /// # Errors
    /// Falha da chamada; nada é criado quando a Cloudflare recusa.
    async fn create_record(&self, zone_id: &str, body: &Value) -> Result<String, DnsError>;

    /// Apaga um registro; registro inexistente conta como apagado.
    ///
    /// # Errors
    /// Falha da chamada.
    async fn delete_record(&self, zone_id: &str, record_id: &str) -> Result<(), DnsError>;

    /// Procura o túnel não apagado da conta com o nome dado. Não altera a Cloudflare.
    ///
    /// # Returns
    /// O identificador do túnel; `None` quando não existe.
    ///
    /// # Errors
    /// Falha da chamada.
    async fn find_tunnel(&self, account: &str, name: &str) -> Result<Option<Uuid>, DnsError>;

    /// Cria um túnel com configuração remota e devolve o seu identificador.
    ///
    /// # Errors
    /// Falha da chamada.
    async fn create_tunnel(&self, account: &str, name: &str) -> Result<Uuid, DnsError>;

    /// Lê o token do túnel. Não altera a Cloudflare. A mensagem de erro nunca contém o
    /// token.
    ///
    /// # Errors
    /// Falha da chamada.
    async fn tunnel_token(&self, account: &str, tunnel: Uuid) -> Result<String, DnsError>;

    /// Lê o estado do túnel na Cloudflare. Não altera a Cloudflare.
    ///
    /// # Returns
    /// O estado como veio; `None` quando ausente.
    ///
    /// # Errors
    /// Falha da chamada.
    async fn tunnel_status(&self, account: &str, tunnel: Uuid) -> Result<Option<String>, DnsError>;

    /// Substitui a lista de nomes públicos da configuração remota do túnel.
    ///
    /// # Errors
    /// Falha da chamada; a configuração anterior pode continuar valendo.
    async fn put_ingress(
        &self,
        account: &str,
        tunnel: Uuid,
        hostnames: &[String],
    ) -> Result<(), DnsError>;

    /// Encerra as conexões registradas do túnel; túnel inexistente conta como sem conexões.
    ///
    /// # Errors
    /// Falha da chamada.
    async fn cleanup_connections(&self, account: &str, tunnel: Uuid) -> Result<(), DnsError>;

    /// Apaga o túnel; túnel inexistente conta como apagado.
    ///
    /// # Errors
    /// Falha da chamada, inclusive a recusa por conexão ativa.
    async fn delete_tunnel(&self, account: &str, tunnel: Uuid) -> Result<(), DnsError>;
}

#[async_trait]
impl TunnelApi for Cloudflare {
    async fn zone_and_account(&self, name: &str) -> Result<(String, String), DnsError> {
        Cloudflare::zone_and_account(self, name).await
    }

    async fn address_records(&self, zone_id: &str, name: &str) -> Result<Vec<Value>, DnsError> {
        Cloudflare::address_records(self, zone_id, name).await
    }

    async fn create_record(&self, zone_id: &str, body: &Value) -> Result<String, DnsError> {
        Cloudflare::create_record(self, zone_id, body).await
    }

    async fn delete_record(&self, zone_id: &str, record_id: &str) -> Result<(), DnsError> {
        Cloudflare::delete_record(self, zone_id, record_id).await
    }

    async fn find_tunnel(&self, account: &str, name: &str) -> Result<Option<Uuid>, DnsError> {
        Cloudflare::find_tunnel(self, account, name).await
    }

    async fn create_tunnel(&self, account: &str, name: &str) -> Result<Uuid, DnsError> {
        Cloudflare::create_tunnel(self, account, name).await
    }

    async fn tunnel_token(&self, account: &str, tunnel: Uuid) -> Result<String, DnsError> {
        Cloudflare::tunnel_token(self, account, tunnel).await
    }

    async fn tunnel_status(&self, account: &str, tunnel: Uuid) -> Result<Option<String>, DnsError> {
        Cloudflare::tunnel_status(self, account, tunnel).await
    }

    async fn put_ingress(
        &self,
        account: &str,
        tunnel: Uuid,
        hostnames: &[String],
    ) -> Result<(), DnsError> {
        Cloudflare::put_ingress(self, account, tunnel, hostnames).await
    }

    async fn cleanup_connections(&self, account: &str, tunnel: Uuid) -> Result<(), DnsError> {
        Cloudflare::cleanup_connections(self, account, tunnel).await
    }

    async fn delete_tunnel(&self, account: &str, tunnel: Uuid) -> Result<(), DnsError> {
        Cloudflare::delete_tunnel(self, account, tunnel).await
    }
}

/// Quem entrega o cliente da Cloudflare de uma credencial DNS.
#[async_trait]
pub trait TunnelApiSource: Send + Sync {
    /// Monta o cliente da credencial. Não altera dados nem a instância.
    ///
    /// # Arguments
    /// * `credential_id` - Credencial DNS (`dns_credentials.id`).
    ///
    /// # Errors
    /// [`TunnelError::Credential`] se a credencial não existe, não decifra ou não é da
    /// Cloudflare; [`TunnelError::Api`] se o cliente HTTP não puder ser criado.
    async fn api(&self, credential_id: Uuid) -> Result<Arc<dyn TunnelApi>, TunnelError>;
}

/// Fonte que lê e decifra as credenciais de `dns_credentials` e monta o cliente para uma
/// URL base fixa.
pub struct StoredTunnelApis {
    pool: PgPool,
    master_key: [u8; 32],
    base_url: String,
}

impl StoredTunnelApis {
    /// Cria a fonte. Não acessa o banco nem a rede.
    ///
    /// # Arguments
    /// * `pool` - Pool do banco.
    /// * `master_key` - Chave mestra que decifra os segredos.
    /// * `base_url` - URL base da API da Cloudflare, sem barra final.
    pub fn new(pool: PgPool, master_key: [u8; 32], base_url: String) -> Self {
        Self {
            pool,
            master_key,
            base_url,
        }
    }
}

#[async_trait]
impl TunnelApiSource for StoredTunnelApis {
    async fn api(&self, credential_id: Uuid) -> Result<Arc<dyn TunnelApi>, TunnelError> {
        let (provider, secret) =
            dns_credentials::load_secret(&self.pool, &self.master_key, credential_id)
                .await
                .map_err(|err| match err {
                    ApiError::NotFound => {
                        TunnelError::Credential(format!("credencial {credential_id} inexistente"))
                    }
                    other => TunnelError::Credential(format!("{other:?}")),
                })?;
        match (provider.as_str(), secret) {
            ("cloudflare", DnsSecret::Cloudflare { api_token }) => Ok(Arc::new(
                Cloudflare::with_endpoint(api_token, self.base_url.clone(), cloudflare::SETTLE)?,
            )),
            (other, _) => Err(TunnelError::Credential(format!(
                "a credencial é do provedor {other}, não da Cloudflare"
            ))),
        }
    }
}

/// Alvo do `CNAME` que publica um nome pelo túnel. Não modifica nada.
///
/// # Returns
/// `<cf_tunnel_id>.cfargotunnel.com`.
pub fn cname_target(cf_tunnel_id: Uuid) -> String {
    format!("{cf_tunnel_id}.{TUNNEL_CNAME_SUFFIX}")
}

/// Corpo do `CNAME` proxied de `hostname` para `target`. Não modifica os argumentos.
pub fn cname_body(hostname: &str, target: &str) -> Value {
    json!({ "type": "CNAME", "name": hostname, "content": target, "proxied": true, "ttl": 1 })
}

/// Diz se o registro é o `CNAME` para `target`, sem diferenciar maiúsculas nem o ponto
/// final. Não modifica os argumentos.
pub fn is_cname_to(record: &Value, target: &str) -> bool {
    record["type"].as_str() == Some("CNAME")
        && record["content"]
            .as_str()
            .is_some_and(|content| content.trim_end_matches('.').eq_ignore_ascii_case(target))
}

/// Diz se dois registros têm o mesmo tipo e o mesmo conteúdo. Não modifica os argumentos.
pub fn same_record(a: &Value, b: &Value) -> bool {
    a["type"].as_str().map(str::to_ascii_uppercase)
        == b["type"].as_str().map(str::to_ascii_uppercase)
        && a["content"] == b["content"]
}

/// Cópia do registro sem os campos que a API só devolve ([`READ_ONLY_RECORD_FIELDS`]),
/// pronta para recriá-lo. Não modifica o argumento.
pub fn creatable(record: &Value) -> Value {
    let mut copy = record.clone();
    if let Some(object) = copy.as_object_mut() {
        for field in READ_ONLY_RECORD_FIELDS {
            object.remove(field);
        }
    }
    copy
}

/// Resumo de registros para `tunnel_dns.found`: `type`, `content` e `proxied` de cada um.
/// Não modifica o argumento.
pub fn found_summary(records: &[Value]) -> Value {
    Value::Array(
        records
            .iter()
            .map(|record| {
                json!({
                    "type": record["type"].as_str().unwrap_or_default(),
                    "content": record["content"].as_str().unwrap_or_default(),
                    "proxied": record["proxied"].as_bool().unwrap_or(false),
                })
            })
            .collect(),
    )
}

/// Resumo de uma lista de nomes públicos, gravado em `tunnels.ingress_hash`. Não modifica
/// o argumento.
///
/// # Arguments
/// * `hostnames` - Nomes em ordem alfabética.
///
/// # Returns
/// O SHA-256, em hexadecimal, dos nomes separados por `\n`.
pub fn ingress_hash(hostnames: &[String]) -> String {
    crypto::sha256(hostnames.join("\n").as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Inicia o trabalho de túneis desta cópia do servidor de gestão.
///
/// Cria uma tarefa que roda [`worker::run`] com o cliente real da Cloudflare, na URL de
/// `PMS_CLOUDFLARE_API_URL`, e com a carência de `PMS_TUNNEL_SWITCH_GRACE_SECS`. A tarefa
/// fica com clones do pool e da configuração de `state`; não modifica `state`.
///
/// # Arguments
/// * `state` - Estado da cópia, de onde vêm o pool, a chave mestra, a URL da API e a
///   carência.
/// * `shutdown` - Aviso de desligamento; `true` encerra a tarefa.
///
/// # Returns
/// O identificador da tarefa, que termina quando o aviso chega; uma passada em curso tem o
/// lease solto antes disso.
pub fn spawn_worker(state: &AppState, shutdown: watch::Receiver<bool>) -> JoinHandle<()> {
    let pool = state.db.clone();
    let key = state.cfg.master_key;
    let grace_secs = state.cfg.tunnel_switch_grace_secs;
    let source = StoredTunnelApis::new(pool.clone(), key, state.cfg.cloudflare_api_url.clone());
    tokio::spawn(async move { worker::run(&pool, &key, &source, grace_secs, shutdown).await })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creatable_drops_read_only_fields_and_keeps_the_rest() {
        let record = json!({
            "id": "r1", "zone_id": "z", "zone_name": "exemplo.test", "created_on": "x",
            "modified_on": "x", "meta": {}, "proxiable": true, "comment_modified_on": "x",
            "tags_modified_on": "x", "type": "A", "name": "a.exemplo.test",
            "content": "203.0.113.7", "proxied": true, "ttl": 1, "comment": "c", "tags": []
        });
        assert_eq!(
            creatable(&record),
            json!({ "type": "A", "name": "a.exemplo.test", "content": "203.0.113.7",
                    "proxied": true, "ttl": 1, "comment": "c", "tags": [] })
        );
    }

    #[test]
    fn cname_detection_ignores_case_and_final_dot() {
        let id = Uuid::from_u128(7);
        let target = cname_target(id);
        let record = json!({ "type": "CNAME", "content": format!("{}.", target.to_uppercase()) });
        assert!(is_cname_to(&record, &target));
        assert!(!is_cname_to(
            &json!({ "type": "A", "content": target }),
            &target
        ));
    }

    #[test]
    fn same_record_compares_type_and_content() {
        let a = json!({ "id": "1", "type": "A", "content": "203.0.113.7", "proxied": true });
        let b = json!({ "id": "2", "type": "a", "content": "203.0.113.7", "proxied": false });
        assert!(same_record(&a, &b));
        assert!(!same_record(
            &a,
            &json!({ "type": "A", "content": "203.0.113.8" })
        ));
    }

    #[test]
    fn ingress_hash_depends_on_every_name() {
        let one = ingress_hash(&["a".to_owned(), "b".to_owned()]);
        assert_eq!(one.len(), 64);
        assert_ne!(one, ingress_hash(&["a".to_owned()]));
        assert_ne!(
            ingress_hash(&[]),
            ingress_hash(&["".to_owned(), "".to_owned()])
        );
    }
}
