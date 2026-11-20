//! Desafio DNS-01: contrato dos provedores, nome do registro e fábrica por credencial.

use async_trait::async_trait;
use sqlx::PgPool;
use uuid::Uuid;

use crate::acme::cloudflare::Cloudflare;
use crate::acme::route53::Route53;
use crate::api::dns_credentials::{self, DnsSecret};
use crate::error::ApiError;

/// Falha de uma operação num provedor DNS.
#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    /// O provedor respondeu com erro (4xx ou 5xx) ou com um corpo que não é o esperado.
    #[error("{provider} respondeu {status}: {message}")]
    Provider {
        /// Nome do provedor.
        provider: &'static str,
        /// Status HTTP da resposta.
        status: u16,
        /// Mensagem de erro do provedor.
        message: String,
    },
    /// A chamada não chegou a ter resposta: conexão recusada, prazo esgotado, resposta
    /// ilegível.
    #[error("falha de comunicação com {provider}: {message}")]
    Transport {
        /// Nome do provedor.
        provider: &'static str,
        /// Descrição da falha.
        message: String,
    },
    /// A conta do provedor não tem zona pública que contenha o registro.
    #[error("nenhuma zona de {provider} contém {name}")]
    ZoneNotFound {
        /// Nome do provedor.
        provider: &'static str,
        /// Nome do registro procurado.
        name: String,
    },
    /// A zona foi encontrada, mas o provedor não informou a conta a que ela pertence.
    #[error("{provider}: conta não encontrada para a zona {zone}")]
    AccountNotFound {
        /// Nome do provedor.
        provider: &'static str,
        /// Nome da zona encontrada.
        zone: String,
    },
    /// O provedor aceitou a mudança, mas não a declarou efetiva dentro do prazo.
    #[error("{provider} não propagou a mudança em {secs} s")]
    NotPropagated {
        /// Nome do provedor.
        provider: &'static str,
        /// Prazo esgotado, em segundos.
        secs: u64,
    },
    /// A credencial DNS não existe, não decifra ou não corresponde ao provedor.
    #[error("credencial DNS: {0}")]
    Credential(String),
}

/// Operações que o desafio DNS-01 exige de um provedor DNS.
#[async_trait]
pub trait DnsProvider: Send + Sync {
    /// Faz o registro TXT `name` conter exatamente `values` e só retorna quando o provedor
    /// informa que a mudança está efetiva.
    ///
    /// Cria, substitui ou remove valores do registro no provedor. Não modifica os
    /// argumentos nem a instância.
    ///
    /// # Arguments
    /// * `name` - Nome completo do registro, sem ponto final.
    /// * `values` - Valores do registro, sem aspas; não vazio.
    ///
    /// # Errors
    /// [`DnsError`] com a causa; o registro pode ficar com parte dos valores.
    async fn set_txt(&self, name: &str, values: &[String]) -> Result<(), DnsError>;

    /// Remove o registro TXT `name`; não falha se ele não existe.
    ///
    /// Apaga do provedor todos os valores do registro. Não modifica os argumentos nem a
    /// instância.
    ///
    /// # Arguments
    /// * `name` - Nome completo do registro, sem ponto final.
    ///
    /// # Errors
    /// [`DnsError`] com a causa; o registro pode ficar com parte dos valores.
    async fn delete_txt(&self, name: &str) -> Result<(), DnsError>;
}

/// Quem entrega o provedor DNS de uma credencial.
#[async_trait]
pub trait DnsProviderSource: Send + Sync {
    /// Monta o adaptador do provedor da credencial.
    ///
    /// Não altera dados nem a instância.
    ///
    /// # Arguments
    /// * `credential_id` - Credencial DNS (`dns_credentials.id`).
    ///
    /// # Errors
    /// [`DnsError::Credential`] se a credencial não puder ser usada; [`DnsError::Transport`]
    /// se o cliente do provedor não puder ser criado.
    async fn provider(&self, credential_id: Uuid) -> Result<Box<dyn DnsProvider>, DnsError>;
}

/// Fonte de provedores que lê e decifra as credenciais de `dns_credentials`.
pub struct StoredCredentials {
    pool: PgPool,
    master_key: [u8; 32],
}

impl StoredCredentials {
    /// Cria a fonte. Não acessa o banco.
    ///
    /// # Arguments
    /// * `pool` - Pool do banco.
    /// * `master_key` - Chave mestra que decifra os segredos.
    pub fn new(pool: PgPool, master_key: [u8; 32]) -> Self {
        Self { pool, master_key }
    }
}

#[async_trait]
impl DnsProviderSource for StoredCredentials {
    async fn provider(&self, credential_id: Uuid) -> Result<Box<dyn DnsProvider>, DnsError> {
        let (provider, secret) =
            dns_credentials::load_secret(&self.pool, &self.master_key, credential_id)
                .await
                .map_err(|err| match err {
                    ApiError::NotFound => {
                        DnsError::Credential(format!("credencial {credential_id} inexistente"))
                    }
                    other => DnsError::Credential(format!("{other:?}")),
                })?;
        from_secret(&provider, secret)
    }
}

/// Monta o adaptador de um provedor a partir do seu segredo.
///
/// Consome `secret`; não acessa a rede.
///
/// # Arguments
/// * `provider` - `cloudflare` ou `route53`, como em `dns_credentials.provider`.
/// * `secret` - Segredo decifrado da credencial.
///
/// # Errors
/// [`DnsError::Credential`] se o segredo não for do provedor indicado;
/// [`DnsError::Transport`] se o cliente HTTP não puder ser criado.
pub fn from_secret(provider: &str, secret: DnsSecret) -> Result<Box<dyn DnsProvider>, DnsError> {
    match (provider, secret) {
        ("cloudflare", DnsSecret::Cloudflare { api_token }) => {
            Ok(Box::new(Cloudflare::new(api_token)?))
        }
        (
            "route53",
            DnsSecret::Route53 {
                access_key_id,
                secret_access_key,
            },
        ) => Ok(Box::new(Route53::new(access_key_id, secret_access_key))),
        (other, _) => Err(DnsError::Credential(format!(
            "o segredo gravado não é do provedor {other}"
        ))),
    }
}

/// Nome do registro TXT que valida um domínio no desafio DNS-01.
///
/// Não modifica o argumento.
///
/// # Arguments
/// * `domain` - Domínio do certificado; o prefixo `*.` de um curinga é ignorado.
///
/// # Returns
/// `_acme-challenge.<domínio sem curinga>`.
pub fn record_name(domain: &str) -> String {
    format!(
        "_acme-challenge.{}",
        domain.strip_prefix("*.").unwrap_or(domain)
    )
}

/// Nomes de zona que podem conter um registro, do mais longo ao mais curto.
///
/// Não modifica o argumento.
///
/// # Arguments
/// * `name` - Nome completo do registro, sem ponto final.
///
/// # Returns
/// O próprio nome e cada sufixo obtido retirando rótulos da esquerda, até restarem dois
/// rótulos; vazio quando `name` tem menos de dois rótulos.
pub fn zone_candidates(name: &str) -> Vec<&str> {
    let mut candidates = Vec::new();
    let mut rest = name;
    while rest.contains('.') {
        candidates.push(rest);
        rest = rest.split_once('.').map_or("", |(_, tail)| tail);
    }
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_name_drops_the_wildcard_label() {
        assert_eq!(record_name("exemplo.test"), "_acme-challenge.exemplo.test");
        assert_eq!(
            record_name("*.exemplo.test"),
            "_acme-challenge.exemplo.test"
        );
        assert_eq!(
            record_name("a.exemplo.test"),
            "_acme-challenge.a.exemplo.test"
        );
    }

    #[test]
    fn zone_candidates_go_from_longest_to_two_labels() {
        assert_eq!(
            zone_candidates("_acme-challenge.a.exemplo.test"),
            vec![
                "_acme-challenge.a.exemplo.test",
                "a.exemplo.test",
                "exemplo.test"
            ]
        );
        assert_eq!(zone_candidates("exemplo.test"), vec!["exemplo.test"]);
        assert!(zone_candidates("test").is_empty());
    }

    #[test]
    fn from_secret_rejects_a_secret_of_another_provider() {
        let secret = DnsSecret::Cloudflare {
            api_token: "t".to_owned(),
        };
        assert!(matches!(
            from_secret("route53", secret),
            Err(DnsError::Credential(_))
        ));
    }
}
