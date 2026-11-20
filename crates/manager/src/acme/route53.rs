//! Adaptador DNS-01 do Amazon Route 53.

use std::time::Duration;

use async_trait::async_trait;
use aws_sdk_route53::Client;
use aws_sdk_route53::config::timeout::TimeoutConfig;
use aws_sdk_route53::config::{BehaviorVersion, Credentials, Region};
use aws_sdk_route53::error::{BuildError, DisplayErrorContext, ProvideErrorMetadata, SdkError};
use aws_sdk_route53::types::{
    Change, ChangeAction, ChangeBatch, ChangeStatus, ResourceRecord, ResourceRecordSet, RrType,
};
use tokio::time::Instant;

use crate::acme::dns01::{DnsError, DnsProvider, zone_candidates};

/// Região usada para assinar as chamadas; o Route 53 é um serviço global.
pub const REGION: &str = "us-east-1";
/// Intervalo entre duas consultas ao estado de uma mudança.
pub const POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Prazo para uma mudança ficar `INSYNC`.
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(120);
/// Prazo de uma operação, somadas as novas tentativas do SDK.
pub const OPERATION_TIMEOUT: Duration = Duration::from_secs(30);
/// Prazo de cada tentativa de uma operação.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15);
/// TTL, em segundos, dos registros criados.
pub const TTL_SECS: i64 = 60;

const PROVIDER: &str = "Route 53";

/// Cliente do Route 53 com credenciais estáticas.
pub struct Route53 {
    client: Client,
    poll_interval: Duration,
}

impl Route53 {
    /// Cria o adaptador para o serviço público, consultando o estado das mudanças a cada
    /// [`POLL_INTERVAL`]. Não acessa a rede.
    ///
    /// # Arguments
    /// * `access_key_id` - Identificador da chave de acesso.
    /// * `secret_access_key` - Chave secreta.
    pub fn new(access_key_id: String, secret_access_key: String) -> Self {
        Self::build(access_key_id, secret_access_key, None, POLL_INTERVAL)
    }

    /// Cria o adaptador para um endpoint e um intervalo de consulta arbitrários. Não
    /// acessa a rede.
    ///
    /// # Arguments
    /// * `access_key_id` - Identificador da chave de acesso.
    /// * `secret_access_key` - Chave secreta.
    /// * `endpoint_url` - URL que substitui o endpoint do serviço.
    /// * `poll_interval` - Intervalo entre duas consultas ao estado de uma mudança.
    pub fn with_endpoint(
        access_key_id: String,
        secret_access_key: String,
        endpoint_url: String,
        poll_interval: Duration,
    ) -> Self {
        Self::build(
            access_key_id,
            secret_access_key,
            Some(endpoint_url),
            poll_interval,
        )
    }

    /// Monta o cliente do SDK com os prazos deste módulo. Não acessa a rede.
    fn build(
        access_key_id: String,
        secret_access_key: String,
        endpoint_url: Option<String>,
        poll_interval: Duration,
    ) -> Self {
        let timeouts = TimeoutConfig::builder()
            .operation_timeout(OPERATION_TIMEOUT)
            .operation_attempt_timeout(ATTEMPT_TIMEOUT)
            .build();
        let mut config = aws_sdk_route53::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new(REGION))
            .credentials_provider(Credentials::new(
                access_key_id,
                secret_access_key,
                None,
                None,
                "pms-dns-credential",
            ))
            .timeout_config(timeouts);
        if let Some(url) = endpoint_url {
            config = config.endpoint_url(url);
        }
        Self {
            client: Client::from_conf(config.build()),
            poll_interval,
        }
    }

    /// Encontra a zona pública que contém `name`, testando os sufixos do mais longo ao
    /// mais curto.
    ///
    /// Não altera o provedor nem a instância. Faz uma chamada por sufixo testado.
    ///
    /// # Returns
    /// O identificador da zona.
    ///
    /// # Errors
    /// [`DnsError::ZoneNotFound`] se nenhum sufixo é zona pública da conta;
    /// [`DnsError::Provider`] ou [`DnsError::Transport`] em falha da chamada.
    async fn zone_id(&self, name: &str) -> Result<String, DnsError> {
        for candidate in zone_candidates(name) {
            let listed = self
                .client
                .list_hosted_zones_by_name()
                .dns_name(candidate)
                .max_items(5)
                .send()
                .await
                .map_err(sdk_error)?;
            let found = listed.hosted_zones().iter().find(|zone| {
                same_name(zone.name(), candidate)
                    && !zone.config().is_some_and(|c| c.private_zone())
            });
            if let Some(zone) = found {
                return Ok(zone.id().to_owned());
            }
        }
        Err(DnsError::ZoneNotFound {
            provider: PROVIDER,
            name: name.to_owned(),
        })
    }

    /// Envia uma mudança de um único conjunto de registros.
    ///
    /// Altera o conjunto no provedor. Não modifica a instância.
    ///
    /// # Returns
    /// O identificador da mudança e se ela já está `INSYNC`.
    ///
    /// # Errors
    /// [`DnsError::Provider`] ou [`DnsError::Transport`]; nada é alterado no provedor.
    async fn change(
        &self,
        zone_id: &str,
        action: ChangeAction,
        record_set: ResourceRecordSet,
    ) -> Result<(String, bool), DnsError> {
        let change = Change::builder()
            .action(action)
            .resource_record_set(record_set)
            .build()
            .map_err(build_error)?;
        let batch = ChangeBatch::builder()
            .changes(change)
            .build()
            .map_err(build_error)?;
        let output = self
            .client
            .change_resource_record_sets()
            .hosted_zone_id(zone_id)
            .change_batch(batch)
            .send()
            .await
            .map_err(sdk_error)?;
        let info = output.change_info().ok_or_else(|| DnsError::Provider {
            provider: PROVIDER,
            status: 200,
            message: "resposta sem ChangeInfo".to_owned(),
        })?;
        Ok((info.id().to_owned(), *info.status() == ChangeStatus::Insync))
    }
}

#[async_trait]
impl DnsProvider for Route53 {
    async fn set_txt(&self, name: &str, values: &[String]) -> Result<(), DnsError> {
        let zone_id = self.zone_id(name).await?;
        let records = values
            .iter()
            .map(|value| {
                ResourceRecord::builder()
                    .value(format!("\"{value}\""))
                    .build()
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(build_error)?;
        let record_set = ResourceRecordSet::builder()
            .name(name)
            .r#type(RrType::Txt)
            .ttl(TTL_SECS)
            .set_resource_records(Some(records))
            .build()
            .map_err(build_error)?;
        let (change_id, mut in_sync) = self
            .change(&zone_id, ChangeAction::Upsert, record_set)
            .await?;

        let deadline = Instant::now() + SYNC_TIMEOUT;
        while !in_sync {
            if Instant::now() >= deadline {
                return Err(DnsError::NotPropagated {
                    provider: PROVIDER,
                    secs: SYNC_TIMEOUT.as_secs(),
                });
            }
            tokio::time::sleep(self.poll_interval).await;
            let output = self
                .client
                .get_change()
                .id(&change_id)
                .send()
                .await
                .map_err(sdk_error)?;
            in_sync = output
                .change_info()
                .is_some_and(|info| *info.status() == ChangeStatus::Insync);
        }
        Ok(())
    }

    async fn delete_txt(&self, name: &str) -> Result<(), DnsError> {
        let zone_id = self.zone_id(name).await?;
        let listed = self
            .client
            .list_resource_record_sets()
            .hosted_zone_id(&zone_id)
            .start_record_name(name)
            .start_record_type(RrType::Txt)
            .max_items(1)
            .send()
            .await
            .map_err(sdk_error)?;
        // A listagem começa no primeiro conjunto a partir do nome pedido, que pode ser de
        // outro nome quando o registro não existe.
        let existing = listed
            .resource_record_sets()
            .iter()
            .find(|set| same_name(set.name(), name) && *set.r#type() == RrType::Txt);
        if let Some(record_set) = existing {
            self.change(&zone_id, ChangeAction::Delete, record_set.clone())
                .await?;
        }
        Ok(())
    }
}

/// Compara dois nomes DNS ignorando caixa e o ponto final. Não modifica os argumentos.
fn same_name(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// Converte uma entrada que o SDK recusou montar em [`DnsError::Transport`]. Não modifica
/// o argumento.
fn build_error(err: BuildError) -> DnsError {
    DnsError::Transport {
        provider: PROVIDER,
        message: err.to_string(),
    }
}

/// Converte um erro do SDK em [`DnsError`]. Consome o argumento.
///
/// # Returns
/// [`DnsError::Provider`] com o status e a mensagem do serviço quando houve resposta de
/// erro; [`DnsError::Transport`] nos demais casos (prazo, conexão, resposta ilegível).
fn sdk_error<E>(err: SdkError<E>) -> DnsError
where
    E: ProvideErrorMetadata + std::error::Error + 'static,
{
    let status = err
        .raw_response()
        .map(|response| response.status().as_u16());
    match (&err, status) {
        (SdkError::ServiceError(_), Some(status)) => DnsError::Provider {
            provider: PROVIDER,
            status,
            message: match (err.code(), err.message()) {
                (Some(code), Some(message)) => format!("{code}: {message}"),
                (Some(text), None) | (None, Some(text)) => text.to_owned(),
                (None, None) => "erro sem detalhe".to_owned(),
            },
        },
        _ => DnsError::Transport {
            provider: PROVIDER,
            message: DisplayErrorContext(&err).to_string(),
        },
    }
}
