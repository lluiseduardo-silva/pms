//! Emissor real: conta ACME, pedido, desafios e finalização junto à CA.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier,
    LetsEncrypt, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use sqlx::PgPool;

use crate::acme::dns01::{self, DnsProviderSource, StoredCredentials};
use crate::acme::http01::{self, Http01Response};
use crate::acme::{ChallengeKind, IssueError, Issued, Issuer, Job, Published};
use crate::api::certificates::PRIVATE_KEY_AAD;
use crate::api::settings::{self, AcmeDirectory};
use crate::config::Config;
use crate::{certs, crypto};

/// Contexto autenticado da cifra de `acme_accounts.credentials_enc`.
pub const ACCOUNT_AAD: &str = "acme_accounts.credentials_enc";
/// Prazo de cada chamada isolada à CA.
const CA_CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Prazo para o pedido ficar pronto depois dos desafios, e para o certificado sair depois
/// da finalização.
const ORDER_POLL_TIMEOUT: Duration = Duration::from_secs(60);

/// Desafio ainda não validado de uma autorização do pedido.
struct PendingChallenge {
    /// Domínio da autorização, sem o prefixo `*.`.
    domain: String,
    /// Token do desafio.
    token: String,
    /// Autorização de chave: o corpo da resposta HTTP-01.
    key_authorization: String,
    /// Valor do registro TXT do desafio DNS-01.
    dns_value: String,
}

/// Emissor que fala com a CA configurada (Let's Encrypt, ou o diretório de
/// `PMS_ACME_DIRECTORY_URL`).
pub struct AcmeIssuer {
    pool: PgPool,
    cfg: Arc<Config>,
    dns: Arc<dyn DnsProviderSource>,
    http01_wait: Duration,
}

impl AcmeIssuer {
    /// Cria o emissor, com os provedores DNS das credenciais gravadas
    /// ([`StoredCredentials`]) e a espera de [`http01::DEFAULT_WAIT`] pelas instâncias no
    /// desafio HTTP-01. Não acessa o banco nem a rede.
    ///
    /// # Arguments
    /// * `pool` - Pool do banco.
    /// * `cfg` - Configuração do processo: chave mestra, diretório ACME e raiz de confiança.
    ///
    /// # Preconditions
    /// O provedor de criptografia do rustls do processo já está instalado
    /// ([`crate::install_crypto_provider`]).
    pub fn new(pool: PgPool, cfg: Arc<Config>) -> Self {
        let dns = Arc::new(StoredCredentials::new(pool.clone(), cfg.master_key));
        Self {
            pool,
            cfg,
            dns,
            http01_wait: http01::DEFAULT_WAIT,
        }
    }

    /// Troca a fonte dos provedores DNS do desafio DNS-01. Consome e devolve o emissor;
    /// não acessa o banco nem a rede.
    ///
    /// # Arguments
    /// * `dns` - Fonte consultada com a credencial de cada certificado.
    pub fn with_dns_source(mut self, dns: Arc<dyn DnsProviderSource>) -> Self {
        self.dns = dns;
        self
    }

    /// Troca a espera máxima pelas instâncias no desafio HTTP-01. Consome e devolve o
    /// emissor; não acessa o banco nem a rede.
    ///
    /// # Arguments
    /// * `wait` - Espera máxima para as instâncias aplicarem as respostas publicadas.
    pub fn with_http01_wait(mut self, wait: Duration) -> Self {
        self.http01_wait = wait;
        self
    }

    /// Cria um construtor de conta com o cliente HTTP adequado à configuração.
    ///
    /// Não modifica o emissor nem acessa a rede.
    ///
    /// # Errors
    /// [`IssueError::Config`] se o arquivo de `PMS_ACME_ROOT_CA_FILE` for ilegível ou o
    /// cliente HTTP não puder ser criado.
    fn builder(&self) -> Result<AccountBuilder, IssueError> {
        let builder = match &self.cfg.acme_root_ca_file {
            Some(path) => Account::builder_with_root(path),
            None => Account::builder(),
        };
        builder.map_err(|e| IssueError::Config(e.to_string()))
    }

    /// Lê e restaura a conta ACME gravada para um diretório.
    ///
    /// Não altera o banco. Faz uma consulta ao banco e, havendo conta, uma chamada à CA
    /// (leitura do diretório).
    ///
    /// # Returns
    /// `None` quando não há conta gravada para `directory_url`.
    ///
    /// # Errors
    /// [`IssueError::Storage`] em erro do banco ou credencial que não decifra;
    /// [`IssueError::Config`] e [`IssueError::Ca`] ao restaurar a conta.
    async fn stored_account(&self, directory_url: &str) -> Result<Option<Account>, IssueError> {
        let sealed: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT credentials_enc FROM acme_accounts WHERE directory_url = $1",
        )
        .bind(directory_url)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage)?;
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        let plain = crypto::open(&self.cfg.master_key, ACCOUNT_AAD, &sealed).map_err(storage)?;
        let credentials: AccountCredentials = serde_json::from_slice(&plain).map_err(storage)?;
        let account = ca(
            "restauração da conta",
            CA_CALL_TIMEOUT,
            self.builder()?.from_credentials(credentials),
        )
        .await?;
        Ok(Some(account))
    }

    /// Devolve a conta ACME do diretório, criando-a na CA quando ainda não existe.
    ///
    /// Na criação: registra a conta na CA e insere as credenciais cifradas em
    /// `acme_accounts`; se outra cópia do servidor inseriu primeiro, a linha dela
    /// permanece e é a conta devolvida. Não modifica os argumentos.
    ///
    /// # Arguments
    /// * `directory_url` - URL do diretório ACME.
    /// * `contact_email` - E-mail de contato da conta; vazio cria a conta sem contato.
    ///
    /// # Errors
    /// Os de [`AcmeIssuer::stored_account`]; [`IssueError::Ca`] se a CA recusar a criação.
    /// Uma conta criada na CA cuja gravação falha fica sem uso.
    async fn account(
        &self,
        directory_url: &str,
        contact_email: &str,
    ) -> Result<Account, IssueError> {
        if let Some(account) = self.stored_account(directory_url).await? {
            return Ok(account);
        }
        let mailto = format!("mailto:{contact_email}");
        let contact: &[&str] = if contact_email.is_empty() {
            &[]
        } else {
            &[&mailto]
        };
        let new_account = NewAccount {
            contact,
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let (_, credentials) = ca(
            "criação da conta",
            CA_CALL_TIMEOUT,
            self.builder()?
                .create(&new_account, directory_url.to_owned(), None),
        )
        .await?;
        let plain = serde_json::to_vec(&credentials).map_err(storage)?;
        let sealed = crypto::seal(&self.cfg.master_key, ACCOUNT_AAD, &plain).map_err(storage)?;
        sqlx::query(
            "INSERT INTO acme_accounts (directory_url, credentials_enc) VALUES ($1, $2) \
             ON CONFLICT (directory_url) DO NOTHING",
        )
        .bind(directory_url)
        .bind(&sealed)
        .execute(&self.pool)
        .await
        .map_err(storage)?;
        self.stored_account(directory_url)
            .await?
            .ok_or_else(|| IssueError::Storage("conta ACME ausente depois de gravada".to_owned()))
    }

    /// Publica as respostas dos desafios pendentes e só retorna quando a CA já pode
    /// validá-las.
    ///
    /// HTTP-01: grava as respostas em `acme_http01`, avançando a versão de configuração, e
    /// espera as instâncias online aplicarem. DNS-01: para cada nome de registro, um após
    /// o outro, acrescenta o nome a `published` e faz o registro TXT conter os valores de
    /// todos os desafios daquele nome. Não modifica `job` nem `pending`.
    ///
    /// # Errors
    /// [`IssueError::Http01`] se as instâncias não aplicarem as respostas a tempo;
    /// [`IssueError::Dns`] se a credencial não puder ser usada ou o provedor falhar. O que
    /// já foi publicado permanece.
    async fn publish(
        &self,
        job: &Job,
        pending: &[PendingChallenge],
        published: &mut Published,
    ) -> Result<(), IssueError> {
        match job.challenge {
            ChallengeKind::Http01 => {
                let responses: Vec<Http01Response> = pending
                    .iter()
                    .map(|p| Http01Response {
                        token: p.token.clone(),
                        key_authorization: p.key_authorization.clone(),
                    })
                    .collect();
                http01::publish(&self.pool, job.id, &responses, self.http01_wait).await?;
                Ok(())
            }
            ChallengeKind::Dns01 { credential_id } => {
                let mut txt: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for challenge in pending {
                    txt.entry(dns01::record_name(&challenge.domain))
                        .or_default()
                        .push(challenge.dns_value.clone());
                }
                let provider = self.dns.provider(credential_id).await?;
                for (name, values) in &txt {
                    published.txt_records.push(name.clone());
                    provider.set_txt(name, values).await?;
                }
                Ok(())
            }
        }
    }
}

#[async_trait]
impl Issuer for AcmeIssuer {
    async fn issue(&self, job: &Job, published: &mut Published) -> Result<Issued, IssueError> {
        let acme = settings::get_acme(&self.pool)
            .await
            .map_err(|e| IssueError::Storage(format!("{e:?}")))?;
        let directory_url = match &self.cfg.acme_directory_url {
            Some(url) => url.clone(),
            None => match acme.directory {
                AcmeDirectory::Staging => LetsEncrypt::Staging.url().to_owned(),
                AcmeDirectory::Production => LetsEncrypt::Production.url().to_owned(),
            },
        };
        let account = self.account(&directory_url, &acme.contact_email).await?;

        let identifiers: Vec<Identifier> =
            job.domains.iter().cloned().map(Identifier::Dns).collect();
        let mut order = ca(
            "criação do pedido",
            CA_CALL_TIMEOUT,
            account.new_order(&NewOrder::new(&identifiers)),
        )
        .await?;

        let wanted = match job.challenge {
            ChallengeKind::Http01 => ChallengeType::Http01,
            ChallengeKind::Dns01 { .. } => ChallengeType::Dns01,
        };
        let not_offered = || {
            IssueError::Challenge(format!(
                "a CA não ofereceu {}",
                challenge_label(job.challenge)
            ))
        };

        let mut pending: Vec<PendingChallenge> = Vec::new();
        {
            let mut authorizations = order.authorizations();
            while let Some(result) = next_authorization(authorizations.next()).await? {
                let mut authz =
                    result.map_err(|e| IssueError::Ca(format!("leitura da autorização: {e}")))?;
                match authz.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    other => {
                        return Err(IssueError::Challenge(format!(
                            "autorização de {} em estado {other:?}",
                            authz.identifier()
                        )));
                    }
                }
                let challenge = authz.challenge(wanted.clone()).ok_or_else(not_offered)?;
                let domain = match challenge.identifier().identifier {
                    Identifier::Dns(domain) => domain.clone(),
                    other => {
                        return Err(IssueError::Challenge(format!(
                            "identificador inesperado: {other:?}"
                        )));
                    }
                };
                let key_authorization = challenge.key_authorization();
                pending.push(PendingChallenge {
                    domain,
                    token: challenge.token.clone(),
                    key_authorization: key_authorization.as_str().to_owned(),
                    dns_value: key_authorization.dns_value(),
                });
            }
        }

        if !pending.is_empty() {
            self.publish(job, &pending, published).await?;
            // Segunda passada sobre as autorizações já lidas: não refaz a leitura na CA.
            let mut authorizations = order.authorizations();
            while let Some(result) = next_authorization(authorizations.next()).await? {
                let mut authz =
                    result.map_err(|e| IssueError::Ca(format!("leitura da autorização: {e}")))?;
                if authz.status != AuthorizationStatus::Pending {
                    continue;
                }
                let mut challenge = authz.challenge(wanted.clone()).ok_or_else(not_offered)?;
                ca(
                    "aviso de desafio pronto",
                    CA_CALL_TIMEOUT,
                    challenge.set_ready(),
                )
                .await?;
            }
        }

        let poll = RetryPolicy::new().timeout(ORDER_POLL_TIMEOUT);
        let poll_limit = ORDER_POLL_TIMEOUT + CA_CALL_TIMEOUT;
        let status = match ca("validação do pedido", poll_limit, order.poll_ready(&poll)).await {
            Ok(status) => status,
            Err(err) => {
                return Err(IssueError::Challenge(
                    with_challenge_errors(err.to_string(), &mut order).await,
                ));
            }
        };
        if status != OrderStatus::Ready {
            let summary = format!("pedido em estado {status:?}");
            return Err(IssueError::Challenge(
                with_challenge_errors(summary, &mut order).await,
            ));
        }

        let key_pem = ca("finalização do pedido", CA_CALL_TIMEOUT, order.finalize()).await?;
        let chain_pem = ca(
            "download do certificado",
            poll_limit,
            order.poll_certificate(&poll),
        )
        .await?;
        let leaf = certs::leaf_info(&chain_pem)?;
        certs::check_key_matches(&chain_pem, &key_pem)?;
        let private_key_enc =
            crypto::seal(&self.cfg.master_key, PRIVATE_KEY_AAD, key_pem.as_bytes())
                .map_err(storage)?;
        Ok(Issued {
            chain_pem,
            private_key_enc,
            not_before: leaf.not_before,
            not_after: leaf.not_after,
        })
    }

    async fn cleanup(&self, job: &Job, published: &Published) -> Result<(), IssueError> {
        match job.challenge {
            ChallengeKind::Http01 => {
                http01::clear(&self.pool, job.id).await.map_err(storage)?;
                Ok(())
            }
            ChallengeKind::Dns01 { credential_id } => {
                if published.txt_records.is_empty() {
                    return Ok(());
                }
                let provider = self.dns.provider(credential_id).await?;
                let mut first_error = None;
                for name in &published.txt_records {
                    if let Err(err) = provider.delete_txt(name).await {
                        tracing::warn!(certificate = %job.id, record = %name, error = %err, "registro TXT não removido");
                        first_error.get_or_insert(err);
                    }
                }
                first_error.map_or(Ok(()), |err| Err(err.into()))
            }
        }
    }
}

/// Nome do desafio como a CA o chama. Não modifica o argumento.
fn challenge_label(kind: ChallengeKind) -> &'static str {
    match kind {
        ChallengeKind::Http01 => "http-01",
        ChallengeKind::Dns01 { .. } => "dns-01",
    }
}

/// Converte uma falha de banco, cifra ou serialização em [`IssueError::Storage`]. Não
/// modifica o argumento.
fn storage(err: impl std::fmt::Display) -> IssueError {
    IssueError::Storage(err.to_string())
}

/// Espera uma chamada à CA por até `limit`.
///
/// Não modifica estado próprio; os efeitos são os da chamada.
///
/// # Arguments
/// * `what` - Nome da etapa, usado na mensagem de erro.
/// * `limit` - Prazo da chamada.
/// * `call` - A chamada.
///
/// # Errors
/// [`IssueError::Ca`] com o erro da CA ou com o prazo esgotado.
async fn ca<T>(
    what: &str,
    limit: Duration,
    call: impl Future<Output = Result<T, instant_acme::Error>>,
) -> Result<T, IssueError> {
    match tokio::time::timeout(limit, call).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(IssueError::Ca(format!("{what}: {err}"))),
        Err(_) => Err(IssueError::Ca(format!(
            "{what}: sem resposta em {} s",
            limit.as_secs()
        ))),
    }
}

/// Espera a próxima autorização do pedido por até [`CA_CALL_TIMEOUT`].
///
/// Não modifica estado próprio; os efeitos são os de `next`.
///
/// # Returns
/// O item produzido por `next`; `None` quando as autorizações acabaram.
///
/// # Errors
/// [`IssueError::Ca`] com o prazo esgotado.
async fn next_authorization<T>(
    next: impl Future<Output = Option<T>>,
) -> Result<Option<T>, IssueError> {
    tokio::time::timeout(CA_CALL_TIMEOUT, next)
        .await
        .map_err(|_| {
            IssueError::Ca(format!(
                "leitura da autorização: sem resposta em {} s",
                CA_CALL_TIMEOUT.as_secs()
            ))
        })
}

/// Acrescenta a uma mensagem de falha os erros que a CA registrou nos desafios do pedido.
///
/// Relê cada autorização na CA, atualizando o estado guardado em `order`. Falhas de
/// leitura são ignoradas: a função só enriquece uma mensagem de erro já existente.
///
/// # Arguments
/// * `summary` - Mensagem de falha do pedido.
/// * `order` - Pedido cujas autorizações são relidas.
///
/// # Returns
/// `summary` seguido de `: dominio: erro; dominio: erro`, sem os erros cujo texto já
/// aparece em `summary`; só `summary` quando não há erro a acrescentar.
async fn with_challenge_errors(summary: String, order: &mut Order) -> String {
    let mut details: Vec<String> = Vec::new();
    let mut authorizations = order.authorizations();
    while let Ok(Some(Ok(mut authz))) = next_authorization(authorizations.next()).await {
        let Ok(Ok(state)) = tokio::time::timeout(CA_CALL_TIMEOUT, authz.refresh()).await else {
            continue;
        };
        for problem in state.challenges.iter().filter_map(|c| c.error.as_ref()) {
            let problem = problem.to_string();
            if !summary.contains(&problem) {
                details.push(format!("{}: {problem}", state.identifier()));
            }
        }
    }
    if details.is_empty() {
        summary
    } else {
        format!("{summary}: {}", details.join("; "))
    }
}
