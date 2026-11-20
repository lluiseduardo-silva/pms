//! Emissão e renovação de certificados por ACME: tipos compartilhados e início do worker.

pub mod cloudflare;
pub mod dns01;
pub mod http01;
pub mod order;
pub mod route53;
pub mod worker;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::AppState;
use crate::acme::dns01::DnsError;
use crate::acme::http01::Http01Error;
use crate::certs::CertError;

/// Desafio pelo qual a CA valida os domínios de um certificado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    /// Resposta servida pelas instâncias em `/.well-known/acme-challenge/<token>`.
    Http01,
    /// Registro TXT criado no provedor DNS.
    Dns01 {
        /// Credencial DNS (`dns_credentials.id`) usada para criar o registro.
        credential_id: Uuid,
    },
}

/// Certificado ACME reivindicado para uma tentativa de emissão.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// Identificador do certificado.
    pub id: Uuid,
    /// Nome do certificado.
    pub name: String,
    /// Domínios a cobrir, normalizados; um curinga aparece como `*.dominio`.
    pub domains: Vec<String>,
    /// Desafio usado na validação.
    pub challenge: ChallengeKind,
    /// `true` quando o certificado já foi emitido antes e esta tentativa o renova.
    pub renewal: bool,
}

/// Resultado de uma emissão bem-sucedida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// Cadeia em PEM, folha primeiro.
    pub chain_pem: String,
    /// Chave privada da folha em PEM, cifrada com
    /// [`crate::api::certificates::PRIVATE_KEY_AAD`].
    pub private_key_enc: Vec<u8>,
    /// Início da validade da folha.
    pub not_before: DateTime<Utc>,
    /// Fim da validade da folha.
    pub not_after: DateTime<Utc>,
}

/// O que uma tentativa publicou fora da tabela `acme_http01` e a limpeza precisa remover.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Published {
    /// Nomes dos registros TXT que a tentativa criou ou começou a criar.
    pub txt_records: Vec<String>,
}

/// Motivo pelo qual uma tentativa de emissão falhou; o texto vai para
/// `certificates.last_error`.
#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    /// A configuração do ACME não permite falar com a CA (arquivo de raiz ilegível,
    /// cliente HTTP não pôde ser criado).
    #[error("configuração do ACME: {0}")]
    Config(String),
    /// O banco falhou, ou um segredo não pôde ser cifrado ou decifrado.
    #[error("armazenamento: {0}")]
    Storage(String),
    /// A CA recusou uma chamada, respondeu algo inesperado ou não respondeu a tempo.
    #[error("CA: {0}")]
    Ca(String),
    /// A validação dos domínios não pôde ser preparada ou a CA não a aceitou.
    #[error("desafio: {0}")]
    Challenge(String),
    /// As respostas HTTP-01 não ficaram disponíveis nas instâncias.
    #[error("http-01: {0}")]
    Http01(#[from] Http01Error),
    /// O provedor DNS não aceitou ou não propagou o registro do desafio DNS-01.
    #[error("dns-01: {0}")]
    Dns(#[from] DnsError),
    /// A cadeia devolvida pela CA é ilegível ou não corresponde à chave gerada.
    #[error("certificado emitido inválido: {0}")]
    Certificate(#[from] CertError),
    /// A emissão não terminou dentro do prazo de uma tentativa.
    #[error("a emissão não terminou em {0} s")]
    Timeout(u64),
}

/// Quem sabe emitir o certificado de um [`Job`] e desfazer o que publicou para isso.
#[async_trait]
pub trait Issuer: Send + Sync {
    /// Emite o certificado do `job`.
    ///
    /// Pode publicar desafios (linhas em `acme_http01`, registros TXT) e criar a conta
    /// ACME. Acrescenta a `published` cada registro TXT antes de criá-lo, de modo que o
    /// valor continua correto se o future for cancelado no meio. Não modifica `job` nem a
    /// linha do certificado.
    ///
    /// # Arguments
    /// * `job` - Certificado reivindicado.
    /// * `published` - Registro do que a tentativa publicou; recebido vazio.
    ///
    /// # Returns
    /// A cadeia, a chave cifrada e a validade da folha.
    ///
    /// # Errors
    /// [`IssueError`] com a causa; o que já foi publicado permanece até
    /// [`Issuer::cleanup`].
    async fn issue(&self, job: &Job, published: &mut Published) -> Result<Issued, IssueError>;

    /// Remove o que a tentativa publicou: os desafios HTTP-01 do certificado e os
    /// registros TXT listados em `published`.
    ///
    /// Tenta remover todos os itens mesmo que um deles falhe. Não modifica os argumentos
    /// nem a linha do certificado.
    ///
    /// # Arguments
    /// * `job` - Certificado da tentativa.
    /// * `published` - O que [`Issuer::issue`] registrou.
    ///
    /// # Errors
    /// O primeiro erro encontrado; os itens seguintes já terão sido tentados.
    async fn cleanup(&self, job: &Job, published: &Published) -> Result<(), IssueError>;
}

/// Inicia o worker ACME desta cópia do servidor de gestão.
///
/// Cria uma tarefa que roda [`worker::run`] com o emissor real ([`order::AcmeIssuer`]). A
/// tarefa fica com clones do pool e da configuração de `state`; não modifica `state`.
///
/// # Arguments
/// * `state` - Estado da cópia, de onde vêm o pool e a configuração.
/// * `shutdown` - Aviso de desligamento; `true` encerra a tarefa.
///
/// # Returns
/// O identificador da tarefa, que termina quando o aviso chega; uma tentativa em curso tem
/// o desafio limpo e o lease solto antes disso.
///
/// # Preconditions
/// O provedor de criptografia do rustls do processo já está instalado
/// ([`crate::install_crypto_provider`]).
pub fn spawn_worker(state: &AppState, shutdown: watch::Receiver<bool>) -> JoinHandle<()> {
    let pool = state.db.clone();
    let issuer = order::AcmeIssuer::new(pool.clone(), state.cfg.clone());
    tokio::spawn(async move { worker::run(&pool, &issuer, shutdown).await })
}
