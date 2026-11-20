//! Certificados servidos por SNI.

use std::sync::Arc;

use async_trait::async_trait;
use pingora::listeners::TlsAccept;
use pingora::tls::ext;
use pingora::tls::pkey::{PKey, Private};
use pingora::tls::ssl::{NameType, SslRef};
use pingora::tls::x509::X509;

use crate::metrics::Metrics;
use crate::state::Runtime;

/// Nome do certificado autoassinado servido quando o SNI não tem certificado.
pub const FALLBACK_NAME: &str = "pms-edge.invalid";

/// Motivo pelo qual um par cadeia/chave em PEM não pôde ser carregado.
#[derive(Debug, thiserror::Error)]
pub enum CertError {
    /// A cadeia não é PEM válido.
    #[error("cadeia de certificados inválida: {0}")]
    Chain(String),
    /// A cadeia não contém nenhum certificado.
    #[error("cadeia de certificados vazia")]
    EmptyChain,
    /// A chave privada não é PEM válido.
    #[error("chave privada inválida: {0}")]
    Key(String),
    /// O certificado autoassinado padrão não pôde ser gerado.
    #[error("falha ao gerar o certificado padrão: {0}")]
    Fallback(String),
}

/// Certificado pronto para ser entregue num handshake TLS.
pub struct CertEntry {
    /// Certificado folha.
    pub(crate) leaf: X509,
    /// Certificados intermediários, na ordem em que são enviados.
    pub(crate) chain: Vec<X509>,
    /// Chave privada do certificado folha.
    pub(crate) key: PKey<Private>,
}

impl CertEntry {
    /// Carrega um certificado a partir de PEM.
    ///
    /// Não confere se a chave corresponde ao certificado folha.
    ///
    /// # Arguments
    /// * `cert_chain_pem` - Cadeia em PEM, folha primeiro.
    /// * `private_key_pem` - Chave privada em PEM.
    ///
    /// # Errors
    /// * [`CertError::Chain`] se a cadeia não for PEM válido.
    /// * [`CertError::EmptyChain`] se a cadeia não tiver certificado.
    /// * [`CertError::Key`] se a chave não for PEM válido.
    pub fn from_pem(cert_chain_pem: &str, private_key_pem: &str) -> Result<Self, CertError> {
        let mut certs = X509::stack_from_pem(cert_chain_pem.as_bytes())
            .map_err(|e| CertError::Chain(e.to_string()))?;
        if certs.is_empty() {
            return Err(CertError::EmptyChain);
        }
        let leaf = certs.remove(0);
        let key = PKey::private_key_from_pem(private_key_pem.as_bytes())
            .map_err(|e| CertError::Key(e.to_string()))?;
        Ok(CertEntry {
            leaf,
            chain: certs,
            key,
        })
    }

    /// Devolve o certificado folha em DER.
    ///
    /// Não modifica a instância.
    ///
    /// # Errors
    /// [`CertError::Chain`] se a serialização falhar.
    pub fn leaf_der(&self) -> Result<Vec<u8>, CertError> {
        self.leaf
            .to_der()
            .map_err(|e| CertError::Chain(e.to_string()))
    }
}

impl std::fmt::Debug for CertEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertEntry")
            .field("chain_len", &self.chain.len())
            .finish_non_exhaustive()
    }
}

impl CertEntry {
    /// Gera um certificado autoassinado para [`FALLBACK_NAME`], com chave nova.
    ///
    /// # Errors
    /// [`CertError::Fallback`] se a geração da chave ou do certificado falhar; os
    /// erros de [`CertEntry::from_pem`] se o resultado não puder ser carregado.
    fn self_signed() -> Result<Self, CertError> {
        let fallback = |e: rcgen::Error| CertError::Fallback(e.to_string());
        let mut params =
            rcgen::CertificateParams::new(vec![FALLBACK_NAME.to_string()]).map_err(fallback)?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, FALLBACK_NAME);
        let key = rcgen::KeyPair::generate().map_err(fallback)?;
        let cert = params.self_signed(&key).map_err(fallback)?;
        Self::from_pem(&cert.pem(), &key.serialize_pem())
    }

    /// Entrega este certificado, a cadeia e a chave a um handshake em andamento.
    ///
    /// Modifica `ssl`. Se uma etapa falhar, as anteriores já foram aplicadas e o
    /// handshake dessa conexão não deve prosseguir com sucesso.
    ///
    /// # Errors
    /// Mensagem do BoringSSL da etapa que falhou.
    fn install(&self, ssl: &mut SslRef) -> Result<(), String> {
        ext::ssl_use_certificate(ssl, &self.leaf).map_err(|e| e.to_string())?;
        for cert in &self.chain {
            ext::ssl_add_chain_cert(ssl, cert).map_err(|e| e.to_string())?;
        }
        ext::ssl_use_private_key(ssl, &self.key).map_err(|e| e.to_string())
    }
}

/// Escolhe, a cada handshake, o certificado do nome pedido pelo cliente na
/// configuração corrente da instância.
pub struct DynamicCert {
    runtime: Arc<Runtime>,
    /// Certificado autoassinado servido quando o nome não tem certificado.
    fallback: CertEntry,
    /// Métricas da instância; conta os handshakes atendidos com `fallback`.
    metrics: Metrics,
}

impl DynamicCert {
    /// Cria o seletor e gera o certificado padrão autoassinado.
    ///
    /// # Arguments
    /// * `runtime` - Configuração corrente da instância, lida a cada handshake.
    /// * `metrics` - Métricas em que os handshakes com o certificado padrão são contados.
    ///
    /// # Errors
    /// [`CertError::Fallback`] se o certificado padrão não puder ser gerado.
    pub fn new(runtime: Arc<Runtime>, metrics: Metrics) -> Result<Self, CertError> {
        Ok(DynamicCert {
            runtime,
            fallback: CertEntry::self_signed()?,
            metrics,
        })
    }
}

#[async_trait]
impl TlsAccept for DynamicCert {
    /// Entrega ao handshake o certificado do SNI ou, sem SNI ou sem certificado para
    /// ele, o certificado padrão.
    ///
    /// Modifica `ssl`. Incrementa `pms_edge_tls_fallback_total` quando entrega o
    /// certificado padrão. Uma falha é registrada no log e faz falhar só o handshake
    /// dessa conexão.
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        let sni = ssl
            .servername(NameType::HOST_NAME)
            .map(|name| name.trim_end_matches('.').to_ascii_lowercase());
        let entry = sni
            .as_deref()
            .and_then(|name| self.runtime.load().cert_for(name).cloned());
        let chosen = match entry.as_deref() {
            Some(entry) => entry,
            None => {
                self.metrics.inc_tls_fallback();
                &self.fallback
            }
        };
        if let Err(e) = chosen.install(ssl) {
            log::error!("certificado para o SNI {sni:?} não pôde ser entregue: {e}");
        }
    }
}
