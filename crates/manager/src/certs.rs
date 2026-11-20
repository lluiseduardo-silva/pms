//! Leitura de certificados em PEM: nomes, validade e conferência do par chave/certificado.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use pms_contract::normalize_domain;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::CertificateDer;
use rustls::sign::CertifiedKey;
use x509_parser::extensions::GeneralName;

/// Motivo pelo qual uma cadeia ou chave em PEM não é aceita.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CertError {
    /// O texto não contém nenhum bloco `CERTIFICATE`, ou um bloco é ilegível.
    #[error("cadeia de certificados em PEM inválida ou vazia")]
    BadChainPem,
    /// O primeiro certificado da cadeia não é um X.509 legível.
    #[error("certificado inválido: {0}")]
    BadCertificate(String),
    /// A folha não tem nenhum nome DNS aceito em `subjectAltName`.
    #[error("o certificado não tem nome DNS em subjectAltName")]
    NoDnsNames,
    /// A validade da folha está fora do intervalo representável.
    #[error("validade do certificado fora do intervalo aceito")]
    BadValidity,
    /// O texto não contém uma chave privada PKCS#8, PKCS#1 ou SEC1 legível.
    #[error("chave privada em PEM inválida ou ausente")]
    BadKeyPem,
    /// O algoritmo da chave não é suportado (aceitos: RSA, ECDSA P-256/P-384, Ed25519).
    #[error("tipo de chave privada não suportado")]
    UnsupportedKey,
    /// A chave privada não corresponde à chave pública da folha.
    #[error("a chave privada não corresponde ao certificado")]
    KeyMismatch,
}

/// O que a gestão precisa saber da folha de uma cadeia.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafInfo {
    /// Nomes DNS de `subjectAltName`, normalizados, sem repetição, na ordem do certificado.
    pub domains: Vec<String>,
    /// Início da validade.
    pub not_before: DateTime<Utc>,
    /// Fim da validade.
    pub not_after: DateTime<Utc>,
}

/// Decodifica os certificados de uma cadeia em PEM. Não modifica o argumento.
///
/// # Errors
/// [`CertError::BadChainPem`] sem nenhum certificado ou com bloco ilegível.
fn chain_der(chain_pem: &str) -> Result<Vec<CertificateDer<'static>>, CertError> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|_| CertError::BadChainPem)?;
    if certs.is_empty() {
        return Err(CertError::BadChainPem);
    }
    Ok(certs)
}

/// Lê os nomes DNS e a validade da folha (primeiro certificado) de uma cadeia em PEM.
///
/// Não modifica o argumento. Não confere assinatura, emissor nem se a validade já passou.
///
/// # Arguments
/// * `chain_pem` - Um ou mais blocos `CERTIFICATE`, folha primeiro.
///
/// # Returns
/// Nomes e validade da folha. Nomes de `subjectAltName` que não são domínios aceitos por
/// [`normalize_domain`] (endereços IP, por exemplo) ficam de fora.
///
/// # Errors
/// [`CertError::BadChainPem`], [`CertError::BadCertificate`], [`CertError::NoDnsNames`]
/// ou [`CertError::BadValidity`], conforme a variante descreve.
pub fn leaf_info(chain_pem: &str) -> Result<LeafInfo, CertError> {
    let certs = chain_der(chain_pem)?;
    let (_, leaf) = x509_parser::parse_x509_certificate(certs[0].as_ref())
        .map_err(|e| CertError::BadCertificate(e.to_string()))?;

    let mut domains: Vec<String> = Vec::new();
    let san = leaf
        .subject_alternative_name()
        .map_err(|e| CertError::BadCertificate(e.to_string()))?;
    if let Some(san) = san {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name
                && let Ok(domain) = normalize_domain(dns)
                && !domains.contains(&domain)
            {
                domains.push(domain);
            }
        }
    }
    if domains.is_empty() {
        return Err(CertError::NoDnsNames);
    }

    let validity = leaf.validity();
    let instant = |secs: i64| DateTime::from_timestamp(secs, 0).ok_or(CertError::BadValidity);
    Ok(LeafInfo {
        domains,
        not_before: instant(validity.not_before.timestamp())?,
        not_after: instant(validity.not_after.timestamp())?,
    })
}

/// Confere que a chave privada é a da folha da cadeia.
///
/// Não modifica os argumentos.
///
/// # Arguments
/// * `chain_pem` - Um ou mais blocos `CERTIFICATE`, folha primeiro.
/// * `private_key_pem` - Chave privada em PKCS#8, PKCS#1 ou SEC1.
///
/// # Errors
/// [`CertError::BadChainPem`], [`CertError::BadKeyPem`], [`CertError::UnsupportedKey`]
/// ou [`CertError::KeyMismatch`], conforme a variante descreve.
pub fn check_key_matches(chain_pem: &str, private_key_pem: &str) -> Result<(), CertError> {
    let certs = chain_der(chain_pem)?;
    let key = rustls_pemfile::private_key(&mut private_key_pem.as_bytes())
        .map_err(|_| CertError::BadKeyPem)?
        .ok_or(CertError::BadKeyPem)?;
    let signing_key = any_supported_type(&key).map_err(|_| CertError::UnsupportedKey)?;
    CertifiedKey::new(certs, Arc::clone(&signing_key))
        .keys_match()
        .map_err(|_| CertError::KeyMismatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(names: &[&str]) -> (String, String) {
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        let generated = rcgen::generate_simple_self_signed(names).unwrap();
        (generated.cert.pem(), generated.signing_key.serialize_pem())
    }

    #[test]
    fn leaf_info_reads_normalized_dns_names_and_validity() {
        let (chain, _) = pair(&["Exemplo.test", "*.exemplo.test", "exemplo.test", "10.0.0.1"]);
        let info = leaf_info(&chain).unwrap();
        assert_eq!(info.domains, vec!["exemplo.test", "*.exemplo.test"]);
        assert!(info.not_before < info.not_after);
    }

    #[test]
    fn leaf_info_rejects_garbage_and_missing_names() {
        assert_eq!(leaf_info("isto não é PEM"), Err(CertError::BadChainPem));
        let (_, key) = pair(&["a.test"]);
        assert_eq!(leaf_info(&key), Err(CertError::BadChainPem));
        let (only_ip, _) = pair(&["10.0.0.1"]);
        assert_eq!(leaf_info(&only_ip), Err(CertError::NoDnsNames));
    }

    #[test]
    fn key_must_belong_to_the_leaf() {
        let (chain, key) = pair(&["a.test"]);
        let (_, other_key) = pair(&["a.test"]);
        assert_eq!(check_key_matches(&chain, &key), Ok(()));
        assert_eq!(
            check_key_matches(&chain, &other_key),
            Err(CertError::KeyMismatch)
        );
        assert_eq!(check_key_matches(&chain, "nada"), Err(CertError::BadKeyPem));
        assert_eq!(check_key_matches(&chain, &chain), Err(CertError::BadKeyPem));
    }
}
