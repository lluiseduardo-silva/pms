//! Cifra de segredos em repouso, geração de tokens e hash de tokens.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::Rng;
use sha2::{Digest, Sha256};

/// Tamanho, em bytes, do nonce que antecede o texto cifrado.
const NONCE_LEN: usize = 24;

/// Falha ao cifrar ou decifrar um segredo.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    /// O valor cifrado é menor que um nonce.
    #[error("valor cifrado truncado")]
    Truncated,
    /// A chave, o contexto ou o conteúdo não conferem com os usados ao cifrar.
    #[error("falha de autenticação ao decifrar")]
    Authentication,
    /// A cifra recusou a entrada ao cifrar.
    #[error("falha ao cifrar")]
    Encryption,
}

/// Cifra `plaintext` com XChaCha20-Poly1305 e um nonce aleatório.
///
/// Não modifica os argumentos.
///
/// # Arguments
/// * `key` - Chave mestra de 32 bytes.
/// * `aad` - Contexto autenticado, no formato `tabela.coluna`; o mesmo valor é exigido
///   por [`open`].
/// * `plaintext` - Segredo a proteger.
///
/// # Returns
/// Nonce de 24 bytes seguido do texto cifrado com a etiqueta de autenticação.
///
/// # Errors
/// [`CryptoError::Encryption`] se a cifra recusar a entrada.
pub fn seal(key: &[u8; 32], aad: &str, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::Encryption)?;
    let mut nonce = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Encryption)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decifra um valor produzido por [`seal`].
///
/// Não modifica os argumentos.
///
/// # Arguments
/// * `key` - Chave mestra usada ao cifrar.
/// * `aad` - Contexto usado ao cifrar.
/// * `sealed` - Nonce seguido do texto cifrado.
///
/// # Returns
/// O segredo original.
///
/// # Errors
/// [`CryptoError::Truncated`] se `sealed` tiver menos de 24 bytes;
/// [`CryptoError::Authentication`] se chave, contexto ou conteúdo não conferirem.
pub fn open(key: &[u8; 32], aad: &str, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (nonce, ciphertext) = sealed
        .split_at_checked(NONCE_LEN)
        .ok_or(CryptoError::Truncated)?;
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| CryptoError::Truncated)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::Authentication)?;
    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Authentication)
}

/// Gera um token opaco de 32 bytes aleatórios.
///
/// Não modifica nenhum estado além de consumir o gerador aleatório da thread.
///
/// # Returns
/// O token em base64url sem preenchimento (43 caracteres).
pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Calcula o SHA-256 de `data`.
///
/// Não modifica o argumento.
///
/// # Arguments
/// * `data` - Bytes de entrada.
///
/// # Returns
/// O resumo de 32 bytes.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    #[test]
    fn seal_then_open_returns_the_plaintext() {
        let sealed = seal(&KEY, "t.c", b"segredo").unwrap();
        assert_eq!(sealed.len(), 24 + 7 + 16);
        assert_eq!(open(&KEY, "t.c", &sealed).unwrap(), b"segredo");
    }

    #[test]
    fn two_seals_of_the_same_plaintext_differ() {
        assert_ne!(
            seal(&KEY, "t.c", b"x").unwrap(),
            seal(&KEY, "t.c", b"x").unwrap()
        );
    }

    #[test]
    fn open_rejects_wrong_key_wrong_aad_tampering_and_truncation() {
        let mut sealed = seal(&KEY, "t.c", b"segredo").unwrap();
        assert_eq!(
            open(&[8; 32], "t.c", &sealed),
            Err(CryptoError::Authentication)
        );
        assert_eq!(
            open(&KEY, "t.outra", &sealed),
            Err(CryptoError::Authentication)
        );
        assert_eq!(
            open(&KEY, "t.c", &sealed[..10]),
            Err(CryptoError::Truncated)
        );
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert_eq!(open(&KEY, "t.c", &sealed), Err(CryptoError::Authentication));
    }

    #[test]
    fn tokens_are_unique_and_url_safe() {
        let (a, b) = (new_token(), new_token());
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
        assert!(
            a.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
    }

    #[test]
    fn sha256_matches_the_known_vector() {
        let hex: String = sha256(b"abc").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
