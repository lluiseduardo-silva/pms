//! Listas de acesso: restrição por IP e por autenticação básica.

use std::net::IpAddr;
use std::time::Duration;

use argon2::Argon2;
use argon2::password_hash::PasswordVerifier;
use argon2::password_hash::phc::PasswordHash;
use base64::Engine;
use ipnet::IpNet;
use moka::future::Cache;
use pms_contract::{AccessList, BasicUser, IpAction, Satisfy};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Quantas credenciais verificadas ficam em memória.
const VERIFIED_CAPACITY: u64 = 10_000;
/// Por quanto tempo uma credencial verificada dispensa nova verificação.
const VERIFIED_TTL: Duration = Duration::from_secs(60);

/// Motivo pelo qual uma lista de acesso não pôde ser preparada.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AccessCompileError {
    /// Uma regra de IP tem um CIDR que não é uma rede IPv4 ou IPv6.
    #[error("CIDR inválido: {0}")]
    BadCidr(String),
}

/// Lista de acesso com as redes já interpretadas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledAccessList {
    /// Identificador da lista.
    pub id: Uuid,
    /// Como combinar a verificação de IP com a de credencial.
    pub satisfy: Satisfy,
    /// Regras de IP na ordem de avaliação; vale a primeira que casar.
    pub ip_rules: Vec<(IpAction, IpNet)>,
    /// Usuários aceitos.
    pub basic_users: Vec<BasicUser>,
}

impl CompiledAccessList {
    /// Interpreta as redes de uma lista de acesso do snapshot.
    ///
    /// Não modifica o argumento.
    ///
    /// # Arguments
    /// * `list` - Lista como publicada no snapshot. Um CIDR sem prefixo (`10.0.0.1`) é
    ///   aceito como rede de um único endereço.
    ///
    /// # Errors
    /// [`AccessCompileError::BadCidr`] com o primeiro CIDR que não pôde ser interpretado.
    pub fn compile(list: &AccessList) -> Result<Self, AccessCompileError> {
        let mut ip_rules = Vec::with_capacity(list.ip_rules.len());
        for rule in &list.ip_rules {
            let net = parse_net(&rule.cidr)
                .ok_or_else(|| AccessCompileError::BadCidr(rule.cidr.clone()))?;
            ip_rules.push((rule.action, net));
        }
        Ok(CompiledAccessList {
            id: list.id,
            satisfy: list.satisfy,
            ip_rules,
            basic_users: list.basic_users.clone(),
        })
    }
}

/// Resultado da avaliação de uma lista de acesso para uma requisição.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// A requisição segue para a ação do host.
    Allow,
    /// O IP do cliente não é aceito; credencial não resolve.
    Forbidden,
    /// Falta uma credencial válida.
    Unauthorized,
}

/// Avalia listas de acesso, lembrando por [`VERIFIED_TTL`] as credenciais já
/// verificadas para não repetir o Argon2 a cada requisição.
///
/// Clonar devolve outra referência à mesma memória de credenciais.
#[derive(Clone)]
pub struct AccessEvaluator {
    /// Credenciais verificadas com sucesso. A chave depende da lista, do hash
    /// configurado e da credencial apresentada, então trocar a senha de um usuário
    /// deixa a entrada antiga sem uso.
    verified: Cache<[u8; 32], ()>,
}

impl AccessEvaluator {
    /// Cria o avaliador com a memória de credenciais vazia.
    pub fn new() -> Self {
        AccessEvaluator {
            verified: Cache::builder()
                .max_capacity(VERIFIED_CAPACITY)
                .time_to_live(VERIFIED_TTL)
                .build(),
        }
    }

    /// Decide se uma requisição passa por uma lista de acesso.
    ///
    /// Modifica a memória de credenciais: uma credencial verificada com sucesso é
    /// lembrada. Não modifica os argumentos.
    ///
    /// A verificação de IP só existe quando a lista tem regras: passa se a primeira
    /// regra cuja rede contém o IP for `Allow`. A de credencial só existe quando a
    /// lista tem usuários. Com [`Satisfy::All`], toda verificação existente precisa
    /// passar; com [`Satisfy::Any`], basta uma. Lista sem nenhuma verificação aceita
    /// tudo.
    ///
    /// # Arguments
    /// * `list` - Lista de acesso do host.
    /// * `ip` - IP do cliente; `None` nunca passa na verificação de IP.
    /// * `authorization` - Valor do cabeçalho `Authorization`, se enviado.
    ///
    /// # Returns
    /// [`Decision::Forbidden`] quando só o IP impede o acesso;
    /// [`Decision::Unauthorized`] quando uma credencial válida liberaria o acesso.
    pub async fn evaluate(
        &self,
        list: &CompiledAccessList,
        ip: Option<IpAddr>,
        authorization: Option<&str>,
    ) -> Decision {
        let ip_configured = !list.ip_rules.is_empty();
        let auth_configured = !list.basic_users.is_empty();
        let ip_ok = ip_configured && ip.is_some_and(|ip| ip_allowed(&list.ip_rules, ip));
        match list.satisfy {
            Satisfy::All => {
                if ip_configured && !ip_ok {
                    Decision::Forbidden
                } else if auth_configured && !self.credential_ok(list, authorization).await {
                    Decision::Unauthorized
                } else {
                    Decision::Allow
                }
            }
            Satisfy::Any => {
                if (!ip_configured && !auth_configured) || ip_ok {
                    Decision::Allow
                } else if !auth_configured {
                    Decision::Forbidden
                } else if self.credential_ok(list, authorization).await {
                    Decision::Allow
                } else {
                    Decision::Unauthorized
                }
            }
        }
    }

    /// Diz se o cabeçalho `Authorization` traz usuário e senha de um usuário da lista.
    ///
    /// Modifica a memória de credenciais em caso de sucesso. Fora da memória, o
    /// Argon2 roda numa thread de bloqueio do tokio.
    ///
    /// # Arguments
    /// * `list` - Lista de acesso com os usuários aceitos.
    /// * `authorization` - Valor do cabeçalho; aceita só o esquema `Basic`.
    ///
    /// # Returns
    /// `false` para cabeçalho ausente ou malformado, usuário desconhecido, hash
    /// configurado inválido ou senha errada.
    async fn credential_ok(&self, list: &CompiledAccessList, authorization: Option<&str>) -> bool {
        let Some((username, password)) = authorization.and_then(parse_basic) else {
            return false;
        };
        for user in list.basic_users.iter().filter(|u| u.username == username) {
            let key = cache_key(list.id, &user.password_hash, &username, &password);
            if self.verified.get(&key).await.is_some() {
                return true;
            }
            let hash = user.password_hash.clone();
            let candidate = password.clone();
            let verified = tokio::task::spawn_blocking(move || verify_password(&hash, &candidate))
                .await
                .unwrap_or_else(|e| {
                    log::error!("verificação de senha interrompida: {e}");
                    false
                });
            if verified {
                self.verified.insert(key, ()).await;
                return true;
            }
        }
        false
    }
}

impl Default for AccessEvaluator {
    fn default() -> Self {
        Self::new()
    }
}

/// Interpreta uma rede em CIDR.
///
/// Não modifica o argumento.
///
/// # Arguments
/// * `cidr` - Rede IPv4 ou IPv6, com espaços nas pontas tolerados. Um endereço sem
///   prefixo (`10.0.0.1`) vale como rede de um único endereço.
///
/// # Returns
/// A rede; `None` quando o texto não é uma rede nem um endereço.
pub(crate) fn parse_net(cidr: &str) -> Option<IpNet> {
    let cidr = cidr.trim();
    cidr.parse::<IpNet>()
        .or_else(|_| cidr.parse::<IpAddr>().map(IpNet::from))
        .ok()
}

/// Aplica as regras de IP em ordem.
///
/// Não modifica os argumentos.
///
/// # Returns
/// `true` quando a primeira regra cuja rede contém `ip` é `Allow`; `false` quando é
/// `Deny` ou quando nenhuma regra contém o IP.
fn ip_allowed(rules: &[(IpAction, IpNet)], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    rules
        .iter()
        .find(|(_, net)| net.contains(&ip))
        .is_some_and(|(action, _)| *action == IpAction::Allow)
}

/// Extrai usuário e senha de um cabeçalho `Authorization: Basic`.
///
/// Não modifica o argumento.
///
/// # Returns
/// `None` quando o esquema não é `Basic`, o conteúdo não é base64 de texto UTF-8 ou
/// falta o `:` entre usuário e senha.
fn parse_basic(authorization: &str) -> Option<(String, String)> {
    let (scheme, encoded) = authorization.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (username, password) = text.split_once(':')?;
    Some((username.to_string(), password.to_string()))
}

/// Confere uma senha contra um hash Argon2 no formato PHC. Custa dezenas de
/// milissegundos de CPU; não deve rodar numa thread do runtime assíncrono.
///
/// Não modifica os argumentos.
///
/// # Returns
/// `false` quando o hash não é PHC válido ou a senha não confere.
fn verify_password(password_hash: &str, password: &str) -> bool {
    match PasswordHash::new(password_hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Calcula a chave da memória de credenciais: SHA-256 da lista, do hash configurado,
/// do usuário e da senha apresentados, cada campo precedido do seu tamanho.
///
/// Não modifica os argumentos.
fn cache_key(list_id: Uuid, password_hash: &str, username: &str, password: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(list_id.as_bytes());
    for field in [password_hash, username, password] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::password_hash::PasswordHasher;
    use pms_contract::IpRule;

    fn hash(password: &str) -> String {
        let params = argon2::Params::new(8, 1, 1, None).unwrap();
        Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password(password.as_bytes())
            .unwrap()
            .to_string()
    }

    fn basic(user: &str, password: &str) -> String {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
        format!("Basic {encoded}")
    }

    fn list(
        satisfy: Satisfy,
        rules: &[(IpAction, &str)],
        users: &[(&str, &str)],
    ) -> CompiledAccessList {
        CompiledAccessList::compile(&AccessList {
            id: Uuid::from_u128(1),
            satisfy,
            ip_rules: rules
                .iter()
                .map(|(action, cidr)| IpRule {
                    action: *action,
                    cidr: cidr.to_string(),
                })
                .collect(),
            basic_users: users
                .iter()
                .map(|(username, password)| BasicUser {
                    username: username.to_string(),
                    password_hash: hash(password),
                })
                .collect(),
        })
        .unwrap()
    }

    fn ip(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    #[tokio::test]
    async fn access_regras_de_ip_valem_pela_primeira_que_casa() {
        let eval = AccessEvaluator::new();
        let l = list(
            Satisfy::All,
            &[
                (IpAction::Deny, "10.0.0.5"),
                (IpAction::Allow, "10.0.0.0/8"),
                (IpAction::Allow, "2001:db8::/32"),
            ],
            &[],
        );
        assert_eq!(
            eval.evaluate(&l, ip("10.0.0.5"), None).await,
            Decision::Forbidden
        );
        assert_eq!(
            eval.evaluate(&l, ip("10.9.9.9"), None).await,
            Decision::Allow
        );
        assert_eq!(
            eval.evaluate(&l, ip("::ffff:10.9.9.9"), None).await,
            Decision::Allow
        );
        assert_eq!(
            eval.evaluate(&l, ip("2001:db8::1"), None).await,
            Decision::Allow
        );
        assert_eq!(
            eval.evaluate(&l, ip("192.168.0.1"), None).await,
            Decision::Forbidden
        );
        assert_eq!(eval.evaluate(&l, None, None).await, Decision::Forbidden);
    }

    #[tokio::test]
    async fn access_credencial_basica() {
        let eval = AccessEvaluator::new();
        let l = list(Satisfy::All, &[], &[("ana", "segredo"), ("bia", "outra")]);
        let from = ip("203.0.113.1");
        assert_eq!(eval.evaluate(&l, from, None).await, Decision::Unauthorized);
        assert_eq!(
            eval.evaluate(&l, from, Some("Bearer x")).await,
            Decision::Unauthorized
        );
        assert_eq!(
            eval.evaluate(&l, from, Some("Basic ###")).await,
            Decision::Unauthorized
        );
        assert_eq!(
            eval.evaluate(&l, from, Some(&basic("ana", "errada"))).await,
            Decision::Unauthorized
        );
        assert_eq!(
            eval.evaluate(&l, from, Some(&basic("zeca", "segredo")))
                .await,
            Decision::Unauthorized
        );
        assert_eq!(
            eval.evaluate(&l, from, Some(&basic("ana", "outra"))).await,
            Decision::Unauthorized
        );
        // A segunda chamada com a mesma credencial vem da memória.
        for _ in 0..2 {
            assert_eq!(
                eval.evaluate(&l, from, Some(&basic("ana", "segredo")))
                    .await,
                Decision::Allow
            );
        }
        assert_eq!(
            eval.evaluate(&l, from, Some(&basic("bia", "outra"))).await,
            Decision::Allow
        );
    }

    #[tokio::test]
    async fn access_trocar_a_senha_invalida_a_credencial_lembrada() {
        let eval = AccessEvaluator::new();
        let old = list(Satisfy::All, &[], &[("ana", "antiga")]);
        let credential = basic("ana", "antiga");
        assert_eq!(
            eval.evaluate(&old, None, Some(&credential)).await,
            Decision::Allow
        );

        let new = list(Satisfy::All, &[], &[("ana", "nova")]);
        assert_eq!(
            eval.evaluate(&new, None, Some(&credential)).await,
            Decision::Unauthorized
        );
        assert_eq!(
            eval.evaluate(&new, None, Some(&basic("ana", "nova"))).await,
            Decision::Allow
        );
    }

    #[tokio::test]
    async fn access_satisfy_all_exige_ip_e_credencial() {
        let eval = AccessEvaluator::new();
        let l = list(
            Satisfy::All,
            &[(IpAction::Allow, "10.0.0.0/8")],
            &[("ana", "segredo")],
        );
        let good = basic("ana", "segredo");
        assert_eq!(
            eval.evaluate(&l, ip("192.168.0.1"), Some(&good)).await,
            Decision::Forbidden
        );
        assert_eq!(
            eval.evaluate(&l, ip("10.0.0.1"), None).await,
            Decision::Unauthorized
        );
        assert_eq!(
            eval.evaluate(&l, ip("10.0.0.1"), Some(&good)).await,
            Decision::Allow
        );
    }

    #[tokio::test]
    async fn access_satisfy_any_aceita_ip_ou_credencial() {
        let eval = AccessEvaluator::new();
        let good = basic("ana", "segredo");
        let both = list(
            Satisfy::Any,
            &[(IpAction::Allow, "10.0.0.0/8")],
            &[("ana", "segredo")],
        );
        assert_eq!(
            eval.evaluate(&both, ip("10.0.0.1"), None).await,
            Decision::Allow
        );
        assert_eq!(
            eval.evaluate(&both, ip("192.168.0.1"), Some(&good)).await,
            Decision::Allow
        );
        assert_eq!(
            eval.evaluate(&both, ip("192.168.0.1"), None).await,
            Decision::Unauthorized
        );

        let only_ip = list(Satisfy::Any, &[(IpAction::Allow, "10.0.0.0/8")], &[]);
        assert_eq!(
            eval.evaluate(&only_ip, ip("192.168.0.1"), Some(&good))
                .await,
            Decision::Forbidden
        );

        let empty = list(Satisfy::Any, &[], &[]);
        assert_eq!(
            eval.evaluate(&empty, ip("192.168.0.1"), None).await,
            Decision::Allow
        );
        let empty_all = list(Satisfy::All, &[], &[]);
        assert_eq!(eval.evaluate(&empty_all, None, None).await, Decision::Allow);
    }
}
