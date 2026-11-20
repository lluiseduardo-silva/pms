//! Configuração do processo, lida de variáveis de ambiente.

use std::net::SocketAddr;
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::acme::cloudflare;

/// Tamanho mínimo, em caracteres, do token de uma instância criada pelo bootstrap.
pub const MIN_EDGE_TOKEN_LEN: usize = 32;

/// Carência padrão, em segundos, das trocas de DNS de um túnel.
pub const DEFAULT_TUNNEL_SWITCH_GRACE_SECS: u32 = 120;
/// Maior carência aceita, em segundos, das trocas de DNS de um túnel.
pub const MAX_TUNNEL_SWITCH_GRACE_SECS: u32 = 3600;

/// Configuração do servidor de gestão.
pub struct Config {
    /// URL do PostgreSQL (`DATABASE_URL`).
    pub database_url: String,
    /// Chave de 32 bytes que cifra segredos em repouso (`PMS_MASTER_KEY`).
    pub master_key: [u8; 32],
    /// Endereço em que a API e a SPA escutam (`PMS_LISTEN`).
    pub listen: SocketAddr,
    /// Máximo de conexões do pool (`PMS_DB_MAX_CONNECTIONS`).
    pub db_max_connections: u32,
    /// Emite o atributo `Secure` no cookie de sessão (`PMS_COOKIE_SECURE`).
    pub cookie_secure: bool,
    /// Diretório do build da SPA (`PMS_WEB_DIR`); `None` não serve arquivos estáticos.
    pub web_dir: Option<PathBuf>,
    /// E-mail e senha do primeiro admin (`PMS_BOOTSTRAP_ADMIN_EMAIL` e
    /// `PMS_BOOTSTRAP_ADMIN_PASSWORD`); `None` não cria usuário.
    pub bootstrap_admin: Option<BootstrapAdmin>,
    /// Instâncias criadas na subida quando ainda não existem (`PMS_BOOTSTRAP_EDGES`).
    pub bootstrap_edges: Vec<BootstrapEdge>,
    /// Portas recusadas para streams (`PMS_RESERVED_PORTS`).
    pub reserved_ports: Vec<u16>,
    /// Diretório ACME que substitui o do Let's Encrypt (`PMS_ACME_DIRECTORY_URL`).
    pub acme_directory_url: Option<String>,
    /// Arquivo PEM com a raiz de confiança do diretório ACME (`PMS_ACME_ROOT_CA_FILE`).
    pub acme_root_ca_file: Option<PathBuf>,
    /// URL base da API da Cloudflare usada pelo trabalho de túneis, sem barra final
    /// (`PMS_CLOUDFLARE_API_URL`); padrão [`cloudflare::API_BASE`].
    pub cloudflare_api_url: String,
    /// Carência, em segundos, entre a troca do DNS de um nome e a mudança de quem o atende
    /// (`PMS_TUNNEL_SWITCH_GRACE_SECS`), de 0 a [`MAX_TUNNEL_SWITCH_GRACE_SECS`]; padrão
    /// [`DEFAULT_TUNNEL_SWITCH_GRACE_SECS`]. Um nome publicado no túnel só passa a ser
    /// atendido apenas por ele depois dela, e um nome que sai continua na lista de nomes do
    /// túnel por ela depois da restauração do DNS.
    pub tunnel_switch_grace_secs: u32,
}

/// Credencial do primeiro admin.
pub struct BootstrapAdmin {
    /// E-mail, já em minúsculas.
    pub email: String,
    /// Senha em texto puro.
    pub password: String,
}

/// Instância criada pelo bootstrap.
pub struct BootstrapEdge {
    /// Nome único da instância.
    pub name: String,
    /// Token em texto puro, com ao menos [`MIN_EDGE_TOKEN_LEN`] caracteres.
    pub token: String,
}

/// Variável de ambiente ausente ou com valor inválido.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("variável de ambiente {var}: {reason}")]
pub struct ConfigError {
    /// Nome da variável.
    pub var: &'static str,
    /// O que há de errado com o valor.
    pub reason: String,
}

impl ConfigError {
    /// Cria o erro de uma variável.
    fn new(var: &'static str, reason: impl Into<String>) -> Self {
        Self {
            var,
            reason: reason.into(),
        }
    }
}

impl Config {
    /// Lê a configuração das variáveis de ambiente do processo.
    ///
    /// Não modifica o ambiente.
    ///
    /// # Returns
    /// A configuração com os padrões aplicados às variáveis ausentes.
    ///
    /// # Errors
    /// [`ConfigError`] nomeando a primeira variável obrigatória ausente ou inválida.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Lê a configuração de uma fonte de variáveis arbitrária.
    ///
    /// Não modifica nada além do que `lookup` fizer por conta própria.
    ///
    /// # Arguments
    /// * `lookup` - Devolve o valor de uma variável pelo nome; `None` quando ausente.
    ///   Valor vazio é tratado como ausente.
    ///
    /// # Returns
    /// A configuração com os padrões aplicados às variáveis ausentes.
    ///
    /// # Errors
    /// [`ConfigError`] nomeando a primeira variável obrigatória ausente ou inválida.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let get = |name: &str| lookup(name).filter(|v| !v.trim().is_empty());
        let required =
            |name: &'static str| get(name).ok_or_else(|| ConfigError::new(name, "obrigatória"));

        let database_url = required("DATABASE_URL")?;
        let master_key = parse_master_key(&required("PMS_MASTER_KEY")?)?;
        let listen = get("PMS_LISTEN")
            .unwrap_or_else(|| "0.0.0.0:8080".to_owned())
            .parse()
            .map_err(|_| ConfigError::new("PMS_LISTEN", "esperado endereço no formato ip:porta"))?;
        let db_max_connections = match get("PMS_DB_MAX_CONNECTIONS") {
            None => 20,
            Some(v) => v.parse().ok().filter(|n| *n > 0).ok_or_else(|| {
                ConfigError::new("PMS_DB_MAX_CONNECTIONS", "esperado inteiro maior que zero")
            })?,
        };
        let cookie_secure = match get("PMS_COOKIE_SECURE") {
            None => true,
            Some(v) => parse_bool(&v)
                .ok_or_else(|| ConfigError::new("PMS_COOKIE_SECURE", "esperado true ou false"))?,
        };
        let bootstrap_admin = match (
            get("PMS_BOOTSTRAP_ADMIN_EMAIL"),
            get("PMS_BOOTSTRAP_ADMIN_PASSWORD"),
        ) {
            (None, None) => None,
            (Some(email), Some(password)) => Some(BootstrapAdmin {
                email: email.trim().to_lowercase(),
                password,
            }),
            (Some(_), None) => {
                return Err(ConfigError::new(
                    "PMS_BOOTSTRAP_ADMIN_PASSWORD",
                    "obrigatória quando PMS_BOOTSTRAP_ADMIN_EMAIL está definida",
                ));
            }
            (None, Some(_)) => {
                return Err(ConfigError::new(
                    "PMS_BOOTSTRAP_ADMIN_EMAIL",
                    "obrigatória quando PMS_BOOTSTRAP_ADMIN_PASSWORD está definida",
                ));
            }
        };
        let bootstrap_edges = match get("PMS_BOOTSTRAP_EDGES") {
            None => Vec::new(),
            Some(v) => parse_edges(&v)?,
        };
        let reserved_ports =
            parse_ports(&get("PMS_RESERVED_PORTS").unwrap_or_else(|| "80,443".to_owned()))?;
        let tunnel_switch_grace_secs = match get("PMS_TUNNEL_SWITCH_GRACE_SECS") {
            None => DEFAULT_TUNNEL_SWITCH_GRACE_SECS,
            Some(v) => v
                .trim()
                .parse()
                .ok()
                .filter(|n| *n <= MAX_TUNNEL_SWITCH_GRACE_SECS)
                .ok_or_else(|| {
                    ConfigError::new(
                        "PMS_TUNNEL_SWITCH_GRACE_SECS",
                        format!(
                            "esperado inteiro de 0 a {MAX_TUNNEL_SWITCH_GRACE_SECS} (segundos), \
                             recebido {v:?}"
                        ),
                    )
                })?,
        };

        Ok(Self {
            database_url,
            master_key,
            listen,
            db_max_connections,
            cookie_secure,
            web_dir: get("PMS_WEB_DIR").map(PathBuf::from),
            bootstrap_admin,
            bootstrap_edges,
            reserved_ports,
            acme_directory_url: get("PMS_ACME_DIRECTORY_URL"),
            acme_root_ca_file: get("PMS_ACME_ROOT_CA_FILE").map(PathBuf::from),
            cloudflare_api_url: get("PMS_CLOUDFLARE_API_URL")
                .map(|url| url.trim().trim_end_matches('/').to_owned())
                .unwrap_or_else(|| cloudflare::API_BASE.to_owned()),
            tunnel_switch_grace_secs,
        })
    }
}

/// Decodifica `PMS_MASTER_KEY` de base64 para 32 bytes. Não modifica o argumento.
fn parse_master_key(value: &str) -> Result<[u8; 32], ConfigError> {
    let bytes = STANDARD
        .decode(value.trim())
        .map_err(|_| ConfigError::new("PMS_MASTER_KEY", "esperado base64"))?;
    bytes
        .try_into()
        .map_err(|_| ConfigError::new("PMS_MASTER_KEY", "esperados 32 bytes depois de decodificar"))
}

/// Interpreta `true`/`false`/`1`/`0`; `None` para qualquer outro valor. Não modifica o
/// argumento.
fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// Interpreta `PMS_BOOTSTRAP_EDGES` (`nome=token,nome2=token2`). Não modifica o argumento.
fn parse_edges(value: &str) -> Result<Vec<BootstrapEdge>, ConfigError> {
    const VAR: &str = "PMS_BOOTSTRAP_EDGES";
    let mut edges: Vec<BootstrapEdge> = Vec::new();
    for item in value.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let (name, token) = item
            .split_once('=')
            .ok_or_else(|| ConfigError::new(VAR, "esperado nome=token separados por vírgula"))?;
        let (name, token) = (name.trim(), token.trim());
        if name.is_empty() {
            return Err(ConfigError::new(VAR, "nome de instância vazio"));
        }
        if token.chars().count() < MIN_EDGE_TOKEN_LEN {
            return Err(ConfigError::new(
                VAR,
                format!("token de {name} com menos de {MIN_EDGE_TOKEN_LEN} caracteres"),
            ));
        }
        if edges.iter().any(|e| e.name == name) {
            return Err(ConfigError::new(VAR, format!("instância {name} repetida")));
        }
        edges.push(BootstrapEdge {
            name: name.to_owned(),
            token: token.to_owned(),
        });
    }
    Ok(edges)
}

/// Interpreta `PMS_RESERVED_PORTS` (portas separadas por vírgula). Não modifica o
/// argumento.
fn parse_ports(value: &str) -> Result<Vec<u16>, ConfigError> {
    value
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| {
            p.parse::<u16>().ok().filter(|n| *n > 0).ok_or_else(|| {
                ConfigError::new("PMS_RESERVED_PORTS", format!("porta inválida: {p}"))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn load(vars: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::from_lookup(|name| map.get(name).cloned())
    }

    #[test]
    fn defaults_apply_when_only_required_vars_are_set() {
        let cfg = load(&[("DATABASE_URL", "postgres://x"), ("PMS_MASTER_KEY", KEY)]).unwrap();
        assert_eq!(cfg.listen.to_string(), "0.0.0.0:8080");
        assert_eq!(cfg.db_max_connections, 20);
        assert!(cfg.cookie_secure);
        assert_eq!(cfg.reserved_ports, vec![80, 443]);
        assert!(cfg.web_dir.is_none() && cfg.bootstrap_admin.is_none());
        assert!(cfg.bootstrap_edges.is_empty());
        assert_eq!(cfg.cloudflare_api_url, cloudflare::API_BASE);
        assert_eq!(cfg.tunnel_switch_grace_secs, 120);
    }

    #[test]
    fn tunnel_switch_grace_accepts_zero_to_one_hour() {
        let base = [("DATABASE_URL", "x"), ("PMS_MASTER_KEY", KEY)];
        for (value, expected) in [("0", 0), ("2", 2), (" 3600 ", 3600)] {
            let mut vars = base.to_vec();
            vars.push(("PMS_TUNNEL_SWITCH_GRACE_SECS", value));
            assert_eq!(load(&vars).unwrap().tunnel_switch_grace_secs, expected);
        }
        for value in ["3601", "-1", "dois", "1.5"] {
            let mut vars = base.to_vec();
            vars.push(("PMS_TUNNEL_SWITCH_GRACE_SECS", value));
            let err = load(&vars).err().unwrap();
            assert_eq!(err.var, "PMS_TUNNEL_SWITCH_GRACE_SECS", "{value}");
            assert!(err.reason.contains("0 a 3600"), "{}", err.reason);
        }
    }

    #[test]
    fn missing_or_invalid_variable_is_named() {
        assert_eq!(
            load(&[("PMS_MASTER_KEY", KEY)]).err().unwrap().var,
            "DATABASE_URL"
        );
        assert_eq!(
            load(&[("DATABASE_URL", "x")]).err().unwrap().var,
            "PMS_MASTER_KEY"
        );
        let short = load(&[("DATABASE_URL", "x"), ("PMS_MASTER_KEY", "AAAA")]);
        assert_eq!(short.err().unwrap().var, "PMS_MASTER_KEY");
        let edges = load(&[
            ("DATABASE_URL", "x"),
            ("PMS_MASTER_KEY", KEY),
            ("PMS_BOOTSTRAP_EDGES", "a=curto"),
        ]);
        assert_eq!(edges.err().unwrap().var, "PMS_BOOTSTRAP_EDGES");
        let admin = load(&[
            ("DATABASE_URL", "x"),
            ("PMS_MASTER_KEY", KEY),
            ("PMS_BOOTSTRAP_ADMIN_EMAIL", "a@b.c"),
        ]);
        assert_eq!(admin.err().unwrap().var, "PMS_BOOTSTRAP_ADMIN_PASSWORD");
    }

    #[test]
    fn optional_variables_are_parsed() {
        let token = "t".repeat(32);
        let edges = format!("edge-1={token}, edge-2={token}");
        let cfg = load(&[
            ("DATABASE_URL", "x"),
            ("PMS_MASTER_KEY", KEY),
            ("PMS_COOKIE_SECURE", "false"),
            ("PMS_RESERVED_PORTS", "80, 443,8080"),
            ("PMS_BOOTSTRAP_EDGES", &edges),
            ("PMS_BOOTSTRAP_ADMIN_EMAIL", "Admin@Exemplo.com"),
            ("PMS_BOOTSTRAP_ADMIN_PASSWORD", "uma-senha-longa"),
            ("PMS_CLOUDFLARE_API_URL", "http://127.0.0.1:9/"),
        ])
        .unwrap();
        assert_eq!(cfg.cloudflare_api_url, "http://127.0.0.1:9");
        assert!(!cfg.cookie_secure);
        assert_eq!(cfg.reserved_ports, vec![80, 443, 8080]);
        assert_eq!(cfg.bootstrap_edges.len(), 2);
        assert_eq!(cfg.bootstrap_edges[1].name, "edge-2");
        assert_eq!(cfg.bootstrap_admin.unwrap().email, "admin@exemplo.com");
    }
}
