//! Configuração da instância, lida de variáveis de ambiente.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// Maior valor aceito em `PMS_EDGE_THREADS`.
const MAX_THREADS: usize = 1024;
/// Maior valor aceito em `PMS_EDGE_TRAFFIC_WINDOW_SECS`.
const MAX_TRAFFIC_WINDOW_SECS: u64 = 3600;
/// Duração da janela de tráfego sem `PMS_EDGE_TRAFFIC_WINDOW_SECS`.
const DEFAULT_TRAFFIC_WINDOW: Duration = Duration::from_secs(60);
/// Maior valor aceito em `PMS_EDGE_SHUTDOWN_GRACE_SECS`.
const MAX_SHUTDOWN_GRACE_SECS: u64 = 300;
/// Carência de desligamento sem `PMS_EDGE_SHUTDOWN_GRACE_SECS`.
const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Motivo pelo qual a configuração da instância não pôde ser lida.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// Uma variável obrigatória não está definida ou está vazia.
    #[error("variável de ambiente {0} é obrigatória")]
    Missing(&'static str),
    /// Uma variável está definida com um valor que não pode ser usado.
    #[error("variável de ambiente {var} inválida: {reason}")]
    Invalid {
        /// Nome da variável.
        var: &'static str,
        /// O que há de errado com o valor.
        reason: String,
    },
}

/// Configuração de uma instância.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeConfig {
    /// Base da API de gestão, sem barra final (`PMS_MANAGER_URL`).
    pub manager_url: String,
    /// Token que identifica a instância na gestão (`PMS_EDGE_TOKEN`).
    pub edge_token: String,
    /// Diretório onde fica `snapshot.json` (`PMS_STATE_DIR`).
    pub state_dir: PathBuf,
    /// Endereço `ip:porta` do proxy HTTP (`PMS_HTTP_LISTEN`).
    pub http_listen: String,
    /// Endereço `ip:porta` do proxy HTTPS (`PMS_HTTPS_LISTEN`).
    pub https_listen: String,
    /// Endereço `ip:porta` de `/healthz` e `/status` (`PMS_ADMIN_LISTEN`).
    pub admin_listen: String,
    /// Endereço `ip:porta` de `/metrics` (`PMS_METRICS_LISTEN`).
    pub metrics_listen: String,
    /// Threads de cada serviço do Pingora (`PMS_EDGE_THREADS`), de 1 a 1024.
    pub threads: usize,
    /// Duração de cada janela de tráfego enviada à gestão
    /// (`PMS_EDGE_TRAFFIC_WINDOW_SECS`), de 1 s a 3600 s.
    pub traffic_window: Duration,
    /// Tempo entre o SIGTERM e o encerramento dos serviços
    /// (`PMS_EDGE_SHUTDOWN_GRACE_SECS`), de 0 s a 300 s. Nesse intervalo as portas não
    /// aceitam conexões novas e as requisições em andamento podem terminar.
    pub shutdown_grace: Duration,
    /// Binário do `cloudflared` (`PMS_CLOUDFLARED_BIN`); um nome sem barra é procurado
    /// no `PATH`.
    pub cloudflared_bin: PathBuf,
}

impl EdgeConfig {
    /// Lê a configuração das variáveis de ambiente do processo.
    ///
    /// Não modifica nada; só lê o ambiente.
    ///
    /// # Returns
    /// A configuração com os padrões aplicados às variáveis opcionais ausentes.
    ///
    /// # Errors
    /// Os mesmos de [`EdgeConfig::from_lookup`].
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Monta a configuração a partir de uma função de consulta de variáveis.
    ///
    /// Não modifica nada além do que `lookup` fizer por conta própria.
    ///
    /// # Arguments
    /// * `lookup` - Devolve o valor de uma variável pelo nome, ou `None` quando ausente.
    ///   Valor vazio ou só com espaços conta como ausente.
    ///
    /// # Returns
    /// A configuração com os padrões aplicados às variáveis opcionais ausentes. Sem
    /// `PMS_EDGE_THREADS`, `threads` é o número de CPUs disponíveis ao processo, ou 1
    /// quando esse número não pode ser obtido. Sem `PMS_EDGE_TRAFFIC_WINDOW_SECS`,
    /// `traffic_window` é 60 s. Sem `PMS_EDGE_SHUTDOWN_GRACE_SECS`, `shutdown_grace` é
    /// 10 s. Sem `PMS_CLOUDFLARED_BIN`, `cloudflared_bin` é
    /// `cloudflared`.
    ///
    /// # Errors
    /// * [`ConfigError::Missing`] se `PMS_MANAGER_URL` ou `PMS_EDGE_TOKEN` faltar.
    /// * [`ConfigError::Invalid`] se `PMS_MANAGER_URL` não começar com `http://` ou
    ///   `https://`, se algum endereço de escuta não for `ip:porta`, se
    ///   `PMS_EDGE_THREADS` não for um inteiro de 1 a 1024, ou se
    ///   `PMS_EDGE_TRAFFIC_WINDOW_SECS` não for um inteiro de 1 a 3600, ou se
    ///   `PMS_EDGE_SHUTDOWN_GRACE_SECS` não for um inteiro de 0 a 300.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let get = |name: &str| {
            lookup(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let required = |name: &'static str| get(name).ok_or(ConfigError::Missing(name));
        let listen = |name: &'static str, default: &str| {
            let value = get(name).unwrap_or_else(|| default.to_string());
            match value.parse::<SocketAddr>() {
                Ok(_) => Ok(value),
                Err(e) => Err(ConfigError::Invalid {
                    var: name,
                    reason: format!("esperado ip:porta, recebido {value:?} ({e})"),
                }),
            }
        };

        let threads = match get("PMS_EDGE_THREADS") {
            None => std::thread::available_parallelism().map_or(1, |n| n.get()),
            Some(value) => match value.parse::<usize>() {
                Ok(n) if (1..=MAX_THREADS).contains(&n) => n,
                _ => {
                    return Err(ConfigError::Invalid {
                        var: "PMS_EDGE_THREADS",
                        reason: format!(
                            "esperado inteiro de 1 a {MAX_THREADS}, recebido {value:?}"
                        ),
                    });
                }
            },
        };

        let traffic_window = match get("PMS_EDGE_TRAFFIC_WINDOW_SECS") {
            None => DEFAULT_TRAFFIC_WINDOW,
            Some(value) => match value.parse::<u64>() {
                Ok(n) if (1..=MAX_TRAFFIC_WINDOW_SECS).contains(&n) => Duration::from_secs(n),
                _ => {
                    return Err(ConfigError::Invalid {
                        var: "PMS_EDGE_TRAFFIC_WINDOW_SECS",
                        reason: format!(
                            "esperado inteiro de 1 a {MAX_TRAFFIC_WINDOW_SECS}, recebido {value:?}"
                        ),
                    });
                }
            },
        };

        let shutdown_grace = match get("PMS_EDGE_SHUTDOWN_GRACE_SECS") {
            None => DEFAULT_SHUTDOWN_GRACE,
            Some(value) => match value.parse::<u64>() {
                Ok(n) if n <= MAX_SHUTDOWN_GRACE_SECS => Duration::from_secs(n),
                _ => {
                    return Err(ConfigError::Invalid {
                        var: "PMS_EDGE_SHUTDOWN_GRACE_SECS",
                        reason: format!(
                            "esperado inteiro de 0 a {MAX_SHUTDOWN_GRACE_SECS}, recebido {value:?}"
                        ),
                    });
                }
            },
        };

        let manager_url = required("PMS_MANAGER_URL")?;
        if !(manager_url.starts_with("http://") || manager_url.starts_with("https://")) {
            return Err(ConfigError::Invalid {
                var: "PMS_MANAGER_URL",
                reason: format!("esperado http:// ou https://, recebido {manager_url:?}"),
            });
        }

        Ok(EdgeConfig {
            manager_url: manager_url.trim_end_matches('/').to_string(),
            edge_token: required("PMS_EDGE_TOKEN")?,
            state_dir: PathBuf::from(
                get("PMS_STATE_DIR").unwrap_or_else(|| "/var/lib/pms-edge".to_string()),
            ),
            http_listen: listen("PMS_HTTP_LISTEN", "0.0.0.0:80")?,
            https_listen: listen("PMS_HTTPS_LISTEN", "0.0.0.0:443")?,
            admin_listen: listen("PMS_ADMIN_LISTEN", "127.0.0.1:9900")?,
            metrics_listen: listen("PMS_METRICS_LISTEN", "127.0.0.1:9901")?,
            threads,
            traffic_window,
            shutdown_grace,
            cloudflared_bin: PathBuf::from(
                get("PMS_CLOUDFLARED_BIN").unwrap_or_else(|| "cloudflared".to_string()),
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn config_aplica_padroes() {
        let cfg = EdgeConfig::from_lookup(lookup(&[
            ("PMS_MANAGER_URL", "http://gestao:8080/"),
            ("PMS_EDGE_TOKEN", "segredo"),
        ]))
        .unwrap();
        assert_eq!(cfg.manager_url, "http://gestao:8080");
        assert_eq!(cfg.edge_token, "segredo");
        assert_eq!(cfg.state_dir, PathBuf::from("/var/lib/pms-edge"));
        assert_eq!(cfg.http_listen, "0.0.0.0:80");
        assert_eq!(cfg.https_listen, "0.0.0.0:443");
        assert_eq!(cfg.admin_listen, "127.0.0.1:9900");
        assert_eq!(cfg.metrics_listen, "127.0.0.1:9901");
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        assert_eq!(cfg.threads, cpus);
        assert_eq!(cfg.traffic_window, Duration::from_secs(60));
        assert_eq!(cfg.shutdown_grace, Duration::from_secs(10));
        assert_eq!(cfg.cloudflared_bin, PathBuf::from("cloudflared"));
    }

    #[test]
    fn config_le_o_binario_do_cloudflared() {
        let cfg = EdgeConfig::from_lookup(lookup(&[
            ("PMS_MANAGER_URL", "http://g"),
            ("PMS_EDGE_TOKEN", "t"),
            ("PMS_CLOUDFLARED_BIN", " /usr/local/bin/cloudflared "),
        ]))
        .unwrap();
        assert_eq!(
            cfg.cloudflared_bin,
            PathBuf::from("/usr/local/bin/cloudflared")
        );
    }

    #[test]
    fn config_le_a_janela_de_trafego() {
        for (value, secs) in [("1", 1), ("3600", 3600), (" 5 ", 5)] {
            let cfg = EdgeConfig::from_lookup(lookup(&[
                ("PMS_MANAGER_URL", "http://g"),
                ("PMS_EDGE_TOKEN", "t"),
                ("PMS_EDGE_TRAFFIC_WINDOW_SECS", value),
            ]))
            .unwrap();
            assert_eq!(cfg.traffic_window, Duration::from_secs(secs), "{value}");
        }

        for invalid in ["0", "3601", "-1", "abc"] {
            let err = EdgeConfig::from_lookup(lookup(&[
                ("PMS_MANAGER_URL", "http://g"),
                ("PMS_EDGE_TOKEN", "t"),
                ("PMS_EDGE_TRAFFIC_WINDOW_SECS", invalid),
            ]))
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "PMS_EDGE_TRAFFIC_WINDOW_SECS",
                        ..
                    }
                ),
                "{invalid}: {err:?}"
            );
        }
    }

    #[test]
    fn config_le_a_carencia_de_desligamento() {
        for (value, secs) in [("0", 0), ("300", 300), (" 7 ", 7)] {
            let cfg = EdgeConfig::from_lookup(lookup(&[
                ("PMS_MANAGER_URL", "http://g"),
                ("PMS_EDGE_TOKEN", "t"),
                ("PMS_EDGE_SHUTDOWN_GRACE_SECS", value),
            ]))
            .unwrap();
            assert_eq!(cfg.shutdown_grace, Duration::from_secs(secs), "{value}");
        }

        for invalid in ["301", "-1", "abc"] {
            let err = EdgeConfig::from_lookup(lookup(&[
                ("PMS_MANAGER_URL", "http://g"),
                ("PMS_EDGE_TOKEN", "t"),
                ("PMS_EDGE_SHUTDOWN_GRACE_SECS", invalid),
            ]))
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "PMS_EDGE_SHUTDOWN_GRACE_SECS",
                        ..
                    }
                ),
                "{invalid}: {err:?}"
            );
        }
    }

    #[test]
    fn config_le_threads() {
        let cfg = EdgeConfig::from_lookup(lookup(&[
            ("PMS_MANAGER_URL", "http://g"),
            ("PMS_EDGE_TOKEN", "t"),
            ("PMS_EDGE_THREADS", "4"),
        ]))
        .unwrap();
        assert_eq!(cfg.threads, 4);

        for invalid in ["0", "abc"] {
            let err = EdgeConfig::from_lookup(lookup(&[
                ("PMS_MANAGER_URL", "http://g"),
                ("PMS_EDGE_TOKEN", "t"),
                ("PMS_EDGE_THREADS", invalid),
            ]))
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "PMS_EDGE_THREADS",
                        ..
                    }
                ),
                "{invalid}: {err:?}"
            );
        }
    }

    #[test]
    fn config_nomeia_a_variavel_que_falta() {
        let err = EdgeConfig::from_lookup(lookup(&[("PMS_MANAGER_URL", "http://g")])).unwrap_err();
        assert_eq!(err, ConfigError::Missing("PMS_EDGE_TOKEN"));
        assert!(err.to_string().contains("PMS_EDGE_TOKEN"));

        let err = EdgeConfig::from_lookup(lookup(&[("PMS_EDGE_TOKEN", "t")])).unwrap_err();
        assert_eq!(err, ConfigError::Missing("PMS_MANAGER_URL"));
    }

    #[test]
    fn config_recusa_valores_invalidos() {
        let err = EdgeConfig::from_lookup(lookup(&[
            ("PMS_MANAGER_URL", "gestao:8080"),
            ("PMS_EDGE_TOKEN", "t"),
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "PMS_MANAGER_URL",
                ..
            }
        ));

        let err = EdgeConfig::from_lookup(lookup(&[
            ("PMS_MANAGER_URL", "http://g"),
            ("PMS_EDGE_TOKEN", "t"),
            ("PMS_ADMIN_LISTEN", "localhost"),
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                var: "PMS_ADMIN_LISTEN",
                ..
            }
        ));
    }
}
