//! Cliente da API v4 da Cloudflare: adaptador DNS-01, registros de endereço e túneis
//! usados pelo trabalho de túneis, e consulta das faixas de endereço que a Cloudflare
//! publica.

use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::acme::dns01::{DnsError, DnsProvider, zone_candidates};
use crate::error::ApiError;

/// URL base da API da Cloudflare.
pub const API_BASE: &str = "https://api.cloudflare.com/client/v4";
/// Prazo de cada chamada à API.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(15);
/// Espera, depois de criar um valor, para ele estar visível nos servidores autoritativos.
pub const SETTLE: Duration = Duration::from_secs(15);
/// TTL, em segundos, dos registros criados.
pub const TTL_SECS: u32 = 60;
/// Prazo da consulta das faixas de endereço publicadas, do envio ao fim do corpo.
pub const RANGES_TIMEOUT: Duration = Duration::from_secs(10);
/// Destino de todo nome público de um túnel: a porta TLS da própria instância.
pub const TUNNEL_SERVICE: &str = "https://127.0.0.1:443";
/// Sufixo do alvo do `CNAME` que publica um nome por um túnel (`<id>.cfargotunnel.com`).
pub const TUNNEL_CNAME_SUFFIX: &str = "cfargotunnel.com";
/// Tipos de registro devolvidos por [`Cloudflare::address_records`].
pub const ADDRESS_TYPES: [&str; 3] = ["A", "AAAA", "CNAME"];
/// Campos de um registro que a API só devolve e não aceita na criação.
pub const READ_ONLY_RECORD_FIELDS: [&str; 9] = [
    "id",
    "created_on",
    "modified_on",
    "meta",
    "proxiable",
    "comment_modified_on",
    "tags_modified_on",
    "zone_id",
    "zone_name",
];

const PROVIDER: &str = "Cloudflare";

/// Envelope de toda resposta da API.
#[derive(Deserialize)]
struct Envelope<T> {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    errors: Vec<ApiMessage>,
    result: Option<T>,
}

/// Um erro listado no envelope.
#[derive(Deserialize)]
struct ApiMessage {
    message: String,
}

/// Faixas de endereço publicadas, como `GET /ips` as devolve em `result`.
#[derive(Deserialize)]
struct IpRanges {
    ipv4_cidrs: Vec<String>,
    ipv6_cidrs: Vec<String>,
}

/// Uma zona, como a listagem a devolve.
#[derive(Deserialize)]
struct Zone {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    account: Option<ZoneAccount>,
}

/// Conta dona de uma zona, como a listagem de zonas a devolve.
#[derive(Deserialize)]
struct ZoneAccount {
    #[serde(default)]
    id: Option<String>,
}

/// Um túnel, como a API o devolve.
#[derive(Deserialize)]
struct CfTunnel {
    id: Uuid,
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: Option<String>,
}

/// Registro recém-criado, como a API o devolve.
#[derive(Deserialize)]
struct CreatedRecord {
    id: String,
}

/// Um registro TXT, como a listagem o devolve.
#[derive(Deserialize)]
struct Record {
    id: String,
    /// Nome completo do registro; vazio quando a resposta não o traz.
    #[serde(default)]
    name: String,
    content: String,
}

/// Diz se o nome de um registro devolvido pela API é o nome pedido, sem diferenciar
/// maiúsculas nem o ponto final. Não modifica os argumentos.
fn same_name(record_name: &str, wanted: &str) -> bool {
    record_name
        .trim_end_matches('.')
        .eq_ignore_ascii_case(wanted.trim_end_matches('.'))
}

/// Cliente da API da Cloudflare autenticado por token.
pub struct Cloudflare {
    http: reqwest::Client,
    base_url: String,
    api_token: String,
    settle: Duration,
}

impl Cloudflare {
    /// Cria o adaptador para a API pública, com a espera de [`SETTLE`]. Não acessa a rede.
    ///
    /// # Arguments
    /// * `api_token` - Token com permissão de edição de DNS na zona.
    ///
    /// # Errors
    /// [`DnsError::Transport`] se o cliente HTTP não puder ser criado.
    pub fn new(api_token: String) -> Result<Self, DnsError> {
        Self::with_endpoint(api_token, API_BASE.to_owned(), SETTLE)
    }

    /// Cria o adaptador para uma URL base e uma espera arbitrárias. Não acessa a rede.
    ///
    /// # Arguments
    /// * `api_token` - Token enviado em `Authorization: Bearer`.
    /// * `base_url` - URL base da API, sem barra final.
    /// * `settle` - Espera depois de criar um valor de registro.
    ///
    /// # Errors
    /// [`DnsError::Transport`] se o cliente HTTP não puder ser criado.
    pub fn with_endpoint(
        api_token: String,
        base_url: String,
        settle: Duration,
    ) -> Result<Self, DnsError> {
        let http = reqwest::Client::builder()
            .timeout(CALL_TIMEOUT)
            .build()
            .map_err(transport)?;
        Ok(Self {
            http,
            base_url,
            api_token,
            settle,
        })
    }

    /// Envia uma requisição autenticada e lê o corpo inteiro.
    ///
    /// O efeito no provedor é o da requisição. Não modifica a instância.
    ///
    /// # Returns
    /// O status HTTP e o corpo da resposta.
    ///
    /// # Errors
    /// [`DnsError::Transport`] sem resposta ou com o corpo interrompido.
    async fn send(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<(reqwest::StatusCode, Vec<u8>), DnsError> {
        let response = request
            .bearer_auth(&self.api_token)
            .send()
            .await
            .map_err(transport)?;
        let status = response.status();
        let body = response.bytes().await.map_err(transport)?;
        Ok((status, body.to_vec()))
    }

    /// Envia uma requisição autenticada e extrai `result` do envelope, que precisa estar
    /// presente.
    ///
    /// O efeito no provedor é o da requisição. Não modifica a instância.
    ///
    /// # Errors
    /// [`DnsError::Transport`] sem resposta; [`DnsError::Provider`] com status de erro,
    /// `success` falso, `result` ausente ou corpo fora do formato, levando as mensagens do
    /// provedor ou o começo do corpo.
    async fn call<T: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<T, DnsError> {
        let (status, body) = self.send(request).await?;
        parse_envelope::<T>(status, &body, true)?
            .ok_or_else(|| provider_error(status, "resposta sem o campo result".to_owned()))
    }

    /// Como [`Cloudflare::call`], mas sem copiar o corpo da resposta na mensagem de erro,
    /// para respostas cujo `result` é um segredo.
    ///
    /// O efeito no provedor é o da requisição. Não modifica a instância.
    ///
    /// # Errors
    /// Os de [`Cloudflare::call`]; um corpo fora do formato produz uma mensagem fixa.
    async fn call_secret<T: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<T, DnsError> {
        let (status, body) = self.send(request).await?;
        parse_envelope::<T>(status, &body, false)?
            .ok_or_else(|| provider_error(status, "resposta sem o campo result".to_owned()))
    }

    /// Envia uma requisição autenticada cuja resposta pode vir sem `result` ou com
    /// `result` nulo.
    ///
    /// O efeito no provedor é o da requisição. Não modifica a instância.
    ///
    /// # Errors
    /// [`DnsError::Transport`] sem resposta; [`DnsError::Provider`] com status de erro,
    /// `success` falso ou corpo fora do formato.
    async fn call_empty(&self, request: reqwest::RequestBuilder) -> Result<(), DnsError> {
        let (status, body) = self.send(request).await?;
        parse_envelope::<IgnoredAny>(status, &body, true).map(|_| ())
    }

    /// Procura, do sufixo mais longo ao mais curto, a zona que contém `name`.
    ///
    /// Não altera o provedor nem a instância. Faz uma chamada por sufixo testado.
    ///
    /// # Errors
    /// [`DnsError::ZoneNotFound`] se nenhum sufixo é zona da conta; os de
    /// [`Cloudflare::call`].
    async fn find_zone(&self, name: &str) -> Result<Zone, DnsError> {
        for candidate in zone_candidates(name) {
            let request = self
                .http
                .get(format!("{}/zones", self.base_url))
                .query(&[("name", candidate)]);
            let zones: Vec<Zone> = self.call(request).await?;
            if let Some(mut zone) = zones.into_iter().next() {
                if zone.name.is_empty() {
                    candidate.clone_into(&mut zone.name);
                }
                return Ok(zone);
            }
        }
        Err(DnsError::ZoneNotFound {
            provider: PROVIDER,
            name: name.to_owned(),
        })
    }

    /// Encontra a zona que contém `name`, testando os sufixos do mais longo ao mais curto.
    ///
    /// Não altera o provedor nem a instância. Faz uma chamada por sufixo testado.
    ///
    /// # Returns
    /// O identificador da zona.
    ///
    /// # Errors
    /// [`DnsError::ZoneNotFound`] se nenhum sufixo é zona da conta; os de [`Cloudflare::call`].
    async fn zone_id(&self, name: &str) -> Result<String, DnsError> {
        self.find_zone(name).await.map(|zone| zone.id)
    }

    /// Lista os registros TXT de `name` na zona.
    ///
    /// Não altera o provedor nem a instância. Faz uma chamada. Um registro da resposta
    /// cujo nome não é `name` fica fora do resultado.
    ///
    /// # Errors
    /// Os de [`Cloudflare::call`].
    async fn records(&self, zone_id: &str, name: &str) -> Result<Vec<Record>, DnsError> {
        let request = self
            .http
            .get(format!("{}/zones/{zone_id}/dns_records", self.base_url))
            .query(&[("type", "TXT"), ("name", name)]);
        let records: Vec<Record> = self.call(request).await?;
        Ok(records
            .into_iter()
            .filter(|record| same_name(&record.name, name))
            .collect())
    }

    /// Apaga um registro da zona; registro inexistente conta como apagado.
    ///
    /// Remove o registro no provedor. Não modifica a instância. Faz uma chamada.
    ///
    /// # Arguments
    /// * `zone_id` - Zona do registro.
    /// * `record_id` - Identificador do registro.
    ///
    /// # Errors
    /// Os de [`Cloudflare::call_empty`], exceto o status 404.
    pub async fn delete_record(&self, zone_id: &str, record_id: &str) -> Result<(), DnsError> {
        let request = self.http.delete(format!(
            "{}/zones/{zone_id}/dns_records/{record_id}",
            self.base_url
        ));
        missing_is_ok(self.call_empty(request).await)
    }

    /// Encontra a zona que contém `name` e a conta dona dela.
    ///
    /// Não altera o provedor nem a instância. Faz uma chamada por sufixo testado.
    ///
    /// # Arguments
    /// * `name` - Nome completo, sem ponto final.
    ///
    /// # Returns
    /// O identificador da zona e o da conta.
    ///
    /// # Errors
    /// [`DnsError::ZoneNotFound`] se nenhum sufixo é zona do token;
    /// [`DnsError::AccountNotFound`] se a zona vem sem `account.id`; os de
    /// [`Cloudflare::call`].
    pub async fn zone_and_account(&self, name: &str) -> Result<(String, String), DnsError> {
        let zone = self.find_zone(name).await?;
        match zone.account.and_then(|account| account.id) {
            Some(account) if !account.is_empty() => Ok((zone.id, account)),
            _ => Err(DnsError::AccountNotFound {
                provider: PROVIDER,
                zone: zone.name,
            }),
        }
    }

    /// Lista os registros `A`, `AAAA` e `CNAME` de `name` na zona, inteiros, como a API os
    /// devolve.
    ///
    /// Não altera o provedor nem a instância. Faz uma chamada, pedindo até 100 registros.
    /// Um registro da resposta cujo nome não é `name` fica fora do resultado.
    ///
    /// # Arguments
    /// * `zone_id` - Zona do nome.
    /// * `name` - Nome completo, sem ponto final.
    ///
    /// # Returns
    /// Os registros na ordem da resposta; vazio quando o nome não tem nenhum desses tipos.
    ///
    /// # Errors
    /// Os de [`Cloudflare::call`].
    pub async fn address_records(&self, zone_id: &str, name: &str) -> Result<Vec<Value>, DnsError> {
        let request = self
            .http
            .get(format!("{}/zones/{zone_id}/dns_records", self.base_url))
            .query(&[("name", name), ("per_page", "100")]);
        let records: Vec<Value> = self.call(request).await?;
        Ok(records
            .into_iter()
            .filter(|record| {
                record["type"]
                    .as_str()
                    .is_some_and(|kind| ADDRESS_TYPES.contains(&kind))
                    && record["name"]
                        .as_str()
                        .is_some_and(|record_name| same_name(record_name, name))
            })
            .collect())
    }

    /// Cria um registro na zona com o corpo dado.
    ///
    /// Cria o registro no provedor. Não modifica os argumentos nem a instância. Faz uma
    /// chamada.
    ///
    /// # Arguments
    /// * `zone_id` - Zona do registro.
    /// * `body` - Corpo enviado como está (`type`, `name`, `content` e demais campos).
    ///
    /// # Returns
    /// O identificador do registro criado.
    ///
    /// # Errors
    /// Os de [`Cloudflare::call`].
    pub async fn create_record(&self, zone_id: &str, body: &Value) -> Result<String, DnsError> {
        let request = self
            .http
            .post(format!("{}/zones/{zone_id}/dns_records", self.base_url))
            .json(body);
        let created: CreatedRecord = self.call(request).await?;
        Ok(created.id)
    }

    /// URL de um túnel da conta, ou da coleção de túneis quando `tunnel` é `None`. Não
    /// modifica nada.
    fn tunnel_url(&self, account: &str, tunnel: Option<Uuid>) -> String {
        match tunnel {
            Some(id) => format!("{}/accounts/{account}/cfd_tunnel/{id}", self.base_url),
            None => format!("{}/accounts/{account}/cfd_tunnel", self.base_url),
        }
    }

    /// Procura, entre os túneis não apagados da conta, o que tem o nome dado.
    ///
    /// Não altera o provedor nem a instância. Faz uma chamada.
    ///
    /// # Arguments
    /// * `account` - Conta da Cloudflare.
    /// * `name` - Nome exato do túnel.
    ///
    /// # Returns
    /// O identificador do túnel; `None` quando não há túnel com esse nome.
    ///
    /// # Errors
    /// Os de [`Cloudflare::call`].
    pub async fn find_tunnel(&self, account: &str, name: &str) -> Result<Option<Uuid>, DnsError> {
        let request = self
            .http
            .get(self.tunnel_url(account, None))
            .query(&[("name", name), ("is_deleted", "false")]);
        let tunnels: Vec<CfTunnel> = self.call(request).await?;
        Ok(tunnels
            .into_iter()
            .find(|tunnel| tunnel.name == name)
            .map(|tunnel| tunnel.id))
    }

    /// Cria um túnel configurado pelo painel (`config_src: cloudflare`).
    ///
    /// Cria o túnel na conta. Não modifica a instância. Faz uma chamada.
    ///
    /// # Arguments
    /// * `account` - Conta da Cloudflare.
    /// * `name` - Nome do túnel.
    ///
    /// # Returns
    /// O identificador do túnel criado.
    ///
    /// # Errors
    /// Os de [`Cloudflare::call`].
    pub async fn create_tunnel(&self, account: &str, name: &str) -> Result<Uuid, DnsError> {
        let request = self
            .http
            .post(self.tunnel_url(account, None))
            .json(&json!({ "name": name, "config_src": "cloudflare" }));
        let tunnel: CfTunnel = self.call(request).await?;
        Ok(tunnel.id)
    }

    /// Lê o token com que o `cloudflared` conecta o túnel.
    ///
    /// Não altera o provedor nem a instância. Faz uma chamada. O corpo da resposta nunca
    /// entra na mensagem de erro.
    ///
    /// # Arguments
    /// * `account` - Conta da Cloudflare.
    /// * `tunnel` - Túnel.
    ///
    /// # Returns
    /// O token.
    ///
    /// # Errors
    /// Os de [`Cloudflare::call_secret`].
    pub async fn tunnel_token(&self, account: &str, tunnel: Uuid) -> Result<String, DnsError> {
        let request = self
            .http
            .get(format!("{}/token", self.tunnel_url(account, Some(tunnel))));
        self.call_secret(request).await
    }

    /// Lê o estado do túnel na Cloudflare.
    ///
    /// Não altera o provedor nem a instância. Faz uma chamada.
    ///
    /// # Arguments
    /// * `account` - Conta da Cloudflare.
    /// * `tunnel` - Túnel.
    ///
    /// # Returns
    /// O campo `status` como veio (`inactive`, `healthy`, `degraded`, `down`); `None`
    /// quando ausente.
    ///
    /// # Errors
    /// Os de [`Cloudflare::call`].
    pub async fn tunnel_status(
        &self,
        account: &str,
        tunnel: Uuid,
    ) -> Result<Option<String>, DnsError> {
        let request = self.http.get(self.tunnel_url(account, Some(tunnel)));
        let tunnel: CfTunnel = self.call(request).await?;
        Ok(tunnel.status)
    }

    /// Substitui a configuração remota do túnel pela lista de nomes públicos dada.
    ///
    /// Grava na Cloudflare uma regra por nome, todas para [`TUNNEL_SERVICE`] com
    /// `originServerName` igual ao nome, `noTLSVerify` e `http2Origin`, seguidas da regra
    /// final `http_status:404`; a configuração anterior é descartada. Não modifica os
    /// argumentos nem a instância. Faz uma chamada.
    ///
    /// # Arguments
    /// * `account` - Conta da Cloudflare.
    /// * `tunnel` - Túnel.
    /// * `hostnames` - Nomes públicos, na ordem em que as regras são gravadas; vazio deixa
    ///   só a regra final.
    ///
    /// # Errors
    /// Os de [`Cloudflare::call_empty`].
    pub async fn put_ingress(
        &self,
        account: &str,
        tunnel: Uuid,
        hostnames: &[String],
    ) -> Result<(), DnsError> {
        let request = self
            .http
            .put(format!(
                "{}/configurations",
                self.tunnel_url(account, Some(tunnel))
            ))
            .json(&ingress_body(hostnames));
        self.call_empty(request).await
    }

    /// Encerra as conexões registradas do túnel; túnel inexistente conta como sem conexões.
    ///
    /// Altera o túnel na Cloudflare. Não modifica a instância. Faz uma chamada.
    ///
    /// # Arguments
    /// * `account` - Conta da Cloudflare.
    /// * `tunnel` - Túnel.
    ///
    /// # Errors
    /// Os de [`Cloudflare::call_empty`], exceto o status 404.
    pub async fn cleanup_connections(&self, account: &str, tunnel: Uuid) -> Result<(), DnsError> {
        let request = self.http.delete(format!(
            "{}/connections",
            self.tunnel_url(account, Some(tunnel))
        ));
        missing_is_ok(self.call_empty(request).await)
    }

    /// Apaga o túnel; túnel inexistente conta como apagado.
    ///
    /// Remove o túnel da conta. Não modifica a instância. Faz uma chamada.
    ///
    /// # Arguments
    /// * `account` - Conta da Cloudflare.
    /// * `tunnel` - Túnel.
    ///
    /// # Errors
    /// Os de [`Cloudflare::call_empty`], exceto o status 404; a Cloudflare recusa apagar
    /// um túnel com conexão ativa.
    pub async fn delete_tunnel(&self, account: &str, tunnel: Uuid) -> Result<(), DnsError> {
        let request = self.http.delete(self.tunnel_url(account, Some(tunnel)));
        missing_is_ok(self.call_empty(request).await)
    }
}

#[async_trait]
impl DnsProvider for Cloudflare {
    async fn set_txt(&self, name: &str, values: &[String]) -> Result<(), DnsError> {
        let zone_id = self.zone_id(name).await?;
        let current = self.records(&zone_id, name).await?;
        let mut created = false;
        for value in values {
            if current
                .iter()
                .any(|record| unquoted(&record.content) == value)
            {
                continue;
            }
            let request = self
                .http
                .post(format!("{}/zones/{zone_id}/dns_records", self.base_url))
                .json(&json!({ "type": "TXT", "name": name, "content": value, "ttl": TTL_SECS }));
            self.call::<IgnoredAny>(request).await?;
            created = true;
        }
        for record in &current {
            if !values
                .iter()
                .any(|value| unquoted(&record.content) == value)
            {
                self.delete_record(&zone_id, &record.id).await?;
            }
        }
        if created {
            // A API não informa quando o valor chega aos servidores autoritativos.
            tokio::time::sleep(self.settle).await;
        }
        Ok(())
    }

    async fn delete_txt(&self, name: &str) -> Result<(), DnsError> {
        let zone_id = self.zone_id(name).await?;
        for record in self.records(&zone_id, name).await? {
            self.delete_record(&zone_id, &record.id).await?;
        }
        Ok(())
    }
}

/// Consulta as faixas de endereço que a Cloudflare publica para os seus proxies.
///
/// Faz uma chamada `GET {base_url}/ips`, sem autenticação, com prazo de
/// [`RANGES_TIMEOUT`]. Não grava nada e não modifica os argumentos.
///
/// # Arguments
/// * `http` - Cliente HTTP usado na chamada.
/// * `base_url` - URL base da API, sem barra final; [`API_BASE`] em produção.
///
/// # Returns
/// As redes IPv4 seguidas das IPv6, na ordem da resposta.
///
/// # Errors
/// [`ApiError::Unavailable`] em falha de rede, prazo esgotado, status de erro, `success`
/// falso ou corpo sem `result.ipv4_cidrs` e `result.ipv6_cidrs`.
pub async fn cloudflare_ranges(
    http: &reqwest::Client,
    base_url: &str,
) -> Result<Vec<String>, ApiError> {
    let unavailable = |detail: String| {
        ApiError::Unavailable(format!("faixas da Cloudflare indisponíveis: {detail}"))
    };
    let response = http
        .get(format!("{base_url}/ips"))
        .timeout(RANGES_TIMEOUT)
        .send()
        .await
        .map_err(|err| unavailable(err.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        return Err(unavailable(format!("status {}", status.as_u16())));
    }
    let body = response
        .bytes()
        .await
        .map_err(|err| unavailable(err.to_string()))?;
    match serde_json::from_slice::<Envelope<IpRanges>>(&body) {
        Ok(Envelope {
            success: true,
            result: Some(ranges),
            ..
        }) => Ok(ranges
            .ipv4_cidrs
            .into_iter()
            .chain(ranges.ipv6_cidrs)
            .collect()),
        Ok(_) => Err(unavailable("resposta sem o campo result".to_owned())),
        Err(err) => Err(unavailable(format!("corpo inesperado: {err}"))),
    }
}

/// Corpo de `PUT …/cfd_tunnel/{id}/configurations` para a lista de nomes dada. Não
/// modifica o argumento.
///
/// # Returns
/// `{"config": {"ingress": [...]}}` com uma regra por nome, na ordem dada, e a regra final
/// `{"service": "http_status:404"}`.
pub fn ingress_body(hostnames: &[String]) -> Value {
    let mut ingress: Vec<Value> = hostnames
        .iter()
        .map(|hostname| {
            json!({
                "hostname": hostname,
                "service": TUNNEL_SERVICE,
                "originRequest": {
                    "originServerName": hostname,
                    "noTLSVerify": true,
                    "http2Origin": true
                }
            })
        })
        .collect();
    ingress.push(json!({ "service": "http_status:404" }));
    json!({ "config": { "ingress": ingress } })
}

/// Interpreta o envelope de uma resposta. Não modifica os argumentos.
///
/// # Arguments
/// * `status` - Status HTTP da resposta.
/// * `body` - Corpo da resposta.
/// * `echo_body` - `true` copia o começo de um corpo fora do formato na mensagem de erro;
///   `false` usa uma mensagem fixa.
///
/// # Returns
/// O `result` do envelope; `None` quando ausente ou nulo.
///
/// # Errors
/// [`DnsError::Provider`] com status de erro, `success` falso ou corpo fora do formato.
fn parse_envelope<T: DeserializeOwned>(
    status: reqwest::StatusCode,
    body: &[u8],
    echo_body: bool,
) -> Result<Option<T>, DnsError> {
    match serde_json::from_slice::<Envelope<T>>(body) {
        Ok(envelope) if status.is_success() && envelope.success => Ok(envelope.result),
        Ok(envelope) if envelope.errors.is_empty() => {
            Err(provider_error(status, "erro sem detalhe".to_owned()))
        }
        Ok(envelope) => {
            let messages: Vec<String> = envelope.errors.into_iter().map(|e| e.message).collect();
            Err(provider_error(status, messages.join("; ")))
        }
        Err(_) if echo_body => Err(provider_error(
            status,
            String::from_utf8_lossy(body).chars().take(200).collect(),
        )),
        Err(_) => Err(provider_error(status, "corpo fora do formato".to_owned())),
    }
}

/// Monta o erro de uma resposta do provedor. Não modifica os argumentos.
fn provider_error(status: reqwest::StatusCode, message: String) -> DnsError {
    DnsError::Provider {
        provider: PROVIDER,
        status: status.as_u16(),
        message,
    }
}

/// Converte a resposta 404 de uma remoção em sucesso: o alvo já não existe. Não modifica
/// nada além de consumir o argumento.
fn missing_is_ok(result: Result<(), DnsError>) -> Result<(), DnsError> {
    match result {
        Err(DnsError::Provider { status: 404, .. }) => Ok(()),
        other => other,
    }
}

/// Conteúdo de um registro TXT sem as aspas com que a API pode devolvê-lo. Não modifica o
/// argumento.
fn unquoted(content: &str) -> &str {
    content
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(content)
}

/// Converte uma falha do cliente HTTP em [`DnsError::Transport`]. Não modifica o argumento.
fn transport(err: reqwest::Error) -> DnsError {
    DnsError::Transport {
        provider: PROVIDER,
        message: err.to_string(),
    }
}
