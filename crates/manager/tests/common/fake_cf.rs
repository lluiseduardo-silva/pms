//! Cloudflare falsa em memória para o trabalho de túneis: zonas, registros DNS e túneis,
//! com contagem de chamadas e falhas provocadas.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use pms_manager::acme::cloudflare::READ_ONLY_RECORD_FIELDS;
use pms_manager::acme::dns01::DnsError;
use pms_manager::tunnel::{TunnelApi, TunnelApiSource, TunnelError};
use serde_json::{Value, json};
use uuid::Uuid;

/// Quando uma falha provocada acontece em relação ao efeito da operação.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailWhen {
    /// A operação falha sem efeito.
    Before,
    /// A operação tem efeito e depois responde com erro.
    After,
}

/// Operações do falso, na ordem do contrato.
pub const OPERATIONS: [&str; 11] = [
    "zone_and_account",
    "address_records",
    "create_record",
    "delete_record",
    "find_tunnel",
    "create_tunnel",
    "tunnel_token",
    "tunnel_status",
    "put_ingress",
    "cleanup_connections",
    "delete_tunnel",
];

/// Um túnel do falso.
#[derive(Debug, Clone)]
pub struct FakeTunnel {
    /// Identificador na Cloudflare.
    pub id: Uuid,
    /// Conta dona.
    pub account: String,
    /// Nome.
    pub name: String,
    /// `true` depois de apagado.
    pub deleted: bool,
    /// Última lista de nomes gravada.
    pub ingress: Vec<String>,
    /// Vezes em que as conexões foram encerradas.
    pub cleanups: u32,
}

/// Estado do falso.
#[derive(Debug, Default)]
pub struct FakeState {
    /// Zonas: nome da zona, identificador e conta.
    pub zones: Vec<(String, String, String)>,
    /// Registros DNS: zona e o registro como a API o devolve.
    pub records: Vec<(String, Value)>,
    /// Túneis, inclusive os apagados.
    pub tunnels: Vec<FakeTunnel>,
    /// Chamadas por operação.
    pub calls: HashMap<&'static str, u64>,
    /// Falhas provocadas a acontecer uma vez cada, na próxima chamada da operação.
    pub fail_once: Vec<(&'static str, FailWhen)>,
    /// Corpos enviados a `create_record`, na ordem.
    pub created_bodies: Vec<Value>,
    next_id: u64,
}

/// A Cloudflare falsa. Compartilhada entre tarefas por [`Arc`].
#[derive(Debug, Default)]
pub struct FakeCloudflare {
    /// Estado, protegido por trava.
    pub state: Mutex<FakeState>,
    /// Falha, sem efeito, uma em cada `n` chamadas; `0` desliga.
    pub fail_every: AtomicU64,
    counter: AtomicU64,
}

/// Erro devolvido pelas falhas provocadas.
fn injected(op: &str) -> DnsError {
    DnsError::Transport {
        provider: "Cloudflare falsa",
        message: format!("falha provocada em {op}"),
    }
}

impl FakeCloudflare {
    /// Falso com a zona `exemplo.test` (`z1`, conta `acc1`).
    pub fn new() -> Arc<Self> {
        let fake = Self::default();
        fake.state.lock().unwrap().zones.push((
            "exemplo.test".to_owned(),
            "z1".to_owned(),
            "acc1".to_owned(),
        ));
        Arc::new(fake)
    }

    /// Fonte que entrega este falso para qualquer credencial.
    pub fn source(self: &Arc<Self>) -> FakeSource {
        FakeSource(self.clone())
    }

    /// Acrescenta um registro como se tivesse sido criado fora da gestão.
    pub fn seed_record(&self, kind: &str, name: &str, content: &str, proxied: bool) {
        let mut state = self.state.lock().unwrap();
        let id = state.new_id();
        let zone = state.zone_of(name).expect("zona do registro").1;
        state.records.push((
            zone.clone(),
            json!({
                "id": id, "type": kind, "name": name, "content": content, "proxied": proxied,
                "ttl": 1, "comment": "criado à mão", "tags": [], "settings": {},
                "proxiable": true, "meta": {}, "created_on": "2026-01-01T00:00:00Z",
                "modified_on": "2026-01-01T00:00:00Z", "zone_id": zone,
                "zone_name": "exemplo.test"
            }),
        ));
    }

    /// Provoca uma falha na próxima chamada de `op`.
    pub fn fail_next(&self, op: &'static str, when: FailWhen) {
        self.state.lock().unwrap().fail_once.push((op, when));
    }

    /// Chamadas feitas a `op`.
    pub fn calls(&self, op: &str) -> u64 {
        self.state
            .lock()
            .unwrap()
            .calls
            .get(op)
            .copied()
            .unwrap_or(0)
    }

    /// Registros de `name`, como `(tipo, conteúdo, proxied)`, ordenados.
    pub fn records_of(&self, name: &str) -> Vec<(String, String, bool)> {
        let state = self.state.lock().unwrap();
        let mut out: Vec<(String, String, bool)> = state
            .records
            .iter()
            .filter(|(_, r)| r["name"] == name)
            .map(|(_, r)| {
                (
                    r["type"].as_str().unwrap().to_owned(),
                    r["content"].as_str().unwrap().to_owned(),
                    r["proxied"].as_bool().unwrap_or(false),
                )
            })
            .collect();
        out.sort();
        out
    }

    /// Registro inteiro de `name` com o tipo dado, sem o `id`.
    pub fn record_without_id(&self, name: &str, kind: &str) -> Option<Value> {
        let state = self.state.lock().unwrap();
        state
            .records
            .iter()
            .find(|(_, r)| r["name"] == name && r["type"] == kind)
            .map(|(_, r)| {
                let mut copy = r.clone();
                copy.as_object_mut().unwrap().remove("id");
                copy
            })
    }

    /// Túneis não apagados.
    pub fn live_tunnels(&self) -> Vec<FakeTunnel> {
        self.state
            .lock()
            .unwrap()
            .tunnels
            .iter()
            .filter(|t| !t.deleted)
            .cloned()
            .collect()
    }

    /// Todos os túneis já criados, inclusive os apagados.
    pub fn all_tunnels(&self) -> Vec<FakeTunnel> {
        self.state.lock().unwrap().tunnels.clone()
    }

    /// Conta a chamada e decide se ela falha antes do efeito.
    fn before(&self, op: &'static str) -> Result<(), DnsError> {
        let mut state = self.state.lock().unwrap();
        *state.calls.entry(op).or_default() += 1;
        if let Some(index) = state
            .fail_once
            .iter()
            .position(|(o, w)| *o == op && *w == FailWhen::Before)
        {
            state.fail_once.remove(index);
            return Err(injected(op));
        }
        let every = self.fail_every.load(Ordering::Relaxed);
        if every > 0 && self.counter.fetch_add(1, Ordering::Relaxed) % every == every - 1 {
            return Err(injected(op));
        }
        Ok(())
    }

    /// Decide se a chamada, já com efeito, responde com erro.
    fn after(&self, op: &'static str) -> Result<(), DnsError> {
        let mut state = self.state.lock().unwrap();
        if let Some(index) = state
            .fail_once
            .iter()
            .position(|(o, w)| *o == op && *w == FailWhen::After)
        {
            state.fail_once.remove(index);
            return Err(injected(op));
        }
        Ok(())
    }
}

impl FakeState {
    /// Identificador novo de registro.
    fn new_id(&mut self) -> String {
        self.next_id += 1;
        format!("rec-{}", self.next_id)
    }

    /// Zona que contém `name`: nome, identificador e conta.
    fn zone_of(&self, name: &str) -> Option<(String, String, String)> {
        self.zones
            .iter()
            .find(|(zone, _, _)| name == zone || name.ends_with(&format!(".{zone}")))
            .cloned()
    }

    /// Túnel vivo da conta com o identificador dado.
    fn tunnel_mut(&mut self, account: &str, id: Uuid) -> Option<&mut FakeTunnel> {
        self.tunnels
            .iter_mut()
            .find(|t| t.id == id && t.account == account && !t.deleted)
    }
}

/// Erro de "não encontrado" da Cloudflare.
fn not_found(what: &str) -> DnsError {
    DnsError::Provider {
        provider: "Cloudflare falsa",
        status: 404,
        message: format!("{what} não encontrado"),
    }
}

/// Erro de recusa da Cloudflare.
fn rejected(message: String) -> DnsError {
    DnsError::Provider {
        provider: "Cloudflare falsa",
        status: 400,
        message,
    }
}

#[async_trait]
impl TunnelApi for FakeCloudflare {
    async fn zone_and_account(&self, name: &str) -> Result<(String, String), DnsError> {
        self.before("zone_and_account")?;
        let found = self.state.lock().unwrap().zone_of(name);
        self.after("zone_and_account")?;
        let (_, zone, account) = found.ok_or(DnsError::ZoneNotFound {
            provider: "Cloudflare falsa",
            name: name.to_owned(),
        })?;
        Ok((zone, account))
    }

    async fn address_records(&self, zone_id: &str, name: &str) -> Result<Vec<Value>, DnsError> {
        self.before("address_records")?;
        let records = self
            .state
            .lock()
            .unwrap()
            .records
            .iter()
            .filter(|(z, r)| {
                z == zone_id
                    && r["name"] == name
                    && matches!(r["type"].as_str(), Some("A" | "AAAA" | "CNAME"))
            })
            .map(|(_, r)| r.clone())
            .collect();
        self.after("address_records")?;
        Ok(records)
    }

    async fn create_record(&self, zone_id: &str, body: &Value) -> Result<String, DnsError> {
        self.before("create_record")?;
        let id = {
            let mut state = self.state.lock().unwrap();
            state.created_bodies.push(body.clone());
            if let Some(field) = READ_ONLY_RECORD_FIELDS
                .iter()
                .find(|f| body.get(**f).is_some())
            {
                return Err(rejected(format!("campo de leitura no corpo: {field}")));
            }
            let name = body["name"].as_str().unwrap_or_default();
            let kind = body["type"].as_str().unwrap_or_default();
            let clash = state.records.iter().any(|(z, r)| {
                z == zone_id
                    && r["name"] == name
                    && (kind == "CNAME"
                        || r["type"] == "CNAME"
                        || (r["type"] == kind && r["content"] == body["content"]))
            });
            if clash {
                return Err(rejected(format!("registro em conflito em {name}")));
            }
            let id = state.new_id();
            let mut record = body.clone();
            let object = record.as_object_mut().unwrap();
            object.insert("id".to_owned(), json!(id));
            object.insert("zone_id".to_owned(), json!(zone_id));
            object.insert("proxiable".to_owned(), json!(true));
            object.insert("created_on".to_owned(), json!("2026-11-19T00:00:00Z"));
            state.records.push((zone_id.to_owned(), record));
            id
        };
        self.after("create_record")?;
        Ok(id)
    }

    async fn delete_record(&self, zone_id: &str, record_id: &str) -> Result<(), DnsError> {
        self.before("delete_record")?;
        self.state
            .lock()
            .unwrap()
            .records
            .retain(|(z, r)| !(z == zone_id && r["id"] == record_id));
        self.after("delete_record")
    }

    async fn find_tunnel(&self, account: &str, name: &str) -> Result<Option<Uuid>, DnsError> {
        self.before("find_tunnel")?;
        let found = self
            .state
            .lock()
            .unwrap()
            .tunnels
            .iter()
            .find(|t| t.account == account && t.name == name && !t.deleted)
            .map(|t| t.id);
        self.after("find_tunnel")?;
        Ok(found)
    }

    async fn create_tunnel(&self, account: &str, name: &str) -> Result<Uuid, DnsError> {
        self.before("create_tunnel")?;
        let id = Uuid::new_v4();
        {
            let mut state = self.state.lock().unwrap();
            if state
                .tunnels
                .iter()
                .any(|t| t.account == account && t.name == name && !t.deleted)
            {
                return Err(rejected(format!("já existe um túnel chamado {name}")));
            }
            state.tunnels.push(FakeTunnel {
                id,
                account: account.to_owned(),
                name: name.to_owned(),
                deleted: false,
                ingress: Vec::new(),
                cleanups: 0,
            });
        }
        self.after("create_tunnel")?;
        Ok(id)
    }

    async fn tunnel_token(&self, account: &str, tunnel: Uuid) -> Result<String, DnsError> {
        self.before("tunnel_token")?;
        let exists = self
            .state
            .lock()
            .unwrap()
            .tunnel_mut(account, tunnel)
            .is_some();
        self.after("tunnel_token")?;
        if !exists {
            return Err(not_found("túnel"));
        }
        Ok(token_of(tunnel))
    }

    async fn tunnel_status(&self, account: &str, tunnel: Uuid) -> Result<Option<String>, DnsError> {
        self.before("tunnel_status")?;
        let exists = self
            .state
            .lock()
            .unwrap()
            .tunnel_mut(account, tunnel)
            .is_some();
        self.after("tunnel_status")?;
        if !exists {
            return Err(not_found("túnel"));
        }
        Ok(Some("healthy".to_owned()))
    }

    async fn put_ingress(
        &self,
        account: &str,
        tunnel: Uuid,
        hostnames: &[String],
    ) -> Result<(), DnsError> {
        self.before("put_ingress")?;
        {
            let mut state = self.state.lock().unwrap();
            let Some(found) = state.tunnel_mut(account, tunnel) else {
                return Err(not_found("túnel"));
            };
            found.ingress = hostnames.to_vec();
        }
        self.after("put_ingress")
    }

    async fn cleanup_connections(&self, account: &str, tunnel: Uuid) -> Result<(), DnsError> {
        self.before("cleanup_connections")?;
        if let Some(found) = self.state.lock().unwrap().tunnel_mut(account, tunnel) {
            found.cleanups += 1;
        }
        self.after("cleanup_connections")
    }

    async fn delete_tunnel(&self, account: &str, tunnel: Uuid) -> Result<(), DnsError> {
        self.before("delete_tunnel")?;
        if let Some(found) = self.state.lock().unwrap().tunnel_mut(account, tunnel) {
            found.deleted = true;
        }
        self.after("delete_tunnel")
    }
}

/// Token que o falso entrega para um túnel.
pub fn token_of(tunnel: Uuid) -> String {
    format!("SEGREDO-DO-TUNEL-{}", tunnel.simple())
}

/// Fonte que entrega o mesmo falso para qualquer credencial.
pub struct FakeSource(pub Arc<FakeCloudflare>);

#[async_trait]
impl TunnelApiSource for FakeSource {
    async fn api(&self, _credential_id: Uuid) -> Result<Arc<dyn TunnelApi>, TunnelError> {
        Ok(self.0.clone())
    }
}
