//! Descoberta de backends a partir dos destinos de um pool do snapshot.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::lb::Backend;
use pingora::lb::discovery::ServiceDiscovery;
use pms_contract::Target;

/// Tempo máximo de uma resolução de nome.
const DNS_TIMEOUT: Duration = Duration::from_secs(2);

/// Fonte de backends de um pool: os destinos do snapshot, com os nomes DNS resolvidos
/// a cada descoberta.
///
/// Clonar devolve outra referência ao mesmo estado.
#[derive(Clone)]
pub struct SnapshotDiscovery {
    inner: Arc<Inner>,
}

struct Inner {
    /// Destinos configurados.
    targets: ArcSwap<Vec<Target>>,
    /// Última resolução bem-sucedida de cada destino com nome DNS, por `Target::address`.
    resolved: Mutex<HashMap<String, Vec<SocketAddr>>>,
}

impl SnapshotDiscovery {
    /// Cria a fonte com os destinos iniciais.
    ///
    /// # Arguments
    /// * `targets` - Destinos do pool; `address` é `ip:porta` ou `nome:porta`.
    pub fn new(targets: Vec<Target>) -> Self {
        SnapshotDiscovery {
            inner: Arc::new(Inner {
                targets: ArcSwap::from_pointee(targets),
                resolved: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Substitui os destinos.
    ///
    /// Modifica o estado compartilhado: a lista é trocada de forma atômica e as
    /// resoluções guardadas de destinos que saíram são descartadas. Os backends só
    /// mudam na descoberta seguinte.
    ///
    /// # Arguments
    /// * `targets` - Nova lista completa de destinos.
    pub fn set_targets(&self, targets: Vec<Target>) {
        self.lock_resolved()
            .retain(|address, _| targets.iter().any(|t| &t.address == address));
        self.inner.targets.store(Arc::new(targets));
    }

    /// Devolve o destino configurado que deu origem a um endereço.
    ///
    /// Não modifica a instância.
    ///
    /// # Arguments
    /// * `addr` - Endereço de um backend descoberto.
    ///
    /// # Returns
    /// `Target::address` do primeiro destino que é esse endereço literal ou cuja última
    /// resolução o contém; `None` quando nenhum destino atual o produz.
    pub fn target_of(&self, addr: &SocketAddr) -> Option<String> {
        let targets = self.inner.targets.load();
        let resolved = self.lock_resolved();
        targets
            .iter()
            .find(|t| match t.address.parse::<SocketAddr>() {
                Ok(literal) => &literal == addr,
                Err(_) => resolved
                    .get(&t.address)
                    .is_some_and(|addrs| addrs.contains(addr)),
            })
            .map(|t| t.address.clone())
    }

    /// Diz se algum destino é um nome DNS.
    ///
    /// Não modifica a instância.
    ///
    /// # Returns
    /// `true` quando ao menos um destino não é `ip:porta` literal.
    pub fn has_dns_targets(&self) -> bool {
        self.inner
            .targets
            .load()
            .iter()
            .any(|t| t.address.parse::<SocketAddr>().is_err())
    }

    /// Resolve um destino para os endereços que ele representa.
    ///
    /// Modifica o estado compartilhado: uma resolução DNS bem-sucedida passa a ser a
    /// última resolução conhecida do destino.
    ///
    /// # Arguments
    /// * `address` - `ip:porta` ou `nome:porta`.
    ///
    /// # Returns
    /// O endereço literal; ou o resultado da resolução; ou, se ela falhar ou passar de
    /// [`DNS_TIMEOUT`], a última resolução conhecida (vazio se nunca resolveu).
    async fn resolve(&self, address: &str) -> Vec<SocketAddr> {
        if let Ok(literal) = address.parse::<SocketAddr>() {
            return vec![literal];
        }
        let looked_up = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host(address)).await;
        match looked_up {
            Ok(Ok(addrs)) => {
                let mut addrs: Vec<SocketAddr> = addrs.collect();
                addrs.sort();
                addrs.dedup();
                self.lock_resolved()
                    .insert(address.to_string(), addrs.clone());
                addrs
            }
            failure => {
                let reason = match failure {
                    Ok(Err(e)) => e.to_string(),
                    _ => format!("sem resposta em {} s", DNS_TIMEOUT.as_secs()),
                };
                log::warn!("resolução de {address} falhou ({reason}); usando a última conhecida");
                self.lock_resolved()
                    .get(address)
                    .cloned()
                    .unwrap_or_default()
            }
        }
    }

    /// Obtém o mapa de resoluções, mesmo que outra thread tenha entrado em pânico com
    /// ele travado.
    ///
    /// Não modifica o estado; o chamador modifica pelo guard devolvido.
    fn lock_resolved(&self) -> MutexGuard<'_, HashMap<String, Vec<SocketAddr>>> {
        self.inner
            .resolved
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[async_trait]
impl ServiceDiscovery for SnapshotDiscovery {
    /// Devolve um backend por endereço de cada destino e a habilitação de cada um.
    ///
    /// Modifica o estado compartilhado: atualiza a última resolução dos destinos com
    /// nome DNS. Quando dois destinos produzem o mesmo endereço com o mesmo peso, o
    /// backend fica habilitado se algum deles estiver.
    ///
    /// # Errors
    /// Erro do Pingora se um endereço resolvido não puder virar [`Backend`].
    async fn discover(&self) -> pingora::Result<(BTreeSet<Backend>, HashMap<u64, bool>)> {
        let targets = self.inner.targets.load_full();
        let mut backends = BTreeSet::new();
        let mut enablement: HashMap<u64, bool> = HashMap::new();
        for target in targets.iter() {
            for addr in self.resolve(&target.address).await {
                let backend =
                    Backend::new_with_weight(&addr.to_string(), usize::from(target.weight))?;
                // Mesma chave que o Pingora calcula em `Backend::hash_key`.
                let mut hasher = DefaultHasher::new();
                backend.hash(&mut hasher);
                enablement
                    .entry(hasher.finish())
                    .and_modify(|enabled| *enabled = *enabled || target.enabled)
                    .or_insert(target.enabled);
                backends.insert(backend);
            }
        }
        Ok((backends, enablement))
    }
}
