//! Tráfego atendido pela instância, acumulado em janelas de duração fixa para o
//! relatório de estado.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use pms_contract::{HostTraffic, LATENCY_BOUNDS_MS, TrafficWindow};
use uuid::Uuid;

/// Quantas janelas encerradas ficam na fila à espera da confirmação da gestão.
const MAX_QUEUED: usize = 30;
/// Posições de cada histograma: uma por limite de [`LATENCY_BOUNDS_MS`] e uma para o
/// que passa do último.
const BUCKETS: usize = LATENCY_BOUNDS_MS.len() + 1;
/// Posição de `by_class` das requisições encerradas sem resposta.
const NO_RESPONSE: usize = 5;

/// Acumulador do tráfego da instância em janelas de duração fixa.
///
/// Clonar devolve outra referência ao mesmo acumulador.
#[derive(Clone)]
pub struct Traffic {
    inner: Arc<Mutex<State>>,
}

/// Estado compartilhado do acumulador.
struct State {
    /// Identificador desta subida do processo.
    boot_id: Uuid,
    /// Duração de cada janela, em segundos.
    duration_secs: u32,
    /// `seq` da próxima janela encerrada.
    next_seq: u64,
    /// Contadores da janela aberta, por host.
    open: HashMap<String, Counters>,
    /// Janelas encerradas e não confirmadas, da mais antiga para a mais nova.
    queue: VecDeque<TrafficWindow>,
}

/// Contadores de um host na janela aberta.
struct Counters {
    /// Requisições por classe, na ordem de [`HostTraffic::by_class`].
    by_class: [u64; 6],
    /// Bytes de corpo enviados ao cliente.
    bytes_sent: u64,
    /// Histograma da duração total.
    total_ms: [u64; BUCKETS],
    /// Histograma do tempo até o destino responder.
    upstream_ms: [u64; BUCKETS],
}

impl Counters {
    /// Cria os contadores zerados.
    fn new() -> Self {
        Counters {
            by_class: [0; 6],
            bytes_sent: 0,
            total_ms: [0; BUCKETS],
            upstream_ms: [0; BUCKETS],
        }
    }
}

impl Traffic {
    /// Cria o acumulador sem tráfego, com um `boot_id` sorteado.
    ///
    /// # Arguments
    /// * `window` - Duração de cada janela; informada em `duration_secs`, em segundos
    ///   inteiros, de 1 até `u32::MAX`.
    pub fn new(window: Duration) -> Self {
        let duration_secs = u32::try_from(window.as_secs()).unwrap_or(u32::MAX).max(1);
        Traffic {
            inner: Arc::new(Mutex::new(State {
                boot_id: uuid::Builder::from_random_bytes(rand::random()).into_uuid(),
                duration_secs,
                next_seq: 0,
                open: HashMap::new(),
                queue: VecDeque::new(),
            })),
        }
    }

    /// Soma uma requisição encerrada à janela aberta.
    ///
    /// Modifica o acumulador: os contadores de `host` na janela aberta.
    ///
    /// # Arguments
    /// * `host` - Rótulo do host: o primeiro domínio do host cadastrado ou o rótulo de
    ///   host desconhecido.
    /// * `status` - Código de status enviado ao cliente; `None` quando a requisição
    ///   terminou sem resposta. Código fora de 100 a 499 conta como 5xx.
    /// * `total` - Duração total da requisição.
    /// * `upstream` - Tempo até o destino responder; `None` quando a requisição não foi
    ///   encaminhada ou o destino não respondeu, e então o histograma do destino não muda.
    /// * `bytes_sent` - Bytes de corpo enviados ao cliente.
    pub fn observe(
        &self,
        host: &str,
        status: Option<u16>,
        total: Duration,
        upstream: Option<Duration>,
        bytes_sent: u64,
    ) {
        let class = match status {
            Some(100..=199) => 0,
            Some(200..=299) => 1,
            Some(300..=399) => 2,
            Some(400..=499) => 3,
            Some(_) => 4,
            None => NO_RESPONSE,
        };
        let total_bucket = bucket(total);
        let upstream_bucket = upstream.map(bucket);

        let mut state = lock(&self.inner);
        if !state.open.contains_key(host) {
            state.open.insert(host.to_owned(), Counters::new());
        }
        if let Some(counters) = state.open.get_mut(host) {
            counters.by_class[class] += 1;
            counters.bytes_sent = counters.bytes_sent.saturating_add(bytes_sent);
            counters.total_ms[total_bucket] += 1;
            if let Some(index) = upstream_bucket {
                counters.upstream_ms[index] += 1;
            }
        }
    }

    /// Encerra a janela aberta e abre outra vazia.
    ///
    /// Modifica o acumulador. Se a janela aberta teve requisição, ela entra no fim da fila
    /// com o `seq` seguinte e os hosts em ordem alfabética; com mais de 30 janelas na
    /// fila, a mais antiga é descartada. Janela sem requisição não entra na fila nem
    /// consome `seq`.
    pub fn rotate(&self) {
        let mut state = lock(&self.inner);
        if state.open.is_empty() {
            return;
        }
        let mut hosts: Vec<HostTraffic> = state
            .open
            .drain()
            .map(|(host, c)| HostTraffic {
                host,
                by_class: c.by_class,
                bytes_sent: c.bytes_sent,
                total_ms: c.total_ms.to_vec(),
                upstream_ms: c.upstream_ms.to_vec(),
            })
            .collect();
        hosts.sort_by(|a, b| a.host.cmp(&b.host));
        let window = TrafficWindow {
            boot_id: state.boot_id,
            seq: state.next_seq,
            duration_secs: state.duration_secs,
            hosts,
        };
        state.next_seq += 1;
        state.queue.push_back(window);
        while state.queue.len() > MAX_QUEUED {
            state.queue.pop_front();
        }
    }

    /// Devolve as janelas encerradas mais antigas ainda não confirmadas.
    ///
    /// Não modifica o acumulador.
    ///
    /// # Arguments
    /// * `max` - Quantas janelas no máximo.
    ///
    /// # Returns
    /// Cópia de até `max` janelas, em ordem crescente de `seq`; vazia quando a fila está
    /// vazia.
    pub fn pending(&self, max: usize) -> Vec<TrafficWindow> {
        lock(&self.inner).queue.iter().take(max).cloned().collect()
    }

    /// Remove da fila as janelas já entregues à gestão.
    ///
    /// Modifica o acumulador: tira da fila toda janela com `seq <= up_to_seq`; as
    /// demais e a janela aberta não mudam.
    ///
    /// # Arguments
    /// * `up_to_seq` - Maior `seq` confirmado.
    pub fn acknowledge(&self, up_to_seq: u64) {
        lock(&self.inner)
            .queue
            .retain(|window| window.seq > up_to_seq);
    }
}

/// Devolve a posição de uma duração nos histogramas de latência.
///
/// Não modifica nada.
///
/// # Returns
/// A primeira posição cujo limite de [`LATENCY_BOUNDS_MS`] é maior ou igual à duração;
/// a última posição quando a duração passa de todos.
fn bucket(elapsed: Duration) -> usize {
    LATENCY_BOUNDS_MS
        .iter()
        .position(|bound| elapsed <= Duration::from_millis(*bound))
        .unwrap_or(LATENCY_BOUNDS_MS.len())
}

/// Trava um mutex mesmo que outra thread tenha entrado em pânico com ele travado.
///
/// Não modifica o valor; o chamador modifica pelo guard devolvido.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(value: u64) -> Duration {
        Duration::from_millis(value)
    }

    #[test]
    fn faixas_do_histograma_nos_limites() {
        assert_eq!(bucket(Duration::ZERO), 0);
        assert_eq!(bucket(ms(1)), 0);
        assert_eq!(bucket(ms(1) + Duration::from_nanos(1)), 1);
        assert_eq!(bucket(ms(2)), 1);
        assert_eq!(bucket(ms(3)), 2);
        assert_eq!(bucket(ms(10_000)), 12);
        assert_eq!(bucket(ms(30_000)), 13);
        assert_eq!(bucket(ms(30_001)), 14);
        assert_eq!(bucket(Duration::from_secs(3600)), BUCKETS - 1);
    }

    #[test]
    fn janela_soma_classes_bytes_e_histogramas() {
        let traffic = Traffic::new(Duration::from_secs(60));
        traffic.observe("a.test", Some(200), ms(3), Some(ms(2)), 100);
        traffic.observe("a.test", Some(503), ms(40_000), None, 5);
        traffic.observe("a.test", None, ms(1), None, 0);
        traffic.observe("b.test", Some(101), ms(1), None, 0);
        traffic.observe("b.test", Some(302), ms(1), None, 0);
        traffic.observe("b.test", Some(404), ms(1), None, 0);
        traffic.rotate();

        let windows = traffic.pending(10);
        assert_eq!(windows.len(), 1);
        let window = &windows[0];
        assert_eq!(window.seq, 0);
        assert_eq!(window.duration_secs, 60);
        let hosts: Vec<_> = window.hosts.iter().map(|h| h.host.as_str()).collect();
        assert_eq!(hosts, ["a.test", "b.test"]);
        let a = &window.hosts[0];
        assert_eq!(a.by_class, [0, 1, 0, 0, 1, 1]);
        assert_eq!(a.bytes_sent, 105);
        assert_eq!(a.total_ms.len(), BUCKETS);
        assert_eq!(a.total_ms[2], 1);
        assert_eq!(a.total_ms[0], 1);
        assert_eq!(a.total_ms[BUCKETS - 1], 1);
        assert_eq!(a.upstream_ms.iter().sum::<u64>(), 1);
        assert_eq!(a.upstream_ms[1], 1);
        assert_eq!(window.hosts[1].by_class, [1, 0, 1, 1, 0, 0]);
    }

    #[test]
    fn rotate_sem_requisicao_nao_cria_janela() {
        let traffic = Traffic::new(Duration::from_secs(1));
        traffic.rotate();
        assert!(traffic.pending(10).is_empty());

        traffic.observe("a.test", Some(200), ms(1), None, 0);
        traffic.rotate();
        traffic.rotate();
        traffic.observe("a.test", Some(200), ms(1), None, 0);
        traffic.rotate();
        let seqs: Vec<u64> = traffic.pending(10).iter().map(|w| w.seq).collect();
        assert_eq!(seqs, [0, 1]);
    }

    #[test]
    fn fila_guarda_no_maximo_30_janelas() {
        let traffic = Traffic::new(Duration::from_secs(1));
        for _ in 0..35 {
            traffic.observe("a.test", Some(200), ms(1), None, 0);
            traffic.rotate();
        }
        let all = traffic.pending(100);
        assert_eq!(all.len(), 30);
        assert_eq!(all.first().unwrap().seq, 5);
        assert_eq!(all.last().unwrap().seq, 34);
        let first: Vec<u64> = traffic.pending(3).iter().map(|w| w.seq).collect();
        assert_eq!(first, [5, 6, 7]);
    }

    #[test]
    fn acknowledge_parcial_mantem_as_janelas_seguintes() {
        let traffic = Traffic::new(Duration::from_secs(1));
        for _ in 0..4 {
            traffic.observe("a.test", Some(200), ms(1), None, 0);
            traffic.rotate();
        }
        traffic.observe("a.test", Some(200), ms(1), None, 0);
        traffic.acknowledge(1);
        let seqs: Vec<u64> = traffic.pending(10).iter().map(|w| w.seq).collect();
        assert_eq!(seqs, [2, 3]);

        traffic.rotate();
        let seqs: Vec<u64> = traffic.pending(10).iter().map(|w| w.seq).collect();
        assert_eq!(seqs, [2, 3, 4]);
        traffic.acknowledge(4);
        assert!(traffic.pending(10).is_empty());
    }

    #[test]
    fn duas_threads_somam_todas_as_requisicoes() {
        let traffic = Traffic::new(Duration::from_secs(1));
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let traffic = traffic.clone();
                std::thread::spawn(move || {
                    for _ in 0..10_000 {
                        traffic.observe("a.test", Some(200), ms(1), Some(ms(1)), 1);
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        traffic.rotate();
        let windows = traffic.pending(10);
        assert_eq!(windows.len(), 1);
        let host = &windows[0].hosts[0];
        assert_eq!(host.by_class[1], 20_000);
        assert_eq!(host.bytes_sent, 20_000);
        assert_eq!(host.total_ms.iter().sum::<u64>(), 20_000);
        assert_eq!(host.upstream_ms.iter().sum::<u64>(), 20_000);
    }
}
