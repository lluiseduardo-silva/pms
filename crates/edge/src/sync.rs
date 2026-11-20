//! Sincronização com a gestão: busca o snapshot por long-poll, aplica, guarda em disco
//! e envia o relatório de estado.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use pms_contract::{EDGE_SNAPSHOT_PATH, EDGE_STATUS_PATH, SCHEMA_VERSION, Snapshot, TunnelSpec};
use reqwest::StatusCode;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use uuid::Uuid;

use crate::config::EdgeConfig;
use crate::metrics::Metrics;
use crate::pools::PoolSet;
use crate::state::{StatusBoard, compile};
use crate::traffic::Traffic;

/// Segundos que a gestão pode segurar o long-poll de snapshot.
const LONG_POLL_WAIT_SECS: u64 = 25;
/// Tempo total máximo de uma busca de snapshot.
const FETCH_TIMEOUT: Duration = Duration::from_secs(35);
/// Tempo máximo para abrir a conexão com a gestão.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Intervalo entre dois relatórios de estado.
const REPORT_INTERVAL: Duration = Duration::from_secs(10);
/// Tempo total máximo do envio de um relatório.
const REPORT_TIMEOUT: Duration = Duration::from_secs(5);
/// Primeira espera depois de uma falha.
const BACKOFF_MIN: Duration = Duration::from_secs(1);
/// Maior espera entre tentativas.
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Quantas janelas de tráfego vão, no máximo, em cada relatório de estado.
const MAX_TRAFFIC_PER_REPORT: usize = 10;
/// Nome do arquivo com o último snapshot aplicado.
const SNAPSHOT_FILE: &str = "snapshot.json";

/// Streams desejados pela configuração corrente: identificador e porta de escuta.
pub type DesiredStreams = Vec<(Uuid, u16)>;

/// Túneis desejados pela configuração corrente, com o token de cada um.
pub type DesiredTunnels = Vec<TunnelSpec>;

/// Falha ao falar com a gestão.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    /// A requisição não completou (rede, timeout ou corpo inválido).
    #[error("falha de comunicação com a gestão: {0}")]
    Http(#[from] reqwest::Error),
    /// A gestão respondeu com um status que não é 200 nem 304.
    #[error("a gestão respondeu {0}")]
    Status(StatusCode),
}

/// Resultado de uma tentativa de aplicar um snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Applied {
    /// O snapshot passou a ser a configuração corrente.
    Yes,
    /// Há uma versão em uso e a do snapshot não é maior; nada mudou.
    Stale,
    /// O formato é mais novo do que esta instância entende; nada mudou.
    Rejected,
}

/// Espera crescente entre tentativas, de [`BACKOFF_MIN`] a [`BACKOFF_MAX`].
struct Backoff {
    next: Duration,
}

impl Backoff {
    /// Cria o backoff na espera mínima.
    fn new() -> Self {
        Backoff { next: BACKOFF_MIN }
    }

    /// Devolve a próxima espera, com variação aleatória de ±20%.
    ///
    /// Modifica a instância: a espera seguinte dobra, até [`BACKOFF_MAX`].
    fn next(&mut self) -> Duration {
        let base = self.next;
        self.next = (base * 2).min(BACKOFF_MAX);
        base.mul_f64(rand::random_range(0.8..=1.2))
    }

    /// Volta à espera mínima.
    ///
    /// Modifica a instância.
    fn reset(&mut self) {
        self.next = BACKOFF_MIN;
    }
}

/// Serviço de segundo plano que mantém a configuração da instância igual à publicada
/// pela gestão. É o único que escreve em [`crate::state::Runtime`] e em [`PoolSet`].
pub struct SyncService {
    manager_url: String,
    edge_token: String,
    state_dir: PathBuf,
    board: Arc<StatusBoard>,
    streams_tx: watch::Sender<DesiredStreams>,
    tunnels_tx: watch::Sender<DesiredTunnels>,
    metrics: Metrics,
    traffic: Traffic,
    traffic_window: Duration,
    http: reqwest::Client,
}

impl SyncService {
    /// Cria o serviço.
    ///
    /// # Arguments
    /// * `cfg` - Configuração da instância (URL da gestão, token, diretório de estado e
    ///   duração da janela de tráfego).
    /// * `board` - Estado da instância; a configuração corrente dele é substituída a
    ///   cada snapshot aplicado.
    /// * `streams_tx` - Canal que recebe a lista de streams de cada snapshot aplicado.
    /// * `tunnels_tx` - Canal que recebe a lista de túneis de cada snapshot aplicado.
    /// * `metrics` - Métricas atualizadas a cada aplicação.
    /// * `traffic` - Acumulador de tráfego; o serviço encerra uma janela a cada
    ///   `cfg.traffic_window` e entrega as janelas encerradas à gestão.
    ///
    /// # Errors
    /// [`reqwest::Error`] se o cliente HTTP não puder ser criado.
    pub fn new(
        cfg: &EdgeConfig,
        board: Arc<StatusBoard>,
        streams_tx: watch::Sender<DesiredStreams>,
        tunnels_tx: watch::Sender<DesiredTunnels>,
        metrics: Metrics,
        traffic: Traffic,
    ) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .build()?;
        Ok(SyncService {
            manager_url: cfg.manager_url.clone(),
            edge_token: cfg.edge_token.clone(),
            state_dir: cfg.state_dir.clone(),
            board,
            streams_tx,
            tunnels_tx,
            metrics,
            traffic,
            traffic_window: cfg.traffic_window,
            http,
        })
    }

    /// Busca na gestão um snapshot mais novo que o que a instância tem.
    ///
    /// Não modifica a instância. A chamada dura até [`FETCH_TIMEOUT`].
    ///
    /// # Arguments
    /// * `have` - Versão em uso; `None` quando não há nenhuma, e então a gestão devolve o
    ///   snapshot atual sem esperar.
    ///
    /// # Returns
    /// `Some` com o snapshot quando a gestão responde 200; `None` quando responde 304
    /// (nada mais novo dentro da janela do long-poll).
    ///
    /// # Errors
    /// * [`SyncError::Http`] em falha de rede, timeout ou corpo que não é um snapshot.
    /// * [`SyncError::Status`] em qualquer outro status.
    async fn fetch(&self, have: Option<i64>) -> Result<Option<Snapshot>, SyncError> {
        let url = match have {
            Some(have) => format!(
                "{}{EDGE_SNAPSHOT_PATH}?have={have}&wait={LONG_POLL_WAIT_SECS}",
                self.manager_url
            ),
            None => format!(
                "{}{EDGE_SNAPSHOT_PATH}?wait={LONG_POLL_WAIT_SECS}",
                self.manager_url
            ),
        };
        let response = self
            .http
            .get(url)
            .bearer_auth(&self.edge_token)
            .timeout(FETCH_TIMEOUT)
            .send()
            .await?;
        match response.status() {
            StatusCode::OK => Ok(Some(response.json().await?)),
            StatusCode::NOT_MODIFIED => Ok(None),
            other => Err(SyncError::Status(other)),
        }
    }

    /// Aplica um snapshot se ele for mais novo que a configuração corrente.
    ///
    /// Modifica `pools` (reconciliação), a configuração corrente (troca atômica; as
    /// requisições em curso seguem com a anterior), as listas de streams e de túneis
    /// desejados, as métricas e os problemas de aplicação do relatório. Com `persist`, grava o
    /// snapshot em disco antes de pô-lo em uso; a falha na gravação não impede a
    /// aplicação e entra no relatório. A configuração e os problemas de aplicação do
    /// relatório mudam juntos; as métricas, logo em seguida. Formato recusado ou versão
    /// antiga não mudam a configuração.
    ///
    /// # Arguments
    /// * `pools` - Pools em execução.
    /// * `snapshot` - Snapshot recebido da gestão ou lido do disco.
    /// * `persist` - `true` grava o snapshot em disco antes de aplicar.
    ///
    /// # Returns
    /// O que aconteceu com o snapshot.
    async fn apply(&self, pools: &mut PoolSet, snapshot: &Snapshot, persist: bool) -> Applied {
        let runtime = self.board.runtime();
        if snapshot.schema > SCHEMA_VERSION {
            let note = format!(
                "formato {} não suportado (snapshot versão {}); esta instância entende até {SCHEMA_VERSION}",
                snapshot.schema, snapshot.version
            );
            log::error!("{note}");
            self.board.set_apply_notes(vec![note]);
            self.refresh_metrics();
            self.metrics.inc_snapshot_rejected();
            return Applied::Rejected;
        }
        if runtime
            .version()
            .is_some_and(|current| snapshot.version <= current)
        {
            return Applied::Stale;
        }

        let pool_errors = pools.reconcile(&snapshot.pools).await;
        let mut compiled = compile(snapshot, pools);
        compiled.apply_errors.splice(0..0, pool_errors);
        for error in &compiled.apply_errors {
            log::warn!("snapshot versão {}: {error}", snapshot.version);
        }
        let desired: DesiredStreams = compiled
            .streams
            .iter()
            .map(|(id, route)| (*id, route.listen_port))
            .collect();
        let tunnels = compiled.tunnels.clone();

        let mut notes = Vec::new();
        if persist && let Err(e) = persist_snapshot(&self.state_dir, snapshot).await {
            let note = format!(
                "snapshot versão {} não foi gravado em {}: {e}",
                snapshot.version,
                self.state_dir.display()
            );
            log::error!("{note}");
            notes.push(note);
        }
        self.board.install(Arc::new(compiled), notes);
        self.streams_tx.send_replace(desired);
        self.tunnels_tx.send_replace(tunnels);
        self.refresh_metrics();
        log::info!("snapshot versão {} aplicado", snapshot.version);
        Applied::Yes
    }

    /// Atualiza as métricas de configuração a partir do relatório de estado.
    ///
    /// Modifica `pms_edge_config_version` e `pms_edge_apply_errors`.
    fn refresh_metrics(&self) {
        let report = self.board.report();
        self.metrics
            .set_config(report.applied_version, report.apply_errors.len());
    }

    /// Lê o snapshot guardado em disco.
    ///
    /// Não modifica nada.
    ///
    /// # Returns
    /// `None` quando o arquivo não existe, não pode ser lido ou não é um snapshot; os
    /// dois últimos casos são registrados no log.
    async fn load_from_disk(&self) -> Option<Snapshot> {
        let path = self.state_dir.join(SNAPSHOT_FILE);
        let bytes = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => {
                log::error!("não foi possível ler {}: {e}", path.display());
                return None;
            }
        };
        match serde_json::from_slice(&bytes) {
            Ok(snapshot) => Some(snapshot),
            Err(e) => {
                log::error!("{} não é um snapshot válido: {e}", path.display());
                None
            }
        }
    }
}

#[async_trait]
impl BackgroundService for SyncService {
    /// Aplica o snapshot guardado em disco, se houver, e segue buscando versões novas
    /// na gestão até o desligamento.
    ///
    /// Modifica a configuração corrente da instância e o arquivo de snapshot, e inicia
    /// a tarefa que envia o relatório de estado e a que encerra uma janela de tráfego a
    /// cada `traffic_window`, as duas encerradas junto com este serviço.
    /// Falhas de comunicação e snapshots recusados são seguidos de espera crescente de
    /// 1 s a 30 s.
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut pools = PoolSet::new();
        if let Some(snapshot) = self.load_from_disk().await {
            self.apply(&mut pools, &snapshot, false).await;
        }

        let reporter = tokio::spawn(status_reporter(
            self.http.clone(),
            format!("{}{EDGE_STATUS_PATH}", self.manager_url),
            self.edge_token.clone(),
            self.board.clone(),
            self.traffic.clone(),
        ));
        let rotator = tokio::spawn(traffic_rotator(self.traffic.clone(), self.traffic_window));

        let mut backoff = Backoff::new();
        loop {
            let fetched = tokio::select! {
                _ = shutdown.changed() => break,
                fetched = self.fetch(self.board.runtime().version()) => fetched,
            };
            let retry_after = match fetched {
                Ok(Some(snapshot)) => {
                    let applied = self.apply(&mut pools, &snapshot, true).await;
                    self.board.notify_changed();
                    // Um snapshot recusado seria devolvido de novo imediatamente pela gestão.
                    (applied == Applied::Rejected).then(|| backoff.next())
                }
                Ok(None) => None,
                Err(e) => {
                    log::warn!("busca de snapshot falhou: {e}");
                    Some(backoff.next())
                }
            };
            match retry_after {
                None => backoff.reset(),
                Some(wait) => {
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        _ = tokio::time::sleep(wait) => {}
                    }
                }
            }
        }
        reporter.abort();
        rotator.abort();
    }
}

/// Encerra uma janela de tráfego a cada `window`, a partir de `window` depois da
/// chamada. Não termina sozinha; quem a inicia a aborta.
///
/// Modifica `traffic` a cada encerramento. Um atraso do agendador não faz a tarefa
/// encerrar janelas em sequência para compensar: a contagem recomeça do atraso.
///
/// # Arguments
/// * `traffic` - Acumulador de tráfego da instância.
/// * `window` - Duração de cada janela; maior que zero.
async fn traffic_rotator(traffic: Traffic, window: Duration) {
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + window, window);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        traffic.rotate();
    }
}

/// Envia o relatório de estado à gestão a cada [`REPORT_INTERVAL`] e sempre que o
/// quadro avisa que mudou. Não termina sozinha; quem a inicia a aborta.
///
/// Modifica só o acumulador de tráfego. Cada envio leva o estado completo da instância
/// e até [`MAX_TRAFFIC_PER_REPORT`] janelas de tráfego encerradas, as mais antigas
/// ainda não confirmadas. Uma resposta 2xx confirma as janelas enviadas, que saem da
/// fila; qualquer outra resposta ou falha de rede não confirma nada, e as mesmas
/// janelas vão de novo no envio seguinte: o tráfego é entregue ao menos uma vez. A falha
/// é registrada no log.
///
/// # Arguments
/// * `http` - Cliente HTTP.
/// * `url` - URL do endpoint de estado da gestão.
/// * `token` - Token da instância.
/// * `board` - Fonte do relatório e do aviso de mudança; esta tarefa é a única que
///   espera por ele.
/// * `traffic` - Fonte das janelas de tráfego enviadas e confirmadas.
async fn status_reporter(
    http: reqwest::Client,
    url: String,
    token: String,
    board: Arc<StatusBoard>,
    traffic: Traffic,
) {
    loop {
        let mut report = board.report();
        report.traffic = traffic.pending(MAX_TRAFFIC_PER_REPORT);
        let last_seq = report.traffic.iter().map(|window| window.seq).max();
        let sent = http
            .post(&url)
            .bearer_auth(&token)
            .timeout(REPORT_TIMEOUT)
            .json(&report)
            .send()
            .await;
        match sent {
            Ok(response) if response.status().is_success() => {
                if let Some(seq) = last_seq {
                    traffic.acknowledge(seq);
                }
            }
            Ok(response) => {
                log::warn!(
                    "envio do relatório de estado falhou: a gestão respondeu {}",
                    response.status()
                );
            }
            Err(e) => log::warn!("envio do relatório de estado falhou: {e}"),
        }
        tokio::select! {
            _ = tokio::time::sleep(REPORT_INTERVAL) => {}
            _ = board.changed() => {}
        }
    }
}

/// Grava o snapshot em `dir/snapshot.json` sem deixar um arquivo parcial no lugar.
///
/// Modifica o disco: cria `dir` se faltar, escreve `snapshot.json.tmp` com modo 0600,
/// sincroniza e renomeia sobre `snapshot.json`. Se falhar antes da renomeação, o
/// `snapshot.json` anterior permanece intacto e o `.tmp` pode ficar para trás.
///
/// # Arguments
/// * `dir` - Diretório de estado da instância.
/// * `snapshot` - Snapshot a gravar; contém chaves privadas.
///
/// # Errors
/// [`std::io::Error`] de qualquer etapa (criar diretório, escrever, sincronizar,
/// renomear) ou da serialização.
async fn persist_snapshot(dir: &Path, snapshot: &Snapshot) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(snapshot).map_err(std::io::Error::other)?;
    tokio::fs::create_dir_all(dir).await?;
    let tmp = dir.join(format!("{SNAPSHOT_FILE}.tmp"));
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .await?;
    // O modo de `open` só vale na criação; um `.tmp` deixado para trás mantém o dele.
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .await?;
    file.write_all(&bytes).await?;
    file.sync_all().await?;
    drop(file);
    tokio::fs::rename(&tmp, dir.join(SNAPSHOT_FILE)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_dobra_ate_o_teto_e_volta_ao_minimo() {
        let mut backoff = Backoff::new();
        let mut waits = Vec::new();
        for _ in 0..8 {
            waits.push(backoff.next());
        }
        for (wait, base) in waits
            .iter()
            .zip([1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0])
        {
            let secs = wait.as_secs_f64();
            assert!(
                secs >= base * 0.8 - 1e-9 && secs <= base * 1.2 + 1e-9,
                "{secs} fora de {base}±20%"
            );
        }
        backoff.reset();
        assert!(backoff.next() <= Duration::from_millis(1200));
    }
}
