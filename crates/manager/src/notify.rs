//! Propagação da versão de configuração entre cópias do servidor de gestão.

use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::watch;

use crate::db::CONFIG_CHANNEL;

/// Intervalo da releitura de `config_state`, que cobre notificações perdidas.
const REREAD_INTERVAL: Duration = Duration::from_secs(5);
/// Maior espera entre duas tentativas de reabrir a escuta.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Lê a versão de configuração atual. Não altera dados.
///
/// # Errors
/// Erro do banco.
async fn read_version(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT version FROM config_state")
        .fetch_one(pool)
        .await
}

/// Publica `version` se for maior que a já publicada. Modifica só o valor do canal.
fn publish(tx: &watch::Sender<i64>, version: i64) {
    tx.send_if_modified(|current| {
        let newer = version > *current;
        if newer {
            *current = version;
        }
        newer
    });
}

/// Inicia a tarefa que acompanha a versão de configuração.
///
/// Lê a versão atual e inicia uma tarefa que escuta `NOTIFY` em [`CONFIG_CHANNEL`] numa
/// conexão dedicada do pool e relê `config_state` a cada 5 s. A tarefa publica a maior
/// versão vista, reabre a escuta com espera crescente (até 30 s) quando ela cai, e
/// termina quando todos os receptores forem soltos. Não altera dados do banco.
///
/// # Arguments
/// * `pool` - Pool do banco; uma conexão fica ocupada pela escuta.
///
/// # Returns
/// Receptor cujo valor é a maior versão de configuração vista; nunca diminui.
///
/// # Errors
/// Erro do banco na leitura inicial; nenhuma tarefa é iniciada.
pub async fn spawn(pool: PgPool) -> Result<watch::Receiver<i64>, sqlx::Error> {
    let (tx, rx) = watch::channel(read_version(&pool).await?);
    tokio::spawn(run(pool, tx));
    Ok(rx)
}

/// Mantém a escuta aberta até todos os receptores serem soltos.
///
/// Publica versões em `tx`; registra no log cada queda da escuta.
async fn run(pool: PgPool, tx: watch::Sender<i64>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        tokio::select! {
            () = tx.closed() => return,
            result = listen(&pool, &tx, &mut backoff) => {
                if let Err(err) = result {
                    tracing::warn!(error = %err, "escuta de config_changed caiu; reabrindo");
                }
            }
        }
        tokio::select! {
            () = tx.closed() => return,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Escuta notificações e relê a versão periodicamente, até o primeiro erro.
///
/// Publica versões em `tx` e devolve `backoff` a 1 s assim que a escuta está aberta.
///
/// # Errors
/// Erro do banco ao abrir a escuta, ao receber uma notificação ou ao reler a versão.
async fn listen(
    pool: &PgPool,
    tx: &watch::Sender<i64>,
    backoff: &mut Duration,
) -> Result<(), sqlx::Error> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.listen(CONFIG_CHANNEL).await?;
    *backoff = Duration::from_secs(1);
    let mut ticker = tokio::time::interval(REREAD_INTERVAL);
    loop {
        tokio::select! {
            notification = listener.recv() => {
                match notification?.payload().parse::<i64>() {
                    Ok(version) => publish(tx, version),
                    Err(_) => tracing::warn!("notificação de config_changed com carga inválida"),
                }
            }
            _ = ticker.tick() => publish(tx, read_version(pool).await?),
        }
    }
}
