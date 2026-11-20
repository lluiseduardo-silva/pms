//! Tráfego atendido pelas instâncias: gravação das janelas recebidas, retenção e consulta
//! agregada para o painel de desempenho.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use pms_contract::{LATENCY_BOUNDS_MS, TrafficWindow};
use serde::Serialize;
use serde_json::json;
use sqlx::types::Json as SqlJson;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::error::ApiError;

/// Por quanto tempo o tráfego gravado é mantido.
pub const RETENTION: Duration = Duration::from_secs(7 * 24 * 3600);
/// Intervalo entre duas passadas da poda.
pub const PRUNE_INTERVAL: Duration = Duration::from_secs(3600);
/// Posições de cada histograma de latência: uma por limite mais a de quem passa do último.
pub const HISTOGRAM_LEN: usize = LATENCY_BOUNDS_MS.len() + 1;
/// Maior número de hosts devolvido por [`query`] em [`TrafficOut::hosts`].
pub const MAX_HOSTS: i64 = 50;

/// Chave da trava consultiva que exclui duas podas simultâneas, em qualquer cópia da
/// gestão ligada ao mesmo banco.
const PRUNE_LOCK_KEY: i64 = 0x504d_535f_5452_4146;

/// Grava janelas de tráfego de uma instância.
///
/// Insere em `edge_traffic` uma linha por host de cada janela, numa única instrução;
/// linha já existente (mesma instância, `boot_id`, `seq` e host) é mantida como está, de
/// modo que reentregar a mesma janela não muda nada. As linhas são inseridas em ordem
/// de (`boot_id`, `seq`, host), a mesma em qualquer chamada. `bucket_at` vem do relógio
/// do banco: a janela mais nova do lote (maior `seq`) fica no minuto anterior ao atual e
/// cada janela anterior recua a soma das durações das seguintes. Não modifica os
/// argumentos.
///
/// # Arguments
/// * `conn` - Conexão, normalmente dentro da transação que grava o relatório de estado.
/// * `edge_id` - Instância que enviou as janelas; precisa existir em `edges`.
/// * `windows` - Janelas da mesma subida da instância; cada histograma com
///   [`HISTOGRAM_LEN`] posições. Vazio não executa nada.
///
/// # Returns
/// Quantas linhas foram inseridas; as já existentes não contam.
///
/// # Errors
/// Erro do banco, inclusive `23514` com histograma de tamanho errado ou duração zero,
/// `23503` com `edge_id` desconhecido e `22003` com contador acima de `i64::MAX`; nenhuma
/// linha do lote é gravada.
pub async fn record(
    conn: &mut PgConnection,
    edge_id: Uuid,
    windows: &[TrafficWindow],
) -> Result<u64, sqlx::Error> {
    if windows.is_empty() {
        return Ok(0);
    }
    let mut by_age: Vec<&TrafficWindow> = windows.iter().collect();
    by_age.sort_by_key(|window| std::cmp::Reverse(window.seq));
    let mut offset_secs: HashMap<(Uuid, u64), u64> = HashMap::new();
    let mut later = 0u64;
    for window in by_age {
        offset_secs.insert((window.boot_id, window.seq), later);
        later += u64::from(window.duration_secs);
    }
    let mut rows: Vec<serde_json::Value> = Vec::new();
    for window in windows {
        let offset = offset_secs[&(window.boot_id, window.seq)];
        for host in &window.hosts {
            let [s1xx, s2xx, s3xx, s4xx, s5xx, no_response] = host.by_class;
            rows.push(json!({
                "boot_id": window.boot_id,
                "seq": window.seq,
                "host": host.host,
                "offset_secs": offset,
                "duration_secs": window.duration_secs,
                "s1xx": s1xx, "s2xx": s2xx, "s3xx": s3xx,
                "s4xx": s4xx, "s5xx": s5xx, "no_response": no_response,
                "bytes_sent": host.bytes_sent,
                "total_ms": host.total_ms,
                "upstream_ms": host.upstream_ms,
            }));
        }
    }
    let inserted = sqlx::query(
        "INSERT INTO edge_traffic (edge_id, boot_id, seq, host, bucket_at, duration_secs, \
           s1xx, s2xx, s3xx, s4xx, s5xx, no_response, bytes_sent, total_ms, upstream_ms) \
         SELECT $1, w.boot_id, w.seq, w.host, \
           date_trunc('minute', now()) - interval '1 minute' - w.offset_secs * interval '1 second', \
           w.duration_secs, w.s1xx, w.s2xx, w.s3xx, w.s4xx, w.s5xx, w.no_response, \
           w.bytes_sent, w.total_ms, w.upstream_ms \
         FROM jsonb_to_recordset($2::jsonb) AS w( \
           boot_id uuid, seq bigint, host text, offset_secs bigint, duration_secs integer, \
           s1xx bigint, s2xx bigint, s3xx bigint, s4xx bigint, s5xx bigint, \
           no_response bigint, bytes_sent bigint, total_ms bigint[], upstream_ms bigint[]) \
         ORDER BY w.boot_id, w.seq, w.host \
         ON CONFLICT DO NOTHING",
    )
    .bind(edge_id)
    .bind(SqlJson(rows))
    .execute(conn)
    .await?;
    Ok(inserted.rows_affected())
}

/// Apaga o tráfego mais antigo que a retenção, se nenhuma outra cópia estiver apagando.
///
/// Numa transação: tenta `pg_try_advisory_xact_lock`, sem esperar; sem a trava, não apaga
/// nada. Com ela, apaga de `edge_traffic` as linhas com `bucket_at` anterior a
/// [`RETENTION`] pelo relógio do banco. A trava é solta no fim da transação, inclusive
/// quando a conexão cai.
///
/// # Arguments
/// * `pool` - Pool do banco.
///
/// # Returns
/// Quantas linhas foram apagadas; 0 também quando outra cópia estava com a trava.
///
/// # Errors
/// Erro do banco; a transação é desfeita e nada é apagado.
pub async fn prune(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(PRUNE_LOCK_KEY)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        tx.commit().await?;
        return Ok(0);
    }
    let retention_secs = i64::try_from(RETENTION.as_secs()).unwrap_or(i64::MAX);
    let deleted =
        sqlx::query("DELETE FROM edge_traffic WHERE bucket_at < now() - $1 * interval '1 second'")
            .bind(retention_secs)
            .execute(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(deleted.rows_affected())
}

/// Intervalo consultado pelo painel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficRange {
    /// Última hora, em passos de 60 s.
    Hour,
    /// Últimas 6 horas, em passos de 300 s.
    SixHours,
    /// Últimas 24 horas, em passos de 900 s.
    Day,
    /// Últimos 7 dias, em passos de 3600 s.
    Week,
}

impl TrafficRange {
    /// Interpreta o valor do parâmetro `range`. Não modifica o argumento.
    ///
    /// # Returns
    /// O intervalo de `1h`, `6h`, `24h` ou `7d`; `None` para qualquer outro texto.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "1h" => Some(Self::Hour),
            "6h" => Some(Self::SixHours),
            "24h" => Some(Self::Day),
            "7d" => Some(Self::Week),
            _ => None,
        }
    }

    /// Duração de cada passo da série, em segundos. Não modifica a instância.
    pub fn step_secs(self) -> i64 {
        match self {
            Self::Hour => 60,
            Self::SixHours => 300,
            Self::Day => 900,
            Self::Week => 3600,
        }
    }

    /// Número de passos da série; vezes [`TrafficRange::step_secs`] dá a duração do
    /// intervalo. Não modifica a instância.
    pub fn points(self) -> i64 {
        match self {
            Self::Hour => 60,
            Self::SixHours => 72,
            Self::Day => 96,
            Self::Week => 168,
        }
    }
}

/// Filtro de [`query`].
#[derive(Debug, Clone)]
pub struct TrafficFilter {
    /// Intervalo e passo da série.
    pub range: TrafficRange,
    /// Só o tráfego deste host; `None` soma todos.
    pub host: Option<String>,
    /// Só o tráfego desta instância; `None` soma todas.
    pub edge_id: Option<Uuid>,
}

/// Um passo da série de [`TrafficOut`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrafficPoint {
    /// Início do passo.
    pub at: DateTime<Utc>,
    /// Requisições encerradas no passo, de todas as classes.
    pub requests: i64,
    /// Respostas 2xx.
    pub s2xx: i64,
    /// Respostas 3xx.
    pub s3xx: i64,
    /// Respostas 4xx.
    pub s4xx: i64,
    /// Respostas 5xx.
    pub s5xx: i64,
    /// Requisições encerradas sem resposta.
    pub no_response: i64,
    /// Bytes de corpo enviados aos clientes.
    pub bytes_sent: i64,
    /// Mediana da duração total, em ms; `None` sem requisição ou acima de 30 s.
    pub p50_ms: Option<u64>,
    /// Percentil 95 da duração total, em ms; mesma regra de `p50_ms`.
    pub p95_ms: Option<u64>,
    /// Percentil 99 da duração total, em ms; mesma regra de `p50_ms`.
    pub p99_ms: Option<u64>,
    /// Percentil 95 do tempo até o destino responder, em ms; mesma regra de `p50_ms`.
    pub upstream_p95_ms: Option<u64>,
}

/// Tráfego de um host no intervalo inteiro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostSummary {
    /// Host, como a instância o informou.
    pub host: String,
    /// Requisições encerradas, de todas as classes.
    pub requests: i64,
    /// Respostas 5xx.
    pub s5xx: i64,
    /// Percentil 95 da duração total, em ms; `None` sem requisição ou acima de 30 s.
    pub p95_ms: Option<u64>,
}

/// Totais do intervalo inteiro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrafficTotals {
    /// Requisições encerradas, de todas as classes.
    pub requests: i64,
    /// Respostas 5xx.
    pub s5xx: i64,
    /// Bytes de corpo enviados aos clientes.
    pub bytes_sent: i64,
    /// Mediana da duração total, em ms; `None` sem requisição ou acima de 30 s.
    pub p50_ms: Option<u64>,
    /// Percentil 95 da duração total, em ms; mesma regra de `p50_ms`.
    pub p95_ms: Option<u64>,
    /// Percentil 99 da duração total, em ms; mesma regra de `p50_ms`.
    pub p99_ms: Option<u64>,
}

/// Série e totais do tráfego num intervalo (`GET /api/v1/traffic`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrafficOut {
    /// Duração de cada passo de `points`, em segundos.
    pub step_secs: i64,
    /// Todos os passos do intervalo, do mais antigo ao mais novo, com zeros onde não houve
    /// tráfego.
    pub points: Vec<TrafficPoint>,
    /// Hosts em ordem decrescente de requisições (empate por nome), no máximo
    /// [`MAX_HOSTS`].
    pub hosts: Vec<HostSummary>,
    /// Totais do intervalo.
    pub totals: TrafficTotals,
}

/// Somas de um passo da série, como a consulta de [`query`] as devolve.
#[derive(sqlx::FromRow)]
struct StepSums {
    /// Início do passo.
    at: DateTime<Utc>,
    /// Respostas 1xx.
    s1xx: i64,
    /// Respostas 2xx.
    s2xx: i64,
    /// Respostas 3xx.
    s3xx: i64,
    /// Respostas 4xx.
    s4xx: i64,
    /// Respostas 5xx.
    s5xx: i64,
    /// Requisições encerradas sem resposta.
    no_response: i64,
    /// Bytes de corpo enviados.
    bytes_sent: i64,
    /// Histograma somado da duração total.
    total_ms: Vec<i64>,
    /// Histograma somado do tempo do destino.
    upstream_ms: Vec<i64>,
}

/// Série e totais do tráfego num intervalo.
///
/// Numa transação `REPEATABLE READ READ ONLY`, executa três consultas, qualquer que seja o
/// volume: o fim do intervalo pelo relógio do banco; as somas e os histogramas somados por
/// passo (`date_bin`, com `unnest ... WITH ORDINALITY`); as somas e o histograma por host.
/// O passo mais novo é o que contém o minuto anterior ao atual, o mais novo que
/// [`record`] preenche. Os totais somam os passos. Não altera dados.
///
/// # Arguments
/// * `pool` - Pool do banco.
/// * `filter` - Intervalo e filtros de host e instância.
///
/// # Returns
/// A série com [`TrafficRange::points`] passos; percentis estimados pelo limite superior
/// da faixa do histograma (ver [`percentile`]).
///
/// # Errors
/// [`ApiError::Internal`] se um histograma somado não tiver [`HISTOGRAM_LEN`] posições;
/// erro do banco traduzido.
pub async fn query(pool: &PgPool, filter: &TrafficFilter) -> Result<TrafficOut, ApiError> {
    let step = filter.range.step_secs();
    let count = filter.range.points();
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let last: DateTime<Utc> = sqlx::query_scalar(
        "SELECT date_bin($1 * interval '1 second', \
                         date_trunc('minute', now()) - interval '1 minute', \
                         timestamptz 'epoch')",
    )
    .bind(step)
    .fetch_one(&mut *tx)
    .await?;
    let first = last - chrono::Duration::seconds(step * (count - 1));
    let end = last + chrono::Duration::seconds(step);

    let step_rows: Vec<StepSums> = sqlx::query_as(
        "WITH f AS ( \
               SELECT * FROM edge_traffic \
               WHERE bucket_at >= $2 AND bucket_at < $3 \
                 AND ($4::text IS NULL OR host = $4) \
                 AND ($5::uuid IS NULL OR edge_id = $5)), \
             sums AS ( \
               SELECT date_bin($1 * interval '1 second', bucket_at, timestamptz 'epoch') AS at, \
                      sum(s1xx)::bigint AS s1xx, sum(s2xx)::bigint AS s2xx, \
                      sum(s3xx)::bigint AS s3xx, sum(s4xx)::bigint AS s4xx, \
                      sum(s5xx)::bigint AS s5xx, sum(no_response)::bigint AS no_response, \
                      sum(bytes_sent)::bigint AS bytes_sent \
               FROM f GROUP BY 1), \
             bins AS ( \
               SELECT date_bin($1 * interval '1 second', f.bucket_at, timestamptz 'epoch') AS at, \
                      h.ord, sum(h.t)::bigint AS t, sum(h.u)::bigint AS u \
               FROM f, unnest(f.total_ms, f.upstream_ms) WITH ORDINALITY AS h(t, u, ord) \
               GROUP BY 1, 2), \
             hist AS ( \
               SELECT at, array_agg(t ORDER BY ord) AS total_ms, \
                      array_agg(u ORDER BY ord) AS upstream_ms \
               FROM bins GROUP BY at) \
             SELECT s.at, s.s1xx, s.s2xx, s.s3xx, s.s4xx, s.s5xx, s.no_response, s.bytes_sent, \
                    hist.total_ms, hist.upstream_ms \
             FROM sums s JOIN hist USING (at)",
    )
    .bind(step)
    .bind(first)
    .bind(end)
    .bind(filter.host.as_deref())
    .bind(filter.edge_id)
    .fetch_all(&mut *tx)
    .await?;

    let host_rows: Vec<(String, i64, i64, Vec<i64>)> = sqlx::query_as(
        "WITH f AS ( \
           SELECT * FROM edge_traffic \
           WHERE bucket_at >= $1 AND bucket_at < $2 \
             AND ($3::text IS NULL OR host = $3) \
             AND ($4::uuid IS NULL OR edge_id = $4)), \
         top AS ( \
           SELECT host, sum(s1xx + s2xx + s3xx + s4xx + s5xx + no_response)::bigint AS requests, \
                  sum(s5xx)::bigint AS s5xx \
           FROM f GROUP BY host ORDER BY requests DESC, host LIMIT $5), \
         bins AS ( \
           SELECT f.host, h.ord, sum(h.t)::bigint AS t \
           FROM f JOIN top USING (host), unnest(f.total_ms) WITH ORDINALITY AS h(t, ord) \
           GROUP BY 1, 2) \
         SELECT top.host, top.requests, top.s5xx, \
                (SELECT array_agg(t ORDER BY ord) FROM bins WHERE bins.host = top.host) \
         FROM top ORDER BY top.requests DESC, top.host",
    )
    .bind(first)
    .bind(end)
    .bind(filter.host.as_deref())
    .bind(filter.edge_id)
    .bind(MAX_HOSTS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut by_step: HashMap<DateTime<Utc>, StepSums> =
        step_rows.into_iter().map(|row| (row.at, row)).collect();
    let mut totals_hist = vec![0i64; HISTOGRAM_LEN];
    let mut totals = TrafficTotals {
        requests: 0,
        s5xx: 0,
        bytes_sent: 0,
        p50_ms: None,
        p95_ms: None,
        p99_ms: None,
    };
    let mut points = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    for index in 0..count {
        let at = first + chrono::Duration::seconds(step * index);
        let point = match by_step.remove(&at) {
            None => TrafficPoint {
                at,
                requests: 0,
                s2xx: 0,
                s3xx: 0,
                s4xx: 0,
                s5xx: 0,
                no_response: 0,
                bytes_sent: 0,
                p50_ms: None,
                p95_ms: None,
                p99_ms: None,
                upstream_p95_ms: None,
            },
            Some(sums) => {
                let total = checked_histogram(sums.total_ms)?;
                let upstream = checked_histogram(sums.upstream_ms)?;
                for (sum, value) in totals_hist.iter_mut().zip(&total) {
                    *sum += value;
                }
                TrafficPoint {
                    at,
                    requests: sums.s1xx
                        + sums.s2xx
                        + sums.s3xx
                        + sums.s4xx
                        + sums.s5xx
                        + sums.no_response,
                    s2xx: sums.s2xx,
                    s3xx: sums.s3xx,
                    s4xx: sums.s4xx,
                    s5xx: sums.s5xx,
                    no_response: sums.no_response,
                    bytes_sent: sums.bytes_sent,
                    p50_ms: percentile(&total, 0.50),
                    p95_ms: percentile(&total, 0.95),
                    p99_ms: percentile(&total, 0.99),
                    upstream_p95_ms: percentile(&upstream, 0.95),
                }
            }
        };
        totals.requests += point.requests;
        totals.s5xx += point.s5xx;
        totals.bytes_sent += point.bytes_sent;
        points.push(point);
    }
    totals.p50_ms = percentile(&totals_hist, 0.50);
    totals.p95_ms = percentile(&totals_hist, 0.95);
    totals.p99_ms = percentile(&totals_hist, 0.99);

    let hosts = host_rows
        .into_iter()
        .map(|(host, requests, s5xx, total)| {
            let total = checked_histogram(total)?;
            Ok(HostSummary {
                host,
                requests,
                s5xx,
                p95_ms: percentile(&total, 0.95),
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;

    Ok(TrafficOut {
        step_secs: step,
        points,
        hosts,
        totals,
    })
}

/// Confere o tamanho de um histograma somado pelo banco.
///
/// Consome o argumento e o devolve sem alteração.
///
/// # Errors
/// [`ApiError::Internal`] se não tiver [`HISTOGRAM_LEN`] posições.
fn checked_histogram(histogram: Vec<i64>) -> Result<Vec<i64>, ApiError> {
    if histogram.len() == HISTOGRAM_LEN {
        Ok(histogram)
    } else {
        Err(ApiError::internal(anyhow::anyhow!(
            "histograma somado com {} posições",
            histogram.len()
        )))
    }
}

/// Estima um percentil a partir de um histograma de latência. Não modifica o argumento.
///
/// # Arguments
/// * `histogram` - Contagens por faixa, nas posições de [`LATENCY_BOUNDS_MS`] mais a
///   última, de quem passa do último limite.
/// * `fraction` - Fração pedida, entre 0 (exclusive) e 1.
///
/// # Returns
/// O limite superior, em ms, da primeira faixa em que a contagem acumulada alcança
/// `fraction` do total; `None` sem contagem ou quando essa faixa é a última (acima de
/// 30 s).
pub fn percentile(histogram: &[i64], fraction: f64) -> Option<u64> {
    let total: i64 = histogram.iter().sum();
    if total <= 0 {
        return None;
    }
    // Contagens cabem com folga na mantissa de um f64 nos volumes de uma janela de 7 dias.
    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
    let target = ((total as f64) * fraction).ceil().max(1.0) as i64;
    let mut seen = 0i64;
    for (index, count) in histogram.iter().enumerate() {
        seen += count;
        if seen >= target {
            return LATENCY_BOUNDS_MS.get(index).copied();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_uses_the_upper_bound_of_the_bucket() {
        let mut histogram = vec![0i64; HISTOGRAM_LEN];
        histogram[3] = 50;
        histogram[6] = 45;
        histogram[7] = 4;
        histogram[14] = 1;
        assert_eq!(percentile(&histogram, 0.50), Some(10));
        assert_eq!(percentile(&histogram, 0.95), Some(100));
        assert_eq!(percentile(&histogram, 0.99), Some(250));
        assert_eq!(percentile(&histogram, 1.0), None);
        assert_eq!(percentile(&[0; HISTOGRAM_LEN], 0.5), None);
    }

    #[test]
    fn ranges_cover_the_documented_intervals() {
        for (text, secs) in [
            ("1h", 3600),
            ("6h", 6 * 3600),
            ("24h", 24 * 3600),
            ("7d", 7 * 24 * 3600),
        ] {
            let range = TrafficRange::parse(text).unwrap();
            assert_eq!(range.step_secs() * range.points(), secs, "{text}");
        }
        assert!(TrafficRange::parse("2h").is_none());
    }
}
