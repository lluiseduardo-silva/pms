//! Gravação, consulta e poda do tráfego das instâncias contra um PostgreSQL 18 real.
//!
//! Execução: `PMS_REQUIRE_DOCKER=1 cargo test -p pms-manager --test traffic -- --test-threads=1`.

mod common;

use chrono::{DateTime, Utc};
use common::{TestDb, docker_or_skip, seed_edge};
use pms_contract::{HostTraffic, TrafficWindow};
use pms_manager::traffic::{self, HISTOGRAM_LEN, TrafficFilter, TrafficRange};
use uuid::Uuid;

/// Histograma com `count` requisições na faixa `index`.
fn histogram(entries: &[(usize, u64)]) -> Vec<u64> {
    let mut out = vec![0; HISTOGRAM_LEN];
    for (index, count) in entries {
        out[*index] = *count;
    }
    out
}

/// Janela de 60 s com um item por host, cada um com `ok` respostas 2xx na faixa de 10 ms.
fn window(boot_id: Uuid, seq: u64, hosts: &[&str], ok: u64) -> TrafficWindow {
    TrafficWindow {
        boot_id,
        seq,
        duration_secs: 60,
        hosts: hosts
            .iter()
            .map(|host| HostTraffic {
                host: (*host).to_owned(),
                by_class: [0, ok, 0, 0, 0, 0],
                bytes_sent: 100 * ok,
                total_ms: histogram(&[(3, ok)]),
                upstream_ms: histogram(&[(2, ok)]),
            })
            .collect(),
    }
}

async fn record(db: &TestDb, edge_id: Uuid, windows: &[TrafficWindow]) -> u64 {
    let mut conn = db.pool.acquire().await.unwrap();
    traffic::record(&mut conn, edge_id, windows).await.unwrap()
}

#[tokio::test]
async fn record_is_idempotent_per_window_and_host() {
    if !docker_or_skip("record_is_idempotent_per_window_and_host") {
        return;
    }
    let db = TestDb::new().await;
    let (edge_id, _) = seed_edge(&db, "borda").await;
    let boot = Uuid::new_v4();
    let batch = [
        window(boot, 0, &["a.test", "b.test"], 3),
        window(boot, 1, &["a.test"], 2),
    ];
    assert_eq!(record(&db, edge_id, &batch).await, 3);
    assert_eq!(record(&db, edge_id, &batch).await, 0);
    let (rows, ok): (i64, i64) =
        sqlx::query_as("SELECT count(*), sum(s2xx)::bigint FROM edge_traffic")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!((rows, ok), (3, 8));
    let histogram: Vec<i64> =
        sqlx::query_scalar("SELECT total_ms FROM edge_traffic WHERE seq = 0 AND host = 'a.test'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(histogram.len(), HISTOGRAM_LEN);
    assert_eq!(histogram[3], 3, "vetor JSON convertido em bigint[]");
}

#[tokio::test]
async fn record_places_windows_in_consecutive_minutes() {
    if !docker_or_skip("record_places_windows_in_consecutive_minutes") {
        return;
    }
    let db = TestDb::new().await;
    let (edge_id, _) = seed_edge(&db, "borda").await;
    let boot = Uuid::new_v4();
    let batch = [
        window(boot, 7, &["a.test"], 1),
        window(boot, 5, &["a.test"], 1),
        window(boot, 6, &["a.test"], 1),
    ];
    record(&db, edge_id, &batch).await;
    let rows: Vec<(i64, DateTime<Utc>)> =
        sqlx::query_as("SELECT seq, bucket_at FROM edge_traffic ORDER BY seq")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    let now_minute: DateTime<Utc> = sqlx::query_scalar("SELECT date_trunc('minute', now())")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rows.len(), 3);
    let minute = chrono::Duration::seconds(60);
    let newest = rows[2].1;
    assert_eq!(rows[2].0, 7);
    assert!(
        newest == now_minute - minute || newest == now_minute - minute - minute,
        "a janela mais nova fica no minuto anterior ao da gravação: {newest} / {now_minute}"
    );
    assert_eq!(rows[1], (6, newest - minute));
    assert_eq!(rows[0], (5, newest - minute - minute));
}

#[tokio::test]
async fn query_fills_every_step_and_estimates_percentiles() {
    if !docker_or_skip("query_fills_every_step_and_estimates_percentiles") {
        return;
    }
    let db = TestDb::new().await;
    let (edge_a, _) = seed_edge(&db, "borda-a").await;
    let (edge_b, _) = seed_edge(&db, "borda-b").await;
    let boot = Uuid::new_v4();
    let known = TrafficWindow {
        boot_id: boot,
        seq: 0,
        duration_secs: 60,
        hosts: vec![
            HostTraffic {
                host: "app.test".to_owned(),
                by_class: [0, 90, 4, 5, 1, 0],
                bytes_sent: 734_003,
                total_ms: histogram(&[(3, 50), (6, 45), (7, 4), (14, 1)]),
                upstream_ms: histogram(&[(5, 100)]),
            },
            HostTraffic {
                host: "api.test".to_owned(),
                by_class: [0, 10, 0, 0, 0, 0],
                bytes_sent: 10,
                total_ms: histogram(&[(0, 10)]),
                upstream_ms: histogram(&[(0, 10)]),
            },
        ],
    };
    record(&db, edge_a, std::slice::from_ref(&known)).await;
    record(&db, edge_b, &[window(Uuid::new_v4(), 0, &["app.test"], 20)]).await;

    let all = traffic::query(
        &db.pool,
        &TrafficFilter {
            range: TrafficRange::Hour,
            host: None,
            edge_id: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(all.step_secs, 60);
    assert_eq!(all.points.len(), 60);
    assert!(
        all.points
            .windows(2)
            .all(|w| (w[1].at - w[0].at).num_seconds() == 60)
    );
    let last = all.points.last().unwrap();
    assert_eq!(last.requests, 130);
    assert!(
        all.points[..59]
            .iter()
            .all(|p| p.requests == 0 && p.p50_ms.is_none())
    );
    assert_eq!(all.totals.requests, 130);
    assert_eq!(all.totals.s5xx, 1);
    assert_eq!(all.totals.bytes_sent, 734_003 + 10 + 2000);
    let hosts: Vec<(&str, i64)> = all
        .hosts
        .iter()
        .map(|h| (h.host.as_str(), h.requests))
        .collect();
    assert_eq!(hosts, [("app.test", 120), ("api.test", 10)]);

    let one = traffic::query(
        &db.pool,
        &TrafficFilter {
            range: TrafficRange::Hour,
            host: Some("app.test".to_owned()),
            edge_id: Some(edge_a),
        },
    )
    .await
    .unwrap();
    let last = one.points.iter().find(|p| p.requests > 0).unwrap();
    assert_eq!(
        (last.requests, last.s2xx, last.s3xx, last.s4xx, last.s5xx),
        (100, 90, 4, 5, 1)
    );
    assert_eq!(
        (last.p50_ms, last.p95_ms, last.p99_ms, last.upstream_p95_ms),
        (Some(10), Some(100), Some(250), Some(50))
    );
    assert_eq!(one.totals.p99_ms, Some(250));
    assert_eq!(one.hosts.len(), 1);
    assert_eq!(one.hosts[0].p95_ms, Some(100));

    for (range, points) in [
        (TrafficRange::SixHours, 72),
        (TrafficRange::Day, 96),
        (TrafficRange::Week, 168),
    ] {
        let out = traffic::query(
            &db.pool,
            &TrafficFilter {
                range,
                host: None,
                edge_id: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(out.points.len(), points);
        assert_eq!(out.totals.requests, 130, "{range:?}");
    }
}

#[tokio::test]
async fn prune_removes_only_what_passed_the_retention() {
    if !docker_or_skip("prune_removes_only_what_passed_the_retention") {
        return;
    }
    let db = TestDb::new().await;
    let (edge_id, _) = seed_edge(&db, "borda").await;
    let boot = Uuid::new_v4();
    record(
        &db,
        edge_id,
        &[
            window(boot, 0, &["velho.test"], 1),
            window(boot, 1, &["quase.test"], 1),
            window(boot, 2, &["novo.test"], 1),
        ],
    )
    .await;
    sqlx::query(
        "UPDATE edge_traffic SET bucket_at = CASE host \
           WHEN 'velho.test' THEN now() - interval '7 days 1 minute' \
           WHEN 'quase.test' THEN now() - interval '6 days 23 hours' \
           ELSE bucket_at END",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    assert_eq!(traffic::prune(&db.pool).await.unwrap(), 1);
    let left: Vec<String> = sqlx::query_scalar("SELECT host FROM edge_traffic ORDER BY host")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(left, ["novo.test", "quase.test"]);

    let mut holder = db.pool.begin().await.unwrap();
    let held: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(0x504d_535f_5452_4146_i64)
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    assert!(held);
    sqlx::query("UPDATE edge_traffic SET bucket_at = now() - interval '8 days'")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        traffic::prune(&db.pool).await.unwrap(),
        0,
        "sem a trava, outra cópia está podando"
    );
    holder.rollback().await.unwrap();
    assert_eq!(traffic::prune(&db.pool).await.unwrap(), 2);
}
