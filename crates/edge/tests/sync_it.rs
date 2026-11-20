//! Sincronização da instância com a gestão.

mod common;

use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::{Edge, MockManager, pool, snapshot, target, uid};
use pms_contract::{HcParams, HealthCheck, StatusReport, TrafficWindow};

/// Limite das esperas por relatórios com tráfego: o relatório sai a cada 10 s.
const TRAFFIC_WAIT: Duration = Duration::from_secs(30);

#[tokio::test]
async fn aplica_v1_e_depois_v2_sem_reiniciar() {
    let manager = MockManager::start().await;
    let dir = tempfile::tempdir().unwrap();
    let edge = Edge::spawn(&manager.url, dir.path());

    let before = edge.wait_version(0).await;
    assert!(before.pools.is_empty());
    assert_eq!(edge.healthz().await, 503);

    let mut v1 = snapshot(1);
    v1.pools = vec![pool(uid(1), vec![target("127.0.0.1:9")])];
    manager.publish(v1);
    let status = edge.wait_version(1).await;
    assert_eq!(status.pools.len(), 1);
    assert_eq!(status.pools[0].pool_id, uid(1));
    assert!(status.apply_errors.is_empty(), "{:?}", status.apply_errors);
    assert_eq!(edge.healthz().await, 200);

    let mut v2 = snapshot(2);
    v2.pools = vec![
        pool(uid(1), vec![target("127.0.0.1:9"), target("127.0.0.1:10")]),
        pool(uid(2), vec![target("127.0.0.1:11")]),
    ];
    manager.publish(v2);
    let status = edge.wait_version(2).await;
    assert_eq!(status.pools.len(), 2);
    assert_eq!(status.pools[0].backends.len(), 2);

    // `/metrics` é atualizado depois de `/status`; a versão nova chega com atraso.
    let metrics = common::wait_for("pms_edge_config_version 2", common::WAIT_LIMIT, || async {
        Some(edge.metrics().await).filter(|text| text.contains("pms_edge_config_version 2"))
    })
    .await;
    assert!(metrics.contains("pms_edge_apply_errors 0"), "{metrics}");
}

#[tokio::test]
async fn aplica_snapshot_de_versao_zero() {
    let manager = MockManager::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut v0 = snapshot(0);
    v0.pools = vec![pool(uid(1), vec![target("127.0.0.1:9")])];
    manager.publish(v0);
    let edge = Edge::spawn(&manager.url, dir.path());

    let status = edge
        .wait_status("pools.len() == 1", |r| r.pools.len() == 1)
        .await;
    assert_eq!(status.applied_version, 0);
    assert_eq!(edge.healthz().await, 200);

    manager.publish(snapshot(1));
    edge.wait_version(1).await;
}

#[tokio::test]
async fn snapshot_com_schema_2_e_recusado() {
    let manager = MockManager::start().await;
    let dir = tempfile::tempdir().unwrap();
    let edge = Edge::spawn(&manager.url, dir.path());

    manager.publish(snapshot(1));
    edge.wait_version(1).await;

    let mut future = snapshot(2);
    future.schema = 2;
    manager.publish(future);
    let status = edge
        .wait_status("formato recusado em apply_errors", |r| {
            !r.apply_errors.is_empty()
        })
        .await;
    assert_eq!(status.applied_version, 1);
    assert!(
        status.apply_errors[0].contains("formato 2 não suportado"),
        "{:?}",
        status.apply_errors
    );

    // Uma versão posterior no formato conhecido é aplicada e limpa o erro.
    manager.publish(snapshot(3));
    let status = edge.wait_version(3).await;
    assert!(status.apply_errors.is_empty(), "{:?}", status.apply_errors);
}

#[tokio::test]
async fn sobe_com_snapshot_em_disco_e_gestao_fora_do_ar() {
    let manager = MockManager::start().await;
    let dir = tempfile::tempdir().unwrap();
    let edge = Edge::spawn(&manager.url, dir.path());

    let mut v4 = snapshot(4);
    v4.pools = vec![pool(uid(7), vec![target("127.0.0.1:9")])];
    manager.publish(v4.clone());
    edge.wait_version(4).await;

    let file = dir.path().join("snapshot.json");
    let on_disk = common::wait_for("snapshot.json gravado", common::WAIT_LIMIT, || async {
        let bytes = std::fs::read(&file).ok()?;
        serde_json::from_slice::<pms_contract::Snapshot>(&bytes).ok()
    })
    .await;
    assert_eq!(on_disk, v4);
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    drop(edge);
    let manager_url = manager.url.clone();
    manager.stop().await;

    let edge = Edge::spawn(&manager_url, dir.path());
    let status = edge.wait_version(4).await;
    assert_eq!(status.pools.len(), 1);
    assert_eq!(status.pools[0].pool_id, uid(7));
    assert_eq!(edge.healthz().await, 200);
}

#[tokio::test]
async fn relatorio_chega_a_gestao_com_a_saude_dos_destinos() {
    let manager = MockManager::start().await;
    let dir = tempfile::tempdir().unwrap();
    let edge = Edge::spawn(&manager.url, dir.path());

    let alive = common::upstream("vivo").await;
    let (_reserved, dead) = common::dead_addr();
    let dead = dead.to_string();
    let mut checked = pool(uid(1), vec![target(alive.addr), target(&dead)]);
    checked.health_check = HealthCheck::Tcp {
        params: HcParams {
            interval_secs: 1,
            timeout_ms: 500,
            fail_threshold: 1,
            success_threshold: 1,
        },
    };
    let ready_of = |report: &pms_contract::StatusReport, resolved: &str| {
        report
            .pools
            .first()?
            .backends
            .iter()
            .find(|b| b.resolved == resolved)
            .map(|b| b.ready)
    };
    let alive_addr = alive.addr.to_string();

    let mut v1 = snapshot(1);
    v1.pools = vec![checked.clone()];
    manager.publish(v1);
    edge.wait_status("health check tira o destino morto", |r| {
        r.applied_version == 1 && ready_of(r, &dead) == Some(false)
    })
    .await;

    // Aplicar uma versão nova dispara um relatório imediato; um pool que não mudou
    // mantém a saúde já conhecida.
    let mut v2 = snapshot(2);
    v2.pools = vec![checked];
    manager.publish(v2);
    let report = manager
        .wait_report("relatório da versão 2 com a saúde dos destinos", |r| {
            r.applied_version == 2
        })
        .await;
    assert_eq!(ready_of(&report, &dead), Some(false));
    assert_eq!(report.schema, pms_contract::SCHEMA_VERSION);
    assert_eq!(report.pools.len(), 1);
    assert_eq!(report.pools[0].pool_id, uid(1));
    assert_eq!(ready_of(&report, &alive_addr), Some(true));
    assert!(report.stream_errors.is_empty());
    assert!(report.apply_errors.is_empty());
    let alive_status = report.pools[0]
        .backends
        .iter()
        .find(|b| b.resolved == alive_addr)
        .unwrap();
    assert_eq!(alive_status.target, alive_addr);
}

/// Requisições contadas nas janelas de tráfego dos relatórios.
fn counted(reports: &[StatusReport]) -> u64 {
    reports
        .iter()
        .flat_map(|r| &r.traffic)
        .flat_map(|w| &w.hosts)
        .map(|h| h.by_class.iter().sum::<u64>())
        .sum()
}

/// Janelas de tráfego dos relatórios, em ordem de chegada.
fn windows(reports: &[StatusReport]) -> Vec<TrafficWindow> {
    reports.iter().flat_map(|r| r.traffic.clone()).collect()
}

/// Afirma que nenhuma janela chegou duas vezes nos relatórios aceitos.
fn assert_no_repeated_window(reports: &[StatusReport]) {
    let all = windows(reports);
    let ids: HashSet<_> = all.iter().map(|w| (w.boot_id, w.seq)).collect();
    assert_eq!(ids.len(), all.len(), "janela repetida: {all:#?}");
}

#[tokio::test]
async fn envia_janelas_de_trafego() {
    let manager = MockManager::start().await;
    let dir = tempfile::tempdir().unwrap();
    let edge = Edge::spawn_with_env(
        &manager.url,
        dir.path(),
        &[("PMS_EDGE_TRAFFIC_WINDOW_SECS", "1")],
    );
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let hit = || async {
        client
            .get(format!("{}/", edge.http_url()))
            .header("Host", "sem-host.test")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };

    for _ in 0..3 {
        assert_eq!(hit().await, 404);
    }
    let accepted = common::wait_for("3 requisições em janelas aceitas", TRAFFIC_WAIT, || async {
        let reports = manager.reports();
        (counted(&reports) >= 3).then_some(reports)
    })
    .await;
    assert_eq!(counted(&accepted), 3);
    for window in windows(&accepted) {
        assert_eq!(window.duration_secs, 1);
        for host in &window.hosts {
            assert_eq!(host.host, "_desconhecido");
            assert_eq!(host.by_class[3], host.by_class.iter().sum::<u64>());
            assert_eq!(
                host.total_ms.len(),
                pms_contract::LATENCY_BOUNDS_MS.len() + 1
            );
            assert_eq!(host.upstream_ms.iter().sum::<u64>(), 0);
        }
    }

    // O relatório seguinte não repete as janelas confirmadas.
    let seen = accepted.len();
    let later = common::wait_for("relatório seguinte", TRAFFIC_WAIT, || async {
        let reports = manager.reports();
        (reports.len() > seen).then_some(reports)
    })
    .await;
    assert_no_repeated_window(&later);
    assert_eq!(counted(&later), 3);

    // Janela recusada com 500 chega de novo, igual.
    manager.fail_next_traffic_report();
    for _ in 0..2 {
        assert_eq!(hit().await, 404);
    }
    let rejected = common::wait_for("relatório com tráfego recusado", TRAFFIC_WAIT, || async {
        manager.rejected().into_iter().next()
    })
    .await;
    assert!(!rejected.traffic.is_empty());
    let resent = common::wait_for("janelas recusadas reenviadas", TRAFFIC_WAIT, || async {
        let reports = manager.reports();
        let delivered = windows(&reports);
        (rejected.traffic.iter().all(|w| delivered.contains(w)) && counted(&reports) >= 5)
            .then_some(reports)
    })
    .await;
    assert_no_repeated_window(&resent);
    assert_eq!(counted(&resent), 5);
    let boot_ids: HashSet<_> = windows(&resent).iter().map(|w| w.boot_id).collect();
    assert_eq!(boot_ids.len(), 1);
}
