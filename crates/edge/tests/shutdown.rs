//! Parada do processo: SIGTERM dá a carência configurada e sai com código 0; SIGINT sai
//! sem espera.

mod common;

use std::time::{Duration, Instant};

use common::{
    Edge, MockManager, SIGINT, SIGTERM, pool, proxy_host, snapshot, target, uid,
    upstream_with_delay, wait_for,
};
use tempfile::TempDir;

/// Carência usada nos testes, em segundos.
const GRACE_SECS: &str = "2";

/// Instância com um host `a.test` apontando para um destino que responde após `delay`.
struct Stack {
    _manager: MockManager,
    _upstream: common::Upstream,
    _dir: TempDir,
    edge: Edge,
}

impl Stack {
    async fn start(delay: Duration) -> Self {
        let upstream = upstream_with_delay("destino", delay).await;
        let manager = MockManager::start().await;
        let dir = tempfile::tempdir().unwrap();
        let edge = Edge::spawn_with_env(
            &manager.url,
            dir.path(),
            &[("PMS_EDGE_SHUTDOWN_GRACE_SECS", GRACE_SECS)],
        );
        let mut snap = snapshot(1);
        snap.pools = vec![pool(uid(1), vec![target(upstream.addr)])];
        snap.http_hosts = vec![proxy_host(uid(11), &["a.test"], uid(1))];
        manager.publish(snap);
        edge.wait_version(1).await;
        Stack {
            _manager: manager,
            _upstream: upstream,
            _dir: dir,
            edge,
        }
    }
}

#[tokio::test]
async fn sigterm_encerra_com_codigo_zero_dentro_do_prazo() {
    let mut stack = Stack::start(Duration::ZERO).await;

    let started = Instant::now();
    stack.edge.send_signal(SIGTERM);
    let status = stack
        .edge
        .wait_exit(Duration::from_secs(9))
        .expect("o pms-edge não saiu em 9 s depois do SIGTERM");

    assert_eq!(status.code(), Some(0), "{status:?}");
    assert!(started.elapsed() < Duration::from_secs(9));
}

#[tokio::test]
async fn requisicao_em_andamento_termina_durante_a_carencia() {
    let mut stack = Stack::start(Duration::from_secs(1)).await;
    let url = stack.edge.http_url();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap();
    let in_flight = tokio::spawn(async move {
        client
            .get(url)
            .header("Host", "a.test")
            .send()
            .await
            .map(|r| r.status().as_u16())
    });

    // Dá tempo de a requisição chegar ao destino antes do sinal.
    tokio::time::sleep(Duration::from_millis(300)).await;
    stack.edge.send_signal(SIGTERM);

    assert_eq!(in_flight.await.unwrap().unwrap(), 200);
    let status = stack
        .edge
        .wait_exit(Duration::from_secs(9))
        .expect("o pms-edge não saiu em 9 s depois do SIGTERM");
    assert_eq!(status.code(), Some(0), "{status:?}");
}

#[tokio::test]
async fn conexao_nova_depois_do_sigterm_e_recusada() {
    let stack = Stack::start(Duration::ZERO).await;
    let port = stack.edge.http_port;

    stack.edge.send_signal(SIGTERM);

    wait_for(
        "porta HTTP recusar conexões",
        Duration::from_secs(2),
        || async {
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .err()
                .map(|_| ())
        },
    )
    .await;
}

#[tokio::test]
async fn sigint_encerra_sem_esperar_a_carencia() {
    let mut stack = Stack::start(Duration::ZERO).await;

    let started = Instant::now();
    stack.edge.send_signal(SIGINT);
    stack
        .edge
        .wait_exit(Duration::from_secs(3))
        .expect("o pms-edge não saiu em 3 s depois do SIGINT");

    assert!(started.elapsed() < Duration::from_secs(3));
}
