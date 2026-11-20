//! Streams TCP da instância.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::{Edge, MockManager, pool, snapshot, target, uid};
use pms_contract::{Snapshot, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Servidor TCP que devolve o que recebe, com um prefixo que o identifica.
async fn echo(prefix: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = conn.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let mut reply = prefix.as_bytes().to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    if conn.write_all(&reply).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// Envia `message` pela porta do stream e devolve a resposta; `None` se a porta não
/// aceita conexões ou a conexão fecha sem resposta.
async fn roundtrip(port: u16, message: &str) -> Option<String> {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    conn.write_all(message.as_bytes()).await.ok()?;
    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    (n > 0).then(|| String::from_utf8_lossy(&buf[..n]).to_string())
}

async fn wait_open(port: u16, expected: &str) {
    let reply = common::wait_for(&format!("porta {port} aberta"), common::WAIT_LIMIT, || {
        roundtrip(port, "ping")
    })
    .await;
    assert_eq!(reply, expected);
}

async fn wait_closed(port: u16) {
    common::wait_for(
        &format!("porta {port} fechada"),
        common::WAIT_LIMIT,
        || async {
            TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err()
                .then_some(())
        },
    )
    .await;
}

fn stream(id: u128, listen_port: u16, pool_id: u128) -> Stream {
    Stream {
        id: uid(id),
        listen_port,
        pool_id: uid(pool_id),
    }
}

struct Stack {
    manager: MockManager,
    edge: Edge,
    _dir: tempfile::TempDir,
}

async fn start(snapshot: Snapshot) -> Stack {
    let manager = MockManager::start().await;
    let dir = tempfile::tempdir().unwrap();
    let edge = Edge::spawn(&manager.url, dir.path());
    let version = snapshot.version;
    manager.publish(snapshot);
    let status = edge.wait_version(version).await;
    assert!(status.apply_errors.is_empty(), "{:?}", status.apply_errors);
    Stack {
        manager,
        edge,
        _dir: dir,
    }
}

#[tokio::test]
async fn stream_encaminha_ao_destino_de_eco() {
    let upstream = echo("eco:").await;
    let port = common::free_port();
    let mut snap = snapshot(1);
    snap.pools = vec![pool(uid(1), vec![target(upstream)])];
    snap.streams = vec![stream(31, port, 1)];
    let stack = start(snap).await;

    wait_open(port, "eco:ping").await;

    // Várias mensagens na mesma conexão, nos dois sentidos.
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut buf = [0u8; 64];
    for message in ["um", "dois", "três"] {
        conn.write_all(message.as_bytes()).await.unwrap();
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&buf[..n]), format!("eco:{message}"));
    }

    let status = stack.edge.status().await.unwrap();
    assert!(
        status.stream_errors.is_empty(),
        "{:?}",
        status.stream_errors
    );
}

#[tokio::test]
async fn v2_abre_porta_nova_e_v3_fecha() {
    let first = echo("a:").await;
    let second = echo("b:").await;
    let port_a = common::free_port();
    let port_b = common::free_port();
    let mut snap = snapshot(1);
    snap.pools = vec![
        pool(uid(1), vec![target(first)]),
        pool(uid(2), vec![target(second)]),
    ];
    snap.streams = vec![stream(31, port_a, 1)];
    let stack = start(snap.clone()).await;
    wait_open(port_a, "a:ping").await;
    assert!(roundtrip(port_b, "ping").await.is_none());

    // Uma conexão aberta antes das mudanças segue funcionando até o fim.
    let mut held = TcpStream::connect(("127.0.0.1", port_a)).await.unwrap();

    snap.version = 2;
    snap.streams.push(stream(32, port_b, 2));
    stack.manager.publish(snap.clone());
    stack.edge.wait_version(2).await;
    wait_open(port_b, "b:ping").await;
    wait_open(port_a, "a:ping").await;

    snap.version = 3;
    snap.streams.remove(0);
    stack.manager.publish(snap);
    stack.edge.wait_version(3).await;
    wait_closed(port_a).await;
    wait_open(port_b, "b:ping").await;

    held.write_all(b"ainda").await.unwrap();
    let mut buf = [0u8; 64];
    let n = held.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"a:ainda");
}

#[tokio::test]
async fn porta_ocupada_vira_stream_errors_e_abre_quando_liberada() {
    let upstream = echo("eco:").await;
    let occupied = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let busy_port = occupied.local_addr().unwrap().port();
    let free_port = common::free_port();
    let mut snap = snapshot(1);
    snap.pools = vec![pool(uid(1), vec![target(upstream)])];
    snap.streams = vec![stream(31, busy_port, 1), stream(32, free_port, 1)];
    let stack = start(snap).await;

    let report = stack
        .manager
        .wait_report("relatório com stream_errors", |r| {
            !r.stream_errors.is_empty()
        })
        .await;
    assert_eq!(report.applied_version, 1);
    assert_eq!(report.stream_errors.len(), 1);
    let error = &report.stream_errors[0];
    assert_eq!((error.stream_id, error.listen_port), (uid(31), busy_port));
    assert!(!error.error.is_empty());
    // O outro stream abre normalmente.
    wait_open(free_port, "eco:ping").await;
    assert!(
        stack
            .edge
            .metrics()
            .await
            .contains("pms_edge_stream_bind_errors 1")
    );

    // Liberada a porta, a nova tentativa (a cada 10 s) abre o stream e limpa o erro.
    let already_received = stack.manager.reports().len();
    drop(occupied);
    common::wait_for("porta liberada aberta", Duration::from_secs(15), || async {
        roundtrip(busy_port, "ping")
            .await
            .filter(|reply| reply == "eco:ping")
    })
    .await;
    let report = common::wait_for(
        "relatório novo sem stream_errors",
        common::WAIT_LIMIT,
        || async {
            stack
                .manager
                .reports()
                .into_iter()
                .skip(already_received)
                .find(|r| r.stream_errors.is_empty())
        },
    )
    .await;
    assert_eq!(report.applied_version, 1);
}
