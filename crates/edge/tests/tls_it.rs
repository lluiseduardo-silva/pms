//! TLS da instância: certificado por SNI, troca em runtime, HTTP/2 e trailers.

mod common;

use std::pin::Pin;

use axum::Router;
use axum::body::Body;
use axum::http::HeaderMap;
use bytes::Bytes;
use common::{Edge, MockManager, WAIT_LIMIT, pool, proxy_host, snapshot, target, uid};
use http_body_util::{BodyExt, Full};
use pingora::tls::nid::Nid;
use pingora::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};
use pingora::tls::tokio_ssl::SslStream;
use pingora::tls::x509::X509;
use pms_contract::{Certificate, Snapshot, UpstreamProtocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

const H2_THEN_H1: &[u8] = b"\x02h2\x08http/1.1";
const H1_ONLY: &[u8] = b"\x08http/1.1";

/// Certificado autoassinado para `domain`, e o DER da folha.
fn certificate(id: Uuid, domain: &str) -> (Certificate, Vec<u8>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![domain.to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let der = cert.der().to_vec();
    let certificate = Certificate {
        id,
        cert_chain_pem: cert.pem(),
        private_key_pem: key.serialize_pem(),
    };
    (certificate, der)
}

/// Handshake TLS com a instância, sem validar o certificado recebido.
async fn handshake(edge: &Edge, sni: Option<&str>, alpn: &[u8]) -> SslStream<TcpStream> {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_alpn_protos(alpn).unwrap();
    let mut config = builder.build().configure().unwrap();
    config.set_verify_hostname(false);
    config.set_use_server_name_indication(sni.is_some());
    let ssl = config.into_ssl(sni.unwrap_or("ignorado.test")).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", edge.https_port))
        .await
        .unwrap();
    let mut stream = SslStream::new(ssl, tcp).unwrap();
    Pin::new(&mut stream).connect().await.unwrap();
    stream
}

fn peer_cert(stream: &SslStream<TcpStream>) -> X509 {
    stream
        .ssl()
        .peer_certificate()
        .expect("sem certificado do servidor")
}

/// DER do certificado que a instância entrega para `sni`.
async fn served_der(edge: &Edge, sni: Option<&str>) -> Vec<u8> {
    peer_cert(&handshake(edge, sni, H2_THEN_H1).await)
        .to_der()
        .unwrap()
}

fn common_name(cert: &X509) -> String {
    cert.subject_name()
        .entries_by_nid(Nid::COMMONNAME)
        .next()
        .expect("certificado sem CN")
        .data()
        .as_utf8()
        .unwrap()
        .to_string()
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

/// Snapshot com os hosts `a.test` e `b.test`, cada um com o seu certificado, mais
/// `sem-cert.test` sem certificado.
fn two_hosts(
    version: i64,
    upstream: std::net::SocketAddr,
    a: &Certificate,
    b: &Certificate,
) -> Snapshot {
    let mut snap = snapshot(version);
    snap.pools = vec![pool(uid(1), vec![target(upstream)])];
    let mut host_a = proxy_host(uid(11), &["a.test"], uid(1));
    host_a.certificate_id = Some(a.id);
    host_a.force_https = true;
    host_a.hsts = true;
    let mut host_b = proxy_host(uid(12), &["b.test", "*.b.test"], uid(1));
    host_b.certificate_id = Some(b.id);
    snap.http_hosts = vec![
        host_a,
        host_b,
        proxy_host(uid(13), &["sem-cert.test"], uid(1)),
    ];
    snap.certificates = vec![a.clone(), b.clone()];
    snap
}

#[tokio::test]
async fn cada_sni_recebe_o_seu_certificado() {
    let upstream = common::upstream("destino").await;
    let (cert_a, der_a) = certificate(uid(21), "a.test");
    let (cert_b, der_b) = certificate(uid(22), "b.test");
    let stack = start(two_hosts(1, upstream.addr, &cert_a, &cert_b)).await;

    assert_eq!(served_der(&stack.edge, Some("a.test")).await, der_a);
    assert_eq!(served_der(&stack.edge, Some("b.test")).await, der_b);
    assert_eq!(served_der(&stack.edge, Some("x.b.test")).await, der_b);
    assert_eq!(served_der(&stack.edge, Some("A.Test")).await, der_a);
}

#[tokio::test]
async fn sni_desconhecido_recebe_o_autoassinado() {
    let upstream = common::upstream("destino").await;
    let (cert_a, der_a) = certificate(uid(21), "a.test");
    let (cert_b, der_b) = certificate(uid(22), "b.test");
    let stack = start(two_hosts(1, upstream.addr, &cert_a, &cert_b)).await;

    let mut fallbacks = Vec::new();
    for sni in [Some("desconhecido.test"), Some("sem-cert.test"), None] {
        let cert = peer_cert(&handshake(&stack.edge, sni, H2_THEN_H1).await);
        assert_eq!(common_name(&cert), "pms-edge.invalid", "{sni:?}");
        fallbacks.push(cert.to_der().unwrap());
    }
    assert!(fallbacks.iter().all(|der| der == &fallbacks[0]));
    assert!(fallbacks[0] != der_a && fallbacks[0] != der_b);
}

#[tokio::test]
async fn v2_troca_o_certificado_sem_reiniciar() {
    let upstream = common::upstream("destino").await;
    let (cert_a, der_a) = certificate(uid(21), "a.test");
    let (cert_b, der_b) = certificate(uid(22), "b.test");
    let stack = start(two_hosts(1, upstream.addr, &cert_a, &cert_b)).await;
    assert_eq!(served_der(&stack.edge, Some("a.test")).await, der_a);

    // Conexão aberta antes da troca continua utilizável depois dela.
    let mut held = handshake(&stack.edge, Some("a.test"), H1_ONLY).await;

    let (cert_a2, der_a2) = certificate(uid(23), "a.test");
    assert_ne!(der_a, der_a2);
    stack
        .manager
        .publish(two_hosts(2, upstream.addr, &cert_a2, &cert_b));
    stack.edge.wait_version(2).await;

    assert_eq!(served_der(&stack.edge, Some("a.test")).await, der_a2);
    assert_eq!(served_der(&stack.edge, Some("b.test")).await, der_b);

    let (status, _, body) = http1_get(&mut held, "a.test", "/").await;
    assert_eq!((status, body.as_str()), (200, "destino"));
}

#[tokio::test]
async fn http2_e_negociado_por_alpn() {
    let upstream = common::upstream("destino").await;
    let (cert_a, _) = certificate(uid(21), "a.test");
    let (cert_b, _) = certificate(uid(22), "b.test");
    let stack = start(two_hosts(1, upstream.addr, &cert_a, &cert_b)).await;

    let h2 = handshake(&stack.edge, Some("a.test"), H2_THEN_H1).await;
    assert_eq!(h2.ssl().selected_alpn_protocol(), Some(&b"h2"[..]));

    let h1 = handshake(&stack.edge, Some("a.test"), H1_ONLY).await;
    assert_eq!(h1.ssl().selected_alpn_protocol(), Some(&b"http/1.1"[..]));
}

/// `GET path` em HTTP/1.1 sobre a conexão dada, fechando-a ao fim: status, cabeçalhos
/// em minúsculas e corpo.
async fn http1_get(
    stream: &mut SslStream<TcpStream>,
    host: &str,
    path: &str,
) -> (u16, String, String) {
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    // O servidor pode fechar o TCP sem o close_notify do TLS; o que chegou basta.
    let _ = stream.read_to_end(&mut raw).await;
    let text = String::from_utf8(raw).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").expect("resposta sem cabeçalho");
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, head.to_ascii_lowercase(), body.to_string())
}

#[tokio::test]
async fn requisicao_https_chega_ao_destino_com_hsts() {
    let upstream = common::upstream("destino").await;
    let (cert_a, _) = certificate(uid(21), "a.test");
    let (cert_b, _) = certificate(uid(22), "b.test");
    let stack = start(two_hosts(1, upstream.addr, &cert_a, &cert_b)).await;

    // `a.test` tem force_https e hsts: em HTTPS a requisição é encaminhada.
    let mut conn = handshake(&stack.edge, Some("a.test"), H1_ONLY).await;
    let (status, head, body) = http1_get(&mut conn, "a.test", "/painel").await;
    assert_eq!((status, body.as_str()), (200, "destino"));
    assert!(
        head.contains("strict-transport-security: max-age=31536000"),
        "{head}"
    );
    assert_eq!(upstream.last_headers()["x-forwarded-proto"], "https");

    // `b.test` não tem hsts.
    let mut conn = handshake(&stack.edge, Some("b.test"), H1_ONLY).await;
    let (status, head, _) = http1_get(&mut conn, "b.test", "/").await;
    assert_eq!(status, 200);
    assert!(!head.contains("strict-transport-security"), "{head}");
}

/// Mensagem gRPC sem compressão com 2 bytes de conteúdo.
const GRPC_MESSAGE: &[u8] = b"\x00\x00\x00\x00\x02ok";

/// Sobe um destino que responde como um servidor gRPC: `application/grpc`, a
/// [`GRPC_MESSAGE`] no corpo e o trailer `grpc-status: 0`; aceita HTTP/2 por
/// conhecimento prévio.
async fn grpc_upstream() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new().fallback(|| async {
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        let body = Full::new(Bytes::from_static(GRPC_MESSAGE))
            .with_trailers(async move { Some(Ok(trailers)) });
        axum::http::Response::builder()
            .header("content-type", "application/grpc")
            .body(Body::new(body))
            .unwrap()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, server)
}

#[tokio::test]
async fn trailers_do_destino_chegam_ao_cliente_http2() {
    let (upstream, _server) = grpc_upstream().await;
    let (cert, _) = certificate(uid(21), "grpc.test");
    let mut snap = snapshot(1);
    let mut grpc_pool = pool(uid(1), vec![target(upstream)]);
    grpc_pool.protocol = UpstreamProtocol::Http2;
    snap.pools = vec![grpc_pool];
    let mut host = proxy_host(uid(11), &["grpc.test"], uid(1));
    host.certificate_id = Some(cert.id);
    snap.http_hosts = vec![host];
    snap.certificates = vec![cert];
    let stack = start(snap).await;

    let tls = handshake(&stack.edge, Some("grpc.test"), b"\x02h2").await;
    assert_eq!(tls.ssl().selected_alpn_protocol(), Some(&b"h2"[..]));
    let (mut client, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let exchange = async {
        let request = http::Request::builder()
            .method("POST")
            .uri("https://grpc.test/pacote.Servico/Metodo")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let (response, mut send) = client.send_request(request, false).unwrap();
        send.send_data(Bytes::from_static(GRPC_MESSAGE), true)
            .unwrap();
        let response = response.await.unwrap();
        let (head, mut body) = response.into_parts();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            body.flow_control().release_capacity(chunk.len()).unwrap();
            received.extend_from_slice(&chunk);
        }
        let trailers = body.trailers().await.unwrap();
        (head, received, trailers)
    };
    let (head, received, trailers) = tokio::time::timeout(WAIT_LIMIT, exchange)
        .await
        .expect("tempo esgotado esperando a resposta gRPC");

    assert_eq!(head.status, 200);
    assert_eq!(head.headers["content-type"], "application/grpc");
    assert_eq!(received, GRPC_MESSAGE);
    let trailers = trailers.expect("a resposta chegou sem trailers");
    assert_eq!(trailers["grpc-status"], "0");
}
