//! Adaptadores DNS-01 da Cloudflare e do Route 53, e as funções de registros e túneis do
//! cliente da Cloudflare, contra um servidor HTTP falso.
//!
//! Execução: `cargo test -p pms-manager --test dns_adapters`.

use std::time::Duration;

use pms_manager::acme::cloudflare::{Cloudflare, cloudflare_ranges};
use pms_manager::acme::dns01::{DnsError, DnsProvider};
use pms_manager::acme::route53::Route53;
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::matchers::{bearer_token, body_json, method, path, path_regex, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const RECORD: &str = "_acme-challenge.exemplo.test";
const TOKEN: &str = "token-de-teste";

fn values(items: &[&str]) -> Vec<String> {
    items.iter().map(|v| (*v).to_owned()).collect()
}

/// Requisições recebidas pelo servidor com o método e o trecho de caminho dados.
async fn received(server: &MockServer, http_method: &str, path_part: &str) -> Vec<Request> {
    server
        .received_requests()
        .await
        .expect("registro de requisições ligado")
        .into_iter()
        .filter(|r| r.method.as_str() == http_method && r.url.path().contains(path_part))
        .collect()
}

// ---------------------------------------------------------------- Cloudflare

fn cf_ok(result: Value) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .set_body_json(json!({ "success": true, "errors": [], "result": result }))
}

fn cloudflare(server: &MockServer) -> Cloudflare {
    Cloudflare::with_endpoint(TOKEN.to_owned(), server.uri(), Duration::ZERO).unwrap()
}

/// Zona `exemplo.test` com id `z1`; o nome completo do registro não é zona.
async fn cf_mount_zone(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("name", RECORD))
        .and(bearer_token(TOKEN))
        .respond_with(cf_ok(json!([])))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("name", "exemplo.test"))
        .and(bearer_token(TOKEN))
        .respond_with(cf_ok(json!([{ "id": "z1", "name": "exemplo.test" }])))
        .expect(1)
        .mount(server)
        .await;
}

/// Registros TXT atuais do nome do desafio.
async fn cf_mount_records(server: &MockServer, records: Value) {
    Mock::given(method("GET"))
        .and(path("/zones/z1/dns_records"))
        .and(query_param("type", "TXT"))
        .and(query_param("name", RECORD))
        .and(bearer_token(TOKEN))
        .respond_with(cf_ok(records))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn cloudflare_creates_the_missing_record() {
    let server = MockServer::start().await;
    cf_mount_zone(&server).await;
    cf_mount_records(&server, json!([])).await;
    Mock::given(method("POST"))
        .and(path("/zones/z1/dns_records"))
        .and(bearer_token(TOKEN))
        .and(body_json(
            json!({ "type": "TXT", "name": RECORD, "content": "v1", "ttl": 60 }),
        ))
        .respond_with(cf_ok(json!({ "id": "r1" })))
        .expect(1)
        .mount(&server)
        .await;

    cloudflare(&server)
        .set_txt(RECORD, &values(&["v1"]))
        .await
        .unwrap();
    assert!(received(&server, "DELETE", "/").await.is_empty());
}

#[tokio::test]
async fn cloudflare_replaces_with_two_values_on_the_same_name() {
    let server = MockServer::start().await;
    cf_mount_zone(&server).await;
    cf_mount_records(
        &server,
        json!([
            { "id": "r-velho", "name": RECORD, "content": "\"velho\"" },
            { "id": "r-mantido", "name": RECORD, "content": "\"v1\"" }
        ]),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/zones/z1/dns_records"))
        .and(body_json(
            json!({ "type": "TXT", "name": RECORD, "content": "v2", "ttl": 60 }),
        ))
        .respond_with(cf_ok(json!({ "id": "r2" })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/zones/z1/dns_records/r-velho"))
        .and(bearer_token(TOKEN))
        .respond_with(cf_ok(json!({ "id": "r-velho" })))
        .expect(1)
        .mount(&server)
        .await;

    cloudflare(&server)
        .set_txt(RECORD, &values(&["v1", "v2"]))
        .await
        .unwrap();
    assert_eq!(
        received(&server, "POST", "/").await.len(),
        1,
        "o valor já presente não é recriado"
    );
    assert_eq!(
        received(&server, "DELETE", "/").await.len(),
        1,
        "só o valor que sobra é apagado"
    );
}

#[tokio::test]
async fn cloudflare_delete_is_idempotent() {
    let server = MockServer::start().await;
    cf_mount_zone(&server).await;
    cf_mount_records(
        &server,
        json!([
            { "id": "r1", "name": RECORD, "content": "v1" },
            { "id": "r2", "name": RECORD, "content": "v2" },
            { "id": "r-de-outro-nome", "name": "exemplo.test", "content": "v=spf1 -all" },
            { "id": "r-sem-nome", "content": "v3" }
        ]),
    )
    .await;
    Mock::given(method("DELETE"))
        .and(path_regex("^/zones/z1/dns_records/r[12]$"))
        .respond_with(cf_ok(json!({ "id": "x" })))
        .expect(2)
        .mount(&server)
        .await;
    cloudflare(&server).delete_txt(RECORD).await.unwrap();
    assert_eq!(
        received(&server, "DELETE", "/").await.len(),
        2,
        "registro de outro nome, ou sem nome, não é apagado"
    );

    let empty = MockServer::start().await;
    cf_mount_zone(&empty).await;
    cf_mount_records(&empty, json!([])).await;
    cloudflare(&empty).delete_txt(RECORD).await.unwrap();
    assert!(
        received(&empty, "DELETE", "/").await.is_empty(),
        "sem registro não há o que apagar"
    );
}

#[tokio::test]
async fn cloudflare_4xx_becomes_dns_error_with_the_provider_message() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "success": false,
            "errors": [{ "code": 10000, "message": "Authentication error" }],
            "result": null
        })))
        .mount(&server)
        .await;

    let err = cloudflare(&server)
        .set_txt(RECORD, &values(&["v1"]))
        .await
        .unwrap_err();
    match &err {
        DnsError::Provider {
            status, message, ..
        } => {
            assert_eq!(*status, 403);
            assert_eq!(message, "Authentication error");
        }
        other => panic!("esperado DnsError::Provider, veio {other:?}"),
    }
    assert!(err.to_string().contains("Authentication error"));
    assert!(received(&server, "POST", "/").await.is_empty());
}

#[tokio::test]
async fn cloudflare_ranges_lists_ipv4_then_ipv6() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ips"))
        .respond_with(cf_ok(json!({
            "ipv4_cidrs": ["173.245.48.0/20", "103.21.244.0/22"],
            "ipv6_cidrs": ["2400:cb00::/32"],
            "etag": "e"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let ranges = cloudflare_ranges(&reqwest::Client::new(), &server.uri())
        .await
        .unwrap();
    assert_eq!(
        ranges,
        values(&["173.245.48.0/20", "103.21.244.0/22", "2400:cb00::/32"])
    );
    let sent = received(&server, "GET", "/ips").await;
    assert!(
        sent[0].headers.get("authorization").is_none(),
        "a consulta das faixas não leva credencial"
    );
}

#[tokio::test]
async fn cloudflare_ranges_500_is_unavailable() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ips"))
        .respond_with(ResponseTemplate::new(500).set_body_string("falha"))
        .mount(&server)
        .await;
    let err = cloudflare_ranges(&reqwest::Client::new(), &server.uri())
        .await
        .unwrap_err();
    assert_eq!(err.code(), "unavailable", "{err}");
}

#[tokio::test]
async fn cloudflare_ranges_body_without_result_is_unavailable() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ips"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "success": true, "errors": [] })),
        )
        .mount(&server)
        .await;
    let err = cloudflare_ranges(&reqwest::Client::new(), &server.uri())
        .await
        .unwrap_err();
    assert_eq!(err.code(), "unavailable", "{err}");
}

// ------------------------------------------------- Cloudflare: registros e túneis

const HOST: &str = "app.exemplo.test";
const ACCOUNT: &str = "acc1";
const TUNNEL: &str = "6f1c1a2e-0d3b-4c5e-9f8a-1b2c3d4e5f60";

fn cf_error(status: u16, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({
        "success": false, "errors": [{ "code": 1, "message": message }], "result": null
    }))
}

fn tunnel_id() -> Uuid {
    TUNNEL.parse().unwrap()
}

/// Zona `exemplo.test` (id `z1`) para o nome `HOST`, com o corpo de zona dado.
async fn cf_mount_host_zone(server: &MockServer, zone: Value) {
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("name", HOST))
        .and(bearer_token(TOKEN))
        .respond_with(cf_ok(json!([])))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("name", "exemplo.test"))
        .and(bearer_token(TOKEN))
        .respond_with(cf_ok(json!([zone])))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn cloudflare_zone_and_account_reads_the_account_of_the_zone() {
    let server = MockServer::start().await;
    cf_mount_host_zone(
        &server,
        json!({ "id": "z1", "name": "exemplo.test", "account": { "id": ACCOUNT, "name": "conta" } }),
    )
    .await;
    let found = cloudflare(&server).zone_and_account(HOST).await.unwrap();
    assert_eq!(found, ("z1".to_owned(), ACCOUNT.to_owned()));
}

#[tokio::test]
async fn cloudflare_zone_without_account_is_account_not_found() {
    let server = MockServer::start().await;
    cf_mount_host_zone(&server, json!({ "id": "z1", "name": "exemplo.test" })).await;
    let err = cloudflare(&server)
        .zone_and_account(HOST)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, DnsError::AccountNotFound { zone, .. } if zone == "exemplo.test"),
        "{err:?}"
    );
    assert!(err.to_string().contains("conta não encontrada"), "{err}");
}

#[tokio::test]
async fn cloudflare_address_records_keeps_a_aaaa_and_cname_whole() {
    let server = MockServer::start().await;
    let a = json!({ "id": "r1", "type": "A", "name": HOST, "content": "203.0.113.7", "proxied": true, "ttl": 1, "comment": "c" });
    let aaaa = json!({ "id": "r2", "type": "AAAA", "name": HOST, "content": "2001:db8::7", "proxied": false, "ttl": 300 });
    let txt = json!({ "id": "r3", "type": "TXT", "name": HOST, "content": "\"v\"" });
    let mx = json!({ "id": "r4", "type": "MX", "name": HOST, "content": "mx.exemplo.test", "priority": 10 });
    let other_name = json!({ "id": "r5", "type": "A", "name": "outro.exemplo.test", "content": "203.0.113.9", "proxied": true, "ttl": 1 });
    let no_name = json!({ "id": "r6", "type": "CNAME", "content": "alvo.exemplo.test" });
    Mock::given(method("GET"))
        .and(path("/zones/z1/dns_records"))
        .and(query_param("name", HOST))
        .and(query_param("per_page", "100"))
        .and(bearer_token(TOKEN))
        .respond_with(cf_ok(json!([a, txt, aaaa, mx, other_name, no_name])))
        .expect(1)
        .mount(&server)
        .await;
    let records = cloudflare(&server)
        .address_records("z1", HOST)
        .await
        .unwrap();
    assert_eq!(
        records,
        vec![a, aaaa],
        "registro de outro nome, ou sem nome, fica fora do resultado"
    );
}

#[tokio::test]
async fn cloudflare_create_record_sends_the_body_and_returns_the_id() {
    let server = MockServer::start().await;
    let body = json!({ "type": "CNAME", "name": HOST, "content": format!("{TUNNEL}.cfargotunnel.com"), "proxied": true, "ttl": 1 });
    Mock::given(method("POST"))
        .and(path("/zones/z1/dns_records"))
        .and(bearer_token(TOKEN))
        .and(body_json(body.clone()))
        .respond_with(cf_ok(json!({ "id": "novo", "type": "CNAME" })))
        .expect(1)
        .mount(&server)
        .await;
    let id = cloudflare(&server)
        .create_record("z1", &body)
        .await
        .unwrap();
    assert_eq!(id, "novo");
}

#[tokio::test]
async fn cloudflare_delete_record_treats_404_as_deleted() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/zones/z1/dns_records/sumiu"))
        .respond_with(cf_error(404, "Record does not exist."))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/zones/z1/dns_records/falha"))
        .respond_with(cf_error(500, "Internal error"))
        .expect(1)
        .mount(&server)
        .await;
    let client = cloudflare(&server);
    client.delete_record("z1", "sumiu").await.unwrap();
    let err = client.delete_record("z1", "falha").await.unwrap_err();
    assert!(
        matches!(err, DnsError::Provider { status: 500, .. }),
        "{err:?}"
    );
}

#[tokio::test]
async fn cloudflare_find_tunnel_filters_by_name_and_not_deleted() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/accounts/{ACCOUNT}/cfd_tunnel")))
        .and(query_param("name", "pms-x"))
        .and(query_param("is_deleted", "false"))
        .and(bearer_token(TOKEN))
        .respond_with(cf_ok(
            json!([{ "id": TUNNEL, "name": "pms-x", "status": "inactive" }]),
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/accounts/{ACCOUNT}/cfd_tunnel")))
        .and(query_param("name", "pms-y"))
        .respond_with(cf_ok(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    let client = cloudflare(&server);
    assert_eq!(
        client.find_tunnel(ACCOUNT, "pms-x").await.unwrap(),
        Some(tunnel_id())
    );
    assert_eq!(client.find_tunnel(ACCOUNT, "pms-y").await.unwrap(), None);
}

#[tokio::test]
async fn cloudflare_create_tunnel_uses_remote_configuration() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/accounts/{ACCOUNT}/cfd_tunnel")))
        .and(bearer_token(TOKEN))
        .and(body_json(
            json!({ "name": "pms-x", "config_src": "cloudflare" }),
        ))
        .respond_with(cf_ok(
            json!({ "id": TUNNEL, "name": "pms-x", "status": "inactive" }),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let id = cloudflare(&server)
        .create_tunnel(ACCOUNT, "pms-x")
        .await
        .unwrap();
    assert_eq!(id, tunnel_id());
}

#[tokio::test]
async fn cloudflare_tunnel_token_and_status() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/token"
        )))
        .and(bearer_token(TOKEN))
        .respond_with(cf_ok(json!("eyJ0b2tlbi1kZS10ZXN0ZSJ9")))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}")))
        .and(bearer_token(TOKEN))
        .respond_with(cf_ok(
            json!({ "id": TUNNEL, "name": "pms-x", "status": "healthy" }),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let client = cloudflare(&server);
    assert_eq!(
        client.tunnel_token(ACCOUNT, tunnel_id()).await.unwrap(),
        "eyJ0b2tlbi1kZS10ZXN0ZSJ9"
    );
    assert_eq!(
        client.tunnel_status(ACCOUNT, tunnel_id()).await.unwrap(),
        Some("healthy".to_owned())
    );
}

#[tokio::test]
async fn cloudflare_tunnel_token_error_never_copies_the_body() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/token"
        )))
        .respond_with(cf_ok(json!({ "token": "SEGREDO-NO-CORPO" })))
        .expect(1)
        .mount(&server)
        .await;
    let err = cloudflare(&server)
        .tunnel_token(ACCOUNT, tunnel_id())
        .await
        .unwrap_err();
    assert!(
        !format!("{err} {err:?}").contains("SEGREDO-NO-CORPO"),
        "{err}"
    );
}

#[tokio::test]
async fn cloudflare_put_ingress_replaces_the_remote_configuration() {
    let server = MockServer::start().await;
    let rule = |h: &str| {
        json!({
            "hostname": h, "service": "https://127.0.0.1:443",
            "originRequest": { "originServerName": h, "noTLSVerify": true, "http2Origin": true }
        })
    };
    Mock::given(method("PUT"))
        .and(path(format!(
            "/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/configurations"
        )))
        .and(bearer_token(TOKEN))
        .and(body_json(json!({ "config": { "ingress": [
            rule("a.exemplo.test"), rule("b.exemplo.test"), { "service": "http_status:404" }
        ] } })))
        .respond_with(cf_ok(json!({ "tunnel_id": TUNNEL, "version": 3 })))
        .expect(1)
        .mount(&server)
        .await;
    cloudflare(&server)
        .put_ingress(
            ACCOUNT,
            tunnel_id(),
            &values(&["a.exemplo.test", "b.exemplo.test"]),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn cloudflare_cleanup_and_delete_tunnel_accept_null_result_and_404() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!(
            "/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/connections"
        )))
        .and(bearer_token(TOKEN))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "success": true, "errors": [], "result": null })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}")))
        .and(bearer_token(TOKEN))
        .respond_with(cf_error(404, "Tunnel not found"))
        .expect(1)
        .mount(&server)
        .await;
    let client = cloudflare(&server);
    client
        .cleanup_connections(ACCOUNT, tunnel_id())
        .await
        .unwrap();
    client.delete_tunnel(ACCOUNT, tunnel_id()).await.unwrap();

    let refusing = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!("/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}")))
        .respond_with(cf_error(
            400,
            "Cannot delete tunnel because it has active connections",
        ))
        .expect(1)
        .mount(&refusing)
        .await;
    let err = cloudflare(&refusing)
        .delete_tunnel(ACCOUNT, tunnel_id())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("active connections"), "{err}");
}

// ------------------------------------------------------------------ Route 53

const XMLNS: &str = "https://route53.amazonaws.com/doc/2013-04-01/";

fn xml(status: u16, body: String) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_raw(body, "text/xml")
}

fn route53(server: &MockServer) -> Route53 {
    Route53::with_endpoint(
        "AKIATESTE".to_owned(),
        "segredo-de-teste".to_owned(),
        server.uri(),
        Duration::from_millis(10),
    )
}

/// Toda busca de zona por nome devolve a zona pública `exemplo.test.` com id `Z1`, como o
/// serviço faz quando o nome pedido não é uma zona: lista a partir da próxima.
async fn r53_mount_zone(server: &MockServer) {
    let body = format!(
        "<?xml version=\"1.0\"?><ListHostedZonesByNameResponse xmlns=\"{XMLNS}\"><HostedZones><HostedZone>\
         <Id>/hostedzone/Z1</Id><Name>exemplo.test.</Name><CallerReference>ref</CallerReference>\
         <Config><PrivateZone>false</PrivateZone></Config><ResourceRecordSetCount>3</ResourceRecordSetCount>\
         </HostedZone></HostedZones><DNSName>exemplo.test</DNSName><IsTruncated>false</IsTruncated>\
         <MaxItems>5</MaxItems></ListHostedZonesByNameResponse>"
    );
    Mock::given(method("GET"))
        .and(path("/2013-04-01/hostedzonesbyname"))
        .respond_with(xml(200, body))
        .expect(2)
        .mount(server)
        .await;
}

fn r53_change_info(root: &str, status: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><{root} xmlns=\"{XMLNS}\"><ChangeInfo><Id>/change/C1</Id>\
         <Status>{status}</Status><SubmittedAt>2026-11-18T12:00:00.000Z</SubmittedAt></ChangeInfo></{root}>"
    )
}

/// Aceita uma mudança de registros na zona `Z1` e a devolve como `PENDING`.
async fn r53_mount_change(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path_regex("^/2013-04-01/hostedzone/Z1/rrset/?$"))
        .respond_with(xml(
            200,
            r53_change_info("ChangeResourceRecordSetsResponse", "PENDING"),
        ))
        .expect(1)
        .mount(server)
        .await;
}

/// Corpo da única mudança enviada, com as aspas dos valores TXT sem escape XML.
async fn r53_change_body(server: &MockServer) -> String {
    let changes = received(server, "POST", "/rrset").await;
    assert_eq!(changes.len(), 1, "uma única mudança");
    String::from_utf8(changes[0].body.clone())
        .unwrap()
        .replace("&quot;", "\"")
}

/// Listagem de conjuntos de registros da zona `Z1` a partir do nome do desafio.
async fn r53_mount_record_sets(server: &MockServer, name: &str, value: &str) {
    let body = format!(
        "<?xml version=\"1.0\"?><ListResourceRecordSetsResponse xmlns=\"{XMLNS}\"><ResourceRecordSets>\
         <ResourceRecordSet><Name>{name}</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords>\
         <ResourceRecord><Value>&quot;{value}&quot;</Value></ResourceRecord></ResourceRecords>\
         </ResourceRecordSet></ResourceRecordSets><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems>\
         </ListResourceRecordSetsResponse>"
    );
    Mock::given(method("GET"))
        .and(path_regex("^/2013-04-01/hostedzone/Z1/rrset/?$"))
        .and(query_param("name", RECORD))
        .and(query_param("type", "TXT"))
        .respond_with(xml(200, body))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn route53_creates_the_record_and_waits_for_insync() {
    let server = MockServer::start().await;
    r53_mount_zone(&server).await;
    r53_mount_change(&server).await;
    Mock::given(method("GET"))
        .and(path("/2013-04-01/change/C1"))
        .respond_with(xml(200, r53_change_info("GetChangeResponse", "PENDING")))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2013-04-01/change/C1"))
        .respond_with(xml(200, r53_change_info("GetChangeResponse", "INSYNC")))
        .expect(1)
        .mount(&server)
        .await;

    route53(&server)
        .set_txt(RECORD, &values(&["v1"]))
        .await
        .unwrap();

    let body = r53_change_body(&server).await;
    assert!(body.contains("<Action>UPSERT</Action>"), "{body}");
    assert!(body.contains(&format!("<Name>{RECORD}</Name>")), "{body}");
    assert!(
        body.contains("<Type>TXT</Type>") && body.contains("<TTL>60</TTL>"),
        "{body}"
    );
    assert!(body.contains("<Value>\"v1\"</Value>"), "{body}");
}

#[tokio::test]
async fn route53_replaces_with_two_values_in_one_record_set() {
    let server = MockServer::start().await;
    r53_mount_zone(&server).await;
    r53_mount_change(&server).await;
    Mock::given(method("GET"))
        .and(path("/2013-04-01/change/C1"))
        .respond_with(xml(200, r53_change_info("GetChangeResponse", "INSYNC")))
        .expect(1)
        .mount(&server)
        .await;

    route53(&server)
        .set_txt(RECORD, &values(&["v1", "v2"]))
        .await
        .unwrap();

    let body = r53_change_body(&server).await;
    assert_eq!(body.matches("<ResourceRecordSet>").count(), 1, "{body}");
    assert!(body.contains("<Action>UPSERT</Action>"), "{body}");
    assert!(
        body.contains("<Value>\"v1\"</Value>") && body.contains("<Value>\"v2\"</Value>"),
        "{body}"
    );
}

#[tokio::test]
async fn route53_delete_is_idempotent() {
    let server = MockServer::start().await;
    r53_mount_zone(&server).await;
    r53_mount_record_sets(&server, "_acme-challenge.exemplo.test.", "v1").await;
    r53_mount_change(&server).await;
    route53(&server).delete_txt(RECORD).await.unwrap();
    let body = r53_change_body(&server).await;
    assert!(body.contains("<Action>DELETE</Action>"), "{body}");
    assert!(
        body.contains("<Value>\"v1\"</Value>") && body.contains("<TTL>60</TTL>"),
        "{body}"
    );

    let other = MockServer::start().await;
    r53_mount_zone(&other).await;
    r53_mount_record_sets(&other, "outro.exemplo.test.", "nada").await;
    route53(&other).delete_txt(RECORD).await.unwrap();
    assert!(
        received(&other, "POST", "/").await.is_empty(),
        "sem registro não há o que apagar"
    );
}

#[tokio::test]
async fn route53_4xx_becomes_dns_error_with_the_provider_message() {
    let server = MockServer::start().await;
    r53_mount_zone(&server).await;
    let body = format!(
        "<?xml version=\"1.0\"?><ErrorResponse xmlns=\"{XMLNS}\"><Error><Type>Sender</Type>\
         <Code>InvalidChangeBatch</Code><Message>Mensagem do provedor</Message></Error>\
         <RequestId>req-1</RequestId></ErrorResponse>"
    );
    Mock::given(method("POST"))
        .and(path_regex("^/2013-04-01/hostedzone/Z1/rrset/?$"))
        .respond_with(xml(400, body))
        .expect(1)
        .mount(&server)
        .await;

    let err = route53(&server)
        .set_txt(RECORD, &values(&["v1"]))
        .await
        .unwrap_err();
    match &err {
        DnsError::Provider {
            status, message, ..
        } => {
            assert_eq!(*status, 400);
            assert!(message.contains("Mensagem do provedor"), "{message}");
            assert!(message.contains("InvalidChangeBatch"), "{message}");
        }
        other => panic!("esperado DnsError::Provider, veio {other:?}"),
    }
}
