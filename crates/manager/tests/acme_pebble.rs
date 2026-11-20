//! Emissão ACME de ponta a ponta contra o Pebble, com o challtestsrv respondendo aos
//! desafios HTTP-01 e DNS-01.
//!
//! Execução: `cargo test -p pms-manager --test acme_pebble -- --test-threads=1`.

mod common;

use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::http::{Method, StatusCode};
use common::{
    MASTER_KEY, Seeded, TestApp, TestDb, app_with, docker_or_skip, seed_edge, seed_user,
    test_config,
};
use pms_manager::acme::dns01::{DnsError, DnsProvider, DnsProviderSource};
use pms_manager::acme::order::AcmeIssuer;
use pms_manager::acme::worker;
use pms_manager::config::Config;
use pms_manager::{certs, snapshot};
use serde_json::{Value, json};
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};
use uuid::Uuid;

const PEBBLE_IMAGE: &str = "ghcr.io/letsencrypt/pebble";
const CHALLTESTSRV_IMAGE: &str = "ghcr.io/letsencrypt/pebble-challtestsrv";
const IMAGE_TAG: &str = "latest";
/// Raiz que assina o certificado HTTPS do diretório do Pebble, dentro da imagem.
const PEBBLE_ROOT_IN_IMAGE: &str = "/test/certs/pebble.minica.pem";

/// CA de teste compartilhada pelos casos deste binário.
struct Acme {
    /// URL do diretório ACME do Pebble.
    directory_url: String,
    /// Cópia local da raiz de confiança do diretório.
    root_ca: PathBuf,
    /// URL base da interface de gestão do challtestsrv.
    challtestsrv: String,
    /// Identificadores dos contêineres, para remoção na saída.
    containers: Vec<String>,
    /// Diretório temporário que guarda `root_ca`.
    dir: PathBuf,
}

static ACME: OnceLock<Acme> = OnceLock::new();

unsafe extern "C" {
    fn atexit(callback: extern "C" fn()) -> i32;
}

/// Remove os contêineres e o diretório temporário na saída do processo de teste.
extern "C" fn remove_acme() {
    if let Some(acme) = ACME.get() {
        let mut args = vec!["rm", "-f", "-v"];
        args.extend(acme.containers.iter().map(String::as_str));
        let _ = Command::new("docker").args(args).output();
        let _ = std::fs::remove_dir_all(&acme.dir);
    }
}

/// Devolve a CA de teste, subindo o challtestsrv e o Pebble na primeira chamada.
///
/// O Pebble resolve nomes pelo DNS do challtestsrv, que responde a toda consulta A com o
/// próprio endereço e não responde a consultas AAAA: a validação HTTP-01 de qualquer
/// domínio chega ao challtestsrv. Os
/// contêineres sobem numa thread com runtime próprio, pelo mesmo motivo de `common::pg`.
fn acme() -> &'static Acme {
    ACME.get_or_init(|| {
        let acme = std::thread::spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime dos contêineres");
            rt.block_on(async {
                let challtestsrv = GenericImage::new(CHALLTESTSRV_IMAGE, IMAGE_TAG)
                    .with_exposed_port(8055.tcp())
                    .with_wait_for(WaitFor::message_on_either_std("Starting management server"))
                    // Sem resposta AAAA: o padrão `::1` levaria o Pebble a validar em si mesmo.
                    .with_cmd([
                        "-defaultIPv6",
                        "",
                        "-doh",
                        "",
                        "-tlsalpn01",
                        "",
                        "-https01",
                        "",
                    ])
                    .with_startup_timeout(Duration::from_secs(180))
                    .start()
                    .await
                    .expect("subida do challtestsrv");
                let challtestsrv_ip = challtestsrv
                    .get_bridge_ip_address()
                    .await
                    .expect("IP do challtestsrv");
                let management = format!(
                    "http://127.0.0.1:{}",
                    challtestsrv
                        .get_host_port_ipv4(8055.tcp())
                        .await
                        .expect("porta do challtestsrv")
                );
                let set_default = http()
                    .post(format!("{management}/set-default-ipv4"))
                    .json(&json!({ "ip": challtestsrv_ip.to_string() }))
                    .send()
                    .await
                    .expect("set-default-ipv4");
                assert!(
                    set_default.status().is_success(),
                    "set-default-ipv4: {}",
                    set_default.status()
                );

                let pebble = GenericImage::new(PEBBLE_IMAGE, IMAGE_TAG)
                    .with_exposed_port(14000.tcp())
                    .with_wait_for(WaitFor::message_on_either_std(
                        "ACME directory available at",
                    ))
                    .with_env_var("PEBBLE_VA_NOSLEEP", "1")
                    .with_env_var("PEBBLE_WFE_NONCEREJECT", "0")
                    .with_env_var("PEBBLE_AUTHZREUSE", "0")
                    .with_cmd([
                        "-config".to_owned(),
                        "test/config/pebble-config.json".to_owned(),
                        "-dnsserver".to_owned(),
                        format!("{challtestsrv_ip}:8053"),
                    ])
                    .with_startup_timeout(Duration::from_secs(180))
                    .start()
                    .await
                    .expect("subida do pebble");
                let directory_url = format!(
                    "https://127.0.0.1:{}/dir",
                    pebble
                        .get_host_port_ipv4(14000.tcp())
                        .await
                        .expect("porta do pebble")
                );

                let dir = tempfile::tempdir().expect("diretório temporário").keep();
                let root_ca = dir.join("pebble.minica.pem");
                let copied = Command::new("docker")
                    .arg("cp")
                    .arg(format!("{}:{PEBBLE_ROOT_IN_IMAGE}", pebble.id()))
                    .arg(&root_ca)
                    .output()
                    .expect("docker cp");
                assert!(
                    copied.status.success(),
                    "docker cp: {}",
                    String::from_utf8_lossy(&copied.stderr)
                );

                let acme = Acme {
                    directory_url,
                    root_ca,
                    challtestsrv: management,
                    containers: vec![pebble.id().to_owned(), challtestsrv.id().to_owned()],
                    dir,
                };
                // Os contêineres sobrevivem a este runtime; quem os remove é `remove_acme`.
                std::mem::forget(pebble);
                std::mem::forget(challtestsrv);
                acme
            })
        })
        .join()
        .expect("thread dos contêineres");
        // SAFETY: `remove_acme` é uma função `extern "C"` sem argumentos que não desenrola
        // a pilha, como `atexit` exige.
        unsafe { atexit(remove_acme) };
        acme
    })
}

/// Cliente HTTP para a interface de gestão do challtestsrv, com prazo de 5 s por chamada.
fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("cliente HTTP")
}

/// Envia um comando à interface de gestão do challtestsrv e exige sucesso.
async fn challtestsrv(command: &str, body: Value) {
    let response = http()
        .post(format!("{}/{command}", acme().challtestsrv))
        .json(&body)
        .send()
        .await
        .unwrap_or_else(|e| panic!("{command}: {e}"));
    assert!(
        response.status().is_success(),
        "{command}: {}",
        response.status()
    );
}

/// Configuração de teste com `PMS_ACME_DIRECTORY_URL` e `PMS_ACME_ROOT_CA_FILE` apontando
/// para o Pebble.
fn pebble_config(db: &TestDb) -> Config {
    let mut cfg = test_config(&db.url);
    cfg.acme_directory_url = Some(acme().directory_url.clone());
    cfg.acme_root_ca_file = Some(acme().root_ca.clone());
    cfg
}

/// Banco, aplicação configurada para o Pebble e um admin com sessão.
async fn setup() -> (TestDb, Arc<TestApp>, Seeded) {
    let db = TestDb::new().await;
    let app = Arc::new(app_with(&db, pebble_config(&db)).await);
    let admin = seed_user(&db, "admin@exemplo.test", "admin").await;
    let settings = app
        .put(
            "/api/v1/settings/acme",
            &admin.session,
            json!({ "directory": "staging", "contact_email": "admin@exemplo.test" }),
        )
        .await;
    assert_eq!(settings.status, StatusCode::OK, "{:?}", settings.json);
    (db, app, admin)
}

/// Cadastra um certificado ACME pela API e devolve seu `id`.
async fn create_certificate(app: &TestApp, session: &str, body: Value) -> Uuid {
    let created = app.post("/api/v1/certificates", session, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    assert_eq!(created.json["status"], "pending");
    created.json["id"].as_str().unwrap().parse().unwrap()
}

/// Estado de um certificado relevante para as asserções.
#[derive(Debug, sqlx::FromRow)]
struct CertState {
    status: String,
    attempts: i32,
    last_error: Option<String>,
    leased: bool,
    retry_in_future: bool,
    valid_now: Option<bool>,
    renew_scheduled: Option<bool>,
}

async fn cert_state(db: &TestDb, id: Uuid) -> CertState {
    sqlx::query_as(
        "SELECT status, attempts, last_error, lease_owner IS NOT NULL AS leased, \
                next_attempt_at > now() AS retry_in_future, \
                now() BETWEEN not_before AND not_after AS valid_now, \
                renew_after BETWEEN now() AND not_after AS renew_scheduled \
         FROM certificates WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

async fn count(db: &TestDb, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&db.pool).await.unwrap()
}

/// Faz o papel de uma instância: long-poll do snapshot real, publicação de cada
/// `acme_http01` no challtestsrv e envio do relatório de estado, até ser abortada.
async fn play_edge(app: Arc<TestApp>, token: String) {
    let mut have: Option<i64> = None;
    loop {
        let path = match have {
            None => "/edge/v1/snapshot".to_owned(),
            Some(version) => format!("/edge/v1/snapshot?have={version}&wait=2"),
        };
        let polled = app.edge(Method::GET, &path, Some(&token), None).await;
        match polled.status {
            StatusCode::OK => {
                for challenge in polled.json["acme_http01"].as_array().expect("acme_http01") {
                    challtestsrv(
                        "add-http01",
                        json!({ "token": challenge["token"], "content": challenge["key_authorization"] }),
                    )
                    .await;
                }
                have = Some(polled.json["version"].as_i64().expect("version"));
            }
            StatusCode::NOT_MODIFIED => {}
            other => panic!("long-poll do snapshot respondeu {other}: {:?}", polled.json),
        }
        let report = json!({
            "schema": 1, "applied_version": have.unwrap_or(0),
            "pools": [], "stream_errors": [], "apply_errors": []
        });
        let reported = app
            .edge(Method::POST, "/edge/v1/status", Some(&token), Some(report))
            .await;
        assert_eq!(
            reported.status,
            StatusCode::NO_CONTENT,
            "{:?}",
            reported.json
        );
    }
}

/// HTTP-01: com uma instância online, o certificado é emitido, entra no snapshot e os
/// desafios publicados são removidos.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http01_issues_and_the_snapshot_carries_the_certificate() {
    if !docker_or_skip("http01_issues_and_the_snapshot_carries_the_certificate") {
        return;
    }
    const DOMAIN: &str = "http01.exemplo.test";
    let (db, app, admin) = setup().await;
    let s = &admin.session;

    let cert_id = create_certificate(
        &app,
        s,
        json!({ "source": "acme", "name": "http01", "domains": [DOMAIN], "challenge": "http-01" }),
    )
    .await;
    let pool = app
        .post("/api/v1/pools", s, json!({
            "name": "web", "algorithm": "round_robin",
            "targets": [ { "address": "10.0.0.1:80", "weight": 1, "enabled": true } ],
            "upstream_tls": null,
            "health_check": { "kind": "none" },
            "timeouts": { "connect_ms": 5000, "read_ms": 60000, "write_ms": 60000, "idle_ms": 60000 }
        }))
        .await;
    assert_eq!(pool.status, StatusCode::CREATED, "{:?}", pool.json);
    let host = app
        .post(
            "/api/v1/http-hosts",
            s,
            json!({
                "domains": [DOMAIN],
                "action": { "kind": "proxy", "pool_id": pool.json["id"], "preserve_host": true },
                "certificate_id": cert_id, "force_https": false, "hsts": false,
                "access_list_id": null, "enabled": true
            }),
        )
        .await;
    assert_eq!(host.status, StatusCode::CREATED, "{:?}", host.json);
    let before = snapshot::build_snapshot(&db.pool, &MASTER_KEY)
        .await
        .unwrap();
    assert!(
        before.certificates.is_empty(),
        "certificado pendente não entra no snapshot"
    );

    let (_edge_id, token) = seed_edge(&db, "edge-pebble").await;
    let edge = tokio::spawn(play_edge(app.clone(), token));

    let issuer = AcmeIssuer::new(db.pool.clone(), app.state.cfg.clone());
    let claimed = worker::run_due(&db.pool, &issuer).await.unwrap();
    assert!(!edge.is_finished(), "a tarefa da instância falhou");
    edge.abort();
    assert_eq!(claimed, 1);

    let state = cert_state(&db, cert_id).await;
    assert_eq!(state.status, "active", "{state:?}");
    assert_eq!(
        (state.attempts, state.last_error.as_deref(), state.leased),
        (0, None, false),
        "{state:?}"
    );
    assert_eq!(
        (state.valid_now, state.renew_scheduled),
        (Some(true), Some(true)),
        "{state:?}"
    );

    let after = snapshot::build_snapshot(&db.pool, &MASTER_KEY)
        .await
        .unwrap();
    assert!(after.version > before.version);
    assert_eq!(
        after.certificates.len(),
        1,
        "o snapshot passa a conter o certificado"
    );
    let issued = &after.certificates[0];
    assert_eq!(issued.id, cert_id);
    assert_eq!(
        certs::leaf_info(&issued.cert_chain_pem).unwrap().domains,
        vec![DOMAIN]
    );
    certs::check_key_matches(&issued.cert_chain_pem, &issued.private_key_pem).unwrap();
    assert_eq!(after.http_hosts[0].certificate_id, Some(cert_id));
    assert!(
        after.acme_http01.is_empty(),
        "o snapshot não carrega mais desafios"
    );
    assert_eq!(
        count(&db, "SELECT count(*) FROM acme_http01").await,
        0,
        "acme_http01 volta a ficar vazia"
    );
    assert_eq!(count(&db, "SELECT count(*) FROM acme_accounts").await, 1);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM audit_log WHERE actor = 'system:acme' AND action = 'issue' \
               AND entity_type = 'certificate' AND config_version IS NOT NULL"
        )
        .await,
        1
    );
}

/// Chamadas recebidas pelo provedor DNS de teste.
#[derive(Default)]
struct DnsCalls {
    set: Vec<(String, Vec<String>)>,
    deleted: Vec<String>,
}

/// `DnsProvider` de teste: grava os registros TXT no challtestsrv.
struct ChallTestSrvDns {
    calls: Arc<Mutex<DnsCalls>>,
}

#[async_trait]
impl DnsProvider for ChallTestSrvDns {
    async fn set_txt(&self, name: &str, values: &[String]) -> Result<(), DnsError> {
        self.calls
            .lock()
            .unwrap()
            .set
            .push((name.to_owned(), values.to_vec()));
        let host = format!("{name}.");
        challtestsrv("clear-txt", json!({ "host": host })).await;
        for value in values {
            challtestsrv("set-txt", json!({ "host": host, "value": value })).await;
        }
        Ok(())
    }

    async fn delete_txt(&self, name: &str) -> Result<(), DnsError> {
        self.calls.lock().unwrap().deleted.push(name.to_owned());
        challtestsrv("clear-txt", json!({ "host": format!("{name}.") })).await;
        Ok(())
    }
}

/// Fonte que entrega o provedor de teste para qualquer credencial.
struct ChallTestSrvSource {
    calls: Arc<Mutex<DnsCalls>>,
}

#[async_trait]
impl DnsProviderSource for ChallTestSrvSource {
    async fn provider(&self, _credential_id: Uuid) -> Result<Box<dyn DnsProvider>, DnsError> {
        Ok(Box::new(ChallTestSrvDns {
            calls: self.calls.clone(),
        }))
    }
}

/// DNS-01: certificado com o domínio e o curinga, validados por dois valores TXT no mesmo
/// nome.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns01_issues_a_wildcard_certificate() {
    if !docker_or_skip("dns01_issues_a_wildcard_certificate") {
        return;
    }
    const RECORD: &str = "_acme-challenge.exemplo.test";
    let (db, app, admin) = setup().await;
    let s = &admin.session;

    let credential = app
        .post(
            "/api/v1/dns-credentials",
            s,
            json!({ "provider": "cloudflare", "name": "teste", "secret": { "api_token": "sem-uso" } }),
        )
        .await;
    assert_eq!(
        credential.status,
        StatusCode::CREATED,
        "{:?}",
        credential.json
    );
    let cert_id = create_certificate(
        &app,
        s,
        json!({
            "source": "acme", "name": "curinga", "domains": ["exemplo.test", "*.exemplo.test"],
            "challenge": "dns-01", "dns_credential_id": credential.json["id"]
        }),
    )
    .await;
    let version_before = count(&db, "SELECT version FROM config_state").await;

    let calls = Arc::new(Mutex::new(DnsCalls::default()));
    let issuer = AcmeIssuer::new(db.pool.clone(), app.state.cfg.clone()).with_dns_source(Arc::new(
        ChallTestSrvSource {
            calls: calls.clone(),
        },
    ));
    assert_eq!(worker::run_due(&db.pool, &issuer).await.unwrap(), 1);

    let state = cert_state(&db, cert_id).await;
    assert_eq!(state.status, "active", "{state:?}");
    assert_eq!(
        (state.attempts, state.last_error.as_deref(), state.leased),
        (0, None, false),
        "{state:?}"
    );

    let chain: String = sqlx::query_scalar("SELECT cert_chain_pem FROM certificates WHERE id = $1")
        .bind(cert_id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let mut domains = certs::leaf_info(&chain).unwrap().domains;
    domains.sort();
    assert_eq!(domains, vec!["*.exemplo.test", "exemplo.test"]);
    assert_eq!(
        count(&db, "SELECT version FROM config_state").await,
        version_before + 1,
        "DNS-01 só avança a versão ao gravar o certificado"
    );

    let calls = calls.lock().unwrap();
    assert_eq!(
        calls.set.len(),
        1,
        "os dois valores vão numa única gravação: {:?}",
        calls.set
    );
    assert_eq!(calls.set[0].0, RECORD);
    assert_eq!(calls.set[0].1.len(), 2);
    assert_ne!(calls.set[0].1[0], calls.set[0].1[1]);
    assert_eq!(
        calls.deleted,
        vec![RECORD.to_owned()],
        "a limpeza remove o registro criado"
    );
}

/// Falha: sem instância online, o certificado segue `pending`, com o erro gravado e a
/// próxima tentativa adiada.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http01_without_online_edge_stays_pending_with_backoff() {
    if !docker_or_skip("http01_without_online_edge_stays_pending_with_backoff") {
        return;
    }
    let (db, app, admin) = setup().await;
    let cert_id = create_certificate(
        &app,
        &admin.session,
        json!({ "source": "acme", "name": "sem-instancia", "domains": ["falha.exemplo.test"], "challenge": "http-01" }),
    )
    .await;

    let issuer = AcmeIssuer::new(db.pool.clone(), app.state.cfg.clone())
        .with_http01_wait(Duration::from_secs(3));
    assert_eq!(worker::run_due(&db.pool, &issuer).await.unwrap(), 1);

    let state = cert_state(&db, cert_id).await;
    assert_eq!(state.status, "pending", "{state:?}");
    assert_eq!(
        (state.attempts, state.leased, state.retry_in_future),
        (1, false, true),
        "{state:?}"
    );
    let error = state.last_error.expect("last_error gravado");
    assert!(error.contains("nenhuma instância online"), "{error}");
    assert_eq!(
        count(&db, "SELECT count(*) FROM acme_http01").await,
        0,
        "a limpeza remove o desafio publicado"
    );
    assert_eq!(
        worker::run_due(&db.pool, &issuer).await.unwrap(),
        0,
        "antes do prazo ninguém reivindica de novo"
    );
}
