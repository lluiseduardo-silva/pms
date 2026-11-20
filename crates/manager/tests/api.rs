//! Testes de integração da API contra um PostgreSQL 18 real.

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{
    TEST_PASSWORD, TestDb, app, docker_or_skip, seed_edge, seed_session, seed_user, setup,
};
use pms_contract::{HostAction, Snapshot, UpstreamProtocol};
use pms_manager::api::dns_credentials::{self, DnsSecret};
use pms_manager::api::edges;
use pms_manager::config::BootstrapAdmin;
use pms_manager::config::BootstrapEdge;
use pms_manager::tunnel::worker as tunnel_worker;
use pms_manager::{auth, crypto, db};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

#[tokio::test]
async fn migrations_apply_on_empty_database() {
    if !docker_or_skip("migrations_apply_on_empty_database") {
        return;
    }
    let (_name, url) = TestDb::create_empty().await;
    let pool = db::connect(&url, 5).await.unwrap();

    let before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(before, 0);

    db::migrate(&pool).await.unwrap();
    db::migrate(&pool).await.unwrap();

    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables \
         WHERE table_schema = 'public' ORDER BY table_name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for expected in [
        "access_list_rules",
        "access_list_users",
        "access_lists",
        "acme_accounts",
        "acme_http01",
        "audit_log",
        "certificates",
        "config_state",
        "dns_credentials",
        "edge_status",
        "edge_traffic",
        "edges",
        "http_host_domains",
        "http_host_rules",
        "http_hosts",
        "pool_targets",
        "pools",
        "sessions",
        "settings",
        "streams",
        "tunnel_dns",
        "tunnels",
        "users",
    ] {
        assert!(
            tables.iter().any(|t| t == expected),
            "tabela ausente: {expected}"
        );
    }

    let version: i64 = sqlx::query_scalar("SELECT version FROM config_state")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(version, 0);
    let engine: String = sqlx::query_scalar("SHOW server_version")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(engine.starts_with("18"), "motor inesperado: {engine}");
}

#[tokio::test]
async fn migrations_ignore_versions_unknown_to_the_binary() {
    if !docker_or_skip("migrations_ignore_versions_unknown_to_the_binary") {
        return;
    }
    let db = TestDb::new().await;
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES (99990001, 'aplicada por uma versão mais nova', true, '\\x00'::bytea, 0)",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    db::migrate(&db.pool).await.unwrap();

    let settings: Vec<String> = sqlx::query_scalar(
        "SELECT key FROM settings WHERE key LIKE 'trusted_proxy_%' ORDER BY key",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(settings, ["trusted_proxy_cidrs", "trusted_proxy_header"]);
}

#[tokio::test]
async fn migrations_pool_carries_production_timeouts() {
    if !docker_or_skip("migrations_pool_carries_production_timeouts") {
        return;
    }
    let db = TestDb::new().await;
    for (setting, expected) in [
        ("lock_timeout", "5s"),
        ("statement_timeout", "30s"),
        ("idle_in_transaction_session_timeout", "1min"),
    ] {
        let value: String = sqlx::query_scalar("SELECT current_setting($1)")
            .bind(setting)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(value, expected, "{setting}");
    }
}

#[tokio::test]
async fn migrations_unknown_route_answers_json_404() {
    if !docker_or_skip("migrations_unknown_route_answers_json_404") {
        return;
    }
    let db = TestDb::new().await;
    let app = app(&db).await;
    let resp = app
        .send(Method::GET, "/api/v1/nao-existe", None, None)
        .await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
    assert_eq!(resp.code(), "not_found");
}

/// Extrai o token do cabeçalho `Set-Cookie` de uma resposta de login.
fn session_from(resp: &common::Resp) -> String {
    let cookie = resp.headers[header::SET_COOKIE].to_str().unwrap();
    cookie
        .split(';')
        .next()
        .and_then(|pair| pair.strip_prefix("pms_session="))
        .expect("cookie de sessão")
        .to_owned()
}

#[tokio::test]
async fn auth_login_sets_cookie_and_me_returns_the_user() {
    if !docker_or_skip("auth_login_sets_cookie_and_me_returns_the_user") {
        return;
    }
    let (db, app, admin) = setup().await;

    let wrong = json!({ "email": admin.email, "password": "senha-errada-123" });
    let resp = app
        .send(Method::POST, "/api/v1/auth/login", None, Some(wrong))
        .await;
    assert_eq!(
        (resp.status, resp.code()),
        (StatusCode::UNAUTHORIZED, "unauthorized")
    );
    let unknown = json!({ "email": "ninguem@exemplo.test", "password": TEST_PASSWORD });
    let resp = app
        .send(Method::POST, "/api/v1/auth/login", None, Some(unknown))
        .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);

    let body = json!({ "email": " Admin@Exemplo.TEST ", "password": TEST_PASSWORD });
    let resp = app
        .send(Method::POST, "/api/v1/auth/login", None, Some(body))
        .await;
    assert_eq!(resp.status, StatusCode::NO_CONTENT);
    let cookie = resp.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    for attribute in ["HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=43200"] {
        assert!(
            cookie.contains(attribute),
            "{attribute} ausente em {cookie}"
        );
    }
    assert!(
        !cookie.contains("Secure"),
        "PMS_COOKIE_SECURE=false não emite Secure"
    );
    let token = session_from(&resp);

    let me = app.get("/api/v1/auth/me", &token).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json["email"], "admin@exemplo.test");
    assert_eq!(me.json["role"], "admin");
    assert_eq!(me.json["id"], admin.id.to_string());
    assert!(me.json.get("password_hash").is_none());

    let stored: (Vec<u8>, f64) = sqlx::query_as(
        "SELECT token_hash, extract(epoch FROM expires_at - created_at)::float8 FROM sessions \
         WHERE token_hash = $1",
    )
    .bind(&pms_manager::crypto::sha256(token.as_bytes())[..])
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(stored.0.len(), 32);
    assert!(
        (stored.1 - 43200.0).abs() < 5.0,
        "prazo de 12 horas, veio {}",
        stored.1
    );

    let logins: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'login' AND entity_id = $1",
    )
    .bind(admin.id.to_string())
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(logins, 1);

    let out = app
        .send(Method::POST, "/api/v1/auth/logout", Some(&token), None)
        .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    assert!(
        out.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_eq!(
        app.get("/api/v1/auth/me", &token).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn auth_secure_cookie_follows_the_configuration() {
    if !docker_or_skip("auth_secure_cookie_follows_the_configuration") {
        return;
    }
    let db = TestDb::new().await;
    let mut cfg = common::test_config(&db.url);
    cfg.cookie_secure = true;
    let app = common::app_with(&db, cfg).await;
    let admin = seed_user(&db, "admin@exemplo.test", "admin").await;
    let body = json!({ "email": admin.email, "password": TEST_PASSWORD });
    let resp = app
        .send(Method::POST, "/api/v1/auth/login", None, Some(body))
        .await;
    assert_eq!(resp.status, StatusCode::NO_CONTENT);
    assert!(
        resp.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("; Secure")
    );
}

#[tokio::test]
async fn auth_requires_a_valid_session() {
    if !docker_or_skip("auth_requires_a_valid_session") {
        return;
    }
    let (db, app, admin) = setup().await;

    let anonymous = app.send(Method::GET, "/api/v1/auth/me", None, None).await;
    assert_eq!(
        (anonymous.status, anonymous.code()),
        (StatusCode::UNAUTHORIZED, "unauthorized")
    );
    assert_eq!(
        app.get("/api/v1/users", "token-inventado").await.status,
        StatusCode::UNAUTHORIZED
    );

    sqlx::query("UPDATE sessions SET expires_at = now() - interval '1 second'")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        app.get("/api/v1/auth/me", &admin.session).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(auth::delete_expired_sessions(&db.pool).await.unwrap(), 1);

    let fresh = seed_session(&db, admin.id).await;
    assert_eq!(
        app.get("/api/v1/auth/me", &fresh).await.status,
        StatusCode::OK
    );
    sqlx::query("UPDATE users SET disabled = true WHERE id = $1")
        .bind(admin.id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        app.get("/api/v1/auth/me", &fresh).await.status,
        StatusCode::UNAUTHORIZED
    );
    let body = json!({ "email": admin.email, "password": TEST_PASSWORD });
    let login = app
        .send(Method::POST, "/api/v1/auth/login", None, Some(body))
        .await;
    assert_eq!(login.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn auth_viewer_gets_403_on_mutation() {
    if !docker_or_skip("auth_viewer_gets_403_on_mutation") {
        return;
    }
    let (db, app, _admin) = setup().await;
    let viewer = seed_user(&db, "leitor@exemplo.test", "viewer").await;

    assert_eq!(
        app.get("/api/v1/users", &viewer.session).await.status,
        StatusCode::OK
    );
    let body = json!({ "email": "x@exemplo.test", "password": TEST_PASSWORD, "role": "viewer" });
    let resp = app.post("/api/v1/users", &viewer.session, body).await;
    assert_eq!(
        (resp.status, resp.code()),
        (StatusCode::FORBIDDEN, "forbidden")
    );
    let resp = app
        .delete(&format!("/api/v1/users/{}", viewer.id), &viewer.session)
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);

    let out = app
        .send(
            Method::POST,
            "/api/v1/auth/logout",
            Some(&viewer.session),
            None,
        )
        .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn auth_write_without_json_content_type_is_rejected() {
    if !docker_or_skip("auth_write_without_json_content_type_is_rejected") {
        return;
    }
    let (_db, app, admin) = setup().await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/users")
        .header(header::COOKIE, format!("pms_session={}", admin.session))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("email=a%40b.c"))
        .unwrap();
    let resp = app.call(request).await;
    assert_eq!(resp.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(resp.code(), "validation");

    let request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/api/v1/users/{}", admin.id))
        .header(header::COOKIE, format!("pms_session={}", admin.session))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.call(request).await.status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
}

#[tokio::test]
async fn auth_bootstrap_admin_creates_only_the_first_user() {
    if !docker_or_skip("auth_bootstrap_admin_creates_only_the_first_user") {
        return;
    }
    let db = TestDb::new().await;
    let app = app(&db).await;
    let first = BootstrapAdmin {
        email: "raiz@exemplo.test".to_owned(),
        password: "uma-senha-bem-longa".to_owned(),
    };
    let (a, b) = tokio::join!(
        auth::bootstrap_admin(&db.pool, &first),
        auth::bootstrap_admin(&db.pool, &first)
    );
    assert_eq!(
        u8::from(a.unwrap()) + u8::from(b.unwrap()),
        1,
        "só uma das duas subidas cria"
    );

    let other = BootstrapAdmin {
        email: "outro@exemplo.test".to_owned(),
        password: "uma-senha-bem-longa".to_owned(),
    };
    assert!(!auth::bootstrap_admin(&db.pool, &other).await.unwrap());
    let users: Vec<(String, String)> = sqlx::query_as("SELECT email, role FROM users")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        users,
        vec![("raiz@exemplo.test".to_owned(), "admin".to_owned())]
    );

    let body = json!({ "email": "raiz@exemplo.test", "password": "uma-senha-bem-longa" });
    let login = app
        .send(Method::POST, "/api/v1/auth/login", None, Some(body))
        .await;
    assert_eq!(login.status, StatusCode::NO_CONTENT);

    let short = BootstrapAdmin {
        email: "x@exemplo.test".to_owned(),
        password: "curta".to_owned(),
    };
    assert_eq!(
        auth::bootstrap_admin(&db.pool, &short)
            .await
            .unwrap_err()
            .code(),
        "validation"
    );
}

#[tokio::test]
async fn users_crud_validation_and_audit() {
    if !docker_or_skip("users_crud_validation_and_audit") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();

    let body =
        json!({ "email": " Ana@Exemplo.test", "password": "senha-da-ana-123", "role": "viewer" });
    let created = app.post("/api/v1/users", s, body.clone()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    assert_eq!(created.json["email"], "ana@exemplo.test");
    assert_eq!(created.json["role"], "viewer");
    assert_eq!(created.json["disabled"], false);
    let ana = created.json["id"].as_str().unwrap().to_owned();

    let dup = app.post("/api/v1/users", s, body).await;
    assert_eq!((dup.status, dup.code()), (StatusCode::CONFLICT, "conflict"));
    let short = json!({ "email": "b@exemplo.test", "password": "curta", "role": "viewer" });
    let resp = app.post("/api/v1/users", s, short).await;
    assert_eq!(
        (resp.status, resp.code()),
        (StatusCode::UNPROCESSABLE_ENTITY, "validation")
    );
    assert!(resp.json["error"]["fields"]["password"].is_string());
    let bad = json!({ "email": "sem-arroba", "password": "senha-longa-12345", "role": "viewer" });
    let resp = app.post("/api/v1/users", s, bad).await;
    assert!(resp.json["error"]["fields"]["email"].is_string());
    let role =
        json!({ "email": "c@exemplo.test", "password": "senha-longa-12345", "role": "root" });
    assert_eq!(
        app.post("/api/v1/users", s, role).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let login = json!({ "email": "ana@exemplo.test", "password": "senha-da-ana-123" });
    let ana_login = app
        .send(Method::POST, "/api/v1/auth/login", None, Some(login))
        .await;
    let ana_session = session_from(&ana_login);

    let page1 = app.get("/api/v1/users?limit=1", s).await;
    assert_eq!(page1.json["items"].as_array().unwrap().len(), 1);
    assert_eq!(page1.json["items"][0]["email"], "admin@exemplo.test");
    let cursor = page1.json["next_cursor"].as_str().unwrap();
    let page2 = app
        .get(&format!("/api/v1/users?limit=1&cursor={cursor}"), s)
        .await;
    assert_eq!(page2.json["items"][0]["email"], "ana@exemplo.test");
    assert!(page2.json["next_cursor"].is_null());
    assert_eq!(
        app.get("/api/v1/users?cursor=%2A", s).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let patched = app
        .patch(
            &format!("/api/v1/users/{ana}"),
            s,
            json!({ "role": "admin", "password": "outra-senha-456789" }),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK);
    assert_eq!(patched.json["role"], "admin");
    assert_eq!(
        app.get("/api/v1/auth/me", &ana_session).await.status,
        StatusCode::UNAUTHORIZED,
        "trocar a senha encerra as sessões do usuário"
    );
    let relogin = json!({ "email": "ana@exemplo.test", "password": "outra-senha-456789" });
    let resp = app
        .send(Method::POST, "/api/v1/auth/login", None, Some(relogin))
        .await;
    assert_eq!(resp.status, StatusCode::NO_CONTENT);

    let missing = uuid::Uuid::new_v4();
    let resp = app
        .patch(
            &format!("/api/v1/users/{missing}"),
            s,
            json!({ "disabled": true }),
        )
        .await;
    assert_eq!(
        (resp.status, resp.code()),
        (StatusCode::NOT_FOUND, "not_found")
    );
    assert_eq!(
        app.delete("/api/v1/users/nao-e-uuid", s).await.status,
        StatusCode::NOT_FOUND
    );

    assert_eq!(
        app.delete(&format!("/api/v1/users/{ana}"), s).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.delete(&format!("/api/v1/users/{ana}"), s).await.status,
        StatusCode::NOT_FOUND
    );

    let audit = app
        .get(
            &format!("/api/v1/audit?entity_type=user&entity_id={ana}"),
            s,
        )
        .await;
    assert_eq!(audit.status, StatusCode::OK);
    let items = audit.json["items"].as_array().unwrap();
    let actions: Vec<&str> = items
        .iter()
        .map(|i| i["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        vec!["delete", "login", "update", "login", "create"]
    );
    assert_eq!(items[4]["actor"], "admin@exemplo.test");
    assert!(items[4]["before"].is_null());
    assert_eq!(items[4]["after"]["email"], "ana@exemplo.test");
    assert_eq!(items[2]["before"]["role"], "viewer");
    assert_eq!(items[2]["after"]["role"], "admin");
    assert!(items[0]["after"].is_null());
    assert!(items[0]["config_version"].is_null());
    let raw: String = sqlx::query_scalar(
        "SELECT coalesce(string_agg(coalesce(before::text, '') || coalesce(after::text, ''), ''), '') FROM audit_log",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(
        !raw.contains("password") && !raw.contains("argon2"),
        "auditoria sem segredo: {raw}"
    );

    let paged = app.get("/api/v1/audit?limit=2", s).await;
    let next = paged.json["next_cursor"].as_str().unwrap();
    let rest = app
        .get(&format!("/api/v1/audit?limit=2&cursor={next}"), s)
        .await;
    let first_ids: Vec<i64> = paged.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_i64().unwrap())
        .collect();
    let rest_ids: Vec<i64> = rest.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_i64().unwrap())
        .collect();
    assert!(
        first_ids[0] > first_ids[1] && first_ids[1] > rest_ids[0],
        "ordem decrescente de id"
    );
}

#[tokio::test]
async fn users_last_admin_cannot_be_disabled_demoted_or_deleted() {
    if !docker_or_skip("users_last_admin_cannot_be_disabled_demoted_or_deleted") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let path = format!("/api/v1/users/{}", admin.id);

    for body in [json!({ "disabled": true }), json!({ "role": "viewer" })] {
        let resp = app.patch(&path, s, body).await;
        assert_eq!(
            (resp.status, resp.code()),
            (StatusCode::CONFLICT, "conflict")
        );
    }
    let resp = app.delete(&path, s).await;
    assert_eq!(
        (resp.status, resp.code()),
        (StatusCode::CONFLICT, "conflict")
    );
    let state: (String, bool) = sqlx::query_as("SELECT role, disabled FROM users WHERE id = $1")
        .bind(admin.id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(state, ("admin".to_owned(), false));

    let second = seed_user(&db, "segundo@exemplo.test", "admin").await;
    let resp = app
        .patch(&path, &second.session, json!({ "disabled": true }))
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(
        app.get("/api/v1/auth/me", s).await.status,
        StatusCode::UNAUTHORIZED
    );
    let second_path = format!("/api/v1/users/{}", second.id);
    let resp = app.delete(&second_path, &second.session).await;
    assert_eq!(
        resp.status,
        StatusCode::CONFLICT,
        "o segundo passou a ser o último admin"
    );
}

/// Corpo JSON de um pool com um destino por endereço.
fn pool_body(name: &str, addresses: &[&str]) -> Value {
    let targets: Vec<Value> = addresses
        .iter()
        .map(|a| json!({ "address": a, "weight": 1, "enabled": true }))
        .collect();
    json!({
        "name": name,
        "algorithm": "round_robin",
        "targets": targets,
        "upstream_tls": null,
        "health_check": { "kind": "tcp", "params": { "interval_secs": 5, "timeout_ms": 2000, "fail_threshold": 2, "success_threshold": 1 } },
        "timeouts": { "connect_ms": 5000, "read_ms": 60000, "write_ms": 60000, "idle_ms": 60000 }
    })
}

/// Cria um pool pela API e devolve seu `id`.
async fn create_pool(app: &common::TestApp, session: &str, name: &str) -> String {
    let resp = app
        .post("/api/v1/pools", session, pool_body(name, &["10.0.0.1:80"]))
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{:?}", resp.json);
    resp.json["id"].as_str().unwrap().to_owned()
}

/// Corpo JSON de um host do tipo proxy.
fn proxy_host(domains: &[&str], pool_id: &str) -> Value {
    json!({ "domains": domains, "action": { "kind": "proxy", "pool_id": pool_id, "preserve_host": true } })
}

/// Gera um certificado autoassinado válido e sua chave, em PEM.
fn self_signed(names: &[&str]) -> (String, String) {
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    let generated = rcgen::generate_simple_self_signed(names).unwrap();
    (generated.cert.pem(), generated.signing_key.serialize_pem())
}

/// Versão de configuração atual do banco.
async fn config_version(db: &TestDb) -> i64 {
    sqlx::query_scalar("SELECT version FROM config_state")
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn pools_crud_row_version_and_target_drain() {
    if !docker_or_skip("pools_crud_row_version_and_target_drain") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();

    let mut body = pool_body("web", &["10.0.0.2:8080", "App-A:80", "[::1]:9000"]);
    body["upstream_tls"] = json!({ "sni": "interno.exemplo.test", "verify": false });
    body["health_check"] = json!({ "kind": "http", "path": "/saude", "host": "app", "expect_status": 204,
        "params": { "interval_secs": 3, "timeout_ms": 500, "fail_threshold": 3, "success_threshold": 2 } });
    body["algorithm"] = json!("ip_hash");
    let created = app.post("/api/v1/pools", s, body.clone()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    let id = created.json["id"].as_str().unwrap().to_owned();
    assert_eq!(created.json["row_version"], 1);
    assert_eq!(created.json["algorithm"], "ip_hash");
    assert_eq!(
        created.json["upstream_tls"],
        json!({ "sni": "interno.exemplo.test", "verify": false })
    );
    assert_eq!(created.json["health_check"], body["health_check"]);
    let addresses: Vec<&str> = created.json["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["address"].as_str().unwrap())
        .collect();
    assert_eq!(addresses, vec!["10.0.0.2:8080", "[::1]:9000", "app-a:80"]);
    assert_eq!(config_version(&db).await, 1);

    let fetched = app.get(&format!("/api/v1/pools/{id}"), s).await;
    assert_eq!(fetched.json, created.json);
    assert_eq!(
        app.get(&format!("/api/v1/pools/{}", uuid::Uuid::new_v4()), s)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    let dup = app
        .post("/api/v1/pools", s, pool_body("web", &["10.0.0.9:80"]))
        .await;
    assert_eq!((dup.status, dup.code()), (StatusCode::CONFLICT, "conflict"));
    for (bad, field) in [
        (pool_body("a", &[]), "targets"),
        (pool_body("a", &["sem-porta"]), "targets.0.address"),
        (pool_body("a", &["host_invalido:80"]), "targets.0.address"),
        (pool_body("a", &["10.0.0.1:0"]), "targets.0.address"),
        (
            pool_body("a", &["10.0.0.1:80", "10.0.0.1:80"]),
            "targets.1.address",
        ),
        (pool_body("  ", &["10.0.0.1:80"]), "name"),
    ] {
        let resp = app.post("/api/v1/pools", s, bad).await;
        assert_eq!(
            resp.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{:?}",
            resp.json
        );
        assert!(
            resp.json["error"]["fields"][field].is_string(),
            "{:?}",
            resp.json
        );
    }
    let mut slow = pool_body("a", &["10.0.0.1:80"]);
    slow["timeouts"]["connect_ms"] = json!(5);
    let resp = app.post("/api/v1/pools", s, slow).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        resp.json["error"]["fields"]["timeouts.connect_ms"].is_string(),
        "{:?}",
        resp.json
    );
    assert_eq!(
        config_version(&db).await,
        1,
        "mutação recusada não avança a versão"
    );

    let path = format!("/api/v1/pools/{id}");
    let mut edit = pool_body("web-2", &["10.0.0.3:80"]);
    let no_version = app.put(&path, s, edit.clone()).await;
    assert_eq!(no_version.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(no_version.json["error"]["fields"]["row_version"].is_string());
    edit["row_version"] = json!(1);
    let updated = app.put(&path, s, edit.clone()).await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(updated.json["row_version"], 2);
    assert_eq!(updated.json["name"], "web-2");
    assert_eq!(updated.json["upstream_tls"], Value::Null);
    assert_eq!(updated.json["targets"].as_array().unwrap().len(), 1);
    let stale = app.put(&path, s, edit).await;
    assert_eq!(
        (stale.status, stale.code()),
        (StatusCode::CONFLICT, "conflict")
    );

    let drained = app
        .patch(
            &format!("{path}/targets"),
            s,
            json!({ "address": "10.0.0.3:80", "enabled": false }),
        )
        .await;
    assert_eq!(drained.status, StatusCode::OK);
    assert_eq!(drained.json["targets"][0]["enabled"], false);
    assert_eq!(drained.json["row_version"], 3);
    let missing = app
        .patch(
            &format!("{path}/targets"),
            s,
            json!({ "address": "10.9.9.9:80", "enabled": false }),
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let mut none = pool_body("sem-hc", &["10.0.0.4:80"]);
    none["health_check"] = json!({ "kind": "none" });
    let resp = app.post("/api/v1/pools", s, none).await;
    assert_eq!(resp.json["health_check"], json!({ "kind": "none" }));

    let list = app.get("/api/v1/pools", s).await;
    let names: Vec<&str> = list.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["sem-hc", "web-2"]);

    assert_eq!(app.delete(&path, s).await.status, StatusCode::NO_CONTENT);
    assert_eq!(app.delete(&path, s).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        config_version(&db).await,
        5,
        "criar, editar, drenar, criar e excluir"
    );

    let audit = app
        .get(&format!("/api/v1/audit?entity_type=pool&entity_id={id}"), s)
        .await;
    let items = audit.json["items"].as_array().unwrap();
    let versions: Vec<i64> = items
        .iter()
        .map(|i| i["config_version"].as_i64().unwrap())
        .collect();
    assert_eq!(versions, vec![5, 3, 2, 1]);
    assert_eq!(items[1]["before"]["targets"][0]["enabled"], true);
    assert_eq!(items[1]["after"]["targets"][0]["enabled"], false);
}

#[tokio::test]
async fn pools_protocol_round_trips_and_reaches_the_snapshot() {
    if !docker_or_skip("pools_protocol_round_trips_and_reaches_the_snapshot") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let (_edge_id, token) = seed_edge(&db, "edge-1").await;

    let legacy = app
        .post("/api/v1/pools", s, pool_body("legado", &["10.0.0.1:80"]))
        .await;
    assert_eq!(legacy.status, StatusCode::CREATED, "{:?}", legacy.json);
    assert_eq!(legacy.json["protocol"], "http1", "ausente vale http1");

    let mut body = pool_body("grpc", &["10.0.0.2:50051"]);
    body["protocol"] = json!("http2");
    let created = app.post("/api/v1/pools", s, body.clone()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    assert_eq!(created.json["protocol"], "http2");
    eprintln!("POOL_HTTP2_JSON {}", created.json);
    let id = created.json["id"].as_str().unwrap().to_owned();
    let path = format!("/api/v1/pools/{id}");
    assert_eq!(app.get(&path, s).await.json["protocol"], "http2");

    let mut unknown = pool_body("x", &["10.0.0.3:80"]);
    unknown["protocol"] = json!("http3");
    assert_eq!(
        app.post("/api/v1/pools", s, unknown).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let legacy_id = legacy.json["id"].as_str().unwrap().to_owned();
    for (domain, pool_id) in [
        ("grpc.exemplo.test", &id),
        ("legado.exemplo.test", &legacy_id),
    ] {
        let host = app
            .post("/api/v1/http-hosts", s, proxy_host(&[domain], pool_id))
            .await;
        assert_eq!(host.status, StatusCode::CREATED, "{:?}", host.json);
    }
    let resp = app
        .edge(Method::GET, "/edge/v1/snapshot", Some(&token), None)
        .await;
    let snapshot: Snapshot = serde_json::from_slice(&resp.raw).unwrap();
    let protocol_of = |name: &str| {
        snapshot
            .pools
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.protocol)
    };
    assert_eq!(protocol_of("grpc"), Some(UpstreamProtocol::Http2));
    assert_eq!(protocol_of("legado"), Some(UpstreamProtocol::Http1));

    body["protocol"] = json!("http1");
    body["row_version"] = json!(1);
    let updated = app.put(&path, s, body).await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(updated.json["protocol"], "http1");
    let stored: String = sqlx::query_scalar("SELECT upstream_protocol FROM pools WHERE id = $1")
        .bind(id.parse::<uuid::Uuid>().unwrap())
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(stored, "http1");
}

#[tokio::test]
async fn access_lists_crud_keeps_passwords_that_are_not_resent() {
    if !docker_or_skip("access_lists_crud_keeps_passwords_that_are_not_resent") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();

    let body = json!({
        "name": "escritório", "satisfy": "any",
        "ip_rules": [ { "action": "allow", "cidr": "10.1.2.3/8" }, { "action": "deny", "cidr": "2001:db8::1" } ],
        "basic_users": [ { "username": "ana", "password": "segredo-da-ana" } ]
    });
    let created = app.post("/api/v1/access-lists", s, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    let id = created.json["id"].as_str().unwrap().to_owned();
    assert_eq!(
        created.json["ip_rules"],
        json!([
        { "action": "allow", "cidr": "10.0.0.0/8" }, { "action": "deny", "cidr": "2001:db8::1/128" } ])
    );
    assert_eq!(created.json["basic_users"], json!([{ "username": "ana" }]));
    let hash_of = |user: &'static str| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT password_hash FROM access_list_users WHERE username = $1",
            )
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let ana_hash = hash_of("ana").await;
    assert!(ana_hash.starts_with("$argon2id$"));

    let path = format!("/api/v1/access-lists/{id}");
    let newcomer = json!({ "name": "escritório", "satisfy": "all", "row_version": 1,
        "ip_rules": [], "basic_users": [ { "username": "ana" }, { "username": "bia" } ] });
    let resp = app.put(&path, s, newcomer).await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "usuário novo sem senha"
    );
    assert!(
        resp.json["error"]["fields"]["basic_users.1.password"].is_string(),
        "{:?}",
        resp.json
    );

    let edit = json!({ "name": "escritório", "satisfy": "all", "row_version": 1,
        "ip_rules": [ { "action": "deny", "cidr": "192.168.0.0/16" } ],
        "basic_users": [ { "username": "ana" }, { "username": "bia", "password": "segredo-da-bia" } ] });
    let updated = app.put(&path, s, edit.clone()).await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(updated.json["satisfy"], "all");
    assert_eq!(updated.json["row_version"], 2);
    assert_eq!(
        updated.json["basic_users"],
        json!([{ "username": "ana" }, { "username": "bia" }])
    );
    assert_eq!(
        updated.json["ip_rules"],
        json!([{ "action": "deny", "cidr": "192.168.0.0/16" }])
    );
    assert_eq!(
        hash_of("ana").await,
        ana_hash,
        "senha não reenviada é mantida"
    );
    let stale = app.put(&path, s, edit).await;
    assert_eq!(
        (stale.status, stale.code()),
        (StatusCode::CONFLICT, "conflict")
    );

    let bad = json!({ "name": "x", "satisfy": "all", "ip_rules": [ { "action": "allow", "cidr": "300.1.1.1/8" } ] });
    let resp = app.post("/api/v1/access-lists", s, bad).await;
    assert!(
        resp.json["error"]["fields"]["ip_rules.0.cidr"].is_string(),
        "{:?}",
        resp.json
    );
    let no_password =
        json!({ "name": "y", "satisfy": "all", "basic_users": [ { "username": "sem" } ] });
    assert_eq!(
        app.post("/api/v1/access-lists", s, no_password)
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    assert_eq!(app.get(&path, s).await.json, updated.json);
    assert_eq!(
        app.get("/api/v1/access-lists", s).await.json["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(app.delete(&path, s).await.status, StatusCode::NO_CONTENT);
    assert_eq!(app.get(&path, s).await.status, StatusCode::NOT_FOUND);
    let left: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM access_list_users) + (SELECT count(*) FROM access_list_rules)")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn dns_credentials_crud_stores_the_secret_encrypted() {
    if !docker_or_skip("dns_credentials_crud_stores_the_secret_encrypted") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();

    let body = json!({ "name": "cf", "provider": "cloudflare", "secret": { "api_token": "token-super-secreto" } });
    let created = app.post("/api/v1/dns-credentials", s, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    assert_eq!(created.json["provider"], "cloudflare");
    assert!(created.json.get("secret").is_none() && created.json.get("secret_enc").is_none());
    let id: uuid::Uuid = created.json["id"].as_str().unwrap().parse().unwrap();

    let sealed: Vec<u8> =
        sqlx::query_scalar("SELECT secret_enc FROM dns_credentials WHERE id = $1")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("token-super-secreto"));
    assert!(crypto::open(&common::MASTER_KEY, "outra.coluna", &sealed).is_err());
    let (provider, secret) = dns_credentials::load_secret(&db.pool, &common::MASTER_KEY, id)
        .await
        .unwrap();
    assert_eq!(provider, "cloudflare");
    assert!(
        matches!(secret, DnsSecret::Cloudflare { api_token } if api_token == "token-super-secreto")
    );

    let empty = json!({ "name": "x", "provider": "cloudflare", "secret": { "api_token": " " } });
    let resp = app.post("/api/v1/dns-credentials", s, empty).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        resp.json["error"]["fields"]["secret.api_token"].is_string(),
        "{:?}",
        resp.json
    );
    let unknown = json!({ "name": "x", "provider": "outro", "secret": {} });
    assert_eq!(
        app.post("/api/v1/dns-credentials", s, unknown).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let path = format!("/api/v1/dns-credentials/{id}");
    let aws = json!({ "name": "aws", "provider": "route53", "row_version": 1,
        "secret": { "access_key_id": "AKIAEXEMPLO", "secret_access_key": "chave-aws-secreta" } });
    let updated = app.put(&path, s, aws.clone()).await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(
        (
            updated.json["provider"].as_str(),
            updated.json["row_version"].as_i64()
        ),
        (Some("route53"), Some(2))
    );
    let stale = app.put(&path, s, aws).await;
    assert_eq!(
        (stale.status, stale.code()),
        (StatusCode::CONFLICT, "conflict")
    );
    let unversioned = json!({ "name": "aws", "provider": "route53",
        "secret": { "access_key_id": "AKIAOUTRA", "secret_access_key": "outra-chave" } });
    let missing = app.put(&path, s, unversioned).await;
    assert_eq!(
        missing.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{:?}",
        missing.json
    );
    assert!(
        missing.json["error"]["fields"]["row_version"].is_string(),
        "{:?}",
        missing.json
    );
    let versioned = json!({ "name": "aws", "provider": "route53", "row_version": 2,
        "secret": { "access_key_id": "AKIAOUTRA", "secret_access_key": "outra-chave" } });
    assert_eq!(app.put(&path, s, versioned).await.json["row_version"], 3);
    let (_, secret) = dns_credentials::load_secret(&db.pool, &common::MASTER_KEY, id)
        .await
        .unwrap();
    assert!(
        matches!(secret, DnsSecret::Route53 { access_key_id, .. } if access_key_id == "AKIAOUTRA")
    );

    assert_eq!(
        app.get("/api/v1/dns-credentials", s).await.json["items"][0]["name"],
        "aws"
    );
    assert_eq!(app.delete(&path, s).await.status, StatusCode::NO_CONTENT);
    assert_eq!(app.put(&path, s, json!({ "name": "z", "provider": "cloudflare", "row_version": 3, "secret": { "api_token": "t" } })).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn certificates_custom_upload_and_acme_registration() {
    if !docker_or_skip("certificates_custom_upload_and_acme_registration") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();

    let (chain, key) = self_signed(&["Loja.Exemplo.test", "*.loja.exemplo.test"]);
    let body = json!({ "name": "loja", "source": "custom", "cert_chain_pem": chain, "private_key_pem": key });
    let created = app.post("/api/v1/certificates", s, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    assert_eq!(created.json["status"], "active");
    assert_eq!(
        created.json["domains"],
        json!(["loja.exemplo.test", "*.loja.exemplo.test"])
    );
    assert!(created.json["not_after"].is_string() && created.json["challenge"].is_null());
    assert!(
        created.json.get("private_key_pem").is_none()
            && created.json.get("cert_chain_pem").is_none()
    );
    let id: uuid::Uuid = created.json["id"].as_str().unwrap().parse().unwrap();
    let sealed: Vec<u8> =
        sqlx::query_scalar("SELECT private_key_enc FROM certificates WHERE id = $1")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("PRIVATE KEY"));
    let opened =
        crypto::open(&common::MASTER_KEY, "certificates.private_key_enc", &sealed).unwrap();
    assert_eq!(String::from_utf8(opened).unwrap(), key);

    let (_, other_key) = self_signed(&["loja.exemplo.test"]);
    let mismatch = json!({ "name": "errado", "source": "custom", "cert_chain_pem": chain, "private_key_pem": other_key });
    let resp = app.post("/api/v1/certificates", s, mismatch).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(resp.json["error"]["fields"]["private_key_pem"].is_string());
    let garbage = json!({ "name": "lixo", "source": "custom", "cert_chain_pem": "nada", "private_key_pem": key });
    assert!(app.post("/api/v1/certificates", s, garbage).await.json["error"]["fields"]["cert_chain_pem"].is_string());

    let mut params = rcgen::CertificateParams::new(vec!["velho.exemplo.test".to_owned()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2001, 1, 1);
    params.not_after = rcgen::date_time_ymd(2002, 1, 1);
    let old_key = rcgen::KeyPair::generate().unwrap();
    let old = params.self_signed(&old_key).unwrap();
    let expired = json!({ "name": "vencido", "source": "custom", "cert_chain_pem": old.pem(), "private_key_pem": old_key.serialize_pem() });
    let resp = app.post("/api/v1/certificates", s, expired).await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{:?}",
        resp.json
    );
    let version_before = config_version(&db).await;

    let acme = json!({ "name": "site", "source": "acme", "domains": ["Site.Exemplo.test"], "challenge": "http-01" });
    let pending = app.post("/api/v1/certificates", s, acme).await;
    assert_eq!(pending.status, StatusCode::CREATED, "{:?}", pending.json);
    assert_eq!(pending.json["status"], "pending");
    assert_eq!(pending.json["domains"], json!(["site.exemplo.test"]));
    assert_eq!(pending.json["challenge"], "http-01");
    assert_eq!(config_version(&db).await, version_before + 1);
    let acme_id = pending.json["id"].as_str().unwrap().to_owned();

    let wildcard = json!({ "name": "w", "source": "acme", "domains": ["*.exemplo.test"], "challenge": "http-01" });
    assert!(
        app.post("/api/v1/certificates", s, wildcard).await.json["error"]["fields"]["challenge"]
            .is_string()
    );
    let no_credential = json!({ "name": "d", "source": "acme", "domains": ["*.exemplo.test"], "challenge": "dns-01" });
    assert!(
        app.post("/api/v1/certificates", s, no_credential)
            .await
            .json["error"]["fields"]["dns_credential_id"]
            .is_string()
    );
    let ghost = json!({ "name": "d", "source": "acme", "domains": ["a.exemplo.test"], "challenge": "dns-01", "dns_credential_id": uuid::Uuid::new_v4() });
    assert_eq!(
        app.post("/api/v1/certificates", s, ghost).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let bad_domain =
        json!({ "name": "b", "source": "acme", "domains": ["a..b"], "challenge": "http-01" });
    assert!(
        app.post("/api/v1/certificates", s, bad_domain).await.json["error"]["fields"]["domains"]
            .is_string()
    );

    let credential = app
        .post(
            "/api/v1/dns-credentials",
            s,
            json!({ "name": "cf", "provider": "cloudflare", "secret": { "api_token": "t0ken" } }),
        )
        .await;
    let credential_id = credential.json["id"].as_str().unwrap().to_owned();
    let dns = json!({ "name": "curinga", "source": "acme", "domains": ["exemplo.test", "*.exemplo.test"], "challenge": "dns-01", "dns_credential_id": credential_id });
    let dns_cert = app.post("/api/v1/certificates", s, dns).await;
    assert_eq!(dns_cert.status, StatusCode::CREATED, "{:?}", dns_cert.json);
    let in_use = app
        .delete(&format!("/api/v1/dns-credentials/{credential_id}"), s)
        .await;
    assert_eq!(
        (in_use.status, in_use.code()),
        (StatusCode::CONFLICT, "in_use")
    );

    sqlx::query("UPDATE certificates SET attempts = 4, next_attempt_at = now() + interval '1 day', last_error = 'falhou' WHERE name = 'site'")
        .execute(&db.pool)
        .await
        .unwrap();
    let renewed = app
        .send(
            Method::POST,
            &format!("/api/v1/certificates/{acme_id}/renew"),
            Some(s),
            None,
        )
        .await;
    assert_eq!(renewed.status, StatusCode::OK, "{:?}", renewed.json);
    assert_eq!(renewed.json["attempts"], 0);
    let due: bool = sqlx::query_scalar("SELECT next_attempt_at <= now() AND renew_after <= now() FROM certificates WHERE name = 'site'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(due);
    let custom_renew = app
        .send(
            Method::POST,
            &format!("/api/v1/certificates/{id}/renew"),
            Some(s),
            None,
        )
        .await;
    assert_eq!(custom_renew.status, StatusCode::UNPROCESSABLE_ENTITY);

    let names: Vec<String> = app.get("/api/v1/certificates", s).await.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, vec!["curinga", "loja", "site"]);
    assert_eq!(
        app.get(&format!("/api/v1/certificates/{id}"), s).await.json["name"],
        "loja"
    );
    assert_eq!(
        app.delete(&format!("/api/v1/certificates/{id}"), s)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.get(&format!("/api/v1/certificates/{id}"), s)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn http_hosts_crud_and_constraints() {
    if !docker_or_skip("http_hosts_crud_and_constraints") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let pool_id = create_pool(&app, s, "web").await;

    let created = app
        .post(
            "/api/v1/http-hosts",
            s,
            proxy_host(&["Loja.Exemplo.test", "b.exemplo.test"], &pool_id),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    let id = created.json["id"].as_str().unwrap().to_owned();
    assert_eq!(
        created.json["domains"],
        json!(["b.exemplo.test", "loja.exemplo.test"])
    );
    assert_eq!(
        created.json["action"],
        json!({ "kind": "proxy", "pool_id": pool_id, "preserve_host": true })
    );
    assert_eq!(
        (
            created.json["enabled"].as_bool(),
            created.json["row_version"].as_i64()
        ),
        (Some(true), Some(1))
    );

    let dup = app
        .post(
            "/api/v1/http-hosts",
            s,
            proxy_host(&["outro.exemplo.test", "LOJA.exemplo.test"], &pool_id),
        )
        .await;
    assert_eq!(
        (dup.status, dup.code()),
        (StatusCode::CONFLICT, "conflict"),
        "domínio repetido em dois hosts"
    );
    let hosts: i64 = sqlx::query_scalar("SELECT count(*) FROM http_hosts")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(hosts, 1, "a criação recusada não deixa host órfão");

    let in_use = app.delete(&format!("/api/v1/pools/{pool_id}"), s).await;
    assert_eq!(
        (in_use.status, in_use.code()),
        (StatusCode::CONFLICT, "in_use")
    );

    let mut forced = proxy_host(&["seguro.exemplo.test"], &pool_id);
    forced["force_https"] = json!(true);
    let resp = app.post("/api/v1/http-hosts", s, forced).await;
    assert_eq!(
        (resp.status, resp.code()),
        (StatusCode::UNPROCESSABLE_ENTITY, "validation"),
        "CHECK force_https sem certificado"
    );
    let mut hsts = proxy_host(&["seguro.exemplo.test"], &pool_id);
    hsts["hsts"] = json!(true);
    assert_eq!(
        app.post("/api/v1/http-hosts", s, hsts).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    for (bad, field) in [
        (proxy_host(&[], &pool_id), "domains"),
        (
            proxy_host(&["a.exemplo.test", "A.exemplo.test"], &pool_id),
            "domains",
        ),
        (proxy_host(&["sem_ponto"], &pool_id), "domains"),
        (
            proxy_host(&["x.exemplo.test"], &uuid::Uuid::new_v4().to_string()),
            "action.pool_id",
        ),
        (
            json!({ "domains": ["r.exemplo.test"], "action": { "kind": "redirect", "target": "https://destino.test/caminho", "status": 301, "preserve_path": true } }),
            "action.preserve_path",
        ),
        (
            json!({ "domains": ["r.exemplo.test"], "action": { "kind": "redirect", "target": "https://destino.test", "status": 303, "preserve_path": true } }),
            "action.status",
        ),
    ] {
        let resp = app.post("/api/v1/http-hosts", s, bad).await;
        assert_eq!(
            resp.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{:?}",
            resp.json
        );
        assert!(
            resp.json["error"]["fields"][field].is_string(),
            "{field}: {:?}",
            resp.json
        );
    }

    let (chain, key) = self_signed(&["*.exemplo.test"]);
    let cert = app.post("/api/v1/certificates", s, json!({ "name": "curinga", "source": "custom", "cert_chain_pem": chain, "private_key_pem": key })).await;
    let cert_id = cert.json["id"].as_str().unwrap().to_owned();
    let mut uncovered = proxy_host(&["fora.outro.test"], &pool_id);
    uncovered["certificate_id"] = json!(cert_id);
    let resp = app.post("/api/v1/http-hosts", s, uncovered).await;
    assert!(
        resp.json["error"]["fields"]["certificate_id"].is_string(),
        "{:?}",
        resp.json
    );

    let path = format!("/api/v1/http-hosts/{id}");
    let mut edit = proxy_host(&["loja.exemplo.test"], &pool_id);
    edit["certificate_id"] = json!(cert_id);
    edit["force_https"] = json!(true);
    edit["hsts"] = json!(true);
    edit["enabled"] = json!(false);
    assert_eq!(
        app.put(&path, s, edit.clone()).await.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "PUT sem row_version"
    );
    edit["row_version"] = json!(1);
    let updated = app.put(&path, s, edit.clone()).await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(updated.json["domains"], json!(["loja.exemplo.test"]));
    assert_eq!(updated.json["row_version"], 2);
    assert_eq!(
        (
            updated.json["force_https"].as_bool(),
            updated.json["enabled"].as_bool()
        ),
        (Some(true), Some(false))
    );
    let stale = app.put(&path, s, edit).await;
    assert_eq!(
        (stale.status, stale.code()),
        (StatusCode::CONFLICT, "conflict"),
        "row_version velho"
    );
    let cert_in_use = app
        .delete(&format!("/api/v1/certificates/{cert_id}"), s)
        .await;
    assert_eq!(
        (cert_in_use.status, cert_in_use.code()),
        (StatusCode::CONFLICT, "in_use")
    );

    let redirect = json!({ "domains": ["antigo.exemplo.test"], "action": { "kind": "redirect", "target": "https://loja.exemplo.test", "status": 301, "preserve_path": false } });
    let redirected = app.post("/api/v1/http-hosts", s, redirect).await;
    assert_eq!(
        redirected.status,
        StatusCode::CREATED,
        "{:?}",
        redirected.json
    );
    assert_eq!(
        redirected.json["action"],
        json!({ "kind": "redirect", "target": "https://loja.exemplo.test", "status": 301, "preserve_path": false })
    );
    let freed = app
        .post(
            "/api/v1/http-hosts",
            s,
            proxy_host(&["b.exemplo.test"], &pool_id),
        )
        .await;
    assert_eq!(
        freed.status,
        StatusCode::CREATED,
        "domínio liberado pela edição pode ser reutilizado"
    );

    let page = app.get("/api/v1/http-hosts?limit=2", s).await;
    let firsts: Vec<&str> = page.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["domains"][0].as_str().unwrap())
        .collect();
    assert_eq!(firsts, vec!["antigo.exemplo.test", "b.exemplo.test"]);
    let cursor = page.json["next_cursor"].as_str().unwrap();
    let rest = app
        .get(&format!("/api/v1/http-hosts?limit=2&cursor={cursor}"), s)
        .await;
    assert_eq!(rest.json["items"][0]["domains"][0], "loja.exemplo.test");
    assert!(rest.json["next_cursor"].is_null());

    assert_eq!(app.get(&path, s).await.json, updated.json);
    assert_eq!(app.delete(&path, s).await.status, StatusCode::NO_CONTENT);
    assert_eq!(app.get(&path, s).await.status, StatusCode::NOT_FOUND);
}

/// Corpo JSON de um host com ação `proxy` para `pool_id` e as regras dadas.
fn host_with_rules(domain: &str, pool_id: &str, rules: Value) -> Value {
    let mut body = proxy_host(&[domain], pool_id);
    body["rules"] = rules;
    body
}

/// Regra de redirecionamento.
fn redirect_rule(match_kind: &str, path: &str, target: &str, status: u16, preserve: bool) -> Value {
    json!({ "match_kind": match_kind, "path": path,
            "action": { "kind": "redirect", "target": target, "status": status, "preserve_path": preserve } })
}

/// Regra de encaminhamento a um pool.
fn proxy_rule(match_kind: &str, path: &str, pool_id: &str) -> Value {
    json!({ "match_kind": match_kind, "path": path,
            "action": { "kind": "proxy", "pool_id": pool_id, "preserve_host": true } })
}

#[tokio::test]
async fn http_hosts_path_rules_round_trip_and_reach_the_snapshot() {
    if !docker_or_skip("http_hosts_path_rules_round_trip_and_reach_the_snapshot") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let (_edge_id, token) = seed_edge(&db, "edge-1").await;
    let pool_host = create_pool(&app, s, "pool-host").await;
    let pool_rule = create_pool(&app, s, "pool-so-de-regra").await;

    let rules = json!([
        redirect_rule("exact", "/", "/ui/v2/login/", 302, false),
        proxy_rule("prefix", "/ui/v2/login", &pool_rule),
        redirect_rule("prefix", "/antigo", "https://novo.exemplo.test", 308, true),
    ]);
    let created = app
        .post(
            "/api/v1/http-hosts",
            s,
            host_with_rules("idp.exemplo.test", &pool_host, rules.clone()),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    assert_eq!(created.json["rules"], rules);
    let id = created.json["id"].as_str().unwrap().to_owned();
    let path = format!("/api/v1/http-hosts/{id}");
    let fetched = app.get(&path, s).await;
    assert_eq!(fetched.json["rules"], rules, "lidas na mesma ordem");
    eprintln!("HOST_RULES_JSON {}", fetched.json);
    let positions: Vec<i32> = sqlx::query_scalar(
        "SELECT position FROM http_host_rules WHERE host_id = $1 ORDER BY position",
    )
    .bind(id.parse::<uuid::Uuid>().unwrap())
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(positions, vec![0, 1, 2]);

    let reordered = json!([rules[2], rules[0], rules[1]]);
    let mut edit = host_with_rules("idp.exemplo.test", &pool_host, reordered.clone());
    edit["row_version"] = json!(1);
    let updated = app.put(&path, s, edit).await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(updated.json["rules"], reordered);
    assert_eq!(app.get(&path, s).await.json["rules"], reordered);

    let listed = app.get("/api/v1/http-hosts", s).await;
    assert_eq!(listed.json["items"][0]["rules"], reordered);

    let plain = app
        .post(
            "/api/v1/http-hosts",
            s,
            proxy_host(&["simples.exemplo.test"], &pool_host),
        )
        .await;
    assert_eq!(
        plain.status,
        StatusCode::CREATED,
        "corpo sem rules é aceito"
    );
    assert_eq!(plain.json["rules"], json!([]));
    for (domain, target) in [
        ("caminho.exemplo.test", "/novo"),
        ("absoluto.exemplo.test", "https://exemplo.test/novo"),
    ] {
        let body = json!({ "domains": [domain], "action": { "kind": "redirect", "target": target, "status": 302, "preserve_path": false } });
        let resp = app.post("/api/v1/http-hosts", s, body).await;
        assert_eq!(
            resp.status,
            StatusCode::CREATED,
            "{target}: {:?}",
            resp.json
        );
        assert_eq!(resp.json["action"]["target"], target);
    }
    let same_path = json!([
        proxy_rule("exact", "/x", &pool_rule),
        proxy_rule("prefix", "/x", &pool_rule),
    ]);
    let resp = app
        .post(
            "/api/v1/http-hosts",
            s,
            host_with_rules("mesmo.exemplo.test", &pool_host, same_path),
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::CREATED,
        "mesmo caminho com comparações diferentes: {:?}",
        resp.json
    );

    let in_use = app.delete(&format!("/api/v1/pools/{pool_rule}"), s).await;
    assert_eq!(
        (in_use.status, in_use.code()),
        (StatusCode::CONFLICT, "in_use"),
        "pool usado só por regra"
    );

    let snapshot_pools = |snapshot: &Snapshot| -> Vec<String> {
        let mut names: Vec<String> = snapshot.pools.iter().map(|p| p.name.clone()).collect();
        names.sort_unstable();
        names
    };
    let resp = app
        .edge(Method::GET, "/edge/v1/snapshot", Some(&token), None)
        .await;
    let snapshot: Snapshot = serde_json::from_slice(&resp.raw).unwrap();
    assert_eq!(
        snapshot_pools(&snapshot),
        vec!["pool-host", "pool-so-de-regra"]
    );
    let host = snapshot
        .http_hosts
        .iter()
        .find(|h| h.domains == ["idp.exemplo.test"])
        .unwrap();
    assert_eq!(serde_json::to_value(&host.rules).unwrap(), reordered);

    let others = app.get("/api/v1/http-hosts", s).await;
    for other in others.json["items"].as_array().unwrap() {
        let other_id = other["id"].as_str().unwrap();
        if other_id != id {
            let resp = app
                .delete(&format!("/api/v1/http-hosts/{other_id}"), s)
                .await;
            assert_eq!(resp.status, StatusCode::NO_CONTENT);
        }
    }
    let mut off = host_with_rules("idp.exemplo.test", &pool_host, reordered.clone());
    off["row_version"] = json!(2);
    off["enabled"] = json!(false);
    assert_eq!(app.put(&path, s, off).await.status, StatusCode::OK);
    let resp = app
        .edge(Method::GET, "/edge/v1/snapshot", Some(&token), None)
        .await;
    let snapshot: Snapshot = serde_json::from_slice(&resp.raw).unwrap();
    assert!(
        snapshot_pools(&snapshot).is_empty(),
        "host desabilitado tira do snapshot os pools das suas regras"
    );
}

#[tokio::test]
async fn http_hosts_path_rules_validation() {
    if !docker_or_skip("http_hosts_path_rules_validation") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let pool_id = create_pool(&app, s, "web").await;
    let missing_pool = uuid::Uuid::new_v4().to_string();
    let long_path = format!("/{}", "a".repeat(2048));
    let redirect_host = |target: &str, status: u16, preserve: bool| json!({ "domains": ["r.exemplo.test"], "action": { "kind": "redirect", "target": target, "status": status, "preserve_path": preserve } });
    let ok_rule = proxy_rule("prefix", "/ok", &pool_id);
    let too_many: Vec<Value> = (0..51)
        .map(|i| proxy_rule("exact", &format!("/r{i}"), &pool_id))
        .collect();

    let mut cases: Vec<(Value, &str)> = vec![(
        host_with_rules("r.exemplo.test", &pool_id, json!(too_many)),
        "rules",
    )];
    for bad_path in [
        "sem-barra",
        "",
        "/com espaço",
        "/a?b=1",
        "/a#b",
        "/a\tb",
        &long_path,
    ] {
        cases.push((
            host_with_rules(
                "r.exemplo.test",
                &pool_id,
                json!([ok_rule, proxy_rule("prefix", bad_path, &pool_id)]),
            ),
            "rules.1.path",
        ));
    }
    cases.push((
        host_with_rules(
            "r.exemplo.test",
            &pool_id,
            json!([ok_rule, proxy_rule("prefix", "/ok", &pool_id)]),
        ),
        "rules.1.path",
    ));
    cases.push((
        host_with_rules(
            "r.exemplo.test",
            &pool_id,
            json!([ok_rule, proxy_rule("exact", "/x", &missing_pool)]),
        ),
        "rules.1.action.pool_id",
    ));
    let long_target = format!("https://exemplo.test{long_path}");
    for bad_target in [
        "ftp://exemplo.test",
        "https://",
        "https:///caminho",
        "//exemplo.test/x",
        "exemplo.test",
        "https://exemplo.test/a b",
        "/a b",
        "https://exe mplo.test",
        "https://exemplo_test",
        long_target.as_str(),
    ] {
        cases.push((redirect_host(bad_target, 302, false), "action.target"));
        cases.push((
            host_with_rules(
                "r.exemplo.test",
                &pool_id,
                json!([
                    ok_rule,
                    redirect_rule("exact", "/x", bad_target, 302, false)
                ]),
            ),
            "rules.1.action.target",
        ));
    }
    cases.push((
        redirect_host("https://exemplo.test", 303, false),
        "action.status",
    ));
    cases.push((
        host_with_rules(
            "r.exemplo.test",
            &pool_id,
            json!([redirect_rule("exact", "/x", "/y", 200, false)]),
        ),
        "rules.0.action.status",
    ));
    for with_path in [
        "https://exemplo.test/novo",
        "https://exemplo.test/",
        "/novo",
    ] {
        cases.push((redirect_host(with_path, 301, true), "action.preserve_path"));
        cases.push((
            host_with_rules(
                "r.exemplo.test",
                &pool_id,
                json!([redirect_rule("exact", "/x", with_path, 301, true)]),
            ),
            "rules.0.action.preserve_path",
        ));
    }

    let mut printed = std::collections::BTreeSet::new();
    for (body, field) in cases {
        let resp = app.post("/api/v1/http-hosts", s, body.clone()).await;
        assert_eq!(
            (resp.status, resp.code()),
            (StatusCode::UNPROCESSABLE_ENTITY, "validation"),
            "{field}: {:?}",
            resp.json
        );
        let fields = resp.json["error"]["fields"].as_object().unwrap();
        assert_eq!(
            fields.keys().collect::<Vec<_>>(),
            vec![field],
            "{body}: {:?}",
            resp.json
        );
        if printed.insert(fields[field].to_string()) {
            eprintln!("VALIDATION_422 {field} {}", resp.json);
        }
    }
    let hosts: i64 = sqlx::query_scalar("SELECT count(*) FROM http_hosts")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(hosts, 0, "nenhuma entrada recusada cria host");
    assert_eq!(config_version(&db).await, 1, "só a criação do pool");

    let fifty: Vec<Value> = (0..50)
        .map(|i| proxy_rule("exact", &format!("/r{i}"), &pool_id))
        .collect();
    let resp = app
        .post(
            "/api/v1/http-hosts",
            s,
            host_with_rules("r.exemplo.test", &pool_id, json!(fifty)),
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "50 regras são aceitas");
    assert_eq!(resp.json["rules"].as_array().unwrap().len(), 50);
}

#[tokio::test]
async fn streams_crud_and_reserved_ports() {
    if !docker_or_skip("streams_crud_and_reserved_ports") {
        return;
    }
    let (_db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let pool_id = create_pool(&app, s, "tcp").await;

    let created = app
        .post(
            "/api/v1/streams",
            s,
            json!({ "name": "pg", "listen_port": 5432, "pool_id": pool_id }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    let id = created.json["id"].as_str().unwrap().to_owned();
    assert_eq!(
        (
            created.json["listen_port"].as_i64(),
            created.json["enabled"].as_bool()
        ),
        (Some(5432), Some(true))
    );

    for port in [80, 443, 0] {
        let resp = app
            .post(
                "/api/v1/streams",
                s,
                json!({ "name": "web", "listen_port": port, "pool_id": pool_id }),
            )
            .await;
        assert_eq!(
            resp.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "porta {port}"
        );
        assert!(resp.json["error"]["fields"]["listen_port"].is_string());
    }
    let dup = app
        .post(
            "/api/v1/streams",
            s,
            json!({ "name": "outro", "listen_port": 5432, "pool_id": pool_id }),
        )
        .await;
    assert_eq!((dup.status, dup.code()), (StatusCode::CONFLICT, "conflict"));
    let ghost = app
        .post(
            "/api/v1/streams",
            s,
            json!({ "name": "g", "listen_port": 6000, "pool_id": uuid::Uuid::new_v4() }),
        )
        .await;
    assert!(ghost.json["error"]["fields"]["pool_id"].is_string());

    let path = format!("/api/v1/streams/{id}");
    let edit = json!({ "name": "pg", "listen_port": 5433, "pool_id": pool_id, "enabled": false, "row_version": 1 });
    let updated = app.put(&path, s, edit.clone()).await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(
        (
            updated.json["listen_port"].as_i64(),
            updated.json["row_version"].as_i64()
        ),
        (Some(5433), Some(2))
    );
    assert_eq!(app.put(&path, s, edit).await.status, StatusCode::CONFLICT);

    let in_use = app.delete(&format!("/api/v1/pools/{pool_id}"), s).await;
    assert_eq!(in_use.code(), "in_use");
    assert_eq!(
        app.get("/api/v1/streams", s).await.json["items"][0]["name"],
        "pg"
    );
    assert_eq!(app.get(&path, s).await.json, updated.json);
    assert_eq!(app.delete(&path, s).await.status, StatusCode::NO_CONTENT);
    assert_eq!(
        app.delete(&format!("/api/v1/pools/{pool_id}"), s)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn settings_acme_read_and_write() {
    if !docker_or_skip("settings_acme_read_and_write") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let initial = app.get("/api/v1/settings/acme", s).await;
    assert_eq!(
        initial.json,
        json!({ "directory": "staging", "contact_email": "" })
    );

    let saved = app
        .put(
            "/api/v1/settings/acme",
            s,
            json!({ "directory": "production", "contact_email": " ops@exemplo.test " }),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    assert_eq!(
        saved.json,
        json!({ "directory": "production", "contact_email": "ops@exemplo.test" })
    );
    assert_eq!(app.get("/api/v1/settings/acme", s).await.json, saved.json);

    let bad = app
        .put(
            "/api/v1/settings/acme",
            s,
            json!({ "directory": "production", "contact_email": "sem-arroba" }),
        )
        .await;
    assert!(bad.json["error"]["fields"]["contact_email"].is_string());
    let unknown = app
        .put(
            "/api/v1/settings/acme",
            s,
            json!({ "directory": "outra", "contact_email": "" }),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        config_version(&db).await,
        0,
        "configurações do ACME não fazem parte do snapshot"
    );
}

#[tokio::test]
async fn settings_trusted_proxies_reach_the_snapshot() {
    if !docker_or_skip("settings_trusted_proxies_reach_the_snapshot") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let (_, token) = seed_edge(&db, "borda").await;
    let initial = app.get("/api/v1/settings/trusted-proxies", s).await;
    assert_eq!(initial.status, StatusCode::OK, "{:?}", initial.json);
    assert_eq!(
        initial.json,
        json!({ "cidrs": [], "header": "x_forwarded_for" })
    );

    let bad = app
        .put(
            "/api/v1/settings/trusted-proxies",
            s,
            json!({ "cidrs": ["10.0.0.0/8", "não-é-rede"], "header": "cf_connecting_ip" }),
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        bad.json["error"]["fields"]["cidrs.1"].is_string(),
        "{:?}",
        bad.json
    );
    let too_many: Vec<String> = (0..201).map(|i| format!("10.0.{i}.0/24")).collect();
    let big = app
        .put(
            "/api/v1/settings/trusted-proxies",
            s,
            json!({ "cidrs": too_many, "header": "x_forwarded_for" }),
        )
        .await;
    assert!(big.json["error"]["fields"]["cidrs"].is_string());
    assert_eq!(config_version(&db).await, 0, "entrada recusada não grava");

    let saved = app
        .put(
            "/api/v1/settings/trusted-proxies",
            s,
            json!({ "cidrs": [" 173.245.48.7/20 ", "2400:cb00::1"], "header": "cf_connecting_ip" }),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    let expected = json!({
        "cidrs": ["173.245.48.0/20", "2400:cb00::1/128"],
        "header": "cf_connecting_ip"
    });
    assert_eq!(saved.json, expected);
    let read = app.get("/api/v1/settings/trusted-proxies", s).await;
    assert_eq!(read.json, expected);
    assert_eq!(config_version(&db).await, 1);

    let snapshot = app
        .edge(Method::GET, "/edge/v1/snapshot", Some(&token), None)
        .await;
    let snapshot: Snapshot = serde_json::from_slice(&snapshot.raw).unwrap();
    assert_eq!(snapshot.version, 1);
    assert_eq!(
        snapshot.trusted_proxies.cidrs,
        ["173.245.48.0/20", "2400:cb00::1/128"]
    );
    assert_eq!(
        snapshot.trusted_proxies.header,
        pms_contract::ClientIpHeader::CfConnectingIp
    );

    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE entity_type = 'settings' \
         AND entity_id = 'trusted_proxies' AND config_version = 1",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);

    let viewer = seed_user(&db, "viewer@exemplo.test", "viewer").await;
    let denied = app
        .put(
            "/api/v1/settings/trusted-proxies",
            &viewer.session,
            json!({ "cidrs": [], "header": "x_forwarded_for" }),
        )
        .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(
        app.get("/api/v1/settings/trusted-proxies", &viewer.session)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn audit_records_before_and_after_without_secrets() {
    if !docker_or_skip("audit_records_before_and_after_without_secrets") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();

    let list = app
        .post(
            "/api/v1/access-lists",
            s,
            json!({ "name": "l", "satisfy": "all",
        "basic_users": [ { "username": "ana", "password": "senha-muito-secreta" } ] }),
        )
        .await;
    assert_eq!(list.status, StatusCode::CREATED);
    let (chain, key) = self_signed(&["a.exemplo.test"]);
    let cert = app.post("/api/v1/certificates", s, json!({ "name": "c", "source": "custom", "cert_chain_pem": chain, "private_key_pem": key })).await;
    assert_eq!(cert.status, StatusCode::CREATED);
    let credential = app
        .post(
            "/api/v1/dns-credentials",
            s,
            json!({ "name": "d", "provider": "route53",
        "secret": { "access_key_id": "AKIASEGREDO", "secret_access_key": "chave-muito-secreta" } }),
        )
        .await;
    assert_eq!(credential.status, StatusCode::CREATED);
    let user = app.post("/api/v1/users", s, json!({ "email": "u@exemplo.test", "password": "senha-do-usuario-1", "role": "viewer" })).await;
    assert_eq!(user.status, StatusCode::CREATED);
    let list_id = list.json["id"].as_str().unwrap();
    let edit = json!({ "name": "l2", "satisfy": "all", "row_version": 1, "basic_users": [ { "username": "ana" } ] });
    assert_eq!(
        app.put(&format!("/api/v1/access-lists/{list_id}"), s, edit)
            .await
            .status,
        StatusCode::OK
    );

    let rows: Vec<(String, String, Option<Value>, Option<Value>)> =
        sqlx::query_as("SELECT action, entity_type, before, after FROM audit_log ORDER BY id")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    let kinds: Vec<(&str, &str)> = rows
        .iter()
        .map(|(a, e, _, _)| (a.as_str(), e.as_str()))
        .collect();
    assert_eq!(
        kinds,
        vec![
            ("create", "access_list"),
            ("create", "certificate"),
            ("create", "dns_credential"),
            ("create", "user"),
            ("update", "access_list"),
        ]
    );
    assert!(rows[0].2.is_none() && rows[0].3.is_some());
    assert_eq!(rows[4].2.as_ref().unwrap()["name"], "l");
    assert_eq!(rows[4].3.as_ref().unwrap()["name"], "l2");

    let dump =
        serde_json::to_string(&rows.iter().map(|(_, _, b, a)| (b, a)).collect::<Vec<_>>()).unwrap();
    for forbidden in [
        "password_hash",
        "private_key",
        "secret",
        "argon2",
        "PRIVATE KEY",
        "senha-muito-secreta",
        "chave-muito-secreta",
        "AKIASEGREDO",
        "senha-do-usuario-1",
    ] {
        assert!(!dump.contains(forbidden), "auditoria contém {forbidden}");
    }
}

/// Relatório de estado mínimo de uma instância na versão dada.
fn status_report(applied_version: i64, pool_id: &str) -> Value {
    json!({
        "schema": 1, "applied_version": applied_version,
        "pools": [ { "pool_id": pool_id, "backends": [ { "target": "10.0.0.1:80", "resolved": "10.0.0.1:80", "ready": true } ] } ],
        "stream_errors": [], "apply_errors": []
    })
}

#[tokio::test]
async fn snapshot_reflects_full_configuration_and_omits_disabled() {
    if !docker_or_skip("snapshot_reflects_full_configuration_and_omits_disabled") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let (_edge_id, token) = seed_edge(&db, "edge-1").await;

    let pool_host = create_pool(&app, s, "pool-host").await;
    let pool_disabled = create_pool(&app, s, "pool-so-de-host-desabilitado").await;
    let pool_stream = create_pool(&app, s, "pool-stream").await;
    let _pool_unused = create_pool(&app, s, "pool-sem-uso").await;
    app.patch(
        &format!("/api/v1/pools/{pool_host}/targets"),
        s,
        json!({ "address": "10.0.0.1:80", "enabled": false }),
    )
    .await;

    let list = app
        .post(
            "/api/v1/access-lists",
            s,
            json!({ "name": "interna", "satisfy": "any",
        "ip_rules": [ { "action": "allow", "cidr": "10.0.0.0/8" } ],
        "basic_users": [ { "username": "ana", "password": "segredo-da-ana" } ] }),
        )
        .await;
    let list_id = list.json["id"].as_str().unwrap().to_owned();
    app.post(
        "/api/v1/access-lists",
        s,
        json!({ "name": "sem-uso", "satisfy": "all" }),
    )
    .await;

    let (chain, key) = self_signed(&["*.exemplo.test"]);
    let cert = app.post("/api/v1/certificates", s, json!({ "name": "curinga", "source": "custom", "cert_chain_pem": chain, "private_key_pem": key })).await;
    let cert_id = cert.json["id"].as_str().unwrap().to_owned();
    let (other_chain, other_key) = self_signed(&["sem-uso.exemplo.test"]);
    app.post("/api/v1/certificates", s, json!({ "name": "sem-uso", "source": "custom", "cert_chain_pem": other_chain, "private_key_pem": other_key })).await;
    let pending = app.post("/api/v1/certificates", s, json!({ "name": "pendente", "source": "acme", "domains": ["novo.exemplo.test"], "challenge": "http-01" })).await;
    let pending_id = pending.json["id"].as_str().unwrap().to_owned();

    let mut main = proxy_host(&["loja.exemplo.test", "www.exemplo.test"], &pool_host);
    main["certificate_id"] = json!(cert_id);
    main["force_https"] = json!(true);
    main["hsts"] = json!(true);
    main["access_list_id"] = json!(list_id);
    let main = app.post("/api/v1/http-hosts", s, main).await;
    assert_eq!(main.status, StatusCode::CREATED, "{:?}", main.json);
    let mut off = proxy_host(&["desligado.exemplo.test"], &pool_disabled);
    off["enabled"] = json!(false);
    assert_eq!(
        app.post("/api/v1/http-hosts", s, off).await.status,
        StatusCode::CREATED
    );
    let mut waiting = proxy_host(&["novo.exemplo.test"], &pool_host);
    waiting["certificate_id"] = json!(pending_id);
    assert_eq!(
        app.post("/api/v1/http-hosts", s, waiting).await.status,
        StatusCode::CREATED
    );
    let redirect = json!({ "domains": ["antigo.exemplo.test"], "action": { "kind": "redirect", "target": "https://loja.exemplo.test", "status": 308, "preserve_path": true } });
    assert_eq!(
        app.post("/api/v1/http-hosts", s, redirect).await.status,
        StatusCode::CREATED
    );

    assert_eq!(
        app.post(
            "/api/v1/streams",
            s,
            json!({ "name": "pg", "listen_port": 5432, "pool_id": pool_stream })
        )
        .await
        .status,
        StatusCode::CREATED
    );
    assert_eq!(app.post("/api/v1/streams", s, json!({ "name": "off", "listen_port": 5433, "pool_id": pool_disabled, "enabled": false })).await.status, StatusCode::CREATED);
    sqlx::query("INSERT INTO acme_http01 (token, key_authorization, certificate_id) VALUES ('tok-b', 'tok-b.auth', $1), ('tok-a', 'tok-a.auth', $1)")
        .bind(pending_id.parse::<uuid::Uuid>().unwrap())
        .execute(&db.pool)
        .await
        .unwrap();

    let resp = app
        .edge(Method::GET, "/edge/v1/snapshot", Some(&token), None)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.json);
    assert_eq!(resp.headers[header::CONTENT_TYPE], "application/json");
    let snapshot: Snapshot = serde_json::from_slice(&resp.raw).unwrap();
    assert_eq!(snapshot.schema, pms_contract::SCHEMA_VERSION);
    assert_eq!(snapshot.version, config_version(&db).await);

    let mut pool_names: Vec<&str> = snapshot.pools.iter().map(|p| p.name.as_str()).collect();
    pool_names.sort_unstable();
    assert_eq!(
        pool_names,
        vec!["pool-host", "pool-stream"],
        "só pools referenciados por algo habilitado"
    );
    let host_pool = snapshot
        .pools
        .iter()
        .find(|p| p.name == "pool-host")
        .unwrap();
    assert!(
        !host_pool.targets[0].enabled,
        "destino drenado segue no snapshot, desabilitado"
    );
    assert!(
        snapshot.pools.windows(2).all(|w| w[0].id < w[1].id),
        "pools em ordem de id"
    );

    assert_eq!(
        snapshot.http_hosts.len(),
        3,
        "o host desabilitado fica de fora"
    );
    let host = snapshot
        .http_hosts
        .iter()
        .find(|h| h.domains.contains(&"loja.exemplo.test".to_owned()))
        .unwrap();
    assert_eq!(host.domains, vec!["loja.exemplo.test", "www.exemplo.test"]);
    assert_eq!(host.certificate_id.unwrap().to_string(), cert_id);
    assert_eq!(host.access_list_id.unwrap().to_string(), list_id);
    assert!(host.force_https && host.hsts);
    assert!(
        matches!(&host.action, HostAction::Proxy { pool_id, preserve_host: true } if pool_id.to_string() == pool_host)
    );
    let waiting = snapshot
        .http_hosts
        .iter()
        .find(|h| h.domains == ["novo.exemplo.test"])
        .unwrap();
    assert_eq!(
        waiting.certificate_id, None,
        "certificado pendente não é referenciado"
    );
    let redirect = snapshot
        .http_hosts
        .iter()
        .find(|h| h.domains == ["antigo.exemplo.test"])
        .unwrap();
    assert!(
        matches!(&redirect.action, HostAction::Redirect { target, status: 308, preserve_path: true } if target == "https://loja.exemplo.test")
    );

    assert_eq!(snapshot.streams.len(), 1);
    assert_eq!(
        (
            snapshot.streams[0].listen_port,
            snapshot.streams[0].pool_id.to_string()
        ),
        (5432, pool_stream.clone())
    );

    assert_eq!(
        snapshot.certificates.len(),
        1,
        "só o certificado ativo e referenciado"
    );
    assert_eq!(snapshot.certificates[0].id.to_string(), cert_id);
    assert_eq!(snapshot.certificates[0].cert_chain_pem, chain);
    assert_eq!(
        snapshot.certificates[0].private_key_pem, key,
        "chave decifrada"
    );

    assert_eq!(snapshot.access_lists.len(), 1);
    let acl = &snapshot.access_lists[0];
    assert_eq!(acl.id.to_string(), list_id);
    assert_eq!(acl.ip_rules[0].cidr, "10.0.0.0/8");
    assert_eq!(acl.basic_users[0].username, "ana");
    assert!(acl.basic_users[0].password_hash.starts_with("$argon2id$"));

    let tokens: Vec<&str> = snapshot
        .acme_http01
        .iter()
        .map(|c| c.token.as_str())
        .collect();
    assert_eq!(tokens, vec!["tok-a", "tok-b"]);
    assert_eq!(snapshot.acme_http01[0].key_authorization, "tok-a.auth");
}

#[tokio::test]
async fn settings_tunnel_access_reaches_the_snapshot() {
    if !docker_or_skip("settings_tunnel_access_reaches_the_snapshot") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let (_, token) = seed_edge(&db, "borda").await;
    let initial = app.get("/api/v1/settings/tunnel-access", s).await;
    assert_eq!(initial.status, StatusCode::OK, "{:?}", initial.json);
    assert_eq!(initial.json, json!({ "cidrs": [] }));

    let bad = app
        .put(
            "/api/v1/settings/tunnel-access",
            s,
            json!({ "cidrs": ["10.0.1.0/24", "não-é-rede"] }),
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        bad.json["error"]["fields"]["cidrs.1"].is_string(),
        "{:?}",
        bad.json
    );
    let too_many: Vec<String> = (0..201).map(|i| format!("10.1.{i}.0/24")).collect();
    let big = app
        .put(
            "/api/v1/settings/tunnel-access",
            s,
            json!({ "cidrs": too_many }),
        )
        .await;
    assert!(big.json["error"]["fields"]["cidrs"].is_string());
    assert_eq!(config_version(&db).await, 0, "entrada recusada não grava");

    let saved = app
        .put(
            "/api/v1/settings/tunnel-access",
            s,
            json!({ "cidrs": [" 10.0.1.7/24 ", "192.168.0.10", "fd00::1/64"] }),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    let expected = json!({ "cidrs": ["10.0.1.0/24", "192.168.0.10/32", "fd00::/64"] });
    assert_eq!(saved.json, expected);
    let read = app.get("/api/v1/settings/tunnel-access", s).await;
    assert_eq!(read.json, expected);
    assert_eq!(config_version(&db).await, 1);

    let snapshot = app
        .edge(Method::GET, "/edge/v1/snapshot", Some(&token), None)
        .await;
    let snapshot: Snapshot = serde_json::from_slice(&snapshot.raw).unwrap();
    assert_eq!(snapshot.version, 1);
    assert_eq!(
        snapshot.tunnel_direct_cidrs,
        ["10.0.1.0/24", "192.168.0.10/32", "fd00::/64"]
    );
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE entity_type = 'settings' \
         AND entity_id = 'tunnel_access' AND config_version = 1",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);

    let viewer = seed_user(&db, "viewer@exemplo.test", "viewer").await;
    let denied = app
        .put(
            "/api/v1/settings/tunnel-access",
            &viewer.session,
            json!({ "cidrs": [] }),
        )
        .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
}

/// Corpo JSON de um host do tipo proxy publicado pelo túnel dado.
fn tunnel_host(domains: &[&str], pool_id: &str, tunnel_id: &str) -> Value {
    let mut body = proxy_host(domains, pool_id);
    body["tunnel_id"] = json!(tunnel_id);
    body
}

#[tokio::test]
async fn tunnels_routes_hosts_and_snapshot_keep_the_token_secret() {
    if !docker_or_skip("tunnels_routes_hosts_and_snapshot_keep_the_token_secret") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let (edge_id, edge_token) = seed_edge(&db, "edge-1").await;
    let pool_id = create_pool(&app, s, "web").await;
    let mut bodies: Vec<Vec<u8>> = Vec::new();

    let cf = app
        .post(
            "/api/v1/dns-credentials",
            s,
            json!({ "name": "cf", "provider": "cloudflare", "secret": { "api_token": "t0ken" } }),
        )
        .await;
    let cf_id = cf.json["id"].as_str().unwrap().to_owned();
    let r53 = app
        .post(
            "/api/v1/dns-credentials",
            s,
            json!({ "name": "r53", "provider": "route53", "secret": { "access_key_id": "AKIA", "secret_access_key": "x" } }),
        )
        .await;
    assert_eq!(r53.status, StatusCode::CREATED, "{:?}", r53.json);
    let r53_id = r53.json["id"].as_str().unwrap().to_owned();
    let version_before = config_version(&db).await;

    let no_name = app
        .post(
            "/api/v1/tunnels",
            s,
            json!({ "name": "  ", "dns_credential_id": cf_id }),
        )
        .await;
    assert_eq!(no_name.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(no_name.json["error"]["fields"]["name"].is_string());
    let other_provider = app
        .post(
            "/api/v1/tunnels",
            s,
            json!({ "name": "casa", "dns_credential_id": r53_id }),
        )
        .await;
    assert_eq!(other_provider.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(other_provider.json["error"]["fields"]["dns_credential_id"].is_string());
    let unknown = app
        .post(
            "/api/v1/tunnels",
            s,
            json!({ "name": "casa", "dns_credential_id": uuid::Uuid::new_v4() }),
        )
        .await;
    assert!(unknown.json["error"]["fields"]["dns_credential_id"].is_string());
    assert_eq!(
        config_version(&db).await,
        version_before,
        "entrada recusada não grava"
    );

    let created = app
        .post(
            "/api/v1/tunnels",
            s,
            json!({ "name": "casa", "dns_credential_id": cf_id }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    assert_eq!(created.json["state"], "pending");
    assert!(created.json["cf_tunnel_id"].is_null() && created.json["cf_status"].is_null());
    assert_eq!(created.json["hostnames"], json!([]));
    assert_eq!(created.json["connectors"], json!([]));
    assert!(created.json.get("token").is_none() && created.json.get("token_enc").is_none());
    let tunnel_id = created.json["id"].as_str().unwrap().to_owned();
    let tunnel_path = format!("/api/v1/tunnels/{tunnel_id}");
    let repeated = app
        .post(
            "/api/v1/tunnels",
            s,
            json!({ "name": "casa", "dns_credential_id": cf_id }),
        )
        .await;
    assert_eq!(repeated.status, StatusCode::CONFLICT);
    let viewer = seed_user(&db, "viewer@exemplo.test", "viewer").await;
    assert_eq!(
        app.post(
            "/api/v1/tunnels",
            &viewer.session,
            json!({ "name": "outro", "dns_credential_id": cf_id })
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    let missing = app
        .post(
            "/api/v1/http-hosts",
            s,
            tunnel_host(
                &["livre.exemplo.test"],
                &pool_id,
                &uuid::Uuid::new_v4().to_string(),
            ),
        )
        .await;
    assert_eq!(missing.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(missing.json["error"]["fields"]["tunnel_id"].is_string());
    let wildcard = app
        .post(
            "/api/v1/http-hosts",
            s,
            tunnel_host(&["*.exemplo.test"], &pool_id, &tunnel_id),
        )
        .await;
    assert_eq!(wildcard.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(wildcard.json["error"]["fields"]["tunnel_id"].is_string());

    sqlx::query("UPDATE tunnels SET next_attempt_at = now() + interval '1 hour'")
        .execute(&db.pool)
        .await
        .unwrap();
    let host_free = app
        .post(
            "/api/v1/http-hosts",
            s,
            tunnel_host(&["livre.exemplo.test"], &pool_id, &tunnel_id),
        )
        .await;
    assert_eq!(
        host_free.status,
        StatusCode::CREATED,
        "{:?}",
        host_free.json
    );
    assert_eq!(host_free.json["tunnel_id"], tunnel_id.as_str());
    let due: bool =
        sqlx::query_scalar("SELECT next_attempt_at <= now() FROM tunnels WHERE id = $1::uuid")
            .bind(&tunnel_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(due, "o host novo adianta a sincronização do túnel");
    let host_old = app
        .post(
            "/api/v1/http-hosts",
            s,
            tunnel_host(&["velho.exemplo.test"], &pool_id, &tunnel_id),
        )
        .await;
    assert_eq!(host_old.status, StatusCode::CREATED);
    let plain = app
        .post(
            "/api/v1/http-hosts",
            s,
            proxy_host(&["aberto.exemplo.test"], &pool_id),
        )
        .await;
    assert!(plain.json["tunnel_id"].is_null(), "{:?}", plain.json);

    let pending = app.get(&tunnel_path, s).await;
    assert_eq!(
        pending.json["hostnames"],
        json!([
            { "hostname": "livre.exemplo.test", "state": "pending", "last_error": null, "found": [],
              "exclusive": false },
            { "hostname": "velho.exemplo.test", "state": "pending", "last_error": null, "found": [],
              "exclusive": false }
        ])
    );
    let in_use = app.delete(&tunnel_path, s).await;
    assert_eq!(in_use.status, StatusCode::CONFLICT);
    assert_eq!(in_use.code(), "in_use");

    let fake = common::fake_cf::FakeCloudflare::new();
    fake.seed_record("A", "velho.exemplo.test", "203.0.113.7", true);
    let source = fake.source();
    tunnel_worker::run_due(&db.pool, &common::MASTER_KEY, &source, 0)
        .await
        .unwrap();
    let cf_tunnel = fake.live_tunnels()[0].id;
    let secret = common::fake_cf::token_of(cf_tunnel);

    let report = json!({
        "schema": 1, "applied_version": config_version(&db).await, "pools": [],
        "stream_errors": [], "apply_errors": [],
        "tunnels": [ { "tunnel_id": tunnel_id, "running": true, "last_error": null } ]
    });
    let sent = app
        .edge(
            Method::POST,
            "/edge/v1/status",
            Some(&edge_token),
            Some(report),
        )
        .await;
    assert_eq!(sent.status, StatusCode::NO_CONTENT, "{:?}", sent.json);

    let active = app.get(&tunnel_path, s).await;
    assert_eq!(active.status, StatusCode::OK);
    assert_eq!(active.json["state"], "active");
    assert_eq!(active.json["cf_status"], "healthy");
    assert_eq!(active.json["cf_tunnel_id"], cf_tunnel.to_string());
    assert_eq!(
        active.json["hostnames"],
        json!([
            { "hostname": "livre.exemplo.test", "state": "applied", "last_error": null, "found": [],
              "exclusive": true },
            { "hostname": "velho.exemplo.test", "state": "needs_confirmation", "last_error": null,
              "found": [ { "type": "A", "content": "203.0.113.7", "proxied": true } ],
              "exclusive": false }
        ])
    );
    assert_eq!(
        active.json["connectors"],
        json!([ { "edge_id": edge_id, "edge_name": "edge-1", "running": true, "last_error": null } ])
    );
    bodies.push(active.raw.clone());
    let listed = app.get("/api/v1/tunnels", s).await;
    assert_eq!(listed.json["items"][0], active.json);
    assert!(listed.json["next_cursor"].is_null());
    bodies.push(listed.raw.clone());

    let snapshot = app
        .edge(Method::GET, "/edge/v1/snapshot", Some(&edge_token), None)
        .await;
    let snapshot: Snapshot = serde_json::from_slice(&snapshot.raw).unwrap();
    assert_eq!(
        snapshot.tunnels,
        vec![pms_contract::TunnelSpec {
            id: tunnel_id.parse().unwrap(),
            token: secret.clone()
        }]
    );
    let tunneled: Vec<_> = snapshot
        .http_hosts
        .iter()
        .filter(|h| h.tunnel_id.is_some())
        .collect();
    assert_eq!(
        tunneled.len(),
        1,
        "só o nome publicado e exclusive vai só pelo túnel"
    );
    assert_eq!(tunneled[0].domains, ["livre.exemplo.test"]);
    assert!(
        snapshot
            .http_hosts
            .iter()
            .any(|h| h.domains == ["velho.exemplo.test"] && h.tunnel_id.is_none()),
        "o nome à espera de confirmação segue pela porta aberta"
    );
    assert!(
        snapshot
            .http_hosts
            .iter()
            .any(|h| h.domains == ["aberto.exemplo.test"] && h.tunnel_id.is_none())
    );

    let wrong = app
        .post(
            &format!("{tunnel_path}/dns/confirm"),
            s,
            json!({ "hostname": "livre.exemplo.test" }),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(wrong.json["error"]["fields"]["hostname"].is_string());
    let confirmed = app
        .post(
            &format!("{tunnel_path}/dns/confirm"),
            s,
            json!({ "hostname": "Velho.Exemplo.Test" }),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json);
    assert_eq!(confirmed.json["hostnames"][1]["state"], "pending");
    bodies.push(confirmed.raw.clone());
    let synced = app.post(&format!("{tunnel_path}/sync"), s, json!({})).await;
    assert_eq!(synced.status, StatusCode::OK, "{:?}", synced.json);
    bodies.push(synced.raw.clone());
    tunnel_worker::run_due(&db.pool, &common::MASTER_KEY, &source, 0)
        .await
        .unwrap();
    let swapped = app.get(&tunnel_path, s).await;
    assert_eq!(swapped.json["hostnames"][1]["state"], "applied");
    assert_eq!(
        fake.records_of("velho.exemplo.test"),
        vec![(
            "CNAME".to_owned(),
            format!("{cf_tunnel}.cfargotunnel.com"),
            true
        )]
    );
    bodies.push(swapped.raw.clone());

    for host in [&host_free, &host_old] {
        let mut body = host.json.clone();
        body["tunnel_id"] = Value::Null;
        let moved = app
            .put(
                &format!("/api/v1/http-hosts/{}", host.json["id"].as_str().unwrap()),
                s,
                body,
            )
            .await;
        assert_eq!(moved.status, StatusCode::OK, "{:?}", moved.json);
        assert!(moved.json["tunnel_id"].is_null());
    }
    tunnel_worker::run_due(&db.pool, &common::MASTER_KEY, &source, 0)
        .await
        .unwrap();
    let emptied = app.get(&tunnel_path, s).await;
    assert_eq!(emptied.json["hostnames"], json!([]));
    assert_eq!(
        emptied.json["draining"],
        json!([]),
        "com carência 0 o escoamento vence na mesma passada"
    );
    assert_eq!(
        fake.records_of("velho.exemplo.test"),
        vec![("A".to_owned(), "203.0.113.7".to_owned(), true)]
    );

    assert_eq!(
        app.delete(&tunnel_path, s).await.status,
        StatusCode::NO_CONTENT
    );
    let deleting = app.get(&tunnel_path, s).await;
    assert_eq!(deleting.json["state"], "deleting");
    assert_eq!(
        app.delete(&tunnel_path, s).await.status,
        StatusCode::NO_CONTENT,
        "remoção repetida"
    );
    let late = app
        .post(
            "/api/v1/http-hosts",
            s,
            tunnel_host(&["tarde.exemplo.test"], &pool_id, &tunnel_id),
        )
        .await;
    assert!(late.json["error"]["fields"]["tunnel_id"].is_string());
    tunnel_worker::run_due(&db.pool, &common::MASTER_KEY, &source, 0)
        .await
        .unwrap();
    assert_eq!(app.get(&tunnel_path, s).await.status, StatusCode::NOT_FOUND);
    assert_eq!(app.get("/api/v1/tunnels", s).await.json["items"], json!([]));
    assert!(fake.live_tunnels().is_empty());

    let audit_api = app.get("/api/v1/audit?limit=200", s).await;
    assert_eq!(audit_api.status, StatusCode::OK);
    bodies.push(audit_api.raw.clone());
    bodies.push(app.get("/api/v1/http-hosts", s).await.raw);
    let audit_rows: String = sqlx::query_scalar(
        "SELECT coalesce(string_agg(coalesce(before::text, '') || coalesce(after::text, ''), ''), '') \
         FROM audit_log",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(
        audit_rows.contains("\"state\": \"active\""),
        "a auditoria registra o túnel ativo"
    );
    assert!(
        !audit_rows.contains(&secret),
        "o token não está na auditoria"
    );
    for body in &bodies {
        assert!(
            !String::from_utf8_lossy(body).contains(&secret),
            "o token não aparece nas respostas da API de interface"
        );
    }
    let errors: Option<String> =
        sqlx::query_scalar("SELECT string_agg(last_error, '') FROM tunnels")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(!errors.unwrap_or_default().contains(&secret));
}

#[tokio::test]
async fn snapshot_long_poll_returns_304_then_200_after_mutation() {
    if !docker_or_skip("snapshot_long_poll_returns_304_then_200_after_mutation") {
        return;
    }
    let (db, app, admin) = setup().await;
    let (_edge_id, token) = seed_edge(&db, "edge-1").await;

    let first = app
        .edge(Method::GET, "/edge/v1/snapshot", Some(&token), None)
        .await;
    assert_eq!(
        first.status,
        StatusCode::OK,
        "sem have, o snapshot atual vem na hora"
    );
    assert_eq!(first.json["version"], 0);

    let started = Instant::now();
    let unchanged = app
        .edge(
            Method::GET,
            "/edge/v1/snapshot?have=0&wait=1",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(unchanged.status, StatusCode::NOT_MODIFIED);
    assert!(unchanged.raw.is_empty());
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "esperou o prazo: {:?}",
        started.elapsed()
    );
    let immediate = app
        .edge(Method::GET, "/edge/v1/snapshot?have=0", Some(&token), None)
        .await;
    assert_eq!(
        immediate.status,
        StatusCode::NOT_MODIFIED,
        "sem wait não espera"
    );
    assert_eq!(
        app.edge(
            Method::GET,
            "/edge/v1/snapshot?have=abc",
            Some(&token),
            None
        )
        .await
        .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let router = app.router.clone();
    let poll_token = token.clone();
    let poll = tokio::spawn(async move {
        let poller = common::TestApp {
            state: app.state.clone(),
            router,
        };
        let started = Instant::now();
        let resp = poller
            .edge(
                Method::GET,
                "/edge/v1/snapshot?have=0&wait=10",
                Some(&poll_token),
                None,
            )
            .await;
        (resp, started.elapsed(), poller)
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mutated_at = Instant::now();
    let db2 = TestDb {
        name: db.name.clone(),
        url: db.url.clone(),
        pool: db.pool.clone(),
    };
    let writer = common::app(&db2).await;
    assert_eq!(
        writer
            .post(
                "/api/v1/pools",
                &admin.session,
                pool_body("novo", &["10.0.0.1:80"])
            )
            .await
            .status,
        StatusCode::CREATED
    );
    let (resp, _elapsed, poller) = poll.await.unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json["version"], 1);
    assert!(
        mutated_at.elapsed() < Duration::from_secs(2),
        "acordou com a mutação: {:?}",
        mutated_at.elapsed()
    );

    let again = poller
        .edge(Method::GET, "/edge/v1/snapshot?have=1", Some(&token), None)
        .await;
    assert_eq!(again.status, StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn edge_token_authentication() {
    if !docker_or_skip("edge_token_authentication") {
        return;
    }
    let (db, app, _admin) = setup().await;
    let (edge_id, token) = seed_edge(&db, "edge-1").await;

    let none = app.edge(Method::GET, "/edge/v1/snapshot", None, None).await;
    assert_eq!(
        (none.status, none.code()),
        (StatusCode::UNAUTHORIZED, "unauthorized")
    );
    let invalid = app
        .edge(
            Method::GET,
            "/edge/v1/snapshot",
            Some("token-invalido"),
            None,
        )
        .await;
    assert_eq!(invalid.status, StatusCode::UNAUTHORIZED, "token inválido");
    let invalid = app
        .edge(
            Method::POST,
            "/edge/v1/status",
            Some("token-invalido"),
            Some(status_report(0, &uuid::Uuid::new_v4().to_string())),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        app.edge(Method::GET, "/edge/v1/snapshot", Some(&token), None)
            .await
            .status,
        StatusCode::OK
    );

    sqlx::query("UPDATE edges SET disabled = true WHERE id = $1")
        .bind(edge_id)
        .execute(&db.pool)
        .await
        .unwrap();
    let disabled = app
        .edge(Method::GET, "/edge/v1/snapshot", Some(&token), None)
        .await;
    assert_eq!(
        (disabled.status, disabled.code()),
        (StatusCode::FORBIDDEN, "forbidden")
    );

    let unknown = app
        .edge(Method::GET, "/edge/v1/outra", Some(&token), None)
        .await;
    assert_eq!(
        (unknown.status, unknown.code()),
        (StatusCode::NOT_FOUND, "not_found")
    );
    let bad_body = app
        .edge(
            Method::POST,
            "/edge/v1/status",
            Some(&token),
            Some(json!({ "schema": 1 })),
        )
        .await;
    assert_ne!(bad_body.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn edge_status_report_makes_the_edge_online_in_overview() {
    if !docker_or_skip("edge_status_report_makes_the_edge_online_in_overview") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let (edge_id, token) = seed_edge(&db, "edge-1").await;
    seed_edge(&db, "edge-2").await;
    let pool_id = create_pool(&app, s, "web").await;
    app.post(
        "/api/v1/http-hosts",
        s,
        proxy_host(&["a.exemplo.test"], &pool_id),
    )
    .await;
    app.post(
        "/api/v1/streams",
        s,
        json!({ "name": "tcp", "listen_port": 7000, "pool_id": pool_id }),
    )
    .await;
    let (chain, key) = self_signed(&["a.exemplo.test"]);
    let cert = app.post("/api/v1/certificates", s, json!({ "name": "curto", "source": "custom", "cert_chain_pem": chain, "private_key_pem": key })).await;
    assert_eq!(cert.status, StatusCode::CREATED);

    let before = app.get("/api/v1/overview", s).await;
    assert_eq!(before.status, StatusCode::OK, "{:?}", before.json);
    assert_eq!(before.json["config_version"], 4);
    assert_eq!(
        before.json["counts"],
        json!({ "http_hosts": 1, "pools": 1, "streams": 1, "certificates": 1 })
    );
    assert_eq!(before.json["edges"][0]["name"], "edge-1");
    assert_eq!(before.json["edges"][0]["online"], false);
    assert!(
        before.json["edges"][0]["applied_version"].is_null()
            && before.json["edges"][0]["last_seen_at"].is_null()
    );
    assert_eq!(
        before.json["certificates_expiring"],
        json!([]),
        "o certificado gerado vale por anos"
    );
    assert_eq!(
        app.get(&format!("/api/v1/edges/{edge_id}/status"), s)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    let sent = app
        .edge(
            Method::POST,
            "/edge/v1/status",
            Some(&token),
            Some(status_report(3, &pool_id)),
        )
        .await;
    assert_eq!(sent.status, StatusCode::NO_CONTENT, "{:?}", sent.json);
    let sent = app
        .edge(
            Method::POST,
            "/edge/v1/status",
            Some(&token),
            Some(status_report(4, &pool_id)),
        )
        .await;
    assert_eq!(sent.status, StatusCode::NO_CONTENT);

    let after = app.get("/api/v1/overview", s).await;
    assert_eq!(after.json["edges"][0]["online"], true);
    assert_eq!(after.json["edges"][0]["applied_version"], 4);
    assert!(after.json["edges"][0]["last_seen_at"].is_string());
    assert_eq!(after.json["edges"][1]["online"], false);

    let status = app.get(&format!("/api/v1/edges/{edge_id}/status"), s).await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.json["report"], status_report(4, &pool_id));
    assert!(status.json["received_at"].is_string());

    let health = app.get(&format!("/api/v1/pools/{pool_id}/health"), s).await;
    assert_eq!(health.status, StatusCode::OK, "{:?}", health.json);
    assert_eq!(health.json["edges"].as_array().unwrap().len(), 2);
    assert_eq!(health.json["edges"][0]["edge_name"], "edge-1");
    assert_eq!(health.json["edges"][0]["online"], true);
    assert_eq!(
        health.json["edges"][0]["backends"],
        json!([{ "target": "10.0.0.1:80", "resolved": "10.0.0.1:80", "ready": true }])
    );
    assert_eq!(health.json["edges"][1]["backends"], json!([]));
    assert_eq!(
        app.get(&format!("/api/v1/pools/{}/health", uuid::Uuid::new_v4()), s)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    sqlx::query("UPDATE edge_status SET received_at = now() - interval '31 seconds'")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        app.get("/api/v1/overview", s).await.json["edges"][0]["online"],
        false,
        "relatório velho"
    );
    sqlx::query("UPDATE certificates SET not_after = now() + interval '10 days'")
        .execute(&db.pool)
        .await
        .unwrap();
    let expiring = app.get("/api/v1/overview", s).await;
    assert_eq!(expiring.json["certificates_expiring"][0]["name"], "curto");
}

#[tokio::test]
async fn edges_crud_token_rotation_and_bootstrap() {
    if !docker_or_skip("edges_crud_token_rotation_and_bootstrap") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();

    let created = app
        .post("/api/v1/edges", s, json!({ "name": "edge-a" }))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    let id = created.json["id"].as_str().unwrap().to_owned();
    let token = created.json["token"].as_str().unwrap().to_owned();
    assert_eq!(token.len(), 43);
    assert_eq!(
        (
            created.json["online"].as_bool(),
            created.json["disabled"].as_bool()
        ),
        (Some(false), Some(false))
    );
    assert_eq!(
        app.post("/api/v1/edges", s, json!({ "name": "edge-a" }))
            .await
            .code(),
        "conflict"
    );
    assert_eq!(
        app.edge(Method::GET, "/edge/v1/snapshot", Some(&token), None)
            .await
            .status,
        StatusCode::OK
    );

    let list = app.get("/api/v1/edges", s).await;
    assert_eq!(list.json["items"][0]["name"], "edge-a");
    assert!(
        list.json["items"][0].get("token").is_none(),
        "o token só aparece na criação e na rotação"
    );

    let rotated = app
        .send(
            Method::POST,
            &format!("/api/v1/edges/{id}/rotate-token"),
            Some(s),
            None,
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK, "{:?}", rotated.json);
    let new_token = rotated.json["token"].as_str().unwrap().to_owned();
    assert_ne!(new_token, token);
    assert_eq!(
        app.edge(Method::GET, "/edge/v1/snapshot", Some(&token), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.edge(Method::GET, "/edge/v1/snapshot", Some(&new_token), None)
            .await
            .status,
        StatusCode::OK
    );

    let disabled = app
        .patch(
            &format!("/api/v1/edges/{id}"),
            s,
            json!({ "disabled": true }),
        )
        .await;
    assert_eq!(disabled.json["disabled"], true);
    assert_eq!(
        app.edge(Method::GET, "/edge/v1/snapshot", Some(&new_token), None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    let stored: String = sqlx::query_scalar("SELECT coalesce(string_agg(coalesce(before::text, '') || coalesce(after::text, ''), ''), '') FROM audit_log WHERE entity_type = 'edge'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(!stored.contains(&token) && !stored.contains(&new_token) && !stored.contains("token"));

    assert_eq!(
        app.delete(&format!("/api/v1/edges/{id}"), s).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.delete(&format!("/api/v1/edges/{id}"), s).await.status,
        StatusCode::NOT_FOUND
    );

    let boot = vec![
        BootstrapEdge {
            name: "edge-1".to_owned(),
            token: "a".repeat(32),
        },
        BootstrapEdge {
            name: "edge-2".to_owned(),
            token: "b".repeat(32),
        },
    ];
    let (first, second) = tokio::join!(
        edges::bootstrap(&db.pool, &boot),
        edges::bootstrap(&db.pool, &boot)
    );
    assert_eq!(
        first.unwrap().len() + second.unwrap().len(),
        2,
        "cada instância é criada uma só vez"
    );
    assert!(edges::bootstrap(&db.pool, &boot).await.unwrap().is_empty());
    assert_eq!(
        app.edge(
            Method::GET,
            "/edge/v1/snapshot",
            Some(&"a".repeat(32)),
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        app.get("/api/v1/edges", s).await.json["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn spa_static_files_and_fallback() {
    if !docker_or_skip("spa_static_files_and_fallback") {
        return;
    }
    let db = TestDb::new().await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), "<html>pms</html>").unwrap();
    std::fs::create_dir(dir.path().join("assets")).unwrap();
    std::fs::write(dir.path().join("assets/app.js"), "console.log(1)").unwrap();
    let mut cfg = common::test_config(&db.url);
    cfg.web_dir = Some(dir.path().to_path_buf());
    let app = common::app_with(&db, cfg).await;

    for path in ["/", "/index.html", "/hosts/123/editar"] {
        let resp = app.send(Method::GET, path, None, None).await;
        assert_eq!(resp.status, StatusCode::OK, "{path}");
        assert_eq!(resp.raw, b"<html>pms</html>", "{path}");
    }
    let asset = app.send(Method::GET, "/assets/app.js", None, None).await;
    assert_eq!(asset.raw, b"console.log(1)");
    for path in [
        "/api/v1/nada",
        "/api/v2/users",
        "/api",
        "/edge/v1/nada",
        "/edge/x",
    ] {
        let resp = app.send(Method::GET, path, None, None).await;
        assert_eq!(
            (resp.status, resp.code()),
            (StatusCode::NOT_FOUND, "not_found"),
            "{path}"
        );
    }

    let without = common::app(&db).await;
    let resp = without.send(Method::GET, "/", None, None).await;
    assert_eq!(
        (resp.status, resp.code()),
        (StatusCode::NOT_FOUND, "not_found")
    );
}

/// Relatório de estado mínimo com as janelas de tráfego dadas.
fn traffic_report(traffic: Value) -> Value {
    json!({
        "schema": 1,
        "applied_version": 0,
        "pools": [],
        "stream_errors": [],
        "apply_errors": [],
        "traffic": traffic
    })
}

/// Janela de 60 s de `host` com `ok` respostas 2xx e histogramas de `bins` posições.
fn traffic_window(boot_id: &str, seq: u64, host: &str, ok: u64, bins: usize) -> Value {
    let mut hist = vec![0u64; bins];
    hist[3] = ok;
    json!({
        "boot_id": boot_id,
        "seq": seq,
        "duration_secs": 60,
        "hosts": [{
            "host": host,
            "by_class": [0, ok, 0, 0, 0, 0],
            "bytes_sent": 10 * ok,
            "total_ms": hist,
            "upstream_ms": hist
        }]
    })
}

#[tokio::test]
async fn edge_status_records_traffic_once_and_traffic_api_reads_it() {
    if !docker_or_skip("edge_status_records_traffic_once_and_traffic_api_reads_it") {
        return;
    }
    let (db, app, admin) = setup().await;
    let s = admin.session.as_str();
    let (edge_id, token) = seed_edge(&db, "borda").await;
    let boot = "6f9619ff-8b86-4011-b42d-00c04fc964ff";
    let batch = traffic_report(json!([
        traffic_window(boot, 0, "app.test", 3, 15),
        traffic_window(boot, 1, "app.test", 4, 15)
    ]));
    for _ in 0..2 {
        let sent = app
            .edge(
                Method::POST,
                "/edge/v1/status",
                Some(&token),
                Some(batch.clone()),
            )
            .await;
        assert_eq!(sent.status, StatusCode::NO_CONTENT, "{:?}", sent.json);
    }
    let (rows, ok): (i64, i64) =
        sqlx::query_as("SELECT count(*), sum(s2xx)::bigint FROM edge_traffic WHERE edge_id = $1")
            .bind(edge_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!((rows, ok), (2, 7), "reentrega não duplica");
    let stored: Value = sqlx::query_scalar("SELECT report FROM edge_status WHERE edge_id = $1")
        .bind(edge_id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(stored.get("traffic").is_none(), "{stored}");

    let too_many: Vec<Value> = (0..11)
        .map(|seq| traffic_window(boot, 10 + seq, "app.test", 1, 15))
        .collect();
    let rejected = app
        .edge(
            Method::POST,
            "/edge/v1/status",
            Some(&token),
            Some(traffic_report(json!(too_many))),
        )
        .await;
    assert_eq!(rejected.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(rejected.json["error"]["fields"]["traffic"].is_string());
    let short = app
        .edge(
            Method::POST,
            "/edge/v1/status",
            Some(&token),
            Some(traffic_report(json!([traffic_window(
                boot, 30, "app.test", 1, 14
            )]))),
        )
        .await;
    assert_eq!(short.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        short.json["error"]["fields"]["traffic.0.hosts.0.total_ms"].is_string(),
        "{:?}",
        short.json
    );

    let viewer = seed_user(&db, "viewer@exemplo.test", "viewer").await;
    let read = app
        .get(
            &format!("/api/v1/traffic?range=1h&host=app.test&edge_id={edge_id}"),
            &viewer.session,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.json);
    assert_eq!(read.json["step_secs"], 60);
    assert_eq!(read.json["points"].as_array().unwrap().len(), 60);
    assert_eq!(read.json["totals"]["requests"], 7);
    assert_eq!(read.json["hosts"][0]["host"], "app.test");
    let other = app.get("/api/v1/traffic?range=7d&host=&edge_id=", s).await;
    assert_eq!(other.status, StatusCode::OK, "{:?}", other.json);
    assert_eq!(other.json["points"].as_array().unwrap().len(), 168);

    for bad in ["/api/v1/traffic?range=2h", "/api/v1/traffic"] {
        let resp = app.get(bad, s).await;
        assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
        assert!(resp.json["error"]["fields"]["range"].is_string(), "{bad}");
    }
    let bad_edge = app.get("/api/v1/traffic?range=1h&edge_id=xyz", s).await;
    assert!(bad_edge.json["error"]["fields"]["edge_id"].is_string());
}
