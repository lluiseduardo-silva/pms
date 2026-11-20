//! Testes de contenção contra um PostgreSQL 18 real, com a configuração de produção.
//!
//! Execução: `cargo test -p pms-manager --test contention -- --test-threads=1`.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::http::{Method, StatusCode};
use common::fake_cf::FakeCloudflare;
use common::{
    TestApp, TestDb, docker_or_skip, pg, seed_edge, seed_session, seed_user, test_config,
};
use pms_contract::{
    Algorithm, HcParams, HealthCheck, HostAction, PathMatchKind, PathRule, Target, Timeouts,
    UpstreamProtocol,
};
use pms_manager::acme::http01::{self, Http01Error, Http01Response};
use pms_manager::acme::worker::{self, Finish};
use pms_manager::acme::{IssueError, Issued, Issuer, Job, Published};
use pms_manager::api::http_hosts::{self, HttpHostInput};
use pms_manager::api::pools::{self, PoolInput, TargetPatch};
use pms_manager::api::tunnels::{self, DnsConfirm, TunnelCreate};
use pms_manager::audit::Actor;
use pms_manager::db::ConfigTx;
use pms_manager::error::ApiError;
use pms_manager::traffic::{self, TrafficFilter, TrafficRange};
use pms_manager::tunnel::worker::{self as tunnel_worker, Finish as TunnelFinish};
use pms_manager::{AppState, build_router, db};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

/// Configuração de produção espelhada no contêiner: comando `SHOW`, valor esperado como o
/// `SHOW` o imprime, e de onde o valor vem.
const PRODUCTION_SETTINGS: [(&str, &str, &str); 5] = [
    (
        "SHOW default_transaction_isolation",
        "read committed",
        "padrão do motor",
    ),
    ("SHOW deadlock_timeout", "1s", "padrão do motor"),
    ("SHOW lock_timeout", "5s", "after_connect de src/db.rs"),
    (
        "SHOW statement_timeout",
        "30s",
        "after_connect de src/db.rs",
    ),
    // 60s; o SHOW imprime na maior unidade exata.
    (
        "SHOW idle_in_transaction_session_timeout",
        "1min",
        "after_connect de src/db.rs",
    ),
];

/// Endereço presente em todo pool de T1, alvo das drenagens.
const STABLE_TARGET: &str = "10.0.0.1:80";

/// Diagnóstico do motor em torno de um caso: configuração conferida no início, contador de
/// deadlocks e log do contêiner conferidos no fim.
struct EngineCheck {
    pool: PgPool,
    deadlocks_before: i64,
}

impl EngineCheck {
    /// Confere a configuração espelhada e lê o contador de deadlocks do banco do teste.
    async fn begin(pool: &PgPool) -> Self {
        for (show, expected, origin) in PRODUCTION_SETTINGS {
            let value: String = sqlx::query_scalar(show).fetch_one(pool).await.unwrap();
            assert_eq!(value, expected, "{show} (origem: {origin})");
        }
        Self {
            pool: pool.clone(),
            deadlocks_before: deadlocks(pool).await,
        }
    }

    /// Espera 2 s (as estatísticas do motor são publicadas com atraso) e exige que nenhum
    /// deadlock tenha sido contado nem registrado no log do contêiner.
    async fn finish(self) {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let after = deadlocks(&self.pool).await;
        assert_eq!(
            after - self.deadlocks_before,
            0,
            "pg_stat_database.deadlocks avançou"
        );
        assert!(
            !pg().logs().contains("deadlock detected"),
            "o log do contêiner registra deadlock"
        );
    }
}

/// Deadlocks contados pelo motor no banco corrente.
async fn deadlocks(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Uma cópia completa da gestão com pool e tarefa de notificação próprios.
async fn independent_copy(db: &TestDb) -> TestApp {
    let pool = db::connect(&db.url, 20).await.unwrap();
    let state = AppState::start(pool, Arc::new(test_config(&db.url)))
        .await
        .unwrap();
    TestApp {
        router: build_router(state.clone()),
        state,
    }
}

/// Entrada de pool com o destino estável e um segundo destino variável.
fn pool_input(name: &str, second_target: &str, row_version: Option<i32>) -> PoolInput {
    let target = |address: &str| Target {
        address: address.to_owned(),
        weight: 1,
        enabled: true,
    };
    PoolInput {
        name: name.to_owned(),
        algorithm: Algorithm::RoundRobin,
        targets: vec![target(STABLE_TARGET), target(second_target)],
        upstream_tls: None,
        health_check: HealthCheck::Tcp {
            params: HcParams {
                interval_secs: 5,
                timeout_ms: 2000,
                fail_threshold: 2,
                success_threshold: 1,
            },
        },
        timeouts: Timeouts {
            connect_ms: 5000,
            read_ms: 60_000,
            write_ms: 60_000,
            idle_ms: 60_000,
        },
        protocol: UpstreamProtocol::Http1,
        row_version,
    }
}

/// Entrada de host do tipo proxy.
fn host_input(
    domains: Vec<String>,
    pool_id: Uuid,
    preserve_host: bool,
    row_version: Option<i32>,
) -> HttpHostInput {
    HttpHostInput {
        domains,
        action: HostAction::Proxy {
            pool_id,
            preserve_host,
        },
        certificate_id: None,
        force_https: false,
        hsts: false,
        access_list_id: None,
        tunnel_id: None,
        rules: Vec::new(),
        enabled: true,
        row_version,
    }
}

/// Resultado de um escritor de T1: mutações que retornaram `Ok` e os erros recebidos.
#[derive(Default)]
struct WriterOutcome {
    ok: i64,
    errors: Vec<ApiError>,
}

impl WriterOutcome {
    /// Contabiliza o resultado de uma mutação e devolve o valor em caso de sucesso.
    fn record<T>(&mut self, result: Result<T, ApiError>) -> Option<T> {
        match result {
            Ok(value) => {
                self.ok += 1;
                Some(value)
            }
            Err(err) => {
                self.errors.push(err);
                None
            }
        }
    }
}

/// T1 — escritores de configuração: 8 escritores × 40 mutações misturadas sobre
/// `config_state` e as tabelas de configuração.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn t1_config_writers_serialize_without_deadlock() {
    if !docker_or_skip("t1_config_writers_serialize_without_deadlock") {
        return;
    }
    const WRITERS: usize = 8;
    const MUTATIONS: usize = 40;
    const HOT_HOSTS: usize = 5;

    let db = TestDb::new().await;
    let check = EngineCheck::begin(&db.pool).await;
    let pool = db.pool.clone();
    let actor = Actor::system("t1");

    let mut pool_ids = Vec::new();
    for i in 0..10 {
        let created = pools::create(
            &pool,
            &actor,
            &pool_input(&format!("pool-{i}"), "10.0.9.1:80", None),
        )
        .await
        .unwrap();
        pool_ids.push(created.id);
    }
    let mut host_ids = Vec::new();
    for i in 0..20 {
        let input = host_input(vec![format!("h{i}.t1.test")], pool_ids[i % 10], true, None);
        host_ids.push(http_hosts::create(&pool, &actor, &input).await.unwrap().id);
    }
    let setup_mutations = 30_i64;
    let disputed: Vec<String> = (0..5).map(|i| format!("disputado-{i}.t1.test")).collect();

    let (pool_ids, host_ids, disputed) =
        (Arc::new(pool_ids), Arc::new(host_ids), Arc::new(disputed));
    let mut writers = Vec::new();
    for writer in 0..WRITERS {
        let (pool, actor) = (
            pool.clone(),
            Actor::system(&format!("t1-escritor-{writer}")),
        );
        let (pool_ids, host_ids, disputed) = (pool_ids.clone(), host_ids.clone(), disputed.clone());
        writers.push(tokio::spawn(async move {
            let mut outcome = WriterOutcome::default();
            for _ in 0..MUTATIONS {
                let kind = rand::random_range(0..100);
                let any_pool = pool_ids[rand::random_range(0..pool_ids.len())];
                if kind < 40 {
                    // Atualizar host; metade das vezes num dos 5 hosts fixos.
                    let index = if rand::random_bool(0.5) {
                        rand::random_range(0..HOT_HOSTS)
                    } else {
                        rand::random_range(0..host_ids.len())
                    };
                    let current = http_hosts::get(&pool, host_ids[index]).await.unwrap();
                    let input = host_input(
                        current.domains.clone(),
                        any_pool,
                        rand::random_bool(0.5),
                        Some(current.row_version),
                    );
                    outcome.record(http_hosts::update(&pool, &actor, current.id, &input).await);
                } else if kind < 60 {
                    // Atualizar pool substituindo os destinos.
                    let current = pools::get(&pool, any_pool).await.unwrap();
                    let second = format!(
                        "10.0.{}.{}:80",
                        rand::random_range(1..250),
                        rand::random_range(1..250)
                    );
                    let input = pool_input(&current.name, &second, Some(current.row_version));
                    outcome.record(pools::update(&pool, &actor, current.id, &input).await);
                } else if kind < 80 {
                    // Criar e excluir host com um dos 5 domínios disputados.
                    let domain = disputed[rand::random_range(0..disputed.len())].clone();
                    let input = host_input(vec![domain], any_pool, true, None);
                    if let Some(created) =
                        outcome.record(http_hosts::create(&pool, &actor, &input).await)
                    {
                        tokio::task::yield_now().await;
                        outcome.record(http_hosts::delete(&pool, &actor, created.id).await);
                    }
                } else {
                    // Alternar `enabled` do destino estável.
                    let patch = TargetPatch {
                        address: STABLE_TARGET.to_owned(),
                        enabled: rand::random_bool(0.5),
                    };
                    outcome
                        .record(pools::set_target_enabled(&pool, &actor, any_pool, &patch).await);
                }
            }
            outcome
        }));
    }

    let mut ok = 0_i64;
    let mut errors = Vec::new();
    for writer in writers {
        let outcome = writer.await.unwrap();
        ok += outcome.ok;
        errors.extend(outcome.errors);
    }

    for err in &errors {
        assert!(
            matches!(err, ApiError::Conflict(_)),
            "único erro aceito é conflict (versão de linha ou domínio repetido); veio {}: {err:?}",
            err.code()
        );
    }
    assert!(
        !errors.is_empty(),
        "sem nenhum conflito o teste não forçou contenção"
    );
    eprintln!("T1: {ok} mutações Ok, {} conflitos", errors.len());

    let expected_version = setup_mutations + ok;
    let version: i64 = sqlx::query_scalar("SELECT version FROM config_state")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        version, expected_version,
        "a versão avança uma vez por mutação que retornou Ok"
    );

    let (rows, distinct, min, max): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), count(DISTINCT config_version), min(config_version), max(config_version) \
         FROM audit_log WHERE config_version IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (rows, distinct, min, max),
        (expected_version, expected_version, 1, expected_version),
        "exatamente uma linha de auditoria por versão de 1 a N"
    );

    let repeated: Vec<(String, i64)> = sqlx::query_as(
        "SELECT domain, count(*) FROM http_host_domains WHERE domain = ANY($1) \
         GROUP BY domain HAVING count(*) > 1",
    )
    .bind(&disputed[..])
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        repeated.is_empty(),
        "domínio disputado em mais de um host: {repeated:?}"
    );

    let orphans: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM http_hosts h \
                  WHERE NOT EXISTS (SELECT 1 FROM http_host_domains d WHERE d.host_id = h.id)) \
              + (SELECT count(*) FROM pools p \
                  WHERE NOT EXISTS (SELECT 1 FROM pool_targets t WHERE t.pool_id = p.id))",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(orphans, 0, "nenhum host sem domínio nem pool sem destino");

    check.finish().await;
}

/// Emissor falso de T2: demora de 50 a 150 ms e conta as chamadas por certificado.
#[derive(Default)]
struct FakeIssuer {
    calls: Mutex<HashMap<Uuid, u32>>,
}

impl FakeIssuer {
    /// Certificado fictício com 90 dias de validade a partir de agora.
    fn issued() -> Issued {
        let not_before = chrono::Utc::now();
        Issued {
            chain_pem: "cadeia do emissor falso".to_owned(),
            private_key_enc: vec![0; 8],
            not_before,
            not_after: not_before + chrono::Duration::days(90),
        }
    }
}

#[async_trait]
impl Issuer for FakeIssuer {
    async fn issue(&self, job: &Job, _published: &mut Published) -> Result<Issued, IssueError> {
        tokio::time::sleep(Duration::from_millis(rand::random_range(50..=150))).await;
        *self.calls.lock().unwrap().entry(job.id).or_default() += 1;
        Ok(Self::issued())
    }

    async fn cleanup(&self, _job: &Job, _published: &Published) -> Result<(), IssueError> {
        Ok(())
    }
}

/// Insere um certificado ACME `http-01` disponível para reivindicação: `pending`, ou
/// `active` com a renovação vencida.
async fn seed_due_certificate(pool: &PgPool, name: &str, renewal: bool) -> Uuid {
    let sql = if renewal {
        "INSERT INTO certificates (name, source, domains, challenge, status, cert_chain_pem, \
           private_key_enc, not_before, not_after, renew_after) \
         VALUES ($1, 'acme', ARRAY[$1 || '.t2.test'], 'http-01', 'active', 'cadeia antiga', '\\x00', \
           now() - interval '80 days', now() + interval '10 days', now() - interval '1 day') \
         RETURNING id"
    } else {
        "INSERT INTO certificates (name, source, domains, challenge, status) \
         VALUES ($1, 'acme', ARRAY[$1 || '.t2.test'], 'http-01', 'pending') RETURNING id"
    };
    sqlx::query_scalar(sql)
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Versão de configuração corrente.
async fn config_version(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT version FROM config_state")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// T2 — lease de certificados: 8 workers disputam 40 certificados vencidos; depois, um
/// lease abandonado troca de dono.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn t2_certificate_leases_issue_exactly_once() {
    if !docker_or_skip("t2_certificate_leases_issue_exactly_once") {
        return;
    }
    const WORKERS: usize = 8;
    const CERTIFICATES: usize = 40;

    let db = TestDb::new().await;
    let check = EngineCheck::begin(&db.pool).await;
    let pool = db.pool.clone();

    let mut ids = Vec::new();
    for i in 0..CERTIFICATES {
        ids.push(seed_due_certificate(&pool, &format!("cert-{i}"), i % 2 == 1).await);
    }
    let version_before = config_version(&pool).await;

    let issuer = Arc::new(FakeIssuer::default());
    let mut workers = Vec::new();
    for _ in 0..WORKERS {
        let (pool, issuer) = (pool.clone(), issuer.clone());
        workers.push(tokio::spawn(async move {
            worker::run_due(&pool, &*issuer).await.unwrap()
        }));
    }
    let mut claimed_by_worker = Vec::new();
    for handle in workers {
        claimed_by_worker.push(handle.await.unwrap());
    }
    eprintln!("T2: certificados por worker: {claimed_by_worker:?}");
    assert_eq!(
        claimed_by_worker.iter().sum::<usize>(),
        CERTIFICATES,
        "cada certificado reivindicado uma vez"
    );
    assert!(
        claimed_by_worker.iter().filter(|n| **n > 0).count() > 1,
        "com um único worker ativo o teste não forçou contenção"
    );

    {
        let calls = issuer.calls.lock().unwrap();
        for id in &ids {
            assert_eq!(
                calls.get(id).copied(),
                Some(1),
                "certificado {id} emitido exatamente uma vez"
            );
        }
        assert_eq!(calls.len(), CERTIFICATES);
    }
    let (active, released, clean, scheduled): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE status = 'active'), \
                count(*) FILTER (WHERE lease_owner IS NULL AND lease_until IS NULL), \
                count(*) FILTER (WHERE attempts = 0 AND last_error IS NULL \
                                   AND cert_chain_pem = 'cadeia do emissor falso'), \
                count(*) FILTER (WHERE renew_after = not_after - (not_after - not_before) / 3) \
         FROM certificates",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let total = CERTIFICATES as i64;
    assert_eq!(
        (active, released, clean, scheduled),
        (total, total, total, total)
    );
    assert_eq!(
        config_version(&pool).await - version_before,
        total,
        "a versão avança uma vez por emissão"
    );

    let audit: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT action, count(*), count(DISTINCT config_version) FROM audit_log \
         WHERE actor = 'system:acme' AND entity_type = 'certificate' GROUP BY action ORDER BY action",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let half = total / 2;
    assert_eq!(
        audit,
        vec![
            ("issue".to_owned(), half, half),
            ("renew".to_owned(), half, half)
        ],
        "uma linha de auditoria por emissão, com versão própria"
    );

    // Troca de dono: o primeiro worker reivindica com lease de 2 s e para sem finalizar.
    let abandoned = seed_due_certificate(&pool, "abandonado", false).await;
    let (first_attempt, second_attempt) = (Uuid::new_v4(), Uuid::new_v4());
    let first_job = worker::claim_one(&pool, first_attempt, 2)
        .await
        .unwrap()
        .expect("primeira reivindicação");
    assert_eq!(first_job.id, abandoned);
    assert!(
        worker::claim_one(&pool, second_attempt, 600)
            .await
            .unwrap()
            .is_none(),
        "com o lease em vigor ninguém mais reivindica"
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    let second_job = worker::claim_one(&pool, second_attempt, 600)
        .await
        .unwrap()
        .expect("segunda reivindicação");
    assert_eq!(second_job.id, abandoned);

    let version_before = config_version(&pool).await;
    let finished = worker::finish_ok(&pool, &second_job, second_attempt, &FakeIssuer::issued())
        .await
        .unwrap();
    assert_eq!(finished, Finish::Recorded);
    assert_eq!(config_version(&pool).await, version_before + 1);

    let late = worker::finish_ok(&pool, &first_job, first_attempt, &FakeIssuer::issued())
        .await
        .unwrap();
    assert_eq!(
        late,
        Finish::LeaseLost,
        "o finish_ok tardio altera zero linhas"
    );
    let late_err = worker::finish_err(&pool, &first_job, first_attempt, &IssueError::Timeout(480))
        .await
        .unwrap();
    assert_eq!(
        late_err,
        Finish::LeaseLost,
        "o finish_err tardio altera zero linhas"
    );
    assert_eq!(
        config_version(&pool).await,
        version_before + 1,
        "o resultado tardio não avança a versão"
    );
    let (row_version, attempts, last_error): (i32, i32, Option<String>) =
        sqlx::query_as("SELECT row_version, attempts, last_error FROM certificates WHERE id = $1")
            .bind(abandoned)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (row_version, attempts, last_error),
        (2, 0, None),
        "só o segundo dono alterou a linha"
    );

    check.finish().await;
}

/// T3 — duas cópias da gestão no mesmo banco: a mutação feita por uma acorda o long-poll
/// preso na outra.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t3_two_manager_copies_propagate_versions() {
    if !docker_or_skip("t3_two_manager_copies_propagate_versions") {
        return;
    }
    const ROUNDS: i64 = 20;

    let db = TestDb::new().await;
    let check = EngineCheck::begin(&db.pool).await;
    let admin = seed_user(&db, "admin@t3.test", "admin").await;
    let (_edge_id, token) = seed_edge(&db, "edge-t3").await;
    let copy_a = independent_copy(&db).await;
    let copy_b = Arc::new(independent_copy(&db).await);

    let created = copy_a
        .post("/api/v1/pools", &admin.session, json!({
            "name": "t3", "algorithm": "round_robin",
            "targets": [ { "address": STABLE_TARGET, "weight": 1, "enabled": true } ],
            "upstream_tls": null,
            "health_check": { "kind": "none" },
            "timeouts": { "connect_ms": 5000, "read_ms": 60000, "write_ms": 60000, "idle_ms": 60000 }
        }))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    let pool_id = created.json["id"].as_str().unwrap().to_owned();

    for round in 0..ROUNDS {
        let have: i64 = sqlx::query_scalar("SELECT version FROM config_state")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        let (poller, poll_token) = (copy_b.clone(), token.clone());
        let poll = tokio::spawn(async move {
            let path = format!("/edge/v1/snapshot?have={have}&wait=10");
            poller
                .edge(Method::GET, &path, Some(&poll_token), None)
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !poll.is_finished(),
            "rodada {round}: o long-poll respondeu antes da mutação"
        );

        let mutated_at = Instant::now();
        let body = json!({ "address": STABLE_TARGET, "enabled": round % 2 == 0 });
        let mutated = copy_a
            .patch(
                &format!("/api/v1/pools/{pool_id}/targets"),
                &admin.session,
                body,
            )
            .await;
        assert_eq!(mutated.status, StatusCode::OK, "{:?}", mutated.json);

        let resp = poll.await.unwrap();
        let elapsed = mutated_at.elapsed();
        assert_eq!(resp.status, StatusCode::OK, "rodada {round}");
        assert_eq!(
            resp.json["version"],
            have + 1,
            "rodada {round}: versão seguinte"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "rodada {round}: a cópia B levou {elapsed:?}"
        );
    }

    check.finish().await;
}

/// T4 — último admin: dois admins ativos tentam, ao mesmo tempo, desabilitar um ao outro.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t4_last_admin_survives_mutual_disable() {
    if !docker_or_skip("t4_last_admin_survives_mutual_disable") {
        return;
    }
    const ROUNDS: usize = 50;

    let db = TestDb::new().await;
    let check = EngineCheck::begin(&db.pool).await;
    let app = Arc::new(common::app(&db).await);
    let first = seed_user(&db, "primeiro@t4.test", "admin").await;
    let second = seed_user(&db, "segundo@t4.test", "admin").await;

    for round in 0..ROUNDS {
        sqlx::query("UPDATE users SET disabled = false")
            .execute(&db.pool)
            .await
            .unwrap();
        let first_session = seed_session(&db, first.id).await;
        let second_session = seed_session(&db, second.id).await;

        let disable = |session: String, target: Uuid| {
            let app = app.clone();
            tokio::spawn(async move {
                app.patch(
                    &format!("/api/v1/users/{target}"),
                    &session,
                    json!({ "disabled": true }),
                )
                .await
            })
        };
        let (a, b) = tokio::join!(
            disable(first_session, second.id),
            disable(second_session, first.id)
        );
        let (a, b) = (a.unwrap(), b.unwrap());

        let succeeded = [&a, &b]
            .iter()
            .filter(|r| r.status == StatusCode::OK)
            .count();
        assert_eq!(
            succeeded, 1,
            "rodada {round}: exatamente uma requisição tem sucesso ({} e {})",
            a.status, b.status
        );
        for resp in [&a, &b] {
            assert!(
                matches!(
                    resp.status,
                    StatusCode::OK | StatusCode::CONFLICT | StatusCode::UNAUTHORIZED
                ),
                "rodada {round}: resposta inesperada {} {:?}",
                resp.status,
                resp.json
            );
        }
        let active: i64 =
            sqlx::query_scalar("SELECT count(*) FROM users WHERE role = 'admin' AND NOT disabled")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(active, 1, "rodada {round}: resta um admin ativo");
    }

    check.finish().await;
}

/// Código SQLSTATE de um erro do banco; `None` quando o erro não veio do motor.
///
/// Não modifica o argumento.
fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|db| db.code())
        .map(|code| code.into_owned())
}

/// Resultado de um escritor de T5: mutações aceitas, tempos de espera por bloqueio
/// esgotados (`55P03`) e demais erros, descritos.
#[derive(Default)]
struct Http01Outcome {
    accepted: i64,
    lock_timeouts: i64,
    unexpected: Vec<String>,
}

impl Http01Outcome {
    /// Contabiliza um erro do banco devolvido por `publish` ou `clear`.
    ///
    /// Modifica só a instância.
    fn storage_error(&mut self, operation: &str, err: &sqlx::Error) {
        if sqlstate(err).as_deref() == Some("55P03") {
            self.lock_timeouts += 1;
        }
        self.unexpected.push(format!("{operation}: {err:?}"));
    }
}

/// T5 — versões do HTTP-01 sob contenção: 8 escritores × 30 mutações misturando
/// publicação e limpeza de respostas HTTP-01 com atualização de pools, sobre
/// `config_state`, `acme_http01`, `pools` e `audit_log`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn t5_http01_versions_are_audited() {
    if !docker_or_skip("t5") {
        return;
    }
    const WRITERS: usize = 8;
    const MUTATIONS: usize = 30;
    const CERTIFICATES: usize = 8;

    let db = TestDb::new().await;
    let check = EngineCheck::begin(&db.pool).await;
    let pool = db.pool.clone();
    let actor = Actor::system("t5");

    let mut pool_ids = Vec::new();
    for i in 0..2 {
        let created = pools::create(
            &pool,
            &actor,
            &pool_input(&format!("pool-{i}"), "10.0.9.1:80", None),
        )
        .await
        .unwrap();
        pool_ids.push(created.id);
    }
    let mut certificate_ids = Vec::new();
    for i in 0..CERTIFICATES {
        certificate_ids.push(seed_due_certificate(&pool, &format!("t5-cert-{i}"), false).await);
    }

    let (pool_ids, certificate_ids) = (Arc::new(pool_ids), Arc::new(certificate_ids));
    let mut writers = Vec::new();
    for writer in 0..WRITERS {
        let (pool, actor) = (
            pool.clone(),
            Actor::system(&format!("t5-escritor-{writer}")),
        );
        let (pool_ids, certificate_ids) = (pool_ids.clone(), certificate_ids.clone());
        writers.push(tokio::spawn(async move {
            let mut outcome = Http01Outcome::default();
            for mutation in 0..MUTATIONS {
                let kind = rand::random_range(0..100);
                let certificate_id = certificate_ids[rand::random_range(0..certificate_ids.len())];
                if kind < 50 {
                    let response = Http01Response {
                        token: format!("t5-{writer}-{mutation}"),
                        key_authorization: format!("t5-{writer}-{mutation}.chave"),
                    };
                    match http01::publish(&pool, certificate_id, &[response], Duration::ZERO).await
                    {
                        Ok(_) | Err(Http01Error::NoneOnline | Http01Error::NotApplied { .. }) => {
                            outcome.accepted += 1
                        }
                        Err(Http01Error::Storage(err)) => outcome.storage_error("publish", &err),
                    }
                } else if kind < 75 {
                    match http01::clear(&pool, certificate_id).await {
                        Ok(_) => outcome.accepted += 1,
                        Err(err) => outcome.storage_error("clear", &err),
                    }
                } else {
                    let pool_id = pool_ids[rand::random_range(0..pool_ids.len())];
                    let current = pools::get(&pool, pool_id).await.unwrap();
                    let second = format!(
                        "10.0.{}.{}:80",
                        rand::random_range(1..250),
                        rand::random_range(1..250)
                    );
                    let input = pool_input(&current.name, &second, Some(current.row_version));
                    match pools::update(&pool, &actor, pool_id, &input).await {
                        Ok(_) | Err(ApiError::Conflict(_)) => outcome.accepted += 1,
                        Err(err) => {
                            if matches!(err, ApiError::Unavailable(_)) {
                                outcome.lock_timeouts += 1;
                            }
                            outcome
                                .unexpected
                                .push(format!("pool {}: {err:?}", err.code()));
                        }
                    }
                }
            }
            outcome
        }));
    }

    let (mut accepted, mut lock_timeouts, mut unexpected) = (0_i64, 0_i64, Vec::new());
    for writer in writers {
        let outcome = writer.await.unwrap();
        accepted += outcome.accepted;
        lock_timeouts += outcome.lock_timeouts;
        unexpected.extend(outcome.unexpected);
    }
    eprintln!(
        "T5: {accepted} mutações aceitas, {} erros",
        unexpected.len()
    );
    assert_eq!(
        lock_timeouts, 0,
        "nenhum 55P03 (espera por bloqueio esgotada)"
    );
    assert!(
        unexpected.is_empty(),
        "erros fora dos aceitos: {unexpected:?}"
    );

    let version = config_version(&pool).await;
    let (distinct, min, max): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(DISTINCT config_version), min(config_version), max(config_version) \
         FROM audit_log WHERE config_version IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (distinct, min, max),
        (version, 1, version),
        "toda versão de 1 a N tem auditoria"
    );

    let http01_actions: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT action FROM audit_log \
         WHERE entity_type = 'acme_http01' AND actor = 'system:acme' ORDER BY action",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        http01_actions,
        vec!["create".to_owned(), "delete".to_owned()],
        "publicação e limpeza do HTTP-01 auditadas com o autor system:acme"
    );

    check.finish().await;
}

/// Janela de tráfego de 60 s com um item por host de `hosts`, cada um com `ok` respostas
/// 2xx.
fn t6_window(boot_id: Uuid, seq: u64, hosts: &[&str], ok: u64) -> Value {
    let mut histogram = vec![0_u64; traffic::HISTOGRAM_LEN];
    histogram[4] = ok;
    let hosts: Vec<Value> = hosts
        .iter()
        .map(|host| {
            json!({
                "host": host,
                "by_class": [0, ok, 0, 0, 0, 0],
                "bytes_sent": ok * 10,
                "total_ms": histogram,
                "upstream_ms": histogram
            })
        })
        .collect();
    json!({ "boot_id": boot_id, "seq": seq, "duration_secs": 60, "hosts": hosts })
}

/// T6 — tráfego com reentrega e poda: 4 instâncias × 50 lotes, cada lote enviado ao mesmo
/// tempo às duas cópias da gestão, enquanto 2 tarefas podam e 2 consultam o painel.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn t6_traffic_is_recorded_exactly_once() {
    if !docker_or_skip("t6") {
        return;
    }
    const EDGES: usize = 4;
    const BATCHES: u64 = 50;
    const OLD_ROWS: i64 = 200;
    const HOSTS: [&str; 3] = ["a.t6.test", "b.t6.test", "c.t6.test"];

    let db = TestDb::new().await;
    let check = EngineCheck::begin(&db.pool).await;
    let mut edges = Vec::new();
    for i in 0..EDGES {
        edges.push(seed_edge(&db, &format!("edge-t6-{i}")).await);
    }
    let edge_ids: Vec<Uuid> = edges.iter().map(|(id, _)| *id).collect();
    sqlx::query(
        "INSERT INTO edge_traffic (edge_id, boot_id, seq, host, bucket_at, duration_secs, \
           s1xx, s2xx, s3xx, s4xx, s5xx, no_response, bytes_sent, total_ms, upstream_ms) \
         SELECT ($1::uuid[])[1 + i % 4], gen_random_uuid(), i, 'velho.t6.test', \
           now() - interval '8 days', 60, 0, 1, 0, 0, 0, 0, 0, \
           array_fill(0::bigint, ARRAY[15]), array_fill(0::bigint, ARRAY[15]) \
         FROM generate_series(1, $2::bigint) AS i",
    )
    .bind(&edge_ids)
    .bind(OLD_ROWS)
    .execute(&db.pool)
    .await
    .unwrap();

    let copy_a = Arc::new(independent_copy(&db).await);
    let copy_b = Arc::new(independent_copy(&db).await);
    let stop = Arc::new(AtomicBool::new(false));

    let mut pruners = Vec::new();
    for copy in [&copy_a, &copy_b] {
        let (pool, stop) = (copy.state.db.clone(), stop.clone());
        pruners.push(tokio::spawn(async move {
            let (mut deleted, mut errors) = (0_u64, Vec::new());
            while !stop.load(Ordering::Relaxed) {
                match traffic::prune(&pool).await {
                    Ok(n) => deleted += n,
                    Err(err) => errors.push(format!("prune: {err}")),
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            (deleted, errors)
        }));
    }
    let mut readers = Vec::new();
    for copy in [&copy_a, &copy_b] {
        let (pool, stop) = (copy.state.db.clone(), stop.clone());
        readers.push(tokio::spawn(async move {
            let (mut reads, mut errors) = (0_u64, Vec::new());
            let filter = TrafficFilter {
                range: TrafficRange::Hour,
                host: None,
                edge_id: None,
            };
            while !stop.load(Ordering::Relaxed) {
                match traffic::query(&pool, &filter).await {
                    Ok(out) if out.points.len() == 60 => reads += 1,
                    Ok(out) => errors.push(format!("query: {} pontos", out.points.len())),
                    Err(err) => errors.push(format!("query: {err:?}")),
                }
            }
            (reads, errors)
        }));
    }

    let mut writers = Vec::new();
    for (edge_id, token) in edges.clone() {
        let (copy_a, copy_b) = (copy_a.clone(), copy_b.clone());
        writers.push(tokio::spawn(async move {
            let boot_id = Uuid::new_v4();
            let mut next_seq = 0_u64;
            let mut sent: HashMap<(u64, &str), u64> = HashMap::new();
            let mut statuses = Vec::new();
            let mut previous: Option<Value> = None;
            for _ in 0..BATCHES {
                let mut windows = Vec::new();
                if let Some(window) = previous.take().filter(|_| rand::random_bool(0.5)) {
                    windows.push(window);
                }
                for _ in 0..rand::random_range(1..=3) {
                    let ok = rand::random_range(1..100_u64);
                    for host in HOSTS {
                        sent.insert((next_seq, host), ok);
                    }
                    let window = t6_window(boot_id, next_seq, &HOSTS, ok);
                    previous = Some(window.clone());
                    windows.push(window);
                    next_seq += 1;
                }
                let body = json!({
                    "schema": 1, "applied_version": 0, "pools": [], "stream_errors": [],
                    "apply_errors": [], "traffic": windows
                });
                let (a, b) = tokio::join!(
                    copy_a.edge(
                        Method::POST,
                        "/edge/v1/status",
                        Some(&token),
                        Some(body.clone())
                    ),
                    copy_b.edge(Method::POST, "/edge/v1/status", Some(&token), Some(body)),
                );
                statuses.push((a.status, a.json));
                statuses.push((b.status, b.json));
            }
            (edge_id, sent, statuses)
        }));
    }

    let (mut expected_rows, mut expected_ok, mut bad_statuses) = (0_i64, 0_i64, Vec::new());
    for writer in writers {
        let (edge_id, sent, statuses) = writer.await.unwrap();
        expected_rows += i64::try_from(sent.len()).unwrap();
        expected_ok += sent
            .values()
            .map(|ok| i64::try_from(*ok).unwrap())
            .sum::<i64>();
        bad_statuses.extend(
            statuses
                .into_iter()
                .filter(|(status, _)| *status != StatusCode::NO_CONTENT)
                .map(|(status, json)| format!("{edge_id}: {status} {json}")),
        );
    }
    // Uma passada da poda depois da carga garante que as linhas antigas foram vistas.
    stop.store(true, Ordering::Relaxed);
    let (mut deleted, mut side_errors, mut reads) = (0_u64, Vec::new(), 0_u64);
    for pruner in pruners {
        let (n, errors) = pruner.await.unwrap();
        deleted += n;
        side_errors.extend(errors);
    }
    deleted += traffic::prune(&db.pool).await.unwrap();
    for reader in readers {
        let (n, errors) = reader.await.unwrap();
        reads += n;
        side_errors.extend(errors);
    }
    eprintln!(
        "T6: {expected_rows} linhas novas esperadas, {deleted} apagadas pela poda, {reads} consultas"
    );

    assert!(
        bad_statuses.is_empty(),
        "todo envio responde 204 (um 55P03 viraria 503): {bad_statuses:?}"
    );
    assert!(
        side_errors.is_empty(),
        "poda e consulta sem erro: {side_errors:?}"
    );
    let (rows, distinct, ok): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), count(DISTINCT (edge_id, boot_id, seq, host)), \
                coalesce(sum(s2xx), 0)::bigint \
         FROM edge_traffic WHERE host <> 'velho.t6.test'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        rows, expected_rows,
        "uma linha por (janela, host) distinto enviado"
    );
    assert_eq!(distinct, rows, "nenhuma chave repetida");
    assert_eq!(
        ok, expected_ok,
        "a soma de 2xx conta cada janela uma vez só"
    );
    let old: i64 =
        sqlx::query_scalar("SELECT count(*) FROM edge_traffic WHERE host = 'velho.t6.test'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(old, 0, "as linhas antigas sumiram");
    assert_eq!(
        deleted,
        u64::try_from(OLD_ROWS).unwrap(),
        "a poda apagou só as linhas antigas"
    );

    check.finish().await;
}

/// Pools de T7 por posição: o `id` atual e se um escritor está apagando e recriando o
/// pool daquela posição.
type T7Slots = Mutex<Vec<(Uuid, bool)>>;

/// Resultado de um escritor de T7: mutações `Ok` e erros aceitos, por tipo.
#[derive(Default)]
struct T7Outcome {
    ok: i64,
    conflicts: i64,
    in_use: i64,
    missing_pool: i64,
    unexpected: Vec<String>,
}

impl T7Outcome {
    /// Contabiliza o resultado de uma mutação; `accept_in_use` aceita `in_use` (exclusão de
    /// pool) e `accept_missing_pool` aceita validação em `rules.{i}.action.pool_id`
    /// (substituição de regras). Devolve o valor em caso de sucesso.
    fn record<T>(
        &mut self,
        result: Result<T, ApiError>,
        accept_in_use: bool,
        accept_missing_pool: bool,
    ) -> Option<T> {
        match result {
            Ok(value) => {
                self.ok += 1;
                return Some(value);
            }
            Err(ApiError::Conflict(_)) => self.conflicts += 1,
            Err(ApiError::InUse(_)) if accept_in_use => self.in_use += 1,
            Err(ApiError::Validation { fields, .. })
                if accept_missing_pool
                    && fields.len() == 1
                    && fields.keys().all(|k| {
                        k.strip_prefix("rules.")
                            .and_then(|rest| rest.strip_suffix(".action.pool_id"))
                            .is_some_and(|i| i.parse::<usize>().is_ok())
                    }) =>
            {
                self.missing_pool += 1;
            }
            Err(err) => self.unexpected.push(format!("{}: {err:?}", err.code())),
        }
        None
    }
}

/// Entrada de host de T7: redirecionamento como ação do host, as regras de proxy dadas e
/// o estado `enabled` dado.
fn t7_host_input(
    domain: &str,
    rules: Vec<(PathMatchKind, String, Uuid)>,
    enabled: bool,
    row_version: Option<i32>,
) -> HttpHostInput {
    let mut input = host_input(vec![domain.to_owned()], Uuid::nil(), true, row_version);
    input.action = HostAction::Redirect {
        target: "https://destino.t7.test".to_owned(),
        status: 302,
        preserve_path: true,
    };
    input.enabled = enabled;
    input.rules = rules
        .into_iter()
        .map(|(match_kind, path, pool_id)| PathRule {
            match_kind,
            path,
            action: HostAction::Proxy {
                pool_id,
                preserve_host: true,
            },
        })
        .collect();
    input
}

/// Sorteia de 0 a `max` regras de proxy com caminhos distintos e pools sorteados entre os
/// `id`s atuais de `slots`.
fn t7_random_rules(slots: &T7Slots, max: usize) -> Vec<(PathMatchKind, String, Uuid)> {
    let ids: Vec<Uuid> = slots.lock().unwrap().iter().map(|(id, _)| *id).collect();
    (0..rand::random_range(0..=max))
        .map(|i| {
            let kind = if rand::random_bool(0.5) {
                PathMatchKind::Exact
            } else {
                PathMatchKind::Prefix
            };
            (
                kind,
                format!("/r{i}"),
                ids[rand::random_range(0..ids.len())],
            )
        })
        .collect()
}

/// Lista as referências de um snapshot a pools ausentes dele: ação ou regra de proxy de
/// um host cujo `pool_id` não está em `pools`.
fn t7_incoherence(snapshot: &pms_contract::Snapshot) -> Vec<String> {
    let pools: std::collections::HashSet<Uuid> = snapshot.pools.iter().map(|p| p.id).collect();
    let mut missing = Vec::new();
    for host in &snapshot.http_hosts {
        let actions = std::iter::once(&host.action).chain(host.rules.iter().map(|r| &r.action));
        for action in actions {
            if let HostAction::Proxy { pool_id, .. } = action
                && !pools.contains(pool_id)
            {
                missing.push(format!(
                    "versão {}: host {} → pool {pool_id}",
                    snapshot.version, host.id
                ));
            }
        }
    }
    missing
}

/// T7 — regras de host sob contenção: 8 escritores × 40 mutações sobre `http_hosts`,
/// `http_host_rules` e `pools`, com 2 tarefas montando o snapshot em laço.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn t7_host_rules_stay_consistent() {
    if !docker_or_skip("t7") {
        return;
    }
    const WRITERS: usize = 8;
    const MUTATIONS: usize = 40;
    const POOLS: usize = 6;
    const HOSTS: usize = 5;
    const MAX_RULES: usize = 4;

    let db = TestDb::new().await;
    let check = EngineCheck::begin(&db.pool).await;
    let deadlocks_before = deadlocks(&db.pool).await;
    let pool = db.pool.clone();
    let actor = Actor::system("t7");

    let mut slots = Vec::new();
    for i in 0..POOLS {
        let input = pool_input(&format!("t7-pool-{i}"), "10.0.9.1:80", None);
        slots.push((
            pools::create(&pool, &actor, &input).await.unwrap().id,
            false,
        ));
    }
    let initial: Vec<Uuid> = slots.iter().map(|(id, _)| *id).collect();
    let slots: Arc<T7Slots> = Arc::new(Mutex::new(slots));
    let mut host_ids = Vec::new();
    for i in 0..HOSTS {
        let rules = vec![
            (PathMatchKind::Exact, "/r0".to_owned(), initial[i]),
            (
                PathMatchKind::Prefix,
                "/r1".to_owned(),
                initial[(i + 1) % POOLS],
            ),
        ];
        let input = t7_host_input(&format!("h{i}.t7.test"), rules, true, None);
        host_ids.push(http_hosts::create(&pool, &actor, &input).await.unwrap().id);
    }
    let setup_mutations = i64::try_from(POOLS + HOSTS).unwrap();
    let host_ids = Arc::new(host_ids);
    let recreated = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let mut builders = Vec::new();
    for _ in 0..2 {
        let (pool, stop) = (pool.clone(), stop.clone());
        builders.push(tokio::spawn(async move {
            let (mut built, mut problems) = (0_u64, Vec::new());
            while !stop.load(Ordering::Relaxed) {
                match pms_manager::snapshot::build_snapshot(&pool, &common::MASTER_KEY).await {
                    Ok(snapshot) => {
                        built += 1;
                        problems.extend(t7_incoherence(&snapshot));
                    }
                    Err(err) => problems.push(format!("build_snapshot: {err:?}")),
                }
            }
            (built, problems)
        }));
    }

    let mut writers = Vec::new();
    for writer in 0..WRITERS {
        let (pool, actor) = (
            pool.clone(),
            Actor::system(&format!("t7-escritor-{writer}")),
        );
        let (slots, host_ids, recreated) = (slots.clone(), host_ids.clone(), recreated.clone());
        writers.push(tokio::spawn(async move {
            let mut outcome = T7Outcome::default();
            for _ in 0..MUTATIONS {
                let kind = rand::random_range(0..100);
                let host_id = host_ids[rand::random_range(0..host_ids.len())];
                if kind < 60 {
                    // Substituir as regras de um host, com o `row_version` lido antes.
                    let current = http_hosts::get(&pool, host_id).await.unwrap();
                    let input = t7_host_input(
                        &current.domains[0],
                        t7_random_rules(&slots, MAX_RULES),
                        current.enabled,
                        Some(current.row_version),
                    );
                    outcome.record(
                        http_hosts::update(&pool, &actor, host_id, &input).await,
                        false,
                        true,
                    );
                } else if kind < 80 {
                    // Apagar um pool e, se conseguir, recriá-lo com outro nome.
                    let index = rand::random_range(0..POOLS);
                    let claimed = {
                        let mut slots = slots.lock().unwrap();
                        let (id, busy) = &mut slots[index];
                        (!*busy).then(|| {
                            *busy = true;
                            *id
                        })
                    };
                    let Some(old_id) = claimed else {
                        continue;
                    };
                    let deleted = outcome
                        .record(pools::delete(&pool, &actor, old_id).await, true, false)
                        .is_some();
                    let new_id = if deleted {
                        let n = recreated.fetch_add(1, Ordering::Relaxed);
                        let input =
                            pool_input(&format!("t7-pool-{index}-{n}"), "10.0.9.1:80", None);
                        let created = pools::create(&pool, &actor, &input).await;
                        outcome.record(created, false, false).map(|p| p.id)
                    } else {
                        Some(old_id)
                    };
                    let mut slots = slots.lock().unwrap();
                    slots[index] = (new_id.unwrap_or(old_id), false);
                } else {
                    // Alternar `enabled` de um host, mantendo as regras lidas; um pool delas
                    // pode ter sido liberado e apagado depois da leitura.
                    let current = http_hosts::get(&pool, host_id).await.unwrap();
                    let rules = current
                        .rules
                        .iter()
                        .filter_map(|r| match r.action {
                            HostAction::Proxy { pool_id, .. } => {
                                Some((r.match_kind, r.path.clone(), pool_id))
                            }
                            HostAction::Redirect { .. } => None,
                        })
                        .collect();
                    let input = t7_host_input(
                        &current.domains[0],
                        rules,
                        !current.enabled,
                        Some(current.row_version),
                    );
                    outcome.record(
                        http_hosts::update(&pool, &actor, host_id, &input).await,
                        false,
                        true,
                    );
                }
            }
            outcome
        }));
    }

    let mut total = T7Outcome::default();
    for writer in writers {
        let outcome = writer.await.unwrap();
        total.ok += outcome.ok;
        total.conflicts += outcome.conflicts;
        total.in_use += outcome.in_use;
        total.missing_pool += outcome.missing_pool;
        total.unexpected.extend(outcome.unexpected);
    }
    stop.store(true, Ordering::Relaxed);
    let mut snapshots = 0_u64;
    let mut problems = Vec::new();
    for builder in builders {
        let (built, found) = builder.await.unwrap();
        snapshots += built;
        problems.extend(found);
    }

    assert!(
        total.unexpected.is_empty(),
        "erros fora dos aceitos: {:?}",
        total.unexpected
    );
    assert!(
        problems.is_empty(),
        "snapshot incoerente ou com erro: {problems:?}"
    );
    assert!(
        snapshots > 0,
        "nenhum snapshot foi construído durante o caso"
    );
    assert!(
        total.conflicts + total.in_use > 0,
        "sem conflito nem pool em uso o teste não forçou contenção"
    );

    let gaps: Vec<(Uuid, i64, i32, i32)> = sqlx::query_as(
        "SELECT host_id, count(*), min(position), max(position) FROM http_host_rules \
         GROUP BY host_id HAVING min(position) <> 0 OR max(position) <> count(*) - 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(gaps.is_empty(), "posições com buraco: {gaps:?}");
    let dangling: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM http_host_rules r \
         WHERE r.kind = 'proxy' AND NOT EXISTS (SELECT 1 FROM pools p WHERE p.id = r.pool_id)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(dangling, 0, "regra de proxy aponta para pool inexistente");
    let rules: i64 = sqlx::query_scalar("SELECT count(*) FROM http_host_rules")
        .fetch_one(&pool)
        .await
        .unwrap();

    let expected_version = setup_mutations + total.ok;
    let version = config_version(&pool).await;
    assert_eq!(
        version, expected_version,
        "a versão avança uma vez por mutação que retornou Ok"
    );
    let (distinct, min, max): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(DISTINCT config_version), min(config_version), max(config_version) \
         FROM audit_log WHERE config_version IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (distinct, min, max),
        (expected_version, 1, expected_version),
        "ao menos uma linha de auditoria por versão de 1 a N"
    );

    tokio::time::sleep(Duration::from_secs(2)).await;
    let deadlocks_after = deadlocks(&pool).await;
    eprintln!(
        "T7: {} mutações Ok, {} conflitos, {} in_use, {} validações de pool apagado, \
         {} pools recriados, {} regras no fim, {snapshots} snapshots coerentes, versão {version}, \
         deadlocks antes {deadlocks_before} depois {deadlocks_after}",
        total.ok,
        total.conflicts,
        total.in_use,
        total.missing_pool,
        recreated.load(Ordering::Relaxed),
        rules,
    );
    check.finish().await;
}

/// Commit de [`ConfigTx`] sem evento de auditoria: falha e a versão não avança.
#[tokio::test]
async fn config_tx_commit_without_audit_fails() {
    if !docker_or_skip("config_tx_commit_without_audit_fails") {
        return;
    }
    let db = TestDb::new().await;
    let before = config_version(&db.pool).await;

    let tx = ConfigTx::begin(&db.pool, &Actor::system("teste"))
        .await
        .unwrap();
    let result = tx.commit().await;

    assert!(
        matches!(result, Err(sqlx::Error::Protocol(_))),
        "commit sem auditoria devolve erro de protocolo; veio {result:?}"
    );
    assert_eq!(
        config_version(&db.pool).await,
        before,
        "a versão não avança"
    );
}

/// Resultado de um escritor de T8.
#[derive(Default)]
struct T8Outcome {
    moves: i64,
    confirms: i64,
    stale: i64,
    raced_confirms: i64,
    unexpected: Vec<String>,
}

/// Endereço `A` semeado no preparo de T8 para o host `i`, quando `i` é par.
fn t8_seeded_a(i: usize) -> Option<String> {
    i.is_multiple_of(2).then(|| format!("203.0.113.{}", i + 1))
}

/// Estado observável de T8: linhas de `tunnel_dns` e registros da Cloudflare falsa.
async fn t8_fingerprint(
    pool: &PgPool,
    fake: &FakeCloudflare,
    names: &[String],
) -> (
    Vec<(String, Uuid, String)>,
    Vec<Vec<(String, String, bool)>>,
) {
    let rows: Vec<(String, Uuid, String)> =
        sqlx::query_as("SELECT hostname, tunnel_id, state FROM tunnel_dns ORDER BY hostname")
            .fetch_all(pool)
            .await
            .unwrap();
    (rows, names.iter().map(|n| fake.records_of(n)).collect())
}

/// T8 — túneis com lease e nova tentativa: 4 trabalhadores sincronizam 6 túneis, com
/// carência 0, contra uma Cloudflare falsa que falha uma chamada em cada cinco, enquanto 4
/// escritores trocam o túnel de 12 hosts e confirmam os nomes à espera; depois, um lease
/// abandonado troca de dono.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn t8_tunnels_converge_exactly_once() {
    if !docker_or_skip("t8") {
        return;
    }
    const WORKERS: usize = 4;
    const WRITERS: usize = 4;
    const TUNNELS: usize = 6;
    const HOSTS: usize = 12;
    const RUN: Duration = Duration::from_secs(20);
    const MAX_ROUNDS: usize = 400;

    let db = TestDb::new().await;
    let check = EngineCheck::begin(&db.pool).await;
    let deadlocks_before = deadlocks(&db.pool).await;
    let pool = db.pool.clone();
    let actor = Actor::system("t8");

    let credential: Uuid = sqlx::query_scalar(
        "INSERT INTO dns_credentials (name, provider, secret_enc) \
         VALUES ('t8', 'cloudflare', '\\x00') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let pool_id = pools::create(&pool, &actor, &pool_input("t8-pool", "10.0.9.1:80", None))
        .await
        .unwrap()
        .id;
    let mut tunnel_ids = Vec::new();
    for i in 0..TUNNELS {
        let input = TunnelCreate {
            name: format!("t8-tunel-{i}"),
            dns_credential_id: credential,
        };
        tunnel_ids.push(tunnels::create(&pool, &actor, &input).await.unwrap().id);
    }
    let fake = FakeCloudflare::new();
    let names: Vec<String> = (0..HOSTS)
        .map(|i| format!("h{i}.t8.exemplo.test"))
        .collect();
    let mut host_ids = Vec::new();
    for (i, name) in names.iter().enumerate() {
        if let Some(address) = t8_seeded_a(i) {
            fake.seed_record("A", name, &address, false);
        }
        let mut input = host_input(vec![name.clone()], pool_id, true, None);
        input.tunnel_id = (i % 3 != 2).then(|| tunnel_ids[i % TUNNELS]);
        host_ids.push(http_hosts::create(&pool, &actor, &input).await.unwrap().id);
    }
    fake.fail_every.store(5, Ordering::Relaxed);
    let tunnel_ids = Arc::new(tunnel_ids);
    let host_ids = Arc::new(host_ids);
    let stop = Arc::new(AtomicBool::new(false));

    let monitor = {
        let (pool, stop) = (pool.clone(), stop.clone());
        tokio::spawn(async move {
            let mut storage_errors = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                let errors: Vec<String> = sqlx::query_scalar(
                    "SELECT last_error FROM tunnels WHERE last_error IS NOT NULL \
                     UNION ALL SELECT last_error FROM tunnel_dns WHERE last_error IS NOT NULL",
                )
                .fetch_all(&pool)
                .await
                .unwrap();
                storage_errors.extend(
                    errors
                        .into_iter()
                        .filter(|e| !e.contains("falha provocada")),
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            storage_errors
        })
    };

    let mut workers = Vec::new();
    for _ in 0..WORKERS {
        let copy = db::connect(&db.url, 5).await.unwrap();
        let (stop, source) = (stop.clone(), fake.source());
        workers.push(tokio::spawn(async move {
            let mut claimed = 0_usize;
            while !stop.load(Ordering::Relaxed) {
                let n = tunnel_worker::run_due(&copy, &common::MASTER_KEY, &source, 0)
                    .await
                    .expect("reivindicação sem erro do banco");
                claimed += n;
                if n == 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            claimed
        }));
    }

    let mut writers = Vec::new();
    for writer in 0..WRITERS {
        let (pool, stop) = (pool.clone(), stop.clone());
        let (tunnel_ids, host_ids) = (tunnel_ids.clone(), host_ids.clone());
        let actor = Actor::system(&format!("t8-escritor-{writer}"));
        writers.push(tokio::spawn(async move {
            let mut outcome = T8Outcome::default();
            while !stop.load(Ordering::Relaxed) {
                if rand::random_range(0..100) < 70 {
                    let host_id = host_ids[rand::random_range(0..host_ids.len())];
                    let current = http_hosts::get(&pool, host_id).await.unwrap();
                    let mut input =
                        host_input(current.domains, pool_id, true, Some(current.row_version));
                    let choice = rand::random_range(0..=tunnel_ids.len());
                    input.tunnel_id = tunnel_ids.get(choice).copied();
                    match http_hosts::update(&pool, &actor, host_id, &input).await {
                        Ok(_) => outcome.moves += 1,
                        Err(ApiError::Conflict(_)) => outcome.stale += 1,
                        Err(err) => outcome.unexpected.push(format!("update: {err:?}")),
                    }
                } else {
                    let waiting: Vec<(Uuid, String)> = sqlx::query_as(
                        "SELECT tunnel_id, hostname FROM tunnel_dns \
                         WHERE state = 'needs_confirmation'",
                    )
                    .fetch_all(&pool)
                    .await
                    .unwrap();
                    if waiting.is_empty() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    }
                    let (tunnel_id, hostname) = &waiting[rand::random_range(0..waiting.len())];
                    let input = DnsConfirm {
                        hostname: hostname.clone(),
                    };
                    match tunnels::confirm_dns(&pool, &actor, *tunnel_id, &input).await {
                        Ok(_) => outcome.confirms += 1,
                        Err(ApiError::Validation { .. } | ApiError::NotFound) => {
                            outcome.raced_confirms += 1
                        }
                        Err(err) => outcome.unexpected.push(format!("confirm: {err:?}")),
                    }
                }
                tokio::time::sleep(Duration::from_millis(rand::random_range(0..20))).await;
            }
            outcome
        }));
    }

    tokio::time::sleep(RUN).await;
    stop.store(true, Ordering::Relaxed);
    let mut claimed_by_worker = Vec::new();
    for handle in workers {
        claimed_by_worker.push(handle.await.unwrap());
    }
    let mut totals = T8Outcome::default();
    for handle in writers {
        let outcome = handle.await.unwrap();
        totals.moves += outcome.moves;
        totals.confirms += outcome.confirms;
        totals.stale += outcome.stale;
        totals.raced_confirms += outcome.raced_confirms;
        totals.unexpected.extend(outcome.unexpected);
    }
    let mut storage_errors = monitor.await.unwrap();
    assert!(
        claimed_by_worker.iter().filter(|n| **n > 0).count() > 1,
        "com um único trabalhador ativo o teste não forçou contenção: {claimed_by_worker:?}"
    );

    // O sorteio pode terminar com todos os hosts no mesmo caso; estes dois garantem um nome
    // com túnel e um sem.
    for (host_id, tunnel) in [(host_ids[0], Some(tunnel_ids[0])), (host_ids[1], None)] {
        let current = http_hosts::get(&pool, host_id).await.unwrap();
        let mut input = host_input(current.domains, pool_id, true, Some(current.row_version));
        input.tunnel_id = tunnel;
        http_hosts::update(&pool, &actor, host_id, &input)
            .await
            .unwrap();
    }

    // Convergência: rodadas de 4 trabalhadores em paralelo, confirmando os nomes que ficaram
    // à espera, até 5 rodadas seguidas sem mudança em que cada túnel terminou ao menos uma
    // passada sem falha. A falha de uma chamada em cada cinco continua, e como cada rodada
    // faz 5 chamadas ou mais, quase toda rodada tem um túnel com falha.
    let source = fake.source();
    let mut previous = None;
    let mut stable_rounds = 0;
    let mut clean: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    let mut rounds = 0;
    let mut final_confirms = 0;
    loop {
        rounds += 1;
        if rounds > MAX_ROUNDS {
            let state: Vec<(Uuid, i32, Option<String>)> =
                sqlx::query_as("SELECT id, attempts, last_error FROM tunnels ORDER BY id")
                    .fetch_all(&pool)
                    .await
                    .unwrap();
            panic!(
                "T8 não convergiu em {MAX_ROUNDS} rodadas: túneis {state:?}; DNS {:?}",
                t8_fingerprint(&pool, &fake, &names).await
            );
        }
        sqlx::query("UPDATE tunnels SET next_attempt_at = now()")
            .execute(&pool)
            .await
            .unwrap();
        let mut round = Vec::new();
        for _ in 0..WORKERS {
            let (pool, source) = (pool.clone(), fake.source());
            round.push(tokio::spawn(async move {
                tunnel_worker::run_due(&pool, &common::MASTER_KEY, &source, 0)
                    .await
                    .unwrap()
            }));
        }
        for handle in round {
            handle.await.unwrap();
        }
        let waiting: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT tunnel_id, hostname FROM tunnel_dns WHERE state = 'needs_confirmation'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        for (tunnel_id, hostname) in &waiting {
            let input = DnsConfirm {
                hostname: hostname.clone(),
            };
            tunnels::confirm_dns(&pool, &actor, *tunnel_id, &input)
                .await
                .unwrap();
            final_confirms += 1;
        }
        let errors: Vec<String> = sqlx::query_scalar(
            "SELECT last_error FROM tunnels WHERE last_error IS NOT NULL \
             UNION ALL SELECT last_error FROM tunnel_dns WHERE last_error IS NOT NULL",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        storage_errors.extend(
            errors
                .into_iter()
                .filter(|e| !e.contains("falha provocada")),
        );
        let succeeded: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM tunnels WHERE attempts = 0")
            .fetch_all(&pool)
            .await
            .unwrap();
        let current = t8_fingerprint(&pool, &fake, &names).await;
        if waiting.is_empty() && previous.as_ref() == Some(&current) {
            stable_rounds += 1;
        } else {
            stable_rounds = 0;
            clean.clear();
        }
        clean.extend(succeeded);
        if stable_rounds >= 5 && clean.len() == TUNNELS {
            break;
        }
        previous = Some(current);
    }

    let calls: Vec<(&str, u64)> = common::fake_cf::OPERATIONS
        .iter()
        .map(|op| (*op, fake.calls(op)))
        .collect();
    eprintln!(
        "T8: reivindicações por trabalhador {claimed_by_worker:?}; trocas de túnel {}; \
         confirmações {} (+{final_confirms} na convergência); versões desatualizadas {}; \
         confirmações perdidas na corrida {}; rodadas de convergência {rounds}; \
         chamadas à Cloudflare falsa {calls:?}",
        totals.moves, totals.confirms, totals.stale, totals.raced_confirms
    );
    assert!(totals.unexpected.is_empty(), "{:?}", totals.unexpected);
    assert!(
        storage_errors.is_empty(),
        "erros de armazenamento na passada (55P03, deadlock): {storage_errors:?}"
    );
    assert!(
        totals.moves > 0 && totals.confirms > 0,
        "o teste não forçou mudanças"
    );

    let db_tunnels: Vec<(Uuid, Option<Uuid>)> =
        sqlx::query_as("SELECT id, cf_tunnel_id FROM tunnels ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    let created = fake.all_tunnels();
    for (id, cf) in &db_tunnels {
        let same_name: Vec<_> = created
            .iter()
            .filter(|t| t.name == format!("pms-{id}"))
            .collect();
        match cf {
            Some(cf) => {
                assert_eq!(same_name.len(), 1, "túnel {id} criado exatamente uma vez");
                assert_eq!(same_name[0].id, *cf);
            }
            None => assert!(same_name.is_empty(), "túnel {id} sem criação gravada"),
        }
    }
    assert_eq!(
        created.len(),
        db_tunnels.iter().filter(|(_, cf)| cf.is_some()).count(),
        "nenhum túnel extra na Cloudflare"
    );
    let cf_of: HashMap<Uuid, Uuid> = db_tunnels
        .iter()
        .filter_map(|(id, cf)| cf.map(|cf| (*id, cf)))
        .collect();

    let assigned: Vec<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT d.domain, h.tunnel_id FROM http_hosts h \
         JOIN http_host_domains d ON d.host_id = h.id ORDER BY d.domain",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let rows: Vec<(String, Uuid, String)> =
        sqlx::query_as("SELECT hostname, tunnel_id, state FROM tunnel_dns ORDER BY hostname")
            .fetch_all(&pool)
            .await
            .unwrap();
    let mut expected_rows = Vec::new();
    for (domain, tunnel) in &assigned {
        let index: usize = domain
            .trim_start_matches('h')
            .split('.')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let records = fake.records_of(domain);
        match tunnel {
            Some(tunnel) => {
                let cf = cf_of[tunnel];
                assert_eq!(
                    records,
                    vec![(
                        "CNAME".to_owned(),
                        pms_manager::tunnel::cname_target(cf),
                        true
                    )],
                    "{domain}: só o CNAME do túnel certo; tunnel_dns {rows:?}"
                );
                expected_rows.push((domain.clone(), *tunnel, "applied".to_owned()));
            }
            None => {
                let expected: Vec<(String, String, bool)> = t8_seeded_a(index)
                    .map(|a| vec![("A".to_owned(), a, false)])
                    .unwrap_or_default();
                assert_eq!(records, expected, "{domain}: registro anterior de volta");
            }
        }
    }
    assert_eq!(rows, expected_rows, "uma linha applied por nome com túnel");
    let not_exclusive: Vec<String> = sqlx::query_scalar(
        "SELECT hostname FROM tunnel_dns WHERE state = 'applied' AND NOT exclusive",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        not_exclusive.is_empty(),
        "com carência 0 todo nome applied está exclusive: {not_exclusive:?}"
    );
    let drains: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT tunnel_id, hostname FROM tunnel_drains ORDER BY hostname")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(drains.is_empty(), "nenhum escoamento restou: {drains:?}");
    let live = fake.live_tunnels();
    for (domain, tunnel) in &assigned {
        let listing: Vec<Uuid> = live
            .iter()
            .filter(|t| t.ingress.contains(domain))
            .map(|t| t.id)
            .collect();
        match tunnel {
            Some(tunnel) => assert_eq!(
                listing,
                vec![cf_of[tunnel]],
                "{domain}: na lista de nomes de exatamente um túnel, o certo"
            ),
            None => assert!(
                listing.is_empty(),
                "{domain}: fora de toda lista de nomes: {listing:?}"
            ),
        }
    }
    assert!(
        !expected_rows.is_empty() && expected_rows.len() < HOSTS,
        "o sorteio deixou nomes com e sem túnel: {}",
        expected_rows.len()
    );

    // Troca de dono: o primeiro reivindica com lease de 2 s e para sem concluir.
    fake.fail_every.store(0, Ordering::Relaxed);
    let target = tunnel_ids[0];
    sqlx::query("UPDATE tunnels SET next_attempt_at = now() WHERE id = $1")
        .bind(target)
        .execute(&pool)
        .await
        .unwrap();
    let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
    let abandoned = tunnel_worker::claim_one(&pool, first, 2)
        .await
        .unwrap()
        .expect("primeira reivindicação");
    assert_eq!(abandoned.id, target);
    assert!(
        tunnel_worker::claim_one(&pool, second, 300)
            .await
            .unwrap()
            .is_none(),
        "com o lease em vigor ninguém mais reivindica"
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    let taken = tunnel_worker::claim_one(&pool, second, 300)
        .await
        .unwrap()
        .expect("segunda reivindicação");
    assert_eq!(taken.id, target);
    let finished = tunnel_worker::process(&pool, &common::MASTER_KEY, &source, &taken, second, 0)
        .await
        .unwrap();
    assert_eq!(finished, TunnelFinish::Recorded);
    let late = tunnel_worker::finish_ok(&pool, &abandoned, first, Some("down"), 0)
        .await
        .unwrap();
    assert_eq!(
        late,
        TunnelFinish::LeaseLost,
        "o resultado tardio altera zero linhas"
    );
    let (status, owner): (Option<String>, Option<Uuid>) =
        sqlx::query_as("SELECT cf_status, lease_owner FROM tunnels WHERE id = $1")
            .bind(target)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((status.as_deref(), owner), (Some("healthy"), None));

    let deadlocks_after = deadlocks(&pool).await;
    eprintln!(
        "T8: pg_stat_database.deadlocks antes {deadlocks_before}, depois {deadlocks_after} \
         (lido antes da espera de publicação das estatísticas)"
    );
    check.finish().await;
    eprintln!(
        "T8: pg_stat_database.deadlocks depois da espera {}",
        deadlocks(&pool).await
    );
}

/// T8, promoção única: 2 trabalhadores disputam 3 túneis com carência de 2 s enquanto uma
/// tarefa adianta a próxima passada de todos a cada 20 ms; cada nome passa a `exclusive`
/// uma única vez (uma entrada de auditoria por nome), e só depois da carência.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t8_promotion_to_exclusive_happens_once() {
    if !docker_or_skip("t8_promotion_to_exclusive_happens_once") {
        return;
    }
    const WORKERS: usize = 2;
    const TUNNELS: usize = 3;
    const HOSTS: usize = 6;
    const GRACE_SECS: u32 = 2;
    const DEADLINE: Duration = Duration::from_secs(30);

    let db = TestDb::new().await;
    let check = EngineCheck::begin(&db.pool).await;
    let pool = db.pool.clone();
    let actor = Actor::system("t8-promocao");
    let credential: Uuid = sqlx::query_scalar(
        "INSERT INTO dns_credentials (name, provider, secret_enc) \
         VALUES ('t8p', 'cloudflare', '\\x00') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let pool_id = pools::create(&pool, &actor, &pool_input("t8p-pool", "10.0.9.2:80", None))
        .await
        .unwrap()
        .id;
    let mut tunnel_ids = Vec::new();
    for i in 0..TUNNELS {
        let input = TunnelCreate {
            name: format!("t8p-tunel-{i}"),
            dns_credential_id: credential,
        };
        tunnel_ids.push(tunnels::create(&pool, &actor, &input).await.unwrap().id);
    }
    let names: Vec<String> = (0..HOSTS)
        .map(|i| format!("p{i}.t8.exemplo.test"))
        .collect();
    for (i, name) in names.iter().enumerate() {
        let mut input = host_input(vec![name.clone()], pool_id, true, None);
        input.tunnel_id = Some(tunnel_ids[i % TUNNELS]);
        http_hosts::create(&pool, &actor, &input).await.unwrap();
    }
    let fake = FakeCloudflare::new();
    let stop = Arc::new(AtomicBool::new(false));

    let mut tasks = Vec::new();
    for _ in 0..WORKERS {
        let copy = db::connect(&db.url, 5).await.unwrap();
        let (stop, source) = (stop.clone(), fake.source());
        tasks.push(tokio::spawn(async move {
            let mut claimed = 0_usize;
            while !stop.load(Ordering::Relaxed) {
                claimed += tunnel_worker::run_due(&copy, &common::MASTER_KEY, &source, GRACE_SECS)
                    .await
                    .expect("reivindicação sem erro do banco");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            claimed
        }));
    }
    let nudger = {
        let (pool, stop) = (pool.clone(), stop.clone());
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                sqlx::query("UPDATE tunnels SET next_attempt_at = now()")
                    .execute(&pool)
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
    let started = Instant::now();
    loop {
        let (applied, exclusive): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE state = 'applied'), count(*) FILTER (WHERE exclusive) \
             FROM tunnel_dns",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if applied == HOSTS as i64 && exclusive == HOSTS as i64 {
            break;
        }
        assert!(
            started.elapsed() < DEADLINE,
            "a promoção não terminou: {applied} applied, {exclusive} exclusive"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Mais uma carência inteira de passadas disputadas, para que uma segunda promoção
    // indevida tivesse tempo de acontecer.
    tokio::time::sleep(Duration::from_secs(u64::from(GRACE_SECS) + 1)).await;
    stop.store(true, Ordering::Relaxed);
    nudger.await.unwrap();
    let mut claimed_by_worker = Vec::new();
    for task in tasks {
        claimed_by_worker.push(task.await.unwrap());
    }
    eprintln!("T8 promoção: reivindicações por trabalhador {claimed_by_worker:?}");
    assert!(
        claimed_by_worker.iter().all(|n| *n > 0),
        "os dois trabalhadores disputaram: {claimed_by_worker:?}"
    );

    for name in &names {
        let promotions: Vec<(bool,)> = sqlx::query_as(
            "SELECT a.at >= n.applied_at + make_interval(secs => $2) \
             FROM audit_log a JOIN tunnel_dns n ON n.hostname = $1 \
             WHERE a.entity_type = 'tunnel' AND a.action = 'update' \
               AND a.actor = 'system:tunnels' AND a.config_version IS NOT NULL \
               AND EXISTS (SELECT 1 FROM jsonb_array_elements(a.after->'hostnames') h \
                           WHERE h->>'hostname' = $1 AND (h->>'exclusive')::boolean) \
               AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(a.before->'hostnames') h \
                               WHERE h->>'hostname' = $1 AND (h->>'exclusive')::boolean)",
        )
        .bind(name)
        .bind(f64::from(GRACE_SECS))
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            promotions,
            vec![(true,)],
            "{name}: uma única promoção, depois da carência"
        );
    }
    let errors: Vec<String> = sqlx::query_scalar(
        "SELECT last_error FROM tunnels WHERE last_error IS NOT NULL \
         UNION ALL SELECT last_error FROM tunnel_dns WHERE last_error IS NOT NULL",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(errors.is_empty(), "{errors:?}");
    check.finish().await;
}
