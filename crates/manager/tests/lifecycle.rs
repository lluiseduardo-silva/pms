//! Testes do ciclo de vida do servidor de gestão contra um PostgreSQL 18 real: rotas de
//! saúde e desligamento do worker ACME.
//!
//! Execução: `cargo test -p pms-manager --test lifecycle -- --test-threads=1`.

mod common;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestDb, docker_or_skip, setup};
use pms_manager::acme::worker;
use pms_manager::acme::{IssueError, Issued, Issuer, Job, Published};
use sqlx::PgPool;
use tokio::sync::watch;
use uuid::Uuid;

/// Registro TXT que [`SlowIssuer`] diz ter publicado.
const SLOW_TXT: &str = "_acme-challenge.lento.test";

/// `/healthz` e `/readyz` respondem 200 com `ok\n` sem cookie de sessão.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotas_de_saude_respondem_sem_sessao() {
    if !docker_or_skip("rotas_de_saude_respondem_sem_sessao") {
        return;
    }
    let (_db, app, _admin) = setup().await;
    for path in ["/healthz", "/readyz"] {
        let resp = app
            .call(
                Request::builder()
                    .uri(path)
                    .body(Body::empty())
                    .expect("requisição"),
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK, "{path}");
        assert_eq!(resp.raw, b"ok\n", "{path}");
    }
}

/// Emissor que registra [`SLOW_TXT`] em `published` e depois dorme 60 s; conta as limpezas
/// e guarda o último `published` recebido nelas.
#[derive(Default)]
struct SlowIssuer {
    cleanups: AtomicU32,
    cleaned: Mutex<Option<Published>>,
}

#[async_trait]
impl Issuer for SlowIssuer {
    async fn issue(&self, _job: &Job, published: &mut Published) -> Result<Issued, IssueError> {
        published.txt_records.push(SLOW_TXT.to_owned());
        tokio::time::sleep(Duration::from_secs(60)).await;
        Err(IssueError::Ca(
            "o emissor lento não deveria terminar".to_owned(),
        ))
    }

    async fn cleanup(&self, _job: &Job, published: &Published) -> Result<(), IssueError> {
        self.cleanups.fetch_add(1, Ordering::SeqCst);
        *self.cleaned.lock().unwrap() = Some(published.clone());
        Ok(())
    }
}

/// Emissor que devolve de imediato um certificado fictício de 90 dias e conta as emissões.
#[derive(Default)]
struct InstantIssuer {
    issues: AtomicU32,
}

#[async_trait]
impl Issuer for InstantIssuer {
    async fn issue(&self, _job: &Job, _published: &mut Published) -> Result<Issued, IssueError> {
        self.issues.fetch_add(1, Ordering::SeqCst);
        let not_before = chrono::Utc::now();
        Ok(Issued {
            chain_pem: "cadeia do emissor imediato".to_owned(),
            private_key_enc: vec![0; 8],
            not_before,
            not_after: not_before + chrono::Duration::days(90),
        })
    }

    async fn cleanup(&self, _job: &Job, _published: &Published) -> Result<(), IssueError> {
        Ok(())
    }
}

/// Insere um certificado ACME `http-01` `pending`, disponível para reivindicação.
async fn seed_due_certificate(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO certificates (name, source, domains, challenge, status) \
         VALUES ($1, 'acme', ARRAY[$1 || '.lifecycle.test'], 'http-01', 'pending') RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// O aviso de desligamento durante uma emissão limpa o desafio e solta o lease sem contar
/// falha; outra cópia do worker emite o certificado em seguida.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desligamento_solta_o_lease_e_outra_copia_emite() {
    if !docker_or_skip("desligamento_solta_o_lease_e_outra_copia_emite") {
        return;
    }
    let db = TestDb::new().await;
    let id = seed_due_certificate(&db.pool, "lento").await;

    let slow = Arc::new(SlowIssuer::default());
    let (tx, rx) = watch::channel(false);
    let handle = {
        let (pool, slow) = (db.pool.clone(), slow.clone());
        tokio::spawn(async move { worker::run(&pool, &*slow, rx).await })
    };

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let leased: bool =
            sqlx::query_scalar("SELECT lease_owner IS NOT NULL FROM certificates WHERE id = $1")
                .bind(id)
                .fetch_one(&db.pool)
                .await
                .unwrap();
        if leased {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "o worker não reivindicou o certificado em 30 s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("o worker termina em menos de 5 s depois do aviso")
        .expect("a tarefa do worker não entra em pânico");

    assert_eq!(slow.cleanups.load(Ordering::SeqCst), 1, "uma limpeza");
    let cleaned = slow
        .cleaned
        .lock()
        .unwrap()
        .clone()
        .expect("published da limpeza");
    assert_eq!(cleaned.txt_records, vec![SLOW_TXT.to_owned()]);

    let (lease_free, attempts, no_error, due): (bool, i32, bool, bool) = sqlx::query_as(
        "SELECT lease_owner IS NULL AND lease_until IS NULL, attempts, last_error IS NULL, \
                next_attempt_at <= now() \
         FROM certificates WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(lease_free, "lease_owner e lease_until nulos");
    assert_eq!(attempts, 0, "a interrupção não conta como falha");
    assert!(no_error, "last_error nulo");
    assert!(due, "next_attempt_at não foi adiado");

    let instant = InstantIssuer::default();
    assert_eq!(worker::run_due(&db.pool, &instant).await.unwrap(), 1);
    assert_eq!(instant.issues.load(Ordering::SeqCst), 1, "uma emissão");
    let status: String = sqlx::query_scalar("SELECT status FROM certificates WHERE id = $1")
        .bind(id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(status, "active");
}
