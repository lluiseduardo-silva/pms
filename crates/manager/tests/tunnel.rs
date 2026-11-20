//! Trabalho de túneis contra um PostgreSQL 18 real e uma Cloudflare falsa em memória.
//!
//! Execução: `cargo test -p pms-manager --test tunnel -- --test-threads=1`.

mod common;

use std::sync::Arc;

use common::fake_cf::{FailWhen, FakeCloudflare, FakeSource, OPERATIONS, token_of};
use common::{MASTER_KEY, TestDb, docker_or_skip};
use pms_manager::crypto;
use pms_manager::snapshot::build_snapshot;
use pms_manager::tunnel::worker::{self, Finish};
use pms_manager::tunnel::{TOKEN_AAD, cname_target};
use serde_json::{Value, json};
use uuid::Uuid;

/// Banco migrado, Cloudflare falsa, uma credencial, um pool e um túnel sem hosts.
struct Env {
    db: TestDb,
    fake: Arc<FakeCloudflare>,
    source: FakeSource,
    pool_id: Uuid,
    tunnel_id: Uuid,
}

impl Env {
    async fn new() -> Self {
        let db = TestDb::new().await;
        let credential: Uuid = sqlx::query_scalar(
            "INSERT INTO dns_credentials (name, provider, secret_enc) \
             VALUES ('cf', 'cloudflare', '\\x00') RETURNING id",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        let pool_id: Uuid =
            sqlx::query_scalar("INSERT INTO pools (name) VALUES ('web') RETURNING id")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        let tunnel_id: Uuid = sqlx::query_scalar(
            "INSERT INTO tunnels (name, dns_credential_id) VALUES ('casa', $1) RETURNING id",
        )
        .bind(credential)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        let fake = FakeCloudflare::new();
        let source = fake.source();
        Self {
            db,
            fake,
            source,
            pool_id,
            tunnel_id,
        }
    }

    /// Cria um host habilitado com um domínio, no túnel dado.
    async fn host(&self, domain: &str, tunnel: Option<Uuid>) -> Uuid {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO http_hosts (kind, pool_id, tunnel_id) VALUES ('proxy', $1, $2) RETURNING id",
        )
        .bind(self.pool_id)
        .bind(tunnel)
        .fetch_one(&self.db.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO http_host_domains (domain, host_id) VALUES ($1, $2)")
            .bind(domain)
            .bind(id)
            .execute(&self.db.pool)
            .await
            .unwrap();
        id
    }

    async fn set_tunnel(&self, host: Uuid, tunnel: Option<Uuid>) {
        sqlx::query("UPDATE http_hosts SET tunnel_id = $2 WHERE id = $1")
            .bind(host)
            .bind(tunnel)
            .execute(&self.db.pool)
            .await
            .unwrap();
    }

    /// Adianta a próxima passada de todos os túneis e roda uma rodada do trabalho com
    /// carência 0.
    async fn pass(&self) -> usize {
        self.pass_with(0).await
    }

    /// Adianta a próxima passada de todos os túneis e roda uma rodada do trabalho com a
    /// carência dada, em segundos.
    async fn pass_with(&self, grace_secs: u32) -> usize {
        sqlx::query("UPDATE tunnels SET next_attempt_at = now()")
            .execute(&self.db.pool)
            .await
            .unwrap();
        worker::run_due(&self.db.pool, &MASTER_KEY, &self.source, grace_secs)
            .await
            .unwrap()
    }

    /// Roda passadas até uma terminar sem erro em todos os túneis (no máximo 10).
    async fn settle(&self) {
        for _ in 0..10 {
            self.pass().await;
            let failing: i64 =
                sqlx::query_scalar("SELECT count(*) FROM tunnels WHERE attempts > 0")
                    .fetch_one(&self.db.pool)
                    .await
                    .unwrap();
            if failing == 0 {
                return;
            }
        }
        panic!("os túneis não convergiram em 10 passadas");
    }

    async fn confirm(&self, hostname: &str) {
        let done = sqlx::query(
            "UPDATE tunnel_dns SET confirmed = true, state = 'pending', found = NULL \
             WHERE hostname = $1 AND state = 'needs_confirmation'",
        )
        .bind(hostname)
        .execute(&self.db.pool)
        .await
        .unwrap();
        assert_eq!(done.rows_affected(), 1, "{hostname} em needs_confirmation");
    }

    /// Linhas de `tunnel_dns`: nome e estado, em ordem de nome.
    async fn dns(&self) -> Vec<(String, String)> {
        sqlx::query_as("SELECT hostname, state FROM tunnel_dns ORDER BY hostname")
            .fetch_all(&self.db.pool)
            .await
            .unwrap()
    }

    /// Versão de configuração atual.
    async fn version(&self) -> i64 {
        sqlx::query_scalar("SELECT version FROM config_state")
            .fetch_one(&self.db.pool)
            .await
            .unwrap()
    }

    /// `tunnel_id` do host no snapshot montado agora, e se o túnel está no snapshot.
    async fn snapshot_view(&self, host: Uuid) -> (Option<Uuid>, bool) {
        let snapshot = build_snapshot(&self.db.pool, &MASTER_KEY).await.unwrap();
        let tunnel_id = snapshot
            .http_hosts
            .iter()
            .find(|h| h.id == host)
            .expect("host no snapshot")
            .tunnel_id;
        let included = snapshot.tunnels.iter().any(|t| t.id == self.tunnel_id);
        (tunnel_id, included)
    }

    /// Nomes de `tunnel_dns` com `exclusive`, em ordem de nome.
    async fn exclusive(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT hostname FROM tunnel_dns WHERE exclusive ORDER BY hostname")
            .fetch_all(&self.db.pool)
            .await
            .unwrap()
    }

    /// Nomes em escoamento, em ordem de nome.
    async fn drains(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT hostname FROM tunnel_drains ORDER BY hostname")
            .fetch_all(&self.db.pool)
            .await
            .unwrap()
    }

    /// Lista de nomes do único túnel não apagado da Cloudflare falsa.
    fn ingress(&self) -> Vec<String> {
        let live = self.fake.live_tunnels();
        assert_eq!(live.len(), 1, "um túnel na Cloudflare");
        live[0].ingress.clone()
    }

    /// Túnel na Cloudflare; `None` antes da criação ou depois da remoção.
    async fn cf_tunnel_id(&self) -> Option<Uuid> {
        sqlx::query_scalar::<_, Option<Uuid>>("SELECT cf_tunnel_id FROM tunnels WHERE id = $1")
            .bind(self.tunnel_id)
            .fetch_optional(&self.db.pool)
            .await
            .unwrap()
            .flatten()
    }
}

/// Colunas de `tunnels` conferidas depois da criação.
#[derive(sqlx::FromRow)]
struct TunnelColumns {
    cf_tunnel_id: Option<Uuid>,
    account_id: Option<String>,
    token_enc: Option<Vec<u8>>,
    cf_status: Option<String>,
    attempts: i32,
    ingress_hash: Option<String>,
}

fn cname(target: &str) -> (String, String, bool) {
    ("CNAME".to_owned(), target.to_owned(), true)
}

#[tokio::test]
async fn creates_the_tunnel_stores_the_token_and_publishes_a_free_name() {
    if !docker_or_skip("creates_the_tunnel_stores_the_token_and_publishes_a_free_name") {
        return;
    }
    let env = Env::new().await;
    assert_eq!(env.pass().await, 1);
    assert!(
        env.fake.all_tunnels().is_empty(),
        "sem host o túnel não é criado"
    );
    assert_eq!(env.fake.calls("zone_and_account"), 0);

    env.host("app.exemplo.test", Some(env.tunnel_id)).await;
    let version_before: i64 = sqlx::query_scalar("SELECT version FROM config_state")
        .fetch_one(&env.db.pool)
        .await
        .unwrap();
    env.pass().await;

    let tunnels = env.fake.all_tunnels();
    assert_eq!(tunnels.len(), 1);
    assert_eq!(tunnels[0].name, format!("pms-{}", env.tunnel_id));
    assert_eq!(tunnels[0].account, "acc1");
    assert_eq!(tunnels[0].ingress, vec!["app.exemplo.test".to_owned()]);
    let cf = tunnels[0].id;
    let row: TunnelColumns = sqlx::query_as(
        "SELECT cf_tunnel_id, account_id, token_enc, cf_status, attempts, ingress_hash \
         FROM tunnels WHERE id = $1",
    )
    .bind(env.tunnel_id)
    .fetch_one(&env.db.pool)
    .await
    .unwrap();
    let TunnelColumns {
        cf_tunnel_id,
        account_id: account,
        token_enc: sealed,
        cf_status: status,
        attempts,
        ingress_hash: hash,
    } = row;
    assert_eq!(cf_tunnel_id, Some(cf));
    assert_eq!(account.as_deref(), Some("acc1"));
    assert_eq!((status.as_deref(), attempts), (Some("healthy"), 0));
    assert!(hash.is_some());
    let sealed = sealed.expect("token gravado");
    assert!(
        !String::from_utf8_lossy(&sealed).contains(&token_of(cf)),
        "o token fica cifrado"
    );
    assert_eq!(
        crypto::open(&MASTER_KEY, TOKEN_AAD, &sealed).unwrap(),
        token_of(cf).as_bytes()
    );
    let version_after: i64 = sqlx::query_scalar("SELECT version FROM config_state")
        .fetch_one(&env.db.pool)
        .await
        .unwrap();
    assert_eq!(
        version_after,
        version_before + 2,
        "o token e a promoção com carência 0 avançam a versão"
    );
    let audit: Vec<(String, String, Option<i64>, String)> = sqlx::query_as(
        "SELECT actor, action, config_version, after::text FROM audit_log \
         WHERE entity_type = 'tunnel' ORDER BY config_version",
    )
    .fetch_all(&env.db.pool)
    .await
    .unwrap();
    assert_eq!(audit.len(), 2);
    assert_eq!(
        (audit[0].0.as_str(), audit[0].1.as_str(), audit[0].2),
        ("system:tunnels", "update", Some(version_before + 1))
    );
    assert_eq!(
        (audit[1].0.as_str(), audit[1].1.as_str(), audit[1].2),
        ("system:tunnels", "update", Some(version_after))
    );
    assert!(
        !audit[1].3.contains(&token_of(cf)),
        "a auditoria não leva o token"
    );
    assert!(
        audit[0].3.contains("\"state\": \"active\""),
        "{}",
        audit[0].3
    );
    assert!(
        !audit[0].3.contains(&token_of(cf)),
        "a auditoria não leva o token"
    );

    assert_eq!(
        env.fake.records_of("app.exemplo.test"),
        vec![cname(&cname_target(cf))]
    );
    assert_eq!(
        env.dns().await,
        vec![("app.exemplo.test".to_owned(), "applied".to_owned())]
    );
    let record_id: Option<String> =
        sqlx::query_scalar("SELECT record_id FROM tunnel_dns WHERE hostname = 'app.exemplo.test'")
            .fetch_one(&env.db.pool)
            .await
            .unwrap();
    assert!(record_id.is_some());

    let creates = (
        env.fake.calls("create_tunnel"),
        env.fake.calls("create_record"),
        env.fake.calls("put_ingress"),
        env.fake.calls("tunnel_token"),
    );
    env.pass().await;
    assert_eq!(
        (
            env.fake.calls("create_tunnel"),
            env.fake.calls("create_record"),
            env.fake.calls("put_ingress"),
            env.fake.calls("tunnel_token"),
        ),
        creates,
        "a passada seguinte não repete nenhum efeito"
    );
}

#[tokio::test]
async fn a_host_is_tunnel_only_after_the_grace() {
    if !docker_or_skip("a_host_is_tunnel_only_after_the_grace") {
        return;
    }
    let env = Env::new().await;
    let host = env.host("app.exemplo.test", Some(env.tunnel_id)).await;
    env.pass_with(3600).await;
    assert_eq!(
        env.dns().await,
        vec![("app.exemplo.test".to_owned(), "applied".to_owned())]
    );
    assert!(env.exclusive().await.is_empty());
    assert_eq!(
        env.snapshot_view(host).await,
        (None, true),
        "na carência o host segue pela porta aberta e o túnel já está no snapshot"
    );
    let version = env.version().await;
    env.pass_with(3600).await;
    assert_eq!(env.version().await, version, "carência longa não promove");
    assert!(env.exclusive().await.is_empty());

    let before = pms_manager::api::tunnels::get(&env.db.pool, env.tunnel_id)
        .await
        .unwrap();
    assert!(
        !before.hostnames[0].exclusive,
        "a API mostra o nome em transição"
    );
    env.pass_with(0).await;
    assert_eq!(env.exclusive().await, vec!["app.exemplo.test".to_owned()]);
    let after = pms_manager::api::tunnels::get(&env.db.pool, env.tunnel_id)
        .await
        .unwrap();
    assert!(after.hostnames[0].exclusive);
    assert_eq!(env.snapshot_view(host).await, (Some(env.tunnel_id), true));
    assert_eq!(
        env.version().await,
        version + 1,
        "a promoção avança a versão uma vez"
    );
    let promotions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE entity_type = 'tunnel' AND action = 'update' \
         AND actor = 'system:tunnels' AND config_version = $1",
    )
    .bind(version + 1)
    .fetch_one(&env.db.pool)
    .await
    .unwrap();
    assert_eq!(promotions, 1);
    env.pass_with(0).await;
    assert_eq!(env.version().await, version + 1, "nada a promover de novo");
}

#[tokio::test]
async fn the_next_pass_is_due_at_the_end_of_the_grace() {
    if !docker_or_skip("the_next_pass_is_due_at_the_end_of_the_grace") {
        return;
    }
    let env = Env::new().await;
    env.host("app.exemplo.test", Some(env.tunnel_id)).await;
    env.pass_with(10).await;
    let at_grace: bool = sqlx::query_scalar(
        "SELECT t.next_attempt_at = n.applied_at + interval '10 seconds' \
         FROM tunnels t JOIN tunnel_dns n ON n.tunnel_id = t.id",
    )
    .fetch_one(&env.db.pool)
    .await
    .unwrap();
    assert!(
        at_grace,
        "a próxima passada é o fim da carência, antes do intervalo normal"
    );
    env.pass_with(3600).await;
    let resync: bool = sqlx::query_scalar(
        "SELECT next_attempt_at BETWEEN now() + interval '29 seconds' \
           AND now() + interval '31 seconds' FROM tunnels",
    )
    .fetch_one(&env.db.pool)
    .await
    .unwrap();
    assert!(
        resync,
        "com carência maior que o intervalo normal vale o intervalo"
    );
}

#[tokio::test]
async fn a_host_with_a_name_waiting_for_confirmation_stays_open() {
    if !docker_or_skip("a_host_with_a_name_waiting_for_confirmation_stays_open") {
        return;
    }
    let env = Env::new().await;
    env.fake
        .seed_record("A", "velho.exemplo.test", "203.0.113.9", false);
    let host = env.host("livre.exemplo.test", Some(env.tunnel_id)).await;
    sqlx::query("INSERT INTO http_host_domains (domain, host_id) VALUES ($1, $2)")
        .bind("velho.exemplo.test")
        .bind(host)
        .execute(&env.db.pool)
        .await
        .unwrap();
    env.pass_with(0).await;
    env.pass_with(0).await;
    assert_eq!(env.exclusive().await, vec!["livre.exemplo.test".to_owned()]);
    assert_eq!(
        env.snapshot_view(host).await,
        (None, true),
        "um domínio fora do túnel mantém o host pela porta aberta"
    );
    env.confirm("velho.exemplo.test").await;
    env.pass_with(0).await;
    assert_eq!(
        env.exclusive().await,
        vec![
            "livre.exemplo.test".to_owned(),
            "velho.exemplo.test".to_owned()
        ]
    );
    assert_eq!(env.snapshot_view(host).await, (Some(env.tunnel_id), true));
}

#[tokio::test]
async fn a_name_that_leaves_drains_until_the_grace_ends() {
    if !docker_or_skip("a_name_that_leaves_drains_until_the_grace_ends") {
        return;
    }
    let env = Env::new().await;
    let host = env.host("app.exemplo.test", Some(env.tunnel_id)).await;
    env.pass_with(0).await;
    assert_eq!(env.exclusive().await, vec!["app.exemplo.test".to_owned()]);

    env.set_tunnel(host, None).await;
    assert_eq!(
        env.snapshot_view(host).await,
        (None, true),
        "com o nome ainda publicado o túnel segue no snapshot"
    );
    let puts = env.fake.calls("put_ingress");
    env.pass_with(3600).await;
    assert_eq!(
        env.fake.calls("put_ingress"),
        puts,
        "a lista de nomes nunca fica sem o nome que sai"
    );
    assert!(env.dns().await.is_empty(), "DNS restaurado e linha apagada");
    assert!(env.fake.records_of("app.exemplo.test").is_empty());
    assert_eq!(env.drains().await, vec!["app.exemplo.test".to_owned()]);
    assert_eq!(env.ingress(), vec!["app.exemplo.test".to_owned()]);
    assert_eq!(env.snapshot_view(host).await, (None, true));
    let until_ok: bool = sqlx::query_scalar(
        "SELECT until BETWEEN now() + interval '3590 seconds' AND now() + interval '3600 seconds' \
         FROM tunnel_drains",
    )
    .fetch_one(&env.db.pool)
    .await
    .unwrap();
    assert!(until_ok, "until = restauração + carência");
    let out = pms_manager::api::tunnels::get(&env.db.pool, env.tunnel_id)
        .await
        .unwrap();
    let until: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT until FROM tunnel_drains")
            .fetch_one(&env.db.pool)
            .await
            .unwrap();
    assert!(out.hostnames.is_empty());
    assert_eq!(
        serde_json::to_value(&out.draining).unwrap(),
        json!([{ "hostname": "app.exemplo.test", "until": until }]),
        "a API mostra o escoamento"
    );
    env.pass_with(3600).await;
    assert_eq!(env.drains().await, vec!["app.exemplo.test".to_owned()]);
    assert_eq!(env.ingress(), vec!["app.exemplo.test".to_owned()]);

    sqlx::query("UPDATE tunnel_drains SET until = now() - interval '1 second'")
        .execute(&env.db.pool)
        .await
        .unwrap();
    let version = env.version().await;
    env.pass_with(3600).await;
    assert!(env.drains().await.is_empty());
    assert!(env.ingress().is_empty(), "vencido, sai da lista de nomes");
    assert_eq!(
        env.snapshot_view(host).await,
        (None, false),
        "e do snapshot"
    );
    assert_eq!(
        env.version().await,
        version + 1,
        "a limpeza avança a versão"
    );
}

#[tokio::test]
async fn the_next_pass_is_due_when_a_drain_ends() {
    if !docker_or_skip("the_next_pass_is_due_when_a_drain_ends") {
        return;
    }
    let env = Env::new().await;
    let host = env.host("app.exemplo.test", Some(env.tunnel_id)).await;
    env.pass_with(0).await;
    env.set_tunnel(host, None).await;
    env.pass_with(10).await;
    let at_until: bool = sqlx::query_scalar(
        "SELECT t.next_attempt_at = d.until FROM tunnels t JOIN tunnel_drains d \
         ON d.tunnel_id = t.id",
    )
    .fetch_one(&env.db.pool)
    .await
    .unwrap();
    assert!(at_until, "a próxima passada é o fim do escoamento");
}

#[tokio::test]
async fn a_name_never_published_does_not_drain() {
    if !docker_or_skip("a_name_never_published_does_not_drain") {
        return;
    }
    let env = Env::new().await;
    env.fake
        .seed_record("A", "velho.exemplo.test", "203.0.113.9", false);
    let original = env.fake.records_of("velho.exemplo.test");
    let free = env.host("livre.exemplo.test", Some(env.tunnel_id)).await;
    let old = env.host("velho.exemplo.test", Some(env.tunnel_id)).await;
    env.pass_with(3600).await;
    assert_eq!(
        env.dns().await,
        vec![
            ("livre.exemplo.test".to_owned(), "applied".to_owned()),
            (
                "velho.exemplo.test".to_owned(),
                "needs_confirmation".to_owned()
            )
        ]
    );
    let version = env.version().await;
    env.set_tunnel(old, None).await;
    env.pass_with(3600).await;
    assert_eq!(
        env.dns().await,
        vec![("livre.exemplo.test".to_owned(), "applied".to_owned())]
    );
    assert!(
        env.drains().await.is_empty(),
        "sem CNAME publicado não há escoamento"
    );
    assert_eq!(env.fake.records_of("velho.exemplo.test"), original);
    assert_eq!(env.ingress(), vec!["livre.exemplo.test".to_owned()]);
    assert_eq!(env.version().await, version, "nada muda no snapshot");
    assert_eq!(env.snapshot_view(free).await, (None, true));
}

#[tokio::test]
async fn names_the_database_sorts_differently_from_bytes_stay_published() {
    if !docker_or_skip("names_the_database_sorts_differently_from_bytes_stay_published") {
        return;
    }
    let env = Env::new().await;
    // Em bytes "app." vem antes de "app1."; num agrupamento que ignora a pontuação é o
    // contrário.
    let names = [
        "app.exemplo.test",
        "app1.exemplo.test",
        "app10.exemplo.test",
    ];
    for name in names {
        env.host(name, Some(env.tunnel_id)).await;
    }
    env.settle().await;
    let cf = env.cf_tunnel_id().await.expect("túnel criado");
    for _ in 0..2 {
        env.pass().await;
        for name in names {
            assert_eq!(
                env.fake.records_of(name),
                vec![cname(&cname_target(cf))],
                "{name}"
            );
        }
        let mut rows = env.dns().await;
        rows.sort();
        assert_eq!(
            rows,
            names.map(|n| (n.to_owned(), "applied".to_owned())).to_vec()
        );
    }
}

#[tokio::test]
async fn adopts_a_tunnel_created_by_an_interrupted_attempt() {
    if !docker_or_skip("adopts_a_tunnel_created_by_an_interrupted_attempt") {
        return;
    }
    let env = Env::new().await;
    env.host("app.exemplo.test", Some(env.tunnel_id)).await;
    env.fake.fail_next("create_tunnel", FailWhen::After);
    env.pass().await;
    let (attempts, last_error): (i32, Option<String>) =
        sqlx::query_as("SELECT attempts, last_error FROM tunnels WHERE id = $1")
            .bind(env.tunnel_id)
            .fetch_one(&env.db.pool)
            .await
            .unwrap();
    assert_eq!(attempts, 1);
    assert!(
        last_error
            .as_deref()
            .is_some_and(|e| e.contains("create_tunnel")),
        "{last_error:?}"
    );
    assert_eq!(env.cf_tunnel_id().await, None);
    assert_eq!(env.fake.live_tunnels().len(), 1, "criado na Cloudflare");

    env.pass().await;
    assert_eq!(env.fake.calls("create_tunnel"), 1, "adotado, não recriado");
    assert_eq!(
        env.cf_tunnel_id().await,
        Some(env.fake.live_tunnels()[0].id)
    );
    assert_eq!(
        env.dns().await,
        vec![("app.exemplo.test".to_owned(), "applied".to_owned())]
    );
}

#[tokio::test]
async fn existing_record_waits_for_confirmation_then_swaps_and_restores() {
    if !docker_or_skip("existing_record_waits_for_confirmation_then_swaps_and_restores") {
        return;
    }
    let env = Env::new().await;
    env.fake
        .seed_record("A", "app.exemplo.test", "203.0.113.7", true);
    env.fake
        .seed_record("AAAA", "app.exemplo.test", "2001:db8::7", false);
    let original_a = env.fake.record_without_id("app.exemplo.test", "A").unwrap();
    let original = env.fake.records_of("app.exemplo.test");
    let host = env.host("app.exemplo.test", Some(env.tunnel_id)).await;
    env.pass().await;

    assert_eq!(
        env.dns().await,
        vec![(
            "app.exemplo.test".to_owned(),
            "needs_confirmation".to_owned()
        )]
    );
    let found: Option<Value> =
        sqlx::query_scalar("SELECT found FROM tunnel_dns WHERE hostname = 'app.exemplo.test'")
            .fetch_one(&env.db.pool)
            .await
            .unwrap();
    assert_eq!(
        found,
        Some(json!([
            { "type": "A", "content": "203.0.113.7", "proxied": true },
            { "type": "AAAA", "content": "2001:db8::7", "proxied": false }
        ]))
    );
    assert_eq!(env.fake.calls("delete_record"), 0, "nada apagado");
    assert_eq!(env.fake.records_of("app.exemplo.test"), original);
    env.pass().await;
    assert_eq!(env.fake.calls("delete_record"), 0, "continua à espera");

    env.confirm("app.exemplo.test").await;
    env.pass().await;
    let cf = env.cf_tunnel_id().await.unwrap();
    assert_eq!(
        env.fake.records_of("app.exemplo.test"),
        vec![cname(&cname_target(cf))]
    );
    let previous: Value =
        sqlx::query_scalar("SELECT previous FROM tunnel_dns WHERE hostname = 'app.exemplo.test'")
            .fetch_one(&env.db.pool)
            .await
            .unwrap();
    let previous = previous.as_array().unwrap();
    assert_eq!(previous.len(), 2);
    assert_eq!(previous[0]["comment"], "criado à mão", "registro inteiro");
    assert_eq!(
        env.dns().await,
        vec![("app.exemplo.test".to_owned(), "applied".to_owned())]
    );

    env.set_tunnel(host, None).await;
    env.pass().await;
    assert_eq!(env.fake.records_of("app.exemplo.test"), original);
    let mut restored = env.fake.record_without_id("app.exemplo.test", "A").unwrap();
    let mut expected = original_a.clone();
    for field in ["created_on", "modified_on", "meta", "zone_name"] {
        restored.as_object_mut().unwrap().remove(field);
        expected.as_object_mut().unwrap().remove(field);
    }
    assert_eq!(restored, expected, "recriado com os mesmos campos");
    assert!(env.dns().await.is_empty());
    let ingress = &env.fake.live_tunnels()[0].ingress;
    assert!(ingress.is_empty(), "o nome sai do túnel: {ingress:?}");
}

#[tokio::test]
async fn removal_restores_names_and_deletes_the_tunnel() {
    if !docker_or_skip("removal_restores_names_and_deletes_the_tunnel") {
        return;
    }
    let env = Env::new().await;
    env.fake
        .seed_record("A", "velho.exemplo.test", "203.0.113.9", false);
    let free = env.host("livre.exemplo.test", Some(env.tunnel_id)).await;
    let old = env.host("velho.exemplo.test", Some(env.tunnel_id)).await;
    env.pass().await;
    env.confirm("velho.exemplo.test").await;
    env.pass().await;
    assert_eq!(
        env.dns().await,
        vec![
            ("livre.exemplo.test".to_owned(), "applied".to_owned()),
            ("velho.exemplo.test".to_owned(), "applied".to_owned())
        ]
    );

    env.set_tunnel(free, None).await;
    env.set_tunnel(old, None).await;
    sqlx::query("UPDATE tunnels SET deleting = true WHERE id = $1")
        .bind(env.tunnel_id)
        .execute(&env.db.pool)
        .await
        .unwrap();
    env.pass().await;

    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM tunnels")
        .fetch_one(&env.db.pool)
        .await
        .unwrap();
    assert_eq!(remaining, 0);
    assert!(env.dns().await.is_empty());
    assert!(env.fake.live_tunnels().is_empty());
    assert_eq!(env.fake.all_tunnels()[0].cleanups, 1);
    assert!(env.fake.records_of("livre.exemplo.test").is_empty());
    assert_eq!(
        env.fake.records_of("velho.exemplo.test"),
        vec![("A".to_owned(), "203.0.113.9".to_owned(), false)]
    );
    let deleted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE entity_type = 'tunnel' AND action = 'delete' \
         AND actor = 'system:tunnels' AND config_version IS NOT NULL",
    )
    .fetch_one(&env.db.pool)
    .await
    .unwrap();
    assert_eq!(deleted, 1);
}

#[tokio::test]
async fn removal_waits_for_the_drains_before_deleting_the_tunnel() {
    if !docker_or_skip("removal_waits_for_the_drains_before_deleting_the_tunnel") {
        return;
    }
    let env = Env::new().await;
    let names = ["a.exemplo.test", "b.exemplo.test"];
    let first = env.host(names[0], Some(env.tunnel_id)).await;
    let second = env.host(names[1], Some(env.tunnel_id)).await;
    env.pass_with(0).await;
    env.set_tunnel(first, None).await;
    env.set_tunnel(second, None).await;
    sqlx::query("UPDATE tunnels SET deleting = true WHERE id = $1")
        .bind(env.tunnel_id)
        .execute(&env.db.pool)
        .await
        .unwrap();
    env.pass_with(3600).await;
    assert!(env.dns().await.is_empty(), "nomes restaurados");
    assert!(env.fake.records_of(names[0]).is_empty());
    assert_eq!(env.drains().await, names.map(str::to_owned).to_vec());
    assert_eq!(env.ingress(), names.map(str::to_owned).to_vec());
    assert_eq!(
        (
            env.fake.calls("cleanup_connections"),
            env.fake.calls("delete_tunnel")
        ),
        (0, 0),
        "o túnel espera os escoamentos"
    );
    assert_eq!(
        env.snapshot_view(first).await,
        (None, true),
        "em remoção, com escoamento, o túnel segue no snapshot"
    );
    let (attempts, at_last_until): (i32, bool) = sqlx::query_as(
        "SELECT attempts, next_attempt_at = (SELECT max(until) FROM tunnel_drains) FROM tunnels",
    )
    .fetch_one(&env.db.pool)
    .await
    .unwrap();
    assert_eq!(
        (attempts, at_last_until),
        (0, true),
        "termina com sucesso e volta no maior until"
    );

    sqlx::query("UPDATE tunnel_drains SET until = now() - interval '1 second' WHERE hostname = $1")
        .bind(names[0])
        .execute(&env.db.pool)
        .await
        .unwrap();
    env.pass_with(3600).await;
    assert_eq!(env.drains().await, vec![names[1].to_owned()]);
    assert_eq!(env.fake.calls("delete_tunnel"), 0, "resta um escoamento");

    sqlx::query("UPDATE tunnel_drains SET until = now() - interval '1 second'")
        .execute(&env.db.pool)
        .await
        .unwrap();
    env.pass_with(3600).await;
    assert_eq!(
        (
            env.fake.calls("cleanup_connections"),
            env.fake.calls("delete_tunnel")
        ),
        (1, 1)
    );
    assert!(env.fake.live_tunnels().is_empty());
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM tunnels")
        .fetch_one(&env.db.pool)
        .await
        .unwrap();
    assert_eq!(remaining, 0);
    assert_eq!(env.snapshot_view(first).await, (None, false));
}

/// Estado observável depois de cada fase do ciclo de vida de [`run_lifecycle`].
#[derive(Debug, PartialEq, Eq)]
struct Observed {
    published: Vec<(String, String)>,
    records: Vec<Vec<(String, String, bool)>>,
    tunnels_created: usize,
    live_tunnels: usize,
}

/// Ciclo de vida completo: um nome livre e um com registro `A` entram no túnel, o segundo
/// é confirmado, os dois saem, e o túnel é removido. Cada fase roda passadas até
/// convergir.
async fn run_lifecycle(env: &Env) -> Vec<Observed> {
    let names = ["livre.exemplo.test", "velho.exemplo.test"];
    let observe = || async {
        let cf = env.cf_tunnel_id().await;
        Observed {
            published: env.dns().await,
            records: names
                .iter()
                .map(|n| {
                    env.fake
                        .records_of(n)
                        .into_iter()
                        .map(|(kind, content, proxied)| {
                            let content = match cf {
                                Some(cf) if content == cname_target(cf) => "<túnel>".to_owned(),
                                _ => content,
                            };
                            (kind, content, proxied)
                        })
                        .collect()
                })
                .collect(),
            tunnels_created: env.fake.all_tunnels().len(),
            live_tunnels: env.fake.live_tunnels().len(),
        }
    };
    env.fake
        .seed_record("A", "velho.exemplo.test", "203.0.113.9", false);
    let free = env.host(names[0], Some(env.tunnel_id)).await;
    let old = env.host(names[1], Some(env.tunnel_id)).await;
    let mut phases = Vec::new();
    env.settle().await;
    phases.push(observe().await);
    env.confirm(names[1]).await;
    env.settle().await;
    phases.push(observe().await);
    env.set_tunnel(free, None).await;
    env.set_tunnel(old, None).await;
    env.settle().await;
    phases.push(observe().await);
    sqlx::query("UPDATE tunnels SET deleting = true")
        .execute(&env.db.pool)
        .await
        .unwrap();
    env.settle().await;
    phases.push(observe().await);
    phases
}

#[tokio::test]
async fn failure_in_the_middle_of_each_step_converges_to_the_same_state() {
    if !docker_or_skip("failure_in_the_middle_of_each_step_converges_to_the_same_state") {
        return;
    }
    let baseline = run_lifecycle(&Env::new().await).await;
    assert_eq!(baseline[1].published[1].1, "applied");
    assert_eq!(
        baseline[3].records[1],
        vec![("A".to_owned(), "203.0.113.9".to_owned(), false)]
    );
    for op in OPERATIONS {
        for when in [FailWhen::Before, FailWhen::After] {
            let env = Env::new().await;
            env.fake.fail_next(op, when);
            let phases = run_lifecycle(&env).await;
            assert_eq!(phases, baseline, "falha em {op} ({when:?})");
            let pending: usize = env.fake.state.lock().unwrap().fail_once.len();
            assert_eq!(pending, 0, "a falha em {op} ({when:?}) aconteceu");
            let tunnels: i64 = sqlx::query_scalar("SELECT count(*) FROM tunnels")
                .fetch_one(&env.db.pool)
                .await
                .unwrap();
            assert_eq!(tunnels, 0);
        }
    }
}

#[tokio::test]
async fn a_pass_that_lost_its_lease_writes_nothing() {
    if !docker_or_skip("a_pass_that_lost_its_lease_writes_nothing") {
        return;
    }
    let env = Env::new().await;
    env.host("app.exemplo.test", Some(env.tunnel_id)).await;
    let first = Uuid::new_v4();
    let claimed = worker::claim_one(&env.db.pool, first, 300)
        .await
        .unwrap()
        .expect("reivindicado");
    assert!(
        worker::claim_one(&env.db.pool, Uuid::new_v4(), 300)
            .await
            .unwrap()
            .is_none(),
        "com o lease em vigor ninguém mais reivindica"
    );
    sqlx::query("UPDATE tunnels SET lease_owner = $1")
        .bind(Uuid::new_v4())
        .execute(&env.db.pool)
        .await
        .unwrap();
    let finish = worker::process(&env.db.pool, &MASTER_KEY, &env.source, &claimed, first, 0)
        .await
        .unwrap();
    assert_eq!(finish, Finish::LeaseLost);
    let (cf, attempts): (Option<Uuid>, i32) =
        sqlx::query_as("SELECT cf_tunnel_id, attempts FROM tunnels")
            .fetch_one(&env.db.pool)
            .await
            .unwrap();
    assert_eq!((cf, attempts), (None, 0), "nada gravado sem o lease");
    assert!(env.dns().await.is_empty());
}
