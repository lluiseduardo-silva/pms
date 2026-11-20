//! Infraestrutura dos testes de integração: um PostgreSQL 18 em contêiner por binário de
//! teste, um banco novo por teste e um roteador completo ligado a esse banco.

#![allow(dead_code)]

pub mod fake_cf;

use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use pms_manager::config::Config;
use pms_manager::{AppState, build_router, db};
use serde_json::Value;
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool};
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};
use tower::Service;
use uuid::Uuid;

/// Imagem do motor, a mesma linha usada em produção.
pub const PG_IMAGE: &str = "postgres";
/// Tag da imagem do motor.
pub const PG_TAG: &str = "18";
/// Chave mestra fixa dos testes.
pub const MASTER_KEY: [u8; 32] = [42; 32];

const PG_PASSWORD: &str = "pms-test-only";

/// Contêiner do PostgreSQL compartilhado pelos testes de um binário.
pub struct Pg {
    /// Identificador do contêiner no Docker.
    pub id: String,
    /// Porta do host mapeada para a 5432 do contêiner.
    pub port: u16,
}

static PG: OnceLock<Pg> = OnceLock::new();

unsafe extern "C" {
    fn atexit(callback: extern "C" fn()) -> i32;
}

/// Remove o contêiner compartilhado na saída do processo de teste.
extern "C" fn remove_container() {
    if let Some(pg) = PG.get() {
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", &pg.id])
            .output();
    }
}

/// Diz se o teste pode rodar: `true` com Docker acessível. Sem Docker imprime
/// `SKIPPED: Docker indisponível (<teste>)` em stderr e devolve `false`, ou entra em
/// pânico quando `PMS_REQUIRE_DOCKER=1`.
pub fn docker_or_skip(test: &str) -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    let available = *AVAILABLE.get_or_init(|| {
        Command::new("docker")
            .arg("info")
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false)
    });
    if available {
        return true;
    }
    if std::env::var("PMS_REQUIRE_DOCKER").as_deref() == Ok("1") {
        panic!("Docker indisponível e PMS_REQUIRE_DOCKER=1 ({test})");
    }
    eprintln!("SKIPPED: Docker indisponível ({test})");
    false
}

/// Devolve o contêiner compartilhado, subindo-o na primeira chamada.
///
/// Instala o provedor de criptografia do rustls do processo
/// ([`pms_manager::install_crypto_provider`]) a cada chamada. Na primeira, sobe o contêiner
/// e registra sua remoção na saída do processo. O contêiner sobe numa thread com runtime
/// próprio, porque cada teste tem o seu runtime e o primeiro a terminar levaria junto as
/// tarefas do cliente Docker.
///
/// # Panics
/// Se o contêiner não subir em 180 s ou sua porta não puder ser lida.
pub fn pg() -> &'static Pg {
    pms_manager::install_crypto_provider();
    PG.get_or_init(|| {
        let pg = std::thread::spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime do contêiner");
            rt.block_on(async {
                let container = GenericImage::new(PG_IMAGE, PG_TAG)
                    .with_exposed_port(5432.tcp())
                    .with_wait_for(WaitFor::message_on_stderr(
                        "database system is ready to accept connections",
                    ))
                    .with_env_var("POSTGRES_PASSWORD", PG_PASSWORD)
                    .with_cmd(["postgres", "-c", "max_connections=400"])
                    .with_startup_timeout(Duration::from_secs(180))
                    .start()
                    .await
                    .expect("subida do postgres:18");
                let pg = Pg {
                    id: container.id().to_owned(),
                    port: container
                        .get_host_port_ipv4(5432.tcp())
                        .await
                        .expect("porta do postgres"),
                };
                // O contêiner sobrevive a este runtime; quem o remove é `remove_container`.
                std::mem::forget(container);
                pg
            })
        })
        .join()
        .expect("thread do contêiner");
        // SAFETY: `remove_container` é uma função `extern "C"` sem argumentos que não
        // desenrola a pilha, como `atexit` exige.
        unsafe { atexit(remove_container) };
        pg
    })
}

impl Pg {
    /// URL de conexão com um banco do contêiner.
    pub fn url(&self, database: &str) -> String {
        format!(
            "postgres://postgres:{PG_PASSWORD}@127.0.0.1:{}/{database}",
            self.port
        )
    }

    /// Log acumulado do contêiner (stdout e stderr).
    pub fn logs(&self) -> String {
        let out = Command::new("docker")
            .args(["logs", &self.id])
            .output()
            .expect("docker logs");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }
}

/// Abre uma conexão administrativa, tentando por até 30 s enquanto o motor termina de subir.
async fn admin_connection() -> PgConnection {
    let url = pg().url("postgres");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match PgConnection::connect(&url).await {
            Ok(conn) => return conn,
            Err(err) if Instant::now() >= deadline => {
                panic!("postgres não respondeu em 30 s: {err}")
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(250)).await,
        }
    }
}

/// Banco exclusivo de um teste.
pub struct TestDb {
    /// Nome do banco.
    pub name: String,
    /// URL de conexão.
    pub url: String,
    /// Pool criado pelo mesmo construtor da aplicação.
    pub pool: PgPool,
}

impl TestDb {
    /// Cria um banco vazio, sem migrações, e devolve seu nome e sua URL.
    pub async fn create_empty() -> (String, String) {
        let name = format!("t_{}", Uuid::new_v4().simple());
        let mut admin = admin_connection().await;
        sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut admin)
            .await
            .expect("CREATE DATABASE");
        admin.close().await.ok();
        let url = pg().url(&name);
        (name, url)
    }

    /// Cria um banco novo com as migrações aplicadas.
    pub async fn new() -> Self {
        let (name, url) = Self::create_empty().await;
        let pool = db::connect(&url, 20).await.expect("pool do teste");
        db::migrate(&pool).await.expect("migrações");
        Self { name, url, pool }
    }
}

/// Configuração de teste apontando para `url`, com a API da Cloudflare do trabalho de
/// túneis em `http://127.0.0.1:9`, onde nada responde, e carência de túnel 0.
pub fn test_config(url: &str) -> Config {
    Config {
        database_url: url.to_owned(),
        master_key: MASTER_KEY,
        listen: "127.0.0.1:0".parse().expect("endereço"),
        db_max_connections: 20,
        cookie_secure: false,
        web_dir: None,
        bootstrap_admin: None,
        bootstrap_edges: Vec::new(),
        reserved_ports: vec![80, 443],
        acme_directory_url: None,
        acme_root_ca_file: None,
        cloudflare_api_url: "http://127.0.0.1:9".to_owned(),
        tunnel_switch_grace_secs: 0,
    }
}

/// Uma cópia completa do servidor ligada a um banco de teste.
pub struct TestApp {
    /// Estado da cópia.
    pub state: AppState,
    /// Roteador completo.
    pub router: Router,
}

/// Resposta de uma chamada ao roteador.
#[derive(Debug)]
pub struct Resp {
    /// Status HTTP.
    pub status: StatusCode,
    /// Cabeçalhos da resposta.
    pub headers: HeaderMap,
    /// Corpo interpretado como JSON; `Null` quando vazio ou não JSON.
    pub json: Value,
    /// Corpo bruto.
    pub raw: Vec<u8>,
}

impl Resp {
    /// Código de erro da API (`error.code`), ou vazio.
    pub fn code(&self) -> &str {
        self.json["error"]["code"].as_str().unwrap_or("")
    }
}

/// Monta uma cópia do servidor sobre `db`, com um pool próprio de `test_config`.
pub async fn app(db: &TestDb) -> TestApp {
    app_with(db, test_config(&db.url)).await
}

/// Monta uma cópia do servidor sobre `db` com a configuração dada.
pub async fn app_with(db: &TestDb, cfg: Config) -> TestApp {
    let state = AppState::start(db.pool.clone(), Arc::new(cfg))
        .await
        .expect("estado da aplicação");
    TestApp {
        router: build_router(state.clone()),
        state,
    }
}

impl TestApp {
    /// Envia uma requisição já montada ao roteador.
    pub async fn call(&self, request: Request<Body>) -> Resp {
        let response = self
            .router
            .clone()
            .call(request)
            .await
            .expect("o roteador não falha");
        let status = response.status();
        let headers = response.headers().clone();
        let raw = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("corpo da resposta")
            .to_vec();
        let json = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        Resp {
            status,
            headers,
            json,
            raw,
        }
    }

    /// Envia `method path`, com o cookie de sessão e o corpo JSON opcionais. Requisições
    /// que não são `GET` levam `Content-Type: application/json`.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        session: Option<&str>,
        body: Option<Value>,
    ) -> Resp {
        let mut builder = Request::builder().method(method.clone()).uri(path);
        if let Some(token) = session {
            builder = builder.header(header::COOKIE, format!("pms_session={token}"));
        }
        if method != Method::GET {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let body = match body {
            Some(value) => Body::from(serde_json::to_vec(&value).expect("json")),
            None => Body::empty(),
        };
        self.call(builder.body(body).expect("requisição")).await
    }

    /// `GET path` com a sessão dada.
    pub async fn get(&self, path: &str, session: &str) -> Resp {
        self.send(Method::GET, path, Some(session), None).await
    }

    /// `POST path` com corpo JSON e a sessão dada.
    pub async fn post(&self, path: &str, session: &str, body: Value) -> Resp {
        self.send(Method::POST, path, Some(session), Some(body))
            .await
    }

    /// `PUT path` com corpo JSON e a sessão dada.
    pub async fn put(&self, path: &str, session: &str, body: Value) -> Resp {
        self.send(Method::PUT, path, Some(session), Some(body))
            .await
    }

    /// `PATCH path` com corpo JSON e a sessão dada.
    pub async fn patch(&self, path: &str, session: &str, body: Value) -> Resp {
        self.send(Method::PATCH, path, Some(session), Some(body))
            .await
    }

    /// `DELETE path` com a sessão dada.
    pub async fn delete(&self, path: &str, session: &str) -> Resp {
        self.send(Method::DELETE, path, Some(session), None).await
    }
}

/// Senha de todo usuário criado por [`seed_user`].
pub const TEST_PASSWORD: &str = "senha-de-teste-123";

/// Hash Argon2id de [`TEST_PASSWORD`], calculado uma vez por binário de teste.
async fn test_password_hash() -> String {
    static HASH: tokio::sync::OnceCell<String> = tokio::sync::OnceCell::const_new();
    HASH.get_or_init(|| async {
        pms_manager::auth::hash_password(TEST_PASSWORD.to_owned())
            .await
            .expect("hash da senha de teste")
    })
    .await
    .clone()
}

/// Usuário criado direto no banco, com uma sessão já aberta.
pub struct Seeded {
    /// Identificador do usuário.
    pub id: Uuid,
    /// E-mail do usuário.
    pub email: String,
    /// Token da sessão, para o cookie `pms_session`.
    pub session: String,
}

/// Insere um usuário com a senha [`TEST_PASSWORD`] e uma sessão de 12 horas.
pub async fn seed_user(db: &TestDb, email: &str, role: &str) -> Seeded {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(email)
    .bind(test_password_hash().await)
    .bind(role)
    .fetch_one(&db.pool)
    .await
    .expect("usuário de teste");
    Seeded {
        id,
        email: email.to_owned(),
        session: seed_session(db, id).await,
    }
}

/// Abre uma sessão de 12 horas para o usuário e devolve o token.
pub async fn seed_session(db: &TestDb, user_id: Uuid) -> String {
    let token = pms_manager::crypto::new_token();
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, expires_at) \
         VALUES ($1, $2, now() + interval '12 hours')",
    )
    .bind(&pms_manager::crypto::sha256(token.as_bytes())[..])
    .bind(user_id)
    .execute(&db.pool)
    .await
    .expect("sessão de teste");
    token
}

/// Banco migrado, aplicação e um admin com sessão: o ponto de partida da maioria dos testes.
pub async fn setup() -> (TestDb, TestApp, Seeded) {
    let db = TestDb::new().await;
    let app = app(&db).await;
    let admin = seed_user(&db, "admin@exemplo.test", "admin").await;
    (db, app, admin)
}

impl TestApp {
    /// Envia uma requisição de instância, com `Authorization: Bearer <token>` quando há
    /// token e corpo JSON quando há corpo.
    pub async fn edge(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Resp {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(value) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&value).expect("json"))
            }
            None => Body::empty(),
        };
        self.call(builder.body(body).expect("requisição")).await
    }
}

/// Cadastra uma instância direto no banco e devolve seu `id` e seu token.
pub async fn seed_edge(db: &TestDb, name: &str) -> (Uuid, String) {
    let token = pms_manager::crypto::new_token();
    let id: Uuid =
        sqlx::query_scalar("INSERT INTO edges (name, token_hash) VALUES ($1, $2) RETURNING id")
            .bind(name)
            .bind(&pms_manager::crypto::sha256(token.as_bytes())[..])
            .fetch_one(&db.pool)
            .await
            .expect("instância de teste");
    (id, token)
}
