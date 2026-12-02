//! Proxy HTTP da instância: roteamento, respostas diretas, lista de acesso e
//! balanceamento.

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use argon2::Argon2;
use argon2::password_hash::PasswordHasher;
use base64::Engine;
use common::{Edge, MockManager, WAIT_LIMIT, pool, proxy_host, snapshot, target, uid, wait_for};
use pms_contract::{
    AccessList, AcmeHttp01, BasicUser, ClientIpHeader, HcParams, HealthCheck, HostAction, HttpHost,
    IpAction, IpRule, PathMatchKind, PathRule, Satisfy, Snapshot, StatusReport, TrustedProxies,
    TunnelSpec, UpstreamProtocol,
};
use tempfile::TempDir;

/// Instância já com o snapshot aplicado; os campos mantêm vivos a gestão e o diretório.
struct Stack {
    manager: MockManager,
    edge: Edge,
    _dir: TempDir,
    client: reqwest::Client,
}

impl Stack {
    async fn start(snapshot: Snapshot) -> Self {
        let (stack, status) = Self::start_with_env(snapshot, &[]).await;
        assert!(status.apply_errors.is_empty(), "{:?}", status.apply_errors);
        stack
    }

    /// Igual a [`Stack::start`], com variáveis de ambiente a mais na instância e sem
    /// conferir os problemas de aplicação, que vêm no relatório devolvido.
    async fn start_with_env(
        snapshot: Snapshot,
        extra_env: &[(&str, &str)],
    ) -> (Self, StatusReport) {
        let manager = MockManager::start().await;
        let dir = tempfile::tempdir().unwrap();
        let edge = Edge::spawn_with_env(&manager.url, dir.path(), extra_env);
        let version = snapshot.version;
        manager.publish(snapshot);
        let status = edge.wait_version(version).await;
        let stack = Stack {
            manager,
            edge,
            _dir: dir,
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
        };
        (stack, status)
    }

    fn request(&self, host: &str, path: &str) -> reqwest::RequestBuilder {
        self.client
            .get(format!("{}{path}", self.edge.http_url()))
            .header("Host", host)
    }

    async fn get(&self, host: &str, path: &str) -> reqwest::Response {
        self.request(host, path).send().await.unwrap()
    }

    /// Status e corpo de `GET path` para `host`.
    async fn fetch(&self, host: &str, path: &str) -> (u16, String) {
        let response = self.get(host, path).await;
        (response.status().as_u16(), response.text().await.unwrap())
    }
}

fn location(response: &reqwest::Response) -> &str {
    response.headers()["location"].to_str().unwrap()
}

fn password_hash(password: &str) -> String {
    let params = argon2::Params::new(8, 1, 1, None).unwrap();
    Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password(password.as_bytes())
        .unwrap()
        .to_string()
}

fn basic(user: &str, password: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    format!("Basic {encoded}")
}

fn tcp_check() -> HealthCheck {
    HealthCheck::Tcp {
        params: HcParams {
            interval_secs: 1,
            timeout_ms: 500,
            fail_threshold: 1,
            success_threshold: 1,
        },
    }
}

#[tokio::test]
async fn dois_hosts_vao_a_dois_destinos() {
    let a = common::upstream("destino-a").await;
    let b = common::upstream("destino-b").await;
    let mut snap = snapshot(1);
    snap.pools = vec![
        pool(uid(1), vec![target(a.addr)]),
        pool(uid(2), vec![target(b.addr)]),
    ];
    snap.http_hosts = vec![
        proxy_host(uid(11), &["a.test", "alias.a.test"], uid(1)),
        proxy_host(uid(12), &["b.test"], uid(2)),
    ];
    let stack = Stack::start(snap).await;

    assert_eq!(
        stack.fetch("a.test", "/").await,
        (200, "destino-a".to_string())
    );
    assert_eq!(
        stack.fetch("b.test", "/x?y=1").await,
        (200, "destino-b".to_string())
    );
    assert_eq!(
        stack.fetch("alias.a.test", "/").await,
        (200, "destino-a".to_string())
    );
    assert_eq!(
        stack.fetch("A.Test:8080", "/").await,
        (200, "destino-a".to_string())
    );
    assert_eq!((a.hits(), b.hits()), (3, 1));

    let metrics = stack.edge.metrics().await;
    assert!(
        metrics.contains(r#"pms_edge_requests_total{class="2xx",host="a.test"} 3"#),
        "{metrics}"
    );
    assert!(
        metrics.contains(r#"pms_edge_requests_total{class="2xx",host="b.test"} 1"#),
        "{metrics}"
    );
}

#[tokio::test]
async fn host_desconhecido_recebe_404() {
    let a = common::upstream("destino-a").await;
    let mut snap = snapshot(1);
    snap.pools = vec![pool(uid(1), vec![target(a.addr)])];
    snap.http_hosts = vec![proxy_host(uid(11), &["a.test"], uid(1))];
    let stack = Stack::start(snap).await;

    assert_eq!(stack.fetch("outro.test", "/").await.0, 404);
    assert_eq!(stack.fetch("b.a.test", "/").await.0, 404);
    assert_eq!(a.hits(), 0);

    let metrics = stack.edge.metrics().await;
    assert!(
        metrics.contains(r#"pms_edge_requests_total{class="4xx",host="_desconhecido"} 2"#),
        "{metrics}"
    );
}

#[tokio::test]
async fn curinga_atende_um_rotulo_e_perde_para_o_exato() {
    let wild = common::upstream("curinga").await;
    let exact = common::upstream("exato").await;
    let mut snap = snapshot(1);
    snap.pools = vec![
        pool(uid(1), vec![target(wild.addr)]),
        pool(uid(2), vec![target(exact.addr)]),
    ];
    snap.http_hosts = vec![
        proxy_host(uid(11), &["*.a.test"], uid(1)),
        proxy_host(uid(12), &["x.a.test"], uid(2)),
    ];
    let stack = Stack::start(snap).await;

    assert_eq!(
        stack.fetch("b.a.test", "/").await,
        (200, "curinga".to_string())
    );
    assert_eq!(
        stack.fetch("x.a.test", "/").await,
        (200, "exato".to_string())
    );
    assert_eq!(stack.fetch("a.test", "/").await.0, 404);
    assert_eq!(stack.fetch("c.b.a.test", "/").await.0, 404);
}

#[tokio::test]
async fn redirect_301_preserva_o_caminho() {
    let redirect = |id, domain: &str, preserve_path| HttpHost {
        action: HostAction::Redirect {
            target: "https://novo.test".to_string(),
            status: 301,
            preserve_path,
        },
        ..proxy_host(uid(id), &[domain], uid(999))
    };
    let mut snap = snapshot(1);
    snap.http_hosts = vec![
        redirect(11, "antigo.test", true),
        redirect(12, "raiz.test", false),
    ];
    let stack = Stack::start(snap).await;

    let response = stack.get("antigo.test", "/a/b?c=d").await;
    assert_eq!(response.status().as_u16(), 301);
    assert_eq!(location(&response), "https://novo.test/a/b?c=d");

    let response = stack.get("raiz.test", "/a/b?c=d").await;
    assert_eq!(response.status().as_u16(), 301);
    assert_eq!(location(&response), "https://novo.test");
}

#[tokio::test]
async fn redirecionamento_com_caminho_no_destino() {
    let mut snap = snapshot(1);
    snap.http_hosts = vec![HttpHost {
        action: HostAction::Redirect {
            target: "https://novo.test/base".to_string(),
            status: 301,
            preserve_path: false,
        },
        ..proxy_host(uid(11), &["base.test"], uid(999))
    }];
    let stack = Stack::start(snap).await;

    let response = stack.get("base.test", "/a/b?c=d").await;
    assert_eq!(response.status().as_u16(), 301);
    assert_eq!(location(&response), "https://novo.test/base");
}

#[tokio::test]
async fn regras_por_caminho_escolhem_a_acao() {
    let a = common::upstream("destino-a").await;
    let b = common::upstream("destino-b").await;
    let mut snap = snapshot(1);
    snap.pools = vec![
        pool(uid(1), vec![target(a.addr)]),
        pool(uid(2), vec![target(b.addr)]),
    ];
    let mut host = proxy_host(uid(11), &["regras.test"], uid(1));
    host.rules = vec![
        PathRule {
            match_kind: PathMatchKind::Exact,
            path: "/".to_string(),
            action: HostAction::Redirect {
                target: "/entrada/".to_string(),
                status: 302,
                preserve_path: false,
            },
        },
        PathRule {
            match_kind: PathMatchKind::Prefix,
            path: "/b".to_string(),
            action: HostAction::Proxy {
                pool_id: uid(2),
                preserve_host: false,
            },
        },
        PathRule {
            match_kind: PathMatchKind::Prefix,
            path: "/b/fixo".to_string(),
            action: HostAction::Proxy {
                pool_id: uid(1),
                preserve_host: true,
            },
        },
    ];
    snap.http_hosts = vec![host];
    let stack = Stack::start(snap).await;

    let response = stack.get("regras.test", "/").await;
    assert_eq!(response.status().as_u16(), 302);
    assert_eq!(location(&response), "/entrada/");
    assert_eq!((a.hits(), b.hits()), (0, 0));

    assert_eq!(
        stack.fetch("regras.test", "/b/x?y=1").await,
        (200, "destino-b".to_string())
    );
    let seen = b.last_headers();
    assert_eq!(seen["host"].to_str().unwrap(), b.addr.to_string());
    assert_eq!(seen["x-forwarded-host"], "regras.test");

    assert_eq!(
        stack.fetch("regras.test", "/b/fixo").await,
        (200, "destino-b".to_string())
    );
    assert_eq!(
        stack.fetch("regras.test:8080", "/outro").await,
        (200, "destino-a".to_string())
    );
    let seen = a.last_headers();
    assert_eq!(seen["host"], "regras.test:8080");
    assert_eq!(seen["x-forwarded-host"], "regras.test:8080");
    assert_eq!((a.hits(), b.hits()), (1, 2));
}

#[tokio::test]
async fn force_https_redireciona_com_308() {
    let a = common::upstream("destino-a").await;
    let mut snap = snapshot(1);
    snap.pools = vec![pool(uid(1), vec![target(a.addr)])];
    let mut host = proxy_host(uid(11), &["seguro.test"], uid(1));
    host.force_https = true;
    snap.http_hosts = vec![host];
    let stack = Stack::start(snap).await;

    let response = stack.get("seguro.test:8080", "/painel?x=1").await;
    assert_eq!(response.status().as_u16(), 308);
    assert_eq!(location(&response), "https://seguro.test/painel?x=1");
    assert_eq!(a.hits(), 0);
}

#[tokio::test]
async fn lista_de_acesso_por_ip_e_por_credencial() {
    let a = common::upstream("destino-a").await;
    let users = vec![BasicUser {
        username: "ana".to_string(),
        password_hash: password_hash("segredo"),
    }];
    let rule = |action, cidr: &str| IpRule {
        action,
        cidr: cidr.to_string(),
    };
    let list = |id, satisfy, ip_rules, basic_users| AccessList {
        id: uid(id),
        satisfy,
        ip_rules,
        basic_users,
    };
    let guarded = |id, domain: &str, list_id| HttpHost {
        access_list_id: Some(uid(list_id)),
        ..proxy_host(uid(id), &[domain], uid(1))
    };

    let mut snap = snapshot(1);
    snap.pools = vec![pool(uid(1), vec![target(a.addr)])];
    snap.access_lists = vec![
        list(
            21,
            Satisfy::All,
            vec![rule(IpAction::Deny, "127.0.0.0/8")],
            vec![],
        ),
        list(22, Satisfy::All, vec![], users.clone()),
        list(
            23,
            Satisfy::Any,
            vec![rule(IpAction::Deny, "127.0.0.0/8")],
            users.clone(),
        ),
        list(
            24,
            Satisfy::Any,
            vec![rule(IpAction::Allow, "127.0.0.0/8")],
            users.clone(),
        ),
        list(
            25,
            Satisfy::All,
            vec![rule(IpAction::Allow, "127.0.0.1/32")],
            users,
        ),
    ];
    snap.http_hosts = vec![
        guarded(11, "negado.test", 21),
        guarded(12, "senha.test", 22),
        guarded(13, "any-senha.test", 23),
        guarded(14, "any-ip.test", 24),
        guarded(15, "ambos.test", 25),
    ];
    let stack = Stack::start(snap).await;
    let with_auth = |host: &'static str, credential: String| async {
        let response = stack
            .request(host, "/")
            .header("Authorization", credential)
            .send()
            .await
            .unwrap();
        response.status().as_u16()
    };

    // IP negado.
    assert_eq!(stack.fetch("negado.test", "/").await.0, 403);
    assert_eq!(a.hits(), 0);

    // Sem credencial, credencial errada, credencial certa.
    let response = stack.get("senha.test", "/").await;
    assert_eq!(response.status().as_u16(), 401);
    assert_eq!(
        response.headers()["www-authenticate"].to_str().unwrap(),
        "Basic realm=\"restrito\""
    );
    assert_eq!(with_auth("senha.test", basic("ana", "errada")).await, 401);
    assert_eq!(a.hits(), 0);
    assert_eq!(with_auth("senha.test", basic("ana", "segredo")).await, 200);
    assert_eq!(with_auth("senha.test", basic("ana", "segredo")).await, 200);
    assert_eq!(a.hits(), 2);

    // satisfy: any — basta a credencial quando o IP é negado, e basta o IP quando é aceito.
    assert_eq!(stack.fetch("any-senha.test", "/").await.0, 401);
    assert_eq!(
        with_auth("any-senha.test", basic("ana", "segredo")).await,
        200
    );
    assert_eq!(stack.fetch("any-ip.test", "/").await.0, 200);

    // satisfy: all — IP aceito ainda exige a credencial.
    assert_eq!(stack.fetch("ambos.test", "/").await.0, 401);
    assert_eq!(with_auth("ambos.test", basic("ana", "segredo")).await, 200);
}

#[tokio::test]
async fn round_robin_alterna_e_destino_desabilitado_nao_recebe() {
    let a = common::upstream("destino-a").await;
    let b = common::upstream("destino-b").await;
    let c = common::upstream("destino-c").await;
    let mut drained = target(c.addr);
    drained.enabled = false;
    let mut snap = snapshot(1);
    snap.pools = vec![pool(uid(1), vec![target(a.addr), target(b.addr), drained])];
    snap.http_hosts = vec![proxy_host(uid(11), &["rr.test"], uid(1))];
    let stack = Stack::start(snap.clone()).await;

    for _ in 0..10 {
        assert_eq!(stack.fetch("rr.test", "/").await.0, 200);
    }
    assert_eq!((a.hits(), b.hits(), c.hits()), (5, 5, 0));

    // Drenar `a` e reativar `c` na versão seguinte.
    snap.version = 2;
    snap.pools[0].targets[0].enabled = false;
    snap.pools[0].targets[2].enabled = true;
    stack.manager.publish(snap);
    stack.edge.wait_version(2).await;

    let mut seen = BTreeSet::new();
    for _ in 0..10 {
        seen.insert(stack.fetch("rr.test", "/").await.1);
    }
    assert_eq!(
        seen,
        BTreeSet::from(["destino-b".to_string(), "destino-c".to_string()])
    );
    assert_eq!(a.hits(), 5);
}

#[tokio::test]
async fn destino_morto_sai_em_ate_dois_intervalos_de_health_check() {
    let alive = common::upstream("vivo").await;
    let doomed = common::upstream("condenado").await;
    let doomed_addr = doomed.addr.to_string();
    let mut checked = pool(uid(1), vec![target(alive.addr), target(doomed.addr)]);
    checked.health_check = tcp_check();
    let mut snap = snapshot(1);
    snap.pools = vec![checked];
    snap.http_hosts = vec![proxy_host(uid(11), &["hc.test"], uid(1))];
    let stack = Stack::start(snap).await;

    let ready = |report: &pms_contract::StatusReport| {
        report.pools[0]
            .backends
            .iter()
            .find(|b| b.resolved == doomed_addr)
            .map(|b| b.ready)
    };
    stack
        .edge
        .wait_status("os dois destinos prontos", |r| ready(r) == Some(true))
        .await;

    doomed.stop().await;
    // Dois intervalos de 1 s, mais a folga de uma verificação (500 ms) e do polling.
    common::wait_for(
        "destino morto fora",
        Duration::from_millis(2800),
        || async {
            stack
                .edge
                .status()
                .await
                .filter(|r| ready(r) == Some(false))
        },
    )
    .await;

    for _ in 0..10 {
        assert_eq!(stack.fetch("hc.test", "/").await, (200, "vivo".to_string()));
    }
}

#[tokio::test]
async fn sem_destino_saudavel_responde_503() {
    let a = common::upstream("destino-a").await;
    let mut drained = target(a.addr);
    drained.enabled = false;
    let mut snap = snapshot(1);
    snap.pools = vec![pool(uid(1), vec![drained])];
    snap.http_hosts = vec![proxy_host(uid(11), &["vazio.test"], uid(1))];
    let stack = Stack::start(snap).await;

    assert_eq!(stack.fetch("vazio.test", "/").await.0, 503);
    assert_eq!(a.hits(), 0);
}

#[tokio::test]
async fn token_http01_e_servido_com_e_sem_host_cadastrado() {
    let a = common::upstream("destino-a").await;
    let mut snap = snapshot(1);
    snap.pools = vec![pool(uid(1), vec![target(a.addr)])];
    let mut host = proxy_host(uid(11), &["a.test"], uid(1));
    host.force_https = true;
    snap.http_hosts = vec![host];
    snap.acme_http01 = vec![AcmeHttp01 {
        token: "tok-1".to_string(),
        key_authorization: "tok-1.impressao".to_string(),
    }];
    let stack = Stack::start(snap).await;
    let path = "/.well-known/acme-challenge/tok-1";

    for host in ["a.test", "nao-cadastrado.test"] {
        let response = stack.get(host, path).await;
        assert_eq!(response.status().as_u16(), 200, "{host}");
        assert_eq!(response.headers()["content-type"], "text/plain");
        assert_eq!(response.text().await.unwrap(), "tok-1.impressao");
    }

    // Token desconhecido segue o roteamento normal do host.
    let unknown = "/.well-known/acme-challenge/outro";
    assert_eq!(stack.fetch("a.test", unknown).await.0, 308);
    assert_eq!(stack.fetch("nao-cadastrado.test", unknown).await.0, 404);
    assert_eq!(a.hits(), 0);
}

#[tokio::test]
async fn cabecalhos_encaminhados_ao_destino() {
    let keep = common::upstream("preserva").await;
    let rewrite = common::upstream("reescreve").await;
    let mut snap = snapshot(1);
    snap.pools = vec![
        pool(uid(1), vec![target(keep.addr)]),
        pool(uid(2), vec![target(rewrite.addr)]),
    ];
    let mut rewritten = proxy_host(uid(12), &["reescreve.test"], uid(2));
    rewritten.action = HostAction::Proxy {
        pool_id: uid(2),
        preserve_host: false,
    };
    rewritten.hsts = true;
    snap.http_hosts = vec![proxy_host(uid(11), &["preserva.test"], uid(1)), rewritten];
    let stack = Stack::start(snap).await;

    let response = stack
        .request("preserva.test:8080", "/")
        .header("X-Forwarded-For", "203.0.113.9")
        .header("X-Real-IP", "203.0.113.9")
        .header("X-Forwarded-Proto", "https")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let seen = keep.last_headers();
    assert_eq!(seen["host"], "preserva.test:8080");
    assert_eq!(seen["x-forwarded-for"], "203.0.113.9, 127.0.0.1");
    assert_eq!(seen["x-real-ip"], "127.0.0.1");
    assert_eq!(seen["x-forwarded-proto"], "http");
    assert_eq!(seen["x-forwarded-host"], "preserva.test:8080");

    let response = stack.get("reescreve.test", "/").await;
    assert_eq!(response.status().as_u16(), 200);
    // HSTS só vale em conexão HTTPS.
    assert!(
        response
            .headers()
            .get("strict-transport-security")
            .is_none()
    );
    let seen = rewrite.last_headers();
    assert_eq!(seen["host"].to_str().unwrap(), rewrite.addr.to_string());
    assert_eq!(seen["x-forwarded-for"], "127.0.0.1");
    assert_eq!(seen["x-forwarded-host"], "reescreve.test");
}

#[tokio::test]
async fn cookies_em_cabecalhos_separados_chegam_num_so() {
    let a = common::upstream("destino-a").await;
    let mut snap = snapshot(1);
    snap.pools = vec![pool(uid(1), vec![target(a.addr)])];
    snap.http_hosts = vec![proxy_host(uid(11), &["a.test"], uid(1))];
    let stack = Stack::start(snap).await;

    // Um cliente HTTP/2 manda cada cookie num campo próprio; aqui, dois cabeçalhos.
    let response = stack
        .request("a.test", "/")
        .header("Cookie", "csrf=abc")
        .header("Cookie", "sessao=xyz; tema=escuro")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let seen = a.last_headers();
    let cookies: Vec<&str> = seen
        .get_all("cookie")
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(cookies, ["csrf=abc; sessao=xyz; tema=escuro"]);

    let response = stack
        .request("a.test", "/")
        .header("Cookie", "sessao=xyz")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(a.last_headers()["cookie"], "sessao=xyz");

    assert_eq!(stack.get("a.test", "/").await.status().as_u16(), 200);
    assert!(a.last_headers().get("cookie").is_none());
}

#[tokio::test]
async fn proxy_confiavel_define_o_cliente() {
    let a = common::upstream("destino-a").await;
    let mut snap = snapshot(1);
    snap.pools = vec![pool(uid(1), vec![target(a.addr)])];
    snap.trusted_proxies = TrustedProxies {
        cidrs: vec!["127.0.0.0/8".to_string()],
        header: ClientIpHeader::CfConnectingIp,
    };
    snap.access_lists = vec![AccessList {
        id: uid(21),
        satisfy: Satisfy::All,
        ip_rules: vec![IpRule {
            action: IpAction::Allow,
            cidr: "203.0.113.9/32".to_string(),
        }],
        basic_users: vec![],
    }];
    snap.http_hosts = vec![
        proxy_host(uid(11), &["livre.test"], uid(1)),
        HttpHost {
            access_list_id: Some(uid(21)),
            ..proxy_host(uid(12), &["restrito.test"], uid(1))
        },
    ];
    let stack = Stack::start(snap).await;

    let response = stack
        .request("livre.test", "/")
        .header("CF-Connecting-IP", "203.0.113.9")
        .header("X-Forwarded-For", "198.51.100.1")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let seen = a.last_headers();
    assert_eq!(seen["x-real-ip"], "203.0.113.9");
    assert_eq!(seen["x-forwarded-for"], "198.51.100.1, 127.0.0.1");
    assert_eq!(seen["cf-connecting-ip"], "203.0.113.9");

    let response = stack
        .request("restrito.test", "/")
        .header("CF-Connecting-IP", "203.0.113.9")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    // Sem o cabeçalho, o cliente é quem conectou, que a lista não permite.
    assert_eq!(stack.fetch("restrito.test", "/").await.0, 403);
}

#[tokio::test]
async fn conexao_fora_dos_proxies_confiaveis_perde_os_cabecalhos_recebidos() {
    let a = common::upstream("destino-a").await;
    let mut snap = snapshot(1);
    snap.pools = vec![pool(uid(1), vec![target(a.addr)])];
    snap.trusted_proxies = TrustedProxies {
        cidrs: vec!["10.0.0.0/8".to_string()],
        header: ClientIpHeader::CfConnectingIp,
    };
    snap.http_hosts = vec![proxy_host(uid(11), &["livre.test"], uid(1))];
    let stack = Stack::start(snap).await;

    let response = stack
        .request("livre.test", "/")
        .header("CF-Connecting-IP", "203.0.113.9")
        .header("X-Forwarded-For", "198.51.100.1")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let seen = a.last_headers();
    assert_eq!(seen["x-real-ip"], "127.0.0.1");
    assert_eq!(seen["x-forwarded-for"], "127.0.0.1");
    assert!(seen.get("cf-connecting-ip").is_none());
}

#[tokio::test]
async fn host_de_tunel_atende_o_proprio_computador_com_o_ip_do_visitante() {
    let a = common::upstream("destino-a").await;
    let mut snap = snapshot(1);
    snap.pools = vec![pool(uid(1), vec![target(a.addr)])];
    snap.http_hosts = vec![HttpHost {
        tunnel_id: Some(uid(31)),
        ..proxy_host(uid(11), &["tunel.test"], uid(1))
    }];
    snap.tunnels = vec![TunnelSpec {
        id: uid(31),
        token: "token-do-tunel".to_string(),
    }];
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("sem-cloudflared");
    let (stack, _) =
        Stack::start_with_env(snap, &[("PMS_CLOUDFLARED_BIN", missing.to_str().unwrap())]).await;

    let response = stack
        .request("tunel.test", "/")
        .header("CF-Connecting-IP", "203.0.113.9")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(response.text().await.unwrap(), "destino-a");
    let seen = a.last_headers();
    assert_eq!(seen["x-real-ip"], "203.0.113.9");
    assert_eq!(seen["cf-connecting-ip"], "203.0.113.9");

    assert_eq!(stack.fetch("tunel.test", "/").await.0, 200);
    assert_eq!(a.last_headers()["x-real-ip"], "127.0.0.1");
}

#[tokio::test]
async fn pool_http2_fala_h2_com_o_destino() {
    let upstream = common::upstream("destino-h2").await;
    let mut h2_pool = pool(uid(1), vec![target(upstream.addr)]);
    h2_pool.protocol = UpstreamProtocol::Http2;
    h2_pool.health_check = HealthCheck::Http {
        params: HcParams {
            interval_secs: 1,
            timeout_ms: 500,
            fail_threshold: 1,
            success_threshold: 1,
        },
        path: "/saude".to_string(),
        host: "saude.test".to_string(),
        expect_status: 200,
    };
    let mut snap = snapshot(1);
    snap.pools = vec![h2_pool];
    snap.http_hosts = vec![proxy_host(uid(11), &["h2.test"], uid(1))];
    let stack = Stack::start(snap).await;

    wait_for("health check HTTP/2 no destino", WAIT_LIMIT, || async {
        (upstream.hits() >= 2).then_some(())
    })
    .await;
    assert_eq!(upstream.last_version(), http::Version::HTTP_2);
    assert_eq!(upstream.last_headers()["host"], "saude.test");
    let status = stack.edge.status().await.unwrap();
    let backends = &status.pools.first().unwrap().backends;
    assert!(
        !backends.is_empty() && backends.iter().all(|b| b.ready),
        "{backends:?}"
    );

    assert_eq!(
        stack.fetch("h2.test", "/via-proxy").await,
        (200, "destino-h2".to_string())
    );
    let seen = upstream.last_headers();
    assert_eq!(upstream.last_version(), http::Version::HTTP_2);
    assert_eq!(seen["x-forwarded-host"], "h2.test");

    let mut snap = snapshot(2);
    snap.pools = vec![pool(uid(1), vec![target(upstream.addr)])];
    snap.http_hosts = vec![proxy_host(uid(11), &["h2.test"], uid(1))];
    stack.manager.publish(snap);
    let status = stack.edge.wait_version(2).await;
    assert!(status.apply_errors.is_empty(), "{:?}", status.apply_errors);

    wait_for("requisição HTTP/1.1 no destino", WAIT_LIMIT, || async {
        let (status, body) = stack.fetch("h2.test", "/via-proxy").await;
        assert_eq!((status, body.as_str()), (200, "destino-h2"));
        (upstream.last_version() == http::Version::HTTP_11).then_some(())
    })
    .await;
}
