//! Túneis da Cloudflare: o supervisor inicia, acompanha e para um `cloudflared` falso.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{Edge, MockManager, WAIT_LIMIT, pool, proxy_host, snapshot, target, uid, wait_for};
use pms_contract::{Snapshot, TunnelSpec};
use tempfile::TempDir;

const TOKEN_A: &str = "eyJ0b2tlbi1kby10dW5lbC1hIn0";
const TOKEN_B: &str = "eyJ0b2tlbi1kby10dW5lbC1iIn0";

/// Grava em `dir` um script executável com `body` depois do shebang e devolve o
/// caminho dele.
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// `cloudflared` falso que grava, em `<dir>/run-<pid>`, o PID, os argumentos, o token, o
/// `HOME` e o `PMS_EDGE_TOKEN` que recebeu, e fica em execução enquanto o processo pai
/// viver.
fn long_running(dir: &Path) -> PathBuf {
    let body = format!(
        "printf 'pid=%s\\nargs=%s\\ntoken=%s\\nhome=%s\\nedge_token=%s\\n' \"$$\" \"$*\" \"$TUNNEL_TOKEN\" \"$HOME\" \"$PMS_EDGE_TOKEN\" \
         > '{dir}/run-'\"$$\"\n\
         while kill -0 \"$PPID\" 2>/dev/null; do sleep 1; done\n",
        dir = dir.display()
    );
    script(dir, "cloudflared", &body)
}

/// Partidas gravadas por [`long_running`]: o conteúdo de cada arquivo `run-<pid>`.
fn runs(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("run-"))
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .filter(|text| text.ends_with('\n'))
        .collect();
    found.sort();
    found
}

/// Valor de `campo=` numa partida gravada por [`long_running`].
fn field<'a>(run: &'a str, name: &str) -> &'a str {
    run.lines()
        .find_map(|line| line.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("partida sem {name}: {run}"))
}

/// `true` enquanto o processo existe (inclusive sem ter sido colhido).
fn alive(pid: &str) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// Snapshot com um pool, um host aberto e os túneis dados.
fn with_tunnels(
    version: i64,
    upstream: std::net::SocketAddr,
    tunnels: &[(u128, &str)],
) -> Snapshot {
    let mut snap = snapshot(version);
    snap.pools = vec![pool(uid(1), vec![target(upstream)])];
    snap.http_hosts = vec![proxy_host(uid(11), &["aberto.test"], uid(1))];
    snap.tunnels = tunnels
        .iter()
        .map(|(id, token)| TunnelSpec {
            id: uid(*id),
            token: token.to_string(),
        })
        .collect();
    snap
}

/// Instância com `PMS_CLOUDFLARED_BIN` apontando para `binary`.
fn spawn(manager: &MockManager, state: &TempDir, binary: &Path) -> Edge {
    Edge::spawn_with_env(
        &manager.url,
        state.path(),
        &[("PMS_CLOUDFLARED_BIN", binary.to_str().unwrap())],
    )
}

#[tokio::test]
async fn tunel_inicia_o_cloudflared_com_o_token_no_ambiente() {
    let upstream = common::upstream("destino").await;
    let bin = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let manager = MockManager::start().await;
    let edge = spawn(&manager, &state, &long_running(bin.path()));
    manager.publish(with_tunnels(1, upstream.addr, &[(31, TOKEN_A)]));

    let report = manager
        .wait_report("túnel em execução", |r| {
            r.tunnels.len() == 1 && r.tunnels[0].running
        })
        .await;
    assert_eq!(report.tunnels[0].tunnel_id, uid(31));
    assert!(
        report
            .apply_errors
            .iter()
            .any(|e| e == "túnel exige a porta TLS 443 em 127.0.0.1"),
        "{:?}",
        report.apply_errors
    );
    assert!(!serde_json::to_string(&report).unwrap().contains(TOKEN_A));

    let run = wait_for("partida gravada", WAIT_LIMIT, || async {
        runs(bin.path()).into_iter().next()
    })
    .await;
    assert_eq!(field(&run, "token"), TOKEN_A);
    assert_eq!(field(&run, "args"), "tunnel --no-autoupdate run");
    assert!(!field(&run, "args").contains(TOKEN_A));
    assert_eq!(field(&run, "home"), state.path().to_str().unwrap());
    assert_eq!(field(&run, "edge_token"), "");
    let cmdline = std::fs::read(format!("/proc/{}/cmdline", field(&run, "pid"))).unwrap();
    assert!(!String::from_utf8_lossy(&cmdline).contains(TOKEN_A));

    let status = edge.status().await.unwrap();
    assert!(!serde_json::to_string(&status).unwrap().contains(TOKEN_A));
}

#[tokio::test]
async fn cloudflared_que_termina_fica_parado_com_o_erro_e_parte_de_novo() {
    let upstream = common::upstream("destino").await;
    let bin = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let body = format!(
        "echo \"$$\" >> '{}/starts'\necho \"falha simulada\" >&2\nexit 3\n",
        bin.path().display()
    );
    let failing = script(bin.path(), "cloudflared", &body);
    let manager = MockManager::start().await;
    let edge = spawn(&manager, &state, &failing);
    manager.publish(with_tunnels(1, upstream.addr, &[(31, TOKEN_A)]));

    let status = edge
        .wait_status("túnel parado com o erro", |r| {
            r.tunnels.len() == 1 && !r.tunnels[0].running && r.tunnels[0].last_error.is_some()
        })
        .await;
    let error = status.tunnels[0].last_error.clone().unwrap();
    assert_eq!(error, "cloudflared terminou com código 3: falha simulada");

    let starts = bin.path().join("starts");
    wait_for("nova partida", WAIT_LIMIT, || async {
        let text = std::fs::read_to_string(&starts).unwrap_or_default();
        (text.lines().count() >= 2).then_some(())
    })
    .await;
}

#[tokio::test]
async fn tunel_fora_do_snapshot_ou_com_token_novo_para_o_processo() {
    let upstream = common::upstream("destino").await;
    let bin = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let manager = MockManager::start().await;
    let edge = spawn(&manager, &state, &long_running(bin.path()));
    manager.publish(with_tunnels(1, upstream.addr, &[(31, TOKEN_A)]));

    let first = wait_for("primeira partida", WAIT_LIMIT, || async {
        runs(bin.path()).into_iter().next()
    })
    .await;
    let first_pid = field(&first, "pid").to_string();
    assert!(alive(&first_pid));

    manager.publish(with_tunnels(2, upstream.addr, &[(31, TOKEN_B)]));
    let second = wait_for("partida com o token novo", WAIT_LIMIT, || async {
        runs(bin.path())
            .into_iter()
            .find(|run| field(run, "token") == TOKEN_B)
    })
    .await;
    let second_pid = field(&second, "pid").to_string();
    assert!(!alive(&first_pid), "o processo do token antigo segue vivo");

    manager.publish(with_tunnels(3, upstream.addr, &[]));
    edge.wait_status("sem túneis", |r| {
        r.applied_version == 3 && r.tunnels.is_empty()
    })
    .await;
    wait_for("processo encerrado", WAIT_LIMIT, || async {
        (!alive(&second_pid)).then_some(())
    })
    .await;
    let status = edge.status().await.unwrap();
    assert!(
        !status
            .apply_errors
            .iter()
            .any(|e| e.contains("porta TLS 443")),
        "{:?}",
        status.apply_errors
    );
}

#[tokio::test]
async fn binario_ausente_registra_o_erro_e_a_instancia_segue_atendendo() {
    let upstream = common::upstream("destino").await;
    let bin = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let missing = bin.path().join("nao-existe");
    let manager = MockManager::start().await;
    let edge = spawn(&manager, &state, &missing);
    manager.publish(with_tunnels(1, upstream.addr, &[(31, TOKEN_A)]));

    let status = edge
        .wait_status("erro de binário ausente", |r| {
            r.tunnels.len() == 1 && r.tunnels[0].last_error.is_some()
        })
        .await;
    assert!(!status.tunnels[0].running);
    assert_eq!(
        status.tunnels[0].last_error.as_deref(),
        Some(format!("cloudflared não encontrado em {}", missing.display()).as_str())
    );

    assert_eq!(edge.healthz().await, 200);
    let response = reqwest::Client::new()
        .get(edge.http_url())
        .header("Host", "aberto.test")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(response.text().await.unwrap(), "destino");
}
