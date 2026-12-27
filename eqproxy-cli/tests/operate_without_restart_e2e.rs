//! v0.10.5 «Operar sin reiniciar» — E2E against the real `eqproxy` binary.
//!
//! Covers the observable criteria that cannot be proven at library level:
//! - O-02 metrics continuity across apply and retired detail series;
//! - O-03 operational state (admin mode, health, affinity, weights);
//! - O-06 failed apply keeps the previous generation (invalid + occupied port);
//! - O-07 SIGHUP and the admin reload reach the same observable state;
//! - O-08 apply audit trail with origins, hashes, results and durations.
//!
//! Every journey uses real TCP origins, the real binary and the public admin
//! HTTP surface; nothing is asserted from in-process configuration state.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const READ: &str = "0123456789abcdef0123456789abcdef";
const WRITE: &str = "fedcba9876543210fedcba9876543210";

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_eqproxy"))
}

struct ReapOnDrop(Child);

impl std::ops::Deref for ReapOnDrop {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.0
    }
}
impl std::ops::DerefMut for ReapOnDrop {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}
impl Drop for ReapOnDrop {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn admin_block() -> String {
    format!("[admin]\nlisten = \"127.0.0.1:0\"\ntoken = \"{READ}\"\nwrite_token = \"{WRITE}\"\n")
}

fn raw_exchange(addr: &str, request: &str) -> (u16, String, String) {
    let mut client = TcpStream::connect(addr).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("read timeout");
    client.write_all(request.as_bytes()).expect("write request");
    let mut raw = Vec::new();
    let _ = client.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("no complete HTTP head from {addr}: {text:?}"));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("no status line: {head}"));
    (status, head.to_owned(), body.to_owned())
}

fn admin_get(admin: &str, path: &str, token: &str) -> (u16, String, String) {
    let request = format!(
        "GET {path} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {token}\r\nconnection: close\r\n\r\n"
    );
    raw_exchange(admin, &request)
}

fn admin_post_reload(admin: &str, token: &str) -> (u16, String, String) {
    let request = format!(
        "POST /api/v1/certificates/reload HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {token}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    raw_exchange(admin, &request)
}

fn admin_put_state(
    admin: &str,
    token: &str,
    backend: &str,
    target: &str,
    state: &str,
) -> (u16, String, String) {
    let body = format!("{{\"state\":\"{state}\"}}");
    let request = format!(
        "PUT /api/v1/backends/{backend}/servers/{target}/state HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {token}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    raw_exchange(admin, &request)
}

fn admin_put_backend(
    admin: &str,
    token: &str,
    name: &str,
    if_match: &str,
    table: &str,
) -> (u16, String, String) {
    let request = format!(
        "PUT /api/v1/backends/{name} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {token}\r\ncontent-type: application/toml\r\nif-match: \"{if_match}\"\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{table}",
        table.len()
    );
    raw_exchange(admin, &request)
}

fn proxy_get(proxy: &str, host: &str, path: &str, cookie: Option<&str>) -> (u16, String, String) {
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if let Some(cookie) = cookie {
        request.push_str("Cookie: ");
        request.push_str(cookie);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    raw_exchange(proxy, &request)
}

/// Real HTTP origin answering every request with `200` and `marker`.
fn start_origin(marker: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            raw.extend_from_slice(&chunk[..read]);
                            if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let body = marker.as_bytes();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            });
        }
    });
    addr
}

struct Running {
    child: ReapOnDrop,
    proxy: String,
    admin: String,
    config: PathBuf,
    dir: PathBuf,
    log: Arc<Mutex<String>>,
    reader: Option<std::thread::JoinHandle<()>>,
}

static NEXT_TAG: AtomicUsize = AtomicUsize::new(0);

fn start(tag: &str, config_text: &str) -> Running {
    start_with(tag, |_| config_text.to_owned())
}

/// Like [`start`], but the caller prepares auxiliary files in the fresh test
/// directory and returns the configuration text that references them.
fn start_with(tag: &str, prepare: impl FnOnce(&std::path::Path) -> String) -> Running {
    start_extra(tag, &[], prepare)
}

/// Like [`start_with`], with explicit leading CLI flags (for example
/// `--scale`) placed before the `run` subcommand.
fn start_extra(
    tag: &str,
    extra_args: &[&str],
    prepare: impl FnOnce(&std::path::Path) -> String,
) -> Running {
    let unique = NEXT_TAG.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "eqproxy-0105-{tag}-{}-{unique}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create test dir");
    let config_text = prepare(&dir);
    let config = dir.join("eqproxy.toml");
    std::fs::write(&config, &config_text).expect("write config");
    let mut command = bin();
    command
        .args(extra_args)
        .args(["run", "--config"])
        .arg(&config)
        .args(["--metrics-interval", "1h"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = ReapOnDrop(command.spawn().expect("spawn eqproxy run"));
    let stderr = child.stderr.take().expect("stderr piped");
    let log = Arc::new(Mutex::new(String::new()));
    let (line_tx, line_rx) = std::sync::mpsc::channel::<String>();
    let reader = {
        let log = Arc::clone(&log);
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                if let Ok(mut text) = log.lock() {
                    text.push_str(&line);
                    text.push('\n');
                }
                let _ = line_tx.send(line);
            }
        })
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut proxy = String::new();
    let mut admin = String::new();
    while Instant::now() < deadline && (proxy.is_empty() || admin.is_empty()) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let Ok(line) = line_rx.recv_timeout(remaining) else {
            break;
        };
        if proxy.is_empty()
            && let Some(addr) = line.split("listener web listening on ").nth(1)
        {
            addr.trim().clone_into(&mut proxy);
        }
        if admin.is_empty()
            && let Some(rest) = line.split("admin listening on ").nth(1)
        {
            rest.split_whitespace()
                .next()
                .expect("admin addr")
                .clone_into(&mut admin);
        }
    }
    let captured = log.lock().map_or_default(|text| text.clone());
    assert!(
        !proxy.is_empty(),
        "proxy bind not announced; stderr:\n{captured}"
    );
    assert!(
        !admin.is_empty(),
        "admin bind not announced; stderr:\n{captured}"
    );
    Running {
        child,
        proxy,
        admin,
        config,
        dir,
        log,
        reader: Some(reader),
    }
}

impl Running {
    fn write_config(&self, text: &str) {
        std::fs::write(&self.config, text).expect("write config");
    }

    fn status(&self) -> serde_json::Value {
        let (status, _head, body) = admin_get(&self.admin, "/api/v1/status", READ);
        assert_eq!(status, 200, "status: {body}");
        serde_json::from_str(&body).expect("status JSON")
    }

    fn metrics(&self) -> String {
        let (status, _head, body) = admin_get(&self.admin, "/metrics", READ);
        assert_eq!(status, 200, "metrics: {body}");
        body
    }

    fn audit(&self) -> Vec<serde_json::Value> {
        let (status, _head, body) = admin_get(&self.admin, "/api/v1/audit/apply", READ);
        assert_eq!(status, 200, "audit: {body}");
        serde_json::from_str(&body).expect("audit JSON")
    }

    fn reload(&self, token: &str) -> (u16, serde_json::Value) {
        let (status, _head, body) = admin_post_reload(&self.admin, token);
        let parsed = serde_json::from_str(&body)
            .unwrap_or_else(|err| panic!("reload reply JSON ({err}): {body}"));
        (status, parsed)
    }

    fn signal(&self, signal: &str) {
        let pid = self.child.id().to_string();
        let status = Command::new("kill")
            .args([signal, &pid])
            .status()
            .expect("run kill");
        assert!(status.success(), "kill {signal} failed");
    }

    fn log_text(&self) -> String {
        self.log.lock().map_or_default(|text| text.clone())
    }

    fn wait_until(&self, what: &str, timeout: Duration, mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + timeout;
        loop {
            if condition() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timeout waiting for {what}; log:\n{}",
                self.log_text()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn shutdown(mut self) {
        self.signal("-INT");
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut code = None;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                code = status.code();
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
        assert_eq!(code, Some(0), "clean SIGINT shutdown must exit 0");
    }
}

fn metric(text: &str, name: &str) -> u64 {
    let prefix = format!("{name} ");
    text.lines()
        .find_map(|line| {
            let rest = line.strip_prefix(&prefix)?;
            rest.trim().parse::<u64>().ok()
        })
        .unwrap_or_else(|| panic!("missing metric {name} in:\n{text}"))
}

fn apply_result_metric(text: &str, result: &str) -> u64 {
    metric(
        text,
        &format!("eqproxy_config_apply_total{{result=\"{result}\"}}"),
    )
}

fn base_config(origin: SocketAddr) -> String {
    format!(
        "schema_version = 1\n\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n\n[backend.api]\nserver = \"{origin}\"\n\n{}",
        admin_block()
    )
}

/// O-08 (and the read-only side of the roles): every apply leaves one audit
/// record with origin, operation, SHA-256 of the applied input, result,
/// serving revision and duration; a read token can read but not apply; the
/// trail is bounded in memory and survives later reloads.
#[test]
fn apply_audit_records_origin_hash_result_and_survives_reload() {
    let a = start_origin("origin-a");
    let b = start_origin("origin-b");
    let config_a = base_config(a);
    let run = start("audit", &config_a);

    let mut records = Vec::new();
    run.wait_until("startup audit record", Duration::from_secs(5), || {
        records = run.audit();
        !records.is_empty()
    });
    assert_eq!(records.len(), 1, "startup audit: {records:?}");
    assert_eq!(records[0]["origin"], "startup");
    assert_eq!(records[0]["operation"], "startup");
    assert_eq!(records[0]["result"], "ok");
    assert_eq!(records[0]["revision"], "v1");
    assert_eq!(records[0]["sequence"], 0);
    assert_eq!(
        records[0]["config_hash"],
        eqproxy_net::tls::sha256_hex(config_a.as_bytes()),
        "startup hash must be the SHA-256 of the applied file"
    );
    assert!(records[0]["duration_ms"].is_u64(), "{records:?}");
    assert!(records[0]["at_unix"].as_u64().is_some_and(|t| t > 0));

    // The read role reads the audit trail but cannot apply.
    let (status, _head, body) = admin_post_reload(&run.admin, READ);
    assert_eq!(status, 403, "read role must not apply: {body}");
    assert_eq!(
        run.audit().len(),
        1,
        "a refused write is not an apply attempt"
    );

    // A successful API reload appends an `api` record with the new file hash.
    let config_b = base_config(b);
    run.write_config(&config_b);
    let (status, reply) = run.reload(WRITE);
    assert_eq!(status, 200, "write role reload: {reply}");
    assert_eq!(reply["revision"], "v2");
    let records = run.audit();
    assert_eq!(records.len(), 2, "reload audit: {records:?}");
    let reload = &records[1];
    assert_eq!(reload["origin"], "api");
    assert_eq!(reload["operation"], "reload");
    assert_eq!(reload["result"], "ok");
    assert_eq!(reload["revision"], "v2");
    assert_eq!(reload["sequence"], 1);
    assert_eq!(
        reload["config_hash"],
        eqproxy_net::tls::sha256_hex(config_b.as_bytes())
    );
    let (status, _head, body) = proxy_get(&run.proxy, "x", "/", None);
    assert_eq!((status, body.as_str()), (200, "origin-b"));

    // A stale If-Match is recorded as `precondition` with the applied table
    // body as its input hash; nothing is applied.
    let table = format!("server = \"{a}\"\n");
    let (status, _head, body) = admin_put_backend(&run.admin, WRITE, "api", "v1", &table);
    assert_eq!(status, 412, "stale precondition: {body}");
    let records = run.audit();
    assert_eq!(records.len(), 3, "precondition audit: {records:?}");
    let precondition = &records[2];
    assert_eq!(precondition["origin"], "api");
    assert_eq!(precondition["operation"], "backend");
    assert_eq!(precondition["result"], "precondition");
    assert_eq!(precondition["revision"], "v2");
    assert_eq!(
        precondition["config_hash"],
        eqproxy_net::tls::sha256_hex(table.as_bytes())
    );

    // An invalid reload appends an `invalid` record with the invalid file's
    // hash and leaves the previous generation serving.
    let invalid = format!(
        "schema_version = 1\n\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"missing\"\n\n{}",
        admin_block()
    );
    run.write_config(&invalid);
    let (status, reply) = run.reload(WRITE);
    assert_eq!(status, 400, "invalid reload: {reply}");
    let records = run.audit();
    assert_eq!(records.len(), 4, "invalid audit: {records:?}");
    let failed = &records[3];
    assert_eq!(failed["origin"], "api");
    assert_eq!(failed["operation"], "reload");
    assert_eq!(failed["result"], "invalid");
    assert_eq!(failed["revision"], "v2");
    assert_eq!(
        failed["config_hash"],
        eqproxy_net::tls::sha256_hex(invalid.as_bytes())
    );
    // Earlier records survive the reloads and failures.
    assert_eq!(records[0]["origin"], "startup");
    assert_eq!(
        records[0]["config_hash"],
        eqproxy_net::tls::sha256_hex(config_a.as_bytes())
    );
    assert_eq!(records[1]["result"], "ok");
    assert_eq!(
        records[1]["config_hash"],
        eqproxy_net::tls::sha256_hex(config_b.as_bytes())
    );
    let (status, _head, body) = proxy_get(&run.proxy, "x", "/", None);
    assert_eq!((status, body.as_str()), (200, "origin-b"));

    // Both authenticated roles can read the trail; no token is 401.
    let (status, _head, _body) = admin_get(&run.admin, "/api/v1/audit/apply", WRITE);
    assert_eq!(status, 200);
    let (status, _head, _body) = raw_exchange(
        &run.admin,
        "GET /api/v1/audit/apply HTTP/1.1\r\nhost: admin\r\nconnection: close\r\n\r\n",
    );
    assert_eq!(status, 401);

    run.shutdown();
}

fn normalized_status(status: &serde_json::Value) -> serde_json::Value {
    let mut value = status.clone();
    let object = value.as_object_mut().expect("status object");
    object.remove("uptime_seconds");
    if let Some(listeners) = object.get_mut("listeners").and_then(|v| v.as_array_mut()) {
        for listener in listeners {
            if let Some(listener) = listener.as_object_mut() {
                listener.remove("listen");
            }
        }
    }
    if let Some(counters) = object.get_mut("counters").and_then(|v| v.as_object_mut()) {
        counters.remove("config_reload_duration_us");
    }
    value
}

/// O-07: the same configuration applied through SIGHUP and through the admin
/// API reaches the same observable state, the same metrics and the same audit
/// record contents (the origin is the one field that names the path).
#[test]
fn sighup_and_api_reload_reach_the_same_observable_state() {
    let a = start_origin("origin-a");
    let b = start_origin("origin-b");
    let config_a = base_config(a);
    let config_b = base_config(b);

    // Run 1: SIGHUP.
    let run_sighup = start("parity-sighup", &config_a);
    let (status, _head, body) = proxy_get(&run_sighup.proxy, "x", "/", None);
    assert_eq!((status, body.as_str()), (200, "origin-a"));
    run_sighup.write_config(&config_b);
    run_sighup.signal("-HUP");
    run_sighup.wait_until("SIGHUP reload commit", Duration::from_secs(15), || {
        run_sighup.status()["revision"] == "v2"
    });
    let (status, _head, body) = proxy_get(&run_sighup.proxy, "x", "/", None);
    assert_eq!((status, body.as_str()), (200, "origin-b"));
    let status_sighup = run_sighup.status();
    let metrics_sighup = run_sighup.metrics();
    let audit_sighup = run_sighup.audit();
    run_sighup.shutdown();

    // Run 2: the admin reload route.
    let run_api = start("parity-api", &config_a);
    let (status, _head, body) = proxy_get(&run_api.proxy, "x", "/", None);
    assert_eq!((status, body.as_str()), (200, "origin-a"));
    run_api.write_config(&config_b);
    let (status, reply) = run_api.reload(WRITE);
    assert_eq!(status, 200, "API reload: {reply}");
    assert_eq!(reply["revision"], "v2");
    let (status, _head, body) = proxy_get(&run_api.proxy, "x", "/", None);
    assert_eq!((status, body.as_str()), (200, "origin-b"));
    let status_api = run_api.status();
    let metrics_api = run_api.metrics();
    let audit_api = run_api.audit();
    run_api.shutdown();

    assert_eq!(
        normalized_status(&status_sighup),
        normalized_status(&status_api),
        "same observable state after SIGHUP and API reload"
    );
    for (name, value_sighup, value_api) in [
        (
            "eqproxy_config_apply_total{result=\"ok\"}",
            apply_result_metric(&metrics_sighup, "ok"),
            apply_result_metric(&metrics_api, "ok"),
        ),
        (
            "eqproxy_config_apply_total{result=\"invalid\"}",
            apply_result_metric(&metrics_sighup, "invalid"),
            apply_result_metric(&metrics_api, "invalid"),
        ),
        (
            "eqproxy_config_reloads_total",
            metric(&metrics_sighup, "eqproxy_config_reloads_total"),
            metric(&metrics_api, "eqproxy_config_reloads_total"),
        ),
        (
            "eqproxy_http_requests_proxied_total",
            metric(&metrics_sighup, "eqproxy_http_requests_proxied_total"),
            metric(&metrics_api, "eqproxy_http_requests_proxied_total"),
        ),
    ] {
        assert_eq!(value_sighup, value_api, "same metric {name}");
    }

    assert_eq!(audit_sighup.len(), 2, "{audit_sighup:?}");
    assert_eq!(audit_api.len(), 2, "{audit_api:?}");
    for index in 0..2 {
        for key in ["sequence", "operation", "config_hash", "result", "revision"] {
            assert_eq!(
                audit_sighup[index][key], audit_api[index][key],
                "audit record {index} field {key} differs"
            );
        }
        assert!(audit_sighup[index]["duration_ms"].is_u64());
    }
    assert_eq!(audit_sighup[0]["origin"], "startup");
    assert_eq!(audit_api[0]["origin"], "startup");
    assert_eq!(audit_sighup[1]["origin"], "sighup");
    assert_eq!(audit_api[1]["origin"], "api");
    assert_eq!(
        audit_sighup[1]["config_hash"],
        eqproxy_net::tls::sha256_hex(config_b.as_bytes())
    );
    assert_eq!(
        audit_api[1]["config_hash"],
        eqproxy_net::tls::sha256_hex(config_b.as_bytes())
    );
}

fn series_opt(text: &str, label: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix(label)?.strip_prefix(' ')?;
        rest.trim().parse::<u64>().ok()
    })
}

fn series(text: &str, label: &str) -> u64 {
    series_opt(text, label).unwrap_or_else(|| panic!("missing series {label} in:\n{text}"))
}

fn set_cookie_token(head: &str, name: &str) -> Option<String> {
    let needle = format!("set-cookie: {name}=");
    for line in head.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix(&needle) {
            return Some(rest.split(';').next().unwrap_or_default().trim().to_owned());
        }
    }
    None
}

/// Real origin that answers immediately unless `hold` is set and `release`
/// is still false; lets a real exchange stay in flight across an apply.
fn start_gated_origin(
    marker: &'static str,
    hold: Arc<AtomicBool>,
    release: Arc<AtomicBool>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind gated origin");
    let addr = listener.local_addr().expect("gated origin addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let hold = Arc::clone(&hold);
            let release = Arc::clone(&release);
            std::thread::spawn(move || {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            raw.extend_from_slice(&chunk[..read]);
                            if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                if hold.load(Ordering::SeqCst) {
                    while !release.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                let body = marker.as_bytes();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            });
        }
    });
    addr
}

/// Real HTTP origin with `/healthz` answering 200 while `healthy` is true
/// and 500 otherwise; every other path answers 200 with `marker`.
fn start_health_origin(marker: &'static str, healthy: Arc<AtomicBool>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind health origin");
    let addr = listener.local_addr().expect("health origin addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let healthy = Arc::clone(&healthy);
            std::thread::spawn(move || {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            raw.extend_from_slice(&chunk[..read]);
                            if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let text = String::from_utf8_lossy(&raw);
                let path = text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, body): (&str, &[u8]) = if path == "/healthz" {
                    if healthy.load(Ordering::SeqCst) {
                        ("200 OK", b"ok")
                    } else {
                        ("500 Internal Server Error", b"")
                    }
                } else {
                    ("200 OK", marker.as_bytes())
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            });
        }
    });
    addr
}

/// O-02: counters and gauges continue across apply (cumulative total is the
/// sum of both traffic segments), a route series retired by the apply is
/// marked and removed, and a returning route starts from zero instead of
/// reusing the retired counts.
#[test]
#[allow(clippy::too_many_lines)]
fn metrics_continue_across_apply_and_retired_series_are_not_reused() {
    let release = Arc::new(AtomicBool::new(false));
    let hold = Arc::new(AtomicBool::new(false));
    let origin = start_gated_origin("payload", Arc::clone(&hold), Arc::clone(&release));
    let base = format!(
        "schema_version = 1\n\n[metrics]\ndetailed = true\n\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n\n[[listener.web.rules]]\nname = \"promo\"\nhost = \"shop.example\"\nuse_backend = \"api\"\n\n[backend.api]\nserver = \"{origin}\"\n\n{}",
        admin_block()
    );
    let without_rule = format!(
        "schema_version = 1\n\n[metrics]\ndetailed = true\n\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n\n[backend.api]\nserver = \"{origin}\"\n\n{}",
        admin_block()
    );
    let run = start("metrics-continuity", &base);
    let route_promo = "eqproxy_route_requests_total{listener=\"web\",route=\"promo\"}";
    let server_api =
        format!("eqproxy_server_requests_total{{backend=\"api\",server=\"{origin}\"}}");
    let (status, _head, body) = proxy_get(&run.proxy, "shop.example", "/", None);
    assert_eq!((status, body.as_str()), (200, "payload"));
    let metrics = run.metrics();
    assert_eq!(metric(&metrics, "eqproxy_http_requests_proxied_total"), 1);
    assert_eq!(series(&metrics, route_promo), 1);
    assert_eq!(series(&metrics, &server_api), 1);

    // A real exchange stays in flight across the apply: the gauge must not
    // be reset to zero by the swap.
    hold.store(true, Ordering::SeqCst);
    let proxy_addr = run.proxy.clone();
    let in_flight =
        std::thread::spawn(move || proxy_get(&proxy_addr, "default.example", "/", None));
    run.wait_until(
        "in-flight exchange visible",
        Duration::from_secs(10),
        || metric(&run.metrics(), "eqproxy_connections_active") >= 1,
    );
    assert_eq!(
        metric(&run.metrics(), "eqproxy_http_requests_proxied_total"),
        1,
        "the held exchange has not completed"
    );

    // Apply B removes the rule: the global counters and the gauge continue;
    // the route series is retired (marked) and leaves the active families.
    run.write_config(&without_rule);
    let (status, reply) = run.reload(WRITE);
    assert_eq!(status, 200, "apply B: {reply}");
    let metrics = run.metrics();
    assert_eq!(
        metric(&metrics, "eqproxy_http_requests_proxied_total"),
        1,
        "a counter must not reset on apply"
    );
    assert!(
        metric(&metrics, "eqproxy_connections_active") >= 1,
        "the active-connections gauge must not reset on apply:\n{metrics}"
    );
    assert_eq!(metric(&metrics, "eqproxy_metrics_detail_retired_total"), 1);
    assert_eq!(apply_result_metric(&metrics, "ok"), 1);
    assert!(
        series_opt(&metrics, route_promo).is_none(),
        "the retired route leaves the active families:\n{metrics}"
    );
    assert_eq!(
        series(&metrics, &server_api),
        1,
        "the server series survives because the server still exists"
    );
    let status = run.status();
    assert_eq!(status["metrics_detail"]["retired_total"], 1);
    assert_eq!(status["metrics_detail"]["removed"][0]["kind"], "route");
    assert_eq!(status["metrics_detail"]["removed"][0]["scope"], "web");
    assert_eq!(status["metrics_detail"]["removed"][0]["key"], "promo");
    assert_eq!(status["metrics_detail"]["removed"][0]["requests"], 1);
    assert!(
        status["metrics_detail"]["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .all(|row| !(row["kind"] == "route" && row["key"] == "promo")),
        "the retired route is marked, not active: {status}"
    );

    // Complete the held exchange (accepted in generation A, default backend).
    release.store(true, Ordering::SeqCst);
    let (status, _head, body) = in_flight.join().expect("held exchange thread");
    assert_eq!((status, body.as_str()), (200, "payload"));
    run.wait_until("held exchange counted", Duration::from_secs(5), || {
        metric(&run.metrics(), "eqproxy_http_requests_proxied_total") == 2
    });

    // Apply C returns the rule named `promo`: the new series starts at zero,
    // never inheriting the retired count.
    run.write_config(&base);
    let (status, reply) = run.reload(WRITE);
    assert_eq!(status, 200, "apply C: {reply}");
    let metrics = run.metrics();
    assert!(
        series_opt(&metrics, route_promo).is_none(),
        "a returning route must not be pre-created from retired counts:\n{metrics}"
    );
    assert_eq!(metric(&metrics, "eqproxy_metrics_detail_retired_total"), 1);
    assert_eq!(apply_result_metric(&metrics, "ok"), 2);
    let (status, _head, body) = proxy_get(&run.proxy, "shop.example", "/", None);
    assert_eq!((status, body.as_str()), (200, "payload"));
    let metrics = run.metrics();
    assert_eq!(
        metric(&metrics, "eqproxy_http_requests_proxied_total"),
        3,
        "cumulative count is the sum of both traffic segments"
    );
    assert_eq!(
        series(&metrics, route_promo),
        1,
        "the returning route starts at zero, not at the retired count"
    );
    assert_eq!(
        series(&metrics, &server_api),
        3,
        "server series kept accumulating"
    );
    run.shutdown();
}

/// O-03: administration state, weights and affinity survive an apply that
/// does not contradict them; a configuration that removes the server /
/// changes the mapping logs the contradiction and counts it in the metric.
#[test]
#[allow(clippy::too_many_lines)]
fn operational_state_survives_apply_and_contradictions_are_reported() {
    let a = start_origin("a");
    let b = start_origin("b");
    let base = format!(
        "schema_version = 1\n\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n\n[backend.api]\nservers = [\n  {{ addr = \"{a}\" }},\n  {{ addr = \"{b}\" }},\n]\n\n[backend.api.affinity]\nmode = \"cookie\"\ncookie = \"eq_aff\"\n\n{}",
        admin_block()
    );
    let run = start("state", &base);
    let (status, head, body) = proxy_get(&run.proxy, "svc.example", "/", None);
    assert_eq!(status, 200, "{head}\n{body}");
    let token = set_cookie_token(&head, "eq_aff").expect("affinity cookie");
    let slot: usize = token.parse().expect("cookie is the slot index");
    assert!(slot < 2, "slot cookie: {token}");
    let targets = [a.to_string(), b.to_string()];
    let pinned_target = targets[slot].clone();
    let other_target = targets[1 - slot].clone();
    let (status, head, pinned_body) = proxy_get(
        &run.proxy,
        "svc.example",
        "/",
        Some(&format!("eq_aff={token}")),
    );
    assert_eq!(
        (status, pinned_body.as_str()),
        (200, body.as_str()),
        "the cookie pins to its server"
    );
    assert!(
        !head.to_ascii_lowercase().contains("set-cookie:"),
        "a valid pin is not reissued: {head}"
    );

    // Disable the other server through the API.
    let (status, _head, reply) = admin_put_state(&run.admin, WRITE, "api", &other_target, "drain");
    assert_eq!(status, 200, "drain write: {reply}");
    let parsed: serde_json::Value = serde_json::from_str(&reply).expect("drain reply");
    assert_eq!(parsed["state"], "drain");
    assert_eq!(parsed["previous"], "ready");

    // Apply B: only an unrelated listener is added; the api backend is not
    // contradicted. The drain, the weights and the affinity pin survive.
    let config_b = format!(
        "{base}\n[listener.side]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n"
    );
    run.write_config(&config_b);
    let (status, reply) = run.reload(WRITE);
    assert_eq!(status, 200, "apply B: {reply}");
    let status = run.status();
    assert_eq!(status["revision"], "v2");
    let servers = status["backends"][0]["servers"]
        .as_array()
        .expect("servers");
    let find_server = |target: &str| {
        servers
            .iter()
            .find(|server| server["addr"] == target)
            .unwrap_or_else(|| panic!("missing server {target}: {status}"))
    };
    assert_eq!(
        find_server(&other_target)["state"],
        "drain",
        "drain survives apply: {status}"
    );
    assert_eq!(find_server(&pinned_target)["state"], "ready", "{status}");
    for server in servers {
        assert_eq!(server["weight"], 1, "weights preserved: {status}");
    }
    let (status, _head, body_after) = proxy_get(
        &run.proxy,
        "svc.example",
        "/",
        Some(&format!("eq_aff={token}")),
    );
    assert_eq!(
        (status, body_after.as_str()),
        (200, body.as_str()),
        "affinity pin survives apply"
    );
    let log = run.log_text();
    assert!(
        !log.contains("state contradiction"),
        "no contradiction for unchanged state:\n{log}"
    );
    assert_eq!(
        metric(
            &run.metrics(),
            "eqproxy_config_apply_state_contradictions_total"
        ),
        0
    );

    // Apply C removes the drained server and changes the affinity mapping:
    // the contradiction is logged with its reason and counted in the metric;
    // the new configuration wins and the stale state entry is pruned.
    let remaining: SocketAddr = pinned_target.parse().expect("remaining addr");
    let config_c = format!(
        "schema_version = 1\n\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n\n[backend.api]\nservers = [\n  {{ addr = \"{remaining}\" }},\n]\n\n[backend.api.affinity]\nmode = \"cookie\"\ncookie = \"eq_aff\"\n\n{}",
        admin_block()
    );
    run.write_config(&config_c);
    let (status, reply) = run.reload(WRITE);
    assert_eq!(status, 200, "apply C: {reply}");
    let log = run.log_text();
    assert!(
        log.contains("WARN config apply state contradiction"),
        "{log}"
    );
    assert!(log.contains("affinity mapping changed"), "{log}");
    assert!(
        log.contains("administrative state drain dropped")
            || log.contains("removed from configuration"),
        "the dropped drain must be named: {log}"
    );
    let contradictions = metric(
        &run.metrics(),
        "eqproxy_config_apply_state_contradictions_total",
    );
    assert!(
        contradictions >= 2,
        "contradictions counted: {contradictions}\n{log}"
    );
    let status = run.status();
    assert_eq!(
        status["backends"][0]["servers"]
            .as_array()
            .expect("servers")
            .len(),
        1
    );
    run.shutdown();
}

fn health_config(origin: SocketAddr, interval: &str) -> String {
    format!(
        "schema_version = 1\n\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n\n[backend.api]\nserver = \"{origin}\"\n\n[backend.api.health_check]\ntype = \"http\"\nhttp_path = \"/healthz\"\ninterval = \"{interval}\"\ntimeout = \"1s\"\nfall = 1\nrise = 1\nexpect_status = \"200\"\n\n{}",
        admin_block()
    )
}

/// O-03 health axis: a server marked down by the health machine stays down
/// across an apply whose health check is unchanged; a changed health check
/// is a contradiction (config wins), logged and counted.
#[test]
fn health_state_survives_apply_and_resets_on_contradiction() {
    let healthy = Arc::new(AtomicBool::new(false));
    let origin = start_health_origin("healthy-body", Arc::clone(&healthy));
    let config_h1 = health_config(origin, "2s");
    let run = start("health", &config_h1);
    run.wait_until(
        "server marked down by its health check",
        Duration::from_secs(15),
        || run.status()["backends"][0]["servers"][0]["healthy"] == false,
    );

    // Apply H2: same health check, unrelated listener added. The new
    // balancer inherits the down state; it is not silently revived.
    let config_h2 = format!(
        "{config_h1}\n[listener.side]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n"
    );
    run.write_config(&config_h2);
    let (status, reply) = run.reload(WRITE);
    assert_eq!(status, 200, "apply H2: {reply}");
    let status = run.status();
    assert_eq!(
        status["backends"][0]["servers"][0]["healthy"], false,
        "health state must survive an apply that does not contradict it: {status}"
    );
    let log = run.log_text();
    assert!(
        !log.contains("health state reset"),
        "no contradiction expected: {log}"
    );
    assert_eq!(
        metric(
            &run.metrics(),
            "eqproxy_config_apply_state_contradictions_total"
        ),
        0
    );

    // Apply H3 changes the health check interval (30s, so the next probe
    // cannot race this read): the configuration contradicts the preserved
    // state, so the new balancer starts fresh (up), with a log line and a
    // counter increment.
    let config_h3 = format!(
        "{}\n[listener.side]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n",
        health_config(origin, "30s")
    );
    run.write_config(&config_h3);
    let (status, reply) = run.reload(WRITE);
    assert_eq!(status, 200, "apply H3: {reply}");
    let log = run.log_text();
    assert!(
        log.contains("health state reset: health_check changed"),
        "{log}"
    );
    assert_eq!(
        metric(
            &run.metrics(),
            "eqproxy_config_apply_state_contradictions_total"
        ),
        1,
        "health contradiction counted once"
    );
    let status = run.status();
    assert_eq!(
        status["backends"][0]["servers"][0]["healthy"], true,
        "a contradicted health check starts fresh: {status}"
    );
    run.shutdown();
}

/// O-06: an invalid candidate and a valid candidate whose new listener port
/// is occupied both leave the previous generation serving traffic and the
/// observable state unchanged (D-05 + O-03 together).
#[test]
fn failed_apply_keeps_previous_generation_and_state() {
    let origin = start_origin("payload");
    let config = base_config(origin);
    let run = start("failed-apply", &config);
    let before = run.status();
    let revision = before["revision"].as_str().expect("revision").to_owned();
    let listeners_before = before["listeners"].clone();
    let backends_before = before["backends"].clone();
    let (status, _head, body) = proxy_get(&run.proxy, "x", "/", None);
    assert_eq!((status, body.as_str()), (200, "payload"));

    // Case 1: invalid file.
    run.write_config("schema_version = 1\n[listener.web\n");
    let (status, reply) = run.reload(WRITE);
    assert_eq!(status, 400, "invalid reload: {reply}");
    let after = run.status();
    assert_eq!(
        after["revision"], revision,
        "invalid apply must not advance the revision"
    );
    assert_eq!(after["listeners"], listeners_before, "{after}");
    assert_eq!(after["backends"], backends_before, "{after}");
    assert_eq!(after["config_apply"]["serving_previous"], true);
    assert_eq!(after["config_apply"]["last_result"], "invalid");
    let (status, _head, body) = proxy_get(&run.proxy, "x", "/", None);
    assert_eq!((status, body.as_str()), (200, "payload"));

    // Case 2: valid configuration whose new listener port is occupied.
    let holder = TcpListener::bind("127.0.0.1:0").expect("occupy port");
    let occupied = holder.local_addr().expect("occupied addr");
    let occupied_config = format!(
        "{config}\n[listener.extra]\nlisten = \"{occupied}\"\nmode = \"http\"\nbackend = \"api\"\n"
    );
    run.write_config(&occupied_config);
    let (status, reply) = run.reload(WRITE);
    assert_eq!(status, 409, "occupied port must be rejected: {reply}");
    assert_eq!(reply["error"], "swap_rejected", "{reply}");
    let message = reply["message"].as_str().expect("rejection message");
    assert!(
        message.contains(&occupied.to_string()),
        "the rejection must name the address: {message}"
    );
    let after = run.status();
    assert_eq!(
        after["revision"], revision,
        "rejected apply must not advance the revision"
    );
    assert_eq!(
        after["listeners"], listeners_before,
        "no partial listener: {after}"
    );
    assert_eq!(
        after["backends"], backends_before,
        "state is the previous one: {after}"
    );
    assert_eq!(after["config_apply"]["serving_previous"], true);
    assert_eq!(after["config_apply"]["last_result"], "rejected");
    assert_eq!(after["config_apply"]["totals"]["rejected"], 1);
    let (status, _head, body) = proxy_get(&run.proxy, "x", "/", None);
    assert_eq!(
        (status, body.as_str()),
        (200, "payload"),
        "traffic continues after rejection"
    );
    let metrics = run.metrics();
    assert_eq!(apply_result_metric(&metrics, "rejected"), 1);
    assert_eq!(apply_result_metric(&metrics, "invalid"), 1);
    let audit = run.audit();
    let last = audit.last().expect("audit record");
    assert_eq!(last["result"], "rejected");
    assert_eq!(last["operation"], "reload");
    assert_eq!(last["revision"], revision);
    drop(holder);
    run.shutdown();
}

const ROT_CA_A: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/rot-ca-a.pem"));
const ROT_CA_B: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/rot-ca-b.pem"));
const ROT_SERVER_A: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/rot-server-a.pem"));
const ROT_SERVER_A_KEY: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/rot-server-a.key"));
const ROT_SERVER_B: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/rot-server-b.pem"));
const ROT_SERVER_B_KEY: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/rot-server-b.key"));
const ROT_CLIENT_A: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/rot-client-a.pem"));
const ROT_CLIENT_A_KEY: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/rot-client-a.key"));
const ROT_CLIENT_B: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/rot-client-b.pem"));
const ROT_CLIENT_B_KEY: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/rot-client-b.key"));

fn atomic_write(path: &std::path::Path, bytes: &[u8]) {
    let staging = path.with_extension("staging");
    std::fs::write(&staging, bytes).expect("write staging file");
    std::fs::rename(&staging, path).expect("replace file atomically");
}

/// Runs one real `openssl s_client` handshake + HTTP/1.1 exchange with
/// client certificate authentication and certificate verification, bounded
/// by `timeout`. Returns success, stdout and stderr; a timeout is a failure.
fn openssl_request(
    addr: &str,
    dir: &std::path::Path,
    cert: &str,
    key: &str,
    ca: &str,
    timeout: Duration,
) -> (bool, String, String) {
    let mut command = Command::new("openssl");
    command
        .args([
            "s_client",
            "-connect",
            addr,
            "-servername",
            "localhost",
            "-CAfile",
            &dir.join(ca).to_string_lossy(),
            "-cert",
            &dir.join(cert).to_string_lossy(),
            "-key",
            &dir.join(key).to_string_lossy(),
            "-verify_return_error",
            "-ign_eof",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Ok(mut child) = command.spawn() else {
        return (false, String::new(), "openssl spawn failed".to_owned());
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(done)) => break done,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (
                        false,
                        String::new(),
                        "openssl s_client timed out".to_owned(),
                    );
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return (false, String::new(), format!("try_wait: {err}")),
        }
    };
    let mut stdout = String::new();
    if let Some(mut pipe) = child.stdout.take() {
        let _ = pipe.read_to_string(&mut stdout);
    }
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let success = status.success() && stdout.contains("HTTP/1.1 200 OK");
    (success, stdout, stderr)
}

/// O-04: hot rotation of the server certificate, the client certificate and
/// the trusted client CA with a continuous `openssl s_client` loop and real
/// proxied traffic. Zero handshakes fail during the rotation, the served
/// fingerprint changes between the two generations, and the removed CA is
/// rejected afterwards (negative control outside the loop).
#[test]
#[allow(clippy::too_many_lines)]
fn hot_rotation_of_server_client_and_ca_keeps_zero_handshake_failures() {
    let origin = start_origin("rotation-ok");
    let loop_dir: Arc<Mutex<PathBuf>> = Arc::new(Mutex::new(PathBuf::new()));
    let prepare_dir = Arc::clone(&loop_dir);
    let run = start_with("tls-rotation", move |dir| {
        let mut trust = Vec::new();
        trust.extend_from_slice(ROT_CA_A);
        trust.push(b'\n');
        trust.extend_from_slice(ROT_CA_B);
        atomic_write(&dir.join("trust.pem"), &trust);
        let mut client_ca = Vec::new();
        client_ca.extend_from_slice(ROT_CA_A);
        client_ca.push(b'\n');
        client_ca.extend_from_slice(ROT_CA_B);
        atomic_write(&dir.join("client-ca.pem"), &client_ca);
        atomic_write(&dir.join("server.pem"), ROT_SERVER_A);
        atomic_write(&dir.join("server.key"), ROT_SERVER_A_KEY);
        atomic_write(&dir.join("client.pem"), ROT_CLIENT_A);
        atomic_write(&dir.join("client.key"), ROT_CLIENT_A_KEY);
        *prepare_dir.lock().expect("loop dir") = dir.to_path_buf();
        format!(
            "schema_version = 1\nshutdown_grace = \"1s\"\n\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n\n[listener.web.tls]\ncert = \"{}\"\nkey = \"{}\"\nclient_ca = \"{}\"\nalpn = [\"http/1.1\"]\n\n[backend.api]\nserver = \"{origin}\"\n\n{}",
            dir.join("server.pem").display(),
            dir.join("server.key").display(),
            dir.join("client-ca.pem").display(),
            admin_block()
        )
    });
    let dir = loop_dir.lock().expect("loop dir").clone();
    let stop = Arc::new(AtomicBool::new(false));
    let failures = Arc::new(AtomicUsize::new(0));
    let successes = Arc::new(AtomicUsize::new(0));
    let client_pair = Arc::new(Mutex::new(()));
    let last_failure = Arc::new(Mutex::new(String::new()));
    let loop_handle = {
        let client_pair = Arc::clone(&client_pair);
        let last_failure = Arc::clone(&last_failure);
        let stop = Arc::clone(&stop);
        let failures = Arc::clone(&failures);
        let successes = Arc::clone(&successes);
        let proxy = run.proxy.clone();
        let dir = dir.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                // OpenSSL opens the certificate and key separately.
                let _pair_guard = client_pair.lock().expect("client certificate pair");
                let (ok, _out, err) = openssl_request(
                    &proxy,
                    &dir,
                    "client.pem",
                    "client.key",
                    "trust.pem",
                    Duration::from_secs(8),
                );
                if ok {
                    successes.fetch_add(1, Ordering::SeqCst);
                } else {
                    *last_failure.lock().expect("handshake diagnostic") = err;
                    failures.fetch_add(1, Ordering::SeqCst);
                }
            }
        })
    };
    let diagnostic = || last_failure.lock().expect("handshake diagnostic").clone();
    run.wait_until("baseline handshakes", Duration::from_secs(20), || {
        successes.load(Ordering::SeqCst) >= 3 || failures.load(Ordering::SeqCst) > 0
    });
    assert_eq!(
        failures.load(Ordering::SeqCst),
        0,
        "baseline loop must complete handshakes without failures: {}",
        diagnostic()
    );
    let status = run.status();
    let before_fp = status["listeners"][0]["tls_fingerprint"]
        .as_str()
        .expect("listener fingerprint")
        .to_owned();
    assert!(before_fp.starts_with("sha256:"), "{before_fp}");

    // 1) Rotate the server certificate (CA-A -> CA-B leaf) in place and reload.
    let server_window_start = Instant::now();
    atomic_write(&dir.join("server.pem"), ROT_SERVER_B);
    atomic_write(&dir.join("server.key"), ROT_SERVER_B_KEY);
    let (status, reply) = run.reload(WRITE);
    let server_window_end = Instant::now();
    assert_eq!(status, 200, "server certificate reload: {reply}");
    let served = reply["certificates"]
        .as_array()
        .expect("certificates")
        .iter()
        .find(|entry| entry["listener"] == "web")
        .expect("web certificate")
        .clone();
    let after_fp = served["fingerprint"]
        .as_str()
        .expect("renewed fingerprint")
        .to_owned();
    assert!(served["changed"].as_bool().unwrap_or(false), "{reply}");
    assert_ne!(before_fp, after_fp, "the served certificate must change");
    assert!(
        server_window_end > server_window_start,
        "the rotation window must contain the reload"
    );
    let status = run.status();
    assert_eq!(status["listeners"][0]["tls_fingerprint"], after_fp.as_str());
    let before = successes.load(Ordering::SeqCst);
    run.wait_until(
        "handshakes after server rotation",
        Duration::from_secs(15),
        || successes.load(Ordering::SeqCst) >= before + 3 || failures.load(Ordering::SeqCst) > 0,
    );
    assert_eq!(
        failures.load(Ordering::SeqCst),
        0,
        "server cert rotation failed handshakes: {}",
        diagnostic()
    );

    // 2) Rotate the client certificate (CA-A leaf -> CA-B leaf) while the
    //    listener trusts the CA-A + CA-B overlap bundle.
    let before = {
        let _pair_guard = client_pair.lock().expect("client certificate pair");
        atomic_write(&dir.join("client.pem"), ROT_CLIENT_B);
        atomic_write(&dir.join("client.key"), ROT_CLIENT_B_KEY);
        successes.load(Ordering::SeqCst)
    };
    run.wait_until(
        "handshakes with rotated client cert",
        Duration::from_secs(15),
        || successes.load(Ordering::SeqCst) >= before + 3 || failures.load(Ordering::SeqCst) > 0,
    );
    assert_eq!(
        failures.load(Ordering::SeqCst),
        0,
        "client cert rotation failed handshakes: {}",
        diagnostic()
    );

    // 3) Rotate the trusted client CA: bundle -> CA-B only, then reload.
    atomic_write(&dir.join("client-ca.pem"), ROT_CA_B);
    let (status, reply) = run.reload(WRITE);
    assert_eq!(status, 200, "CA rotation reload: {reply}");
    let before = successes.load(Ordering::SeqCst);
    run.wait_until(
        "handshakes after CA rotation",
        Duration::from_secs(15),
        || successes.load(Ordering::SeqCst) >= before + 3 || failures.load(Ordering::SeqCst) > 0,
    );
    assert_eq!(
        failures.load(Ordering::SeqCst),
        0,
        "CA rotation failed handshakes: {}",
        diagnostic()
    );

    stop.store(true, Ordering::SeqCst);
    loop_handle.join().expect("openssl loop thread");
    assert_eq!(
        failures.load(Ordering::SeqCst),
        0,
        "rotation loop failures: {}",
        diagnostic()
    );
    assert!(
        successes.load(Ordering::SeqCst) >= 9,
        "rotation loop must have kept serving"
    );
    let metrics = run.metrics();
    assert_eq!(
        metric(&metrics, "eqproxy_tls_handshake_failures_total"),
        0,
        "no TLS handshake failed in the rotation window:\n{metrics}"
    );

    // Negative control after the loop: the removed CA-A client certificate
    // is no longer accepted, while the server still serves the rotated leaf.
    atomic_write(&dir.join("old-client.pem"), ROT_CLIENT_A);
    atomic_write(&dir.join("old-client.key"), ROT_CLIENT_A_KEY);
    let (accepted, _out, err) = openssl_request(
        &run.proxy,
        &dir,
        "old-client.pem",
        "old-client.key",
        "trust.pem",
        Duration::from_secs(8),
    );
    assert!(!accepted, "the removed CA must reject client-a: {err}");
    let status = run.status();
    assert_eq!(status["listeners"][0]["tls_fingerprint"], after_fp.as_str());
    run.shutdown();
}

/// O-01 (v0.10.5): the explicit bounded `--scale` mode raises the combined
/// section ceiling from 1024 to 4096 for a process that opts in, without
/// loosening the file budget or any other validation. Default processes keep
/// rejecting the same configuration; a scaled process rejects a candidate
/// above its own ceiling and keeps serving the previous generation.
#[test]
#[allow(clippy::too_many_lines)]
fn scale_mode_boundary_default_rejection_and_rejected_apply() {
    let origin = start_origin("payload");
    let scaled_sections = |backend_of_listener: &str| {
        let mut text = format!(
            "schema_version = 1\nshutdown_grace = \"1s\"\n\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"{backend_of_listener}\"\n\n[backend.b0]\nserver = \"{origin}\"\n"
        );
        for index in 1..1100 {
            let _ = write!(text, "\n[backend.b{index}]\nserver = \"127.0.0.1:9\"\n");
        }
        text.push_str(&admin_block());
        text
    };
    // 1 listener + 1 100 backends = 1 101 sections (> 1024, < 4096).
    let config_1101 = scaled_sections("b0");
    let dir = std::env::temp_dir().join(format!("eqproxy-0105-scale-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scale test dir");
    let config_path = dir.join("eqproxy.toml");
    std::fs::write(&config_path, &config_1101).expect("write scale config");

    // Default validation and startup reject 1101 sections; the explicit mode
    // accepts the same file with every other check still running.
    let default = bin()
        .args(["config", "validate", "--config"])
        .arg(&config_path)
        .output()
        .expect("run default validate");
    assert!(
        !default.status.success(),
        "default must reject >1024 sections"
    );
    let default_err = String::from_utf8_lossy(&default.stderr);
    assert!(default_err.contains("too many sections"), "{default_err}");
    assert!(default_err.contains("maximum 1024"), "{default_err}");
    assert!(
        default_err.contains("--scale"),
        "the error must name the explicit scale mode: {default_err}"
    );
    let default_run = bin()
        .args(["run", "--config"])
        .arg(&config_path)
        .output()
        .expect("run default startup");
    assert!(
        !default_run.status.success(),
        "default startup must reject >1024 sections"
    );
    let scaled = bin()
        .args(["--scale", "config", "validate", "--config"])
        .arg(&config_path)
        .output()
        .expect("run scaled validate");
    assert!(
        scaled.status.success(),
        "scaled validate: {}",
        String::from_utf8_lossy(&scaled.stderr)
    );
    let scaled_out = String::from_utf8_lossy(&scaled.stdout);
    assert!(
        scaled_out.contains("config OK: 1 listener(s), 1100 backend(s)"),
        "{scaled_out}"
    );
    // The scale mode does not disable other semantic checks.
    let dangling = scaled_sections("missing");
    let dangling_path = dir.join("dangling.toml");
    std::fs::write(&dangling_path, &dangling).expect("write dangling config");
    let dangling_out = bin()
        .args(["--scale", "config", "validate", "--config"])
        .arg(&dangling_path)
        .output()
        .expect("run scaled validate on dangling");
    assert!(
        !dangling_out.status.success(),
        "dangling backend must still fail under --scale"
    );
    let dangling_err = String::from_utf8_lossy(&dangling_out.stderr);
    assert!(
        dangling_err.contains("E_BACKEND") || dangling_err.contains("does not exist"),
        "{dangling_err}"
    );

    // A scaled process starts with 1101 sections and serves real traffic.
    let run = start_extra("scale", &["--scale"], |_| config_1101.clone());
    let (status, _head, body) = proxy_get(&run.proxy, "x", "/", None);
    assert_eq!((status, body.as_str()), (200, "payload"));
    let before = run.status();
    let revision = before["revision"].as_str().expect("revision").to_owned();

    // A candidate above the process-capped 4096 sections is invalid: 400,
    // revision and live generation unchanged, audit records `invalid`.
    let mut over = format!(
        "schema_version = 1\nshutdown_grace = \"1s\"\n\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"b0\"\n\n[backend.b0]\nserver = \"{origin}\"\n"
    );
    for index in 1..4096 {
        let _ = write!(over, "\n[backend.b{index}]\nserver = \"127.0.0.1:9\"\n");
    }
    over.push_str(&admin_block());
    run.write_config(&over);
    let (status, reply) = run.reload(WRITE);
    assert_eq!(status, 400, "over-cap candidate: {reply}");
    assert_eq!(reply["error"], "invalid_config", "{reply}");
    let message = reply["message"].as_str().expect("message");
    assert!(message.contains("too many sections"), "{message}");
    assert!(message.contains("maximum 4096"), "{message}");
    let after = run.status();
    assert_eq!(
        after["revision"], revision,
        "rejected apply must not advance revision"
    );
    assert_eq!(after["backends"].as_array().expect("backends").len(), 1100);
    let (status, _head, body) = proxy_get(&run.proxy, "x", "/", None);
    assert_eq!(
        (status, body.as_str()),
        (200, "payload"),
        "previous generation keeps serving"
    );
    let audit = run.audit();
    let last = audit.last().expect("audit record");
    assert_eq!(last["result"], "invalid");
    assert_eq!(last["operation"], "reload");
    run.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
