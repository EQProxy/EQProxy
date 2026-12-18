//! E2E of a failed configuration apply (v0.10.4, D-05): the **real binary**
//! keeps serving the previous generation after an invalid candidate, the
//! failure is observable in /metrics and GET /api/v1/status, and a later
//! successful apply never resets the counter.
//!
//! Two real failure paths are exercised through the admin plane: a full
//! configuration reload (`POST /api/v1/certificates/reload`, same `ConfigApplier`
//! as SIGHUP) with an invalid file, and a hot backend write (`PUT ...`) with an
//! invalid server address. The origin is a real HTTP TCP server.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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

/// Real HTTP origin answering every request with `200 hello-origin`.
fn start_origin() -> SocketAddr {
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
                let body = b"hello-origin";
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            });
        }
    });
    addr
}

fn raw_exchange(addr: &str, request: &str) -> (u16, String, String) {
    let mut client = TcpStream::connect(addr).expect("connect");
    client.write_all(request.as_bytes()).expect("write request");
    client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("read timeout");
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

fn proxy_get(proxy: &str, path: &str) -> (u16, String) {
    let request =
        format!("GET {path} HTTP/1.1\r\nhost: shop.example.com\r\nconnection: close\r\n\r\n");
    let (status, _head, body) = raw_exchange(proxy, &request);
    (status, body)
}

fn admin_get(admin: &str, path: &str, token: &str) -> (u16, String, String) {
    let request = format!(
        "GET {path} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {token}\r\nconnection: close\r\n\r\n"
    );
    raw_exchange(admin, &request)
}

fn admin_post_reload(admin: &str, write_token: &str) -> (u16, String, String) {
    let request = format!(
        "POST /api/v1/certificates/reload HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {write_token}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    raw_exchange(admin, &request)
}

fn admin_put_backend(
    admin: &str,
    name: &str,
    write_token: &str,
    if_match: &str,
    body: &str,
) -> (u16, String, String) {
    let request = format!(
        "PUT /api/v1/backends/{name} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {write_token}\r\ncontent-type: application/toml\r\ncontent-length: {}\r\nif-match: \"{if_match}\"\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    raw_exchange(admin, &request)
}

fn status_json(admin: &str, token: &str) -> serde_json::Value {
    let (status, head, body) = admin_get(admin, "/api/v1/status", token);
    assert_eq!(status, 200, "status: {head}\n{body}");
    serde_json::from_str(&body).unwrap_or_else(|err| panic!("status JSON: {err}: {body}"))
}

fn metric(text: &str, result: &str) -> u64 {
    let label = format!("eqproxy_config_apply_total{{result=\"{result}\"}}");
    text.lines()
        .find_map(|line| {
            let rest = line.strip_prefix(&label)?.strip_prefix(' ')?;
            rest.trim().parse::<u64>().ok()
        })
        .unwrap_or_else(|| panic!("missing {label} in /metrics:\n{text}"))
}

fn config_text(
    origin: SocketAddr,
    tokens: &(String, String),
    listener_backend: &str,
    extra_rule: bool,
) -> String {
    let mut text = format!(
        "schema_version = 1\n\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"{listener_backend}\"\nforwarded_headers = \"append\"\n\n"
    );
    if extra_rule {
        text.push_str(
            "[[listener.web.rules]]\nname = \"new\"\npath = \"/new\"\n\n[listener.web.rules.direct_response]\nstatus = 200\ncontent_type = \"text/plain\"\nbody = \"new-config\"\n\n",
        );
    }
    let tail = format!(
        "[backend.api]\nserver = \"{origin}\"\n\n[admin]\nlisten = \"127.0.0.1:0\"\ntoken = \"{}\"\nwrite_token = \"{}\"\n",
        tokens.0, tokens.1
    );
    text.push_str(&tail);
    text
}

fn wait_for_binds(
    child: &mut Child,
    proxy: &mut String,
    admin: &mut String,
    log: &std::sync::Arc<std::sync::Mutex<String>>,
) -> std::thread::JoinHandle<()> {
    let stderr = child.stderr.take().expect("stderr piped");
    let (tx, rx) = std::sync::mpsc::channel();
    let log_lines = std::sync::Arc::clone(log);
    let handle = std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        // Keep draining stderr after the binds are seen so the child never
        // blocks on a full pipe; losing the observer channel is fine.
        for line in reader.lines() {
            let Ok(line) = line else { break };
            if let Ok(mut text) = log_lines.lock() {
                text.push_str(&line);
                text.push('\n');
            }
            let _ = tx.send(line);
        }
    });
    // 120 s tolerates a cold, coverage-instrumented binary under parallel
    // nextest (observed ~45 s first-exec delays) while still failing an
    // actually stuck process; the panic below prints the captured log.
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline && (proxy.is_empty() || admin.is_empty()) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let Ok(line) = rx.recv_timeout(remaining) else {
            break;
        };
        if proxy.is_empty()
            && let Some(addr) = line.split("listener web listening on ").nth(1)
        {
            addr.trim().clone_into(proxy);
        }
        if admin.is_empty()
            && let Some(rest) = line.split("admin listening on ").nth(1)
        {
            rest.split_whitespace()
                .next()
                .expect("admin address")
                .clone_into(admin);
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!(
                "eqproxy exited before announcing its binds ({status}); stderr:\n{}",
                log.lock().map_or_default(|t| t.clone())
            );
        }
    }
    drop(rx);
    handle
}

#[test]
#[allow(clippy::too_many_lines)]
fn failed_apply_is_observable_and_keeps_serving_the_previous_config() {
    let origin = start_origin();
    let tokens = (
        "0123456789abcdef0123456789abcdef".to_owned(),
        "fedcba9876543210fedcba9876543210".to_owned(),
    );
    let dir: PathBuf = std::env::temp_dir().join(format!(
        "eqproxy-apply-observability-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create test dir");
    let config_path = dir.join("eqproxy.toml");
    std::fs::write(&config_path, config_text(origin, &tokens, "api", false))
        .expect("write initial config");

    let mut child = ReapOnDrop(
        bin()
            .args(["run", "--config"])
            .arg(&config_path)
            .args(["--metrics-interval", "1h"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn eqproxy run"),
    );
    let (mut proxy, mut admin) = (String::new(), String::new());
    let log = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let reader_handle = wait_for_binds(&mut child, &mut proxy, &mut admin, &log);
    let captured = log.lock().map_or_default(|text| text.clone());
    assert!(
        !proxy.is_empty(),
        "dataplane bind was not announced; stderr:\n{captured}"
    );
    assert!(
        !admin.is_empty(),
        "admin bind was not announced; stderr:\n{captured}"
    );

    // Baseline: the real proxy reaches the real origin.
    let (status, body) = proxy_get(&proxy, "/");
    assert_eq!(status, 200, "initial proxied request: {body}");
    assert_eq!(body, "hello-origin");

    let initial = status_json(&admin, &tokens.0);
    assert_eq!(initial["config_apply"]["serving_previous"], false);
    assert_eq!(
        initial["config_apply"]["last_result"],
        serde_json::Value::Null
    );
    assert_eq!(initial["config_apply"]["totals"]["ok"], 0);
    assert_eq!(initial["config_apply"]["totals"]["invalid"], 0);
    let revision = initial["revision"].as_str().expect("revision").to_owned();

    // 1) A full reload of a semantically invalid file fails, is counted and
    //    leaves the previous generation serving.
    std::fs::write(&config_path, config_text(origin, &tokens, "missing", false))
        .expect("write invalid config");
    let (status, _head, body) = admin_post_reload(&admin, &tokens.1);
    assert_eq!(status, 400, "invalid reload must be 400: {body}");
    let reply: serde_json::Value = serde_json::from_str(&body).expect("reload reply JSON");
    assert_eq!(reply["error"], "invalid_config", "{body}");
    let cause = reply["message"].as_str().expect("message");
    assert!(
        cause.contains("missing") && cause.contains("does not exist"),
        "cause must name the dangling backend: {cause}"
    );
    assert!(
        cause.contains("eqproxy.toml:6:"),
        "cause must carry the source line and column: {cause}"
    );

    let (status, body) = proxy_get(&proxy, "/");
    assert_eq!(status, 200, "previous generation must keep serving: {body}");
    assert_eq!(body, "hello-origin");

    let failed = status_json(&admin, &tokens.0);
    assert_eq!(failed["config_apply"]["serving_previous"], true, "{failed}");
    assert_eq!(failed["config_apply"]["last_result"], "invalid");
    assert_eq!(
        failed["config_apply"]["last_failure"]["code"],
        "invalid_config"
    );
    let message = failed["config_apply"]["last_failure"]["message"]
        .as_str()
        .expect("last failure message");
    assert!(
        message.contains("missing") && message.contains("does not exist"),
        "status must carry the cause: {message}"
    );
    assert_eq!(failed["config_apply"]["totals"]["invalid"], 1);
    assert_eq!(failed["config_apply"]["totals"]["ok"], 0);
    assert_eq!(failed["revision"], initial["revision"], "no swap happened");

    let (status, _head, metrics) = admin_get(&admin, "/metrics", &tokens.0);
    assert_eq!(status, 200);
    assert_eq!(metric(&metrics, "invalid"), 1, "{metrics}");
    assert_eq!(metric(&metrics, "ok"), 0, "{metrics}");
    assert!(
        metrics.contains("# TYPE eqproxy_config_apply_total counter"),
        "{metrics}"
    );

    // 2) A hot backend write with an invalid server also fails without
    //    touching the serving generation.
    let (status, _head, body) = admin_put_backend(
        &admin,
        "api",
        &tokens.1,
        &revision,
        "server = \"not-an-address\"\n",
    );
    assert_eq!(status, 400, "invalid PUT must be 400: {body}");
    let reply: serde_json::Value = serde_json::from_str(&body).expect("PUT reply JSON");
    assert_eq!(reply["error"], "invalid_config", "{body}");
    assert!(
        reply["message"]
            .as_str()
            .is_some_and(|m| !m.trim().is_empty()),
        "the cause must be present: {body}"
    );
    let (status, body) = proxy_get(&proxy, "/");
    assert_eq!(status, 200, "still serving after invalid PUT: {body}");
    assert_eq!(body, "hello-origin");

    // 3) A valid reload applies, serves the new rule and never resets the
    //    earlier failure counters.
    std::fs::write(&config_path, config_text(origin, &tokens, "api", true))
        .expect("write valid v2 config");
    let (status, _head, body) = admin_post_reload(&admin, &tokens.1);
    assert_eq!(status, 200, "valid reload must apply: {body}");
    let (status, body) = proxy_get(&proxy, "/new");
    assert_eq!(status, 200, "new rule must be served: {body}");
    assert_eq!(body, "new-config");
    let (status, body) = proxy_get(&proxy, "/");
    assert_eq!(status, 200, "existing route keeps serving: {body}");
    assert_eq!(body, "hello-origin");

    let recovered = status_json(&admin, &tokens.0);
    assert_eq!(recovered["config_apply"]["serving_previous"], false);
    assert_eq!(recovered["config_apply"]["last_result"], "ok");
    assert_eq!(recovered["config_apply"]["totals"]["ok"], 1);
    assert_eq!(recovered["config_apply"]["totals"]["invalid"], 2);
    // The last failure stays as history after the successful apply.
    assert_eq!(
        recovered["config_apply"]["last_failure"]["code"],
        "invalid_config"
    );
    assert_ne!(
        recovered["revision"], initial["revision"],
        "the valid reload committed a new generation"
    );

    let (status, _head, metrics) = admin_get(&admin, "/metrics", &tokens.0);
    assert_eq!(status, 200);
    assert_eq!(metric(&metrics, "ok"), 1, "{metrics}");
    assert_eq!(metric(&metrics, "invalid"), 2, "{metrics}");
    assert_eq!(metric(&metrics, "rejected"), 0, "{metrics}");
    assert_eq!(metric(&metrics, "precondition"), 0, "{metrics}");

    // 4) A stale revision is a precondition, not a failed apply: it is
    //    counted separately and leaves serving_previous untouched.
    let (status, _head, body) = admin_put_backend(
        &admin,
        "api",
        &tokens.1,
        &revision,
        "server = \"not-an-address\"\n",
    );
    assert_eq!(status, 412, "stale If-Match must be 412: {body}");
    let after_stale = status_json(&admin, &tokens.0);
    assert_eq!(
        after_stale["config_apply"]["serving_previous"], false,
        "a precondition is not a failed apply"
    );
    assert_eq!(after_stale["config_apply"]["totals"]["precondition"], 1);
    assert_eq!(after_stale["config_apply"]["totals"]["invalid"], 2);

    // Clean shutdown: SIGTERM drains and exits with 0.
    let _ = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut code = None;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            code = status.code();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(code, Some(0), "graceful shutdown after the journey");
    let _ = reader_handle.join();
    let _ = std::fs::remove_dir_all(&dir);
}
