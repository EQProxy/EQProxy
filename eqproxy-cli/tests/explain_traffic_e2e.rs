//! D-01 differential E2E: the real proxy and `config explain` agree on the
//! migration journeys (m1, m2, m3, m12) of `docs/migration/eqproxy.toml`.
//!
//! The corpus file is used as-is for every rule, host, path, cookie and header;
//! only the isolated environment is adapted (loopback ephemeral ports, real
//! HTTP origins serving distinct labels, an admin plane with detailed metrics
//! and a read token). The real binary proxies each request to a real origin;
//! the observed backend and the real route metric identify the winning rule,
//! and the same request is explained offline by the same binary.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const READ_TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_eqproxy"))
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate directory has a parent")
        .to_path_buf()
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

/// Real HTTP origin returning a fixed body (the backend label).
fn start_origin(label: &'static str) -> SocketAddr {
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
                            if raw.windows(4).any(|window| window == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\n{label}",
                    label.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            });
        }
    });
    addr
}

fn raw_exchange(addr: &str, request: &str) -> String {
    let mut client = TcpStream::connect(addr).expect("connect");
    client.write_all(request.as_bytes()).expect("write request");
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("read timeout");
    let mut raw = Vec::new();
    let _ = client.read_to_end(&mut raw);
    String::from_utf8_lossy(&raw).into_owned()
}

fn split_response(raw: &str) -> (u16, String) {
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("no complete HTTP head: {raw:?}"));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("no status line: {head}"));
    (status, body.to_owned())
}

fn proxy_get(addr: &str, host: &str, path: &str, extra_header: Option<&str>) -> (u16, String) {
    let mut request = format!("GET {path} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n");
    if let Some(header) = extra_header {
        request.push_str(header);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    split_response(&raw_exchange(addr, &request))
}

fn admin_metrics(admin: &str) -> String {
    let request = format!(
        "GET /metrics HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {READ_TOKEN}\r\nconnection: close\r\n\r\n"
    );
    let (status, body) = split_response(&raw_exchange(admin, &request));
    assert_eq!(status, 200, "GET /metrics: {body}");
    body
}

/// The detailed per-route counters for listener web:
/// `eqproxy_route_requests_total{listener="web",route="<rule>"} N`.
fn route_counts(metrics: &str) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    for line in metrics.lines() {
        let Some(rest) = line.strip_prefix("eqproxy_route_requests_total{") else {
            continue;
        };
        let Some((labels, value)) = rest.rsplit_once("} ") else {
            continue;
        };
        if !labels.contains("listener=\"web\"") {
            continue;
        }
        let Some(route) = labels
            .split(',')
            .find_map(|pair| pair.strip_prefix("route=\""))
            .and_then(|route| route.strip_suffix('"'))
        else {
            continue;
        };
        let value: u64 = value
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("non-numeric route counter: {line}"));
        counts.insert(route.to_owned(), value);
    }
    counts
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
        for line in reader.lines() {
            let Ok(line) = line else { break };
            if let Ok(mut text) = log_lines.lock() {
                text.push_str(&line);
                text.push('\n');
            }
            let _ = tx.send(line);
        }
    });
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
                log.lock().map_or_default(|text| text.clone())
            );
        }
    }
    drop(rx);
    handle
}

/// Adapts the migration corpus to the isolated environment: loopback listener
/// and admin on ephemeral ports, the six backends pointed at real origins, and
/// detailed metrics for route attribution. Rules, order, hosts, paths,
/// cookies, headers and rewrites are untouched.
fn adapted_migration(origins: &BTreeMap<&str, SocketAddr>) -> String {
    let source = std::fs::read_to_string(workspace_root().join("docs/migration/eqproxy.toml"))
        .expect("read docs/migration/eqproxy.toml");
    let mut adapted = source.replace("listen = \"0.0.0.0:8080\"", "listen = \"127.0.0.1:0\"");
    for (old, backend) in [
        ("172.24.0.11:80", "web"),
        ("172.24.0.12:80", "api"),
        ("172.24.0.13:80", "admin"),
        ("172.24.0.14:80", "canary"),
        ("172.24.0.15:80", "fallback"),
        ("172.24.0.16:8443", "tls_origin"),
    ] {
        let addr = origins
            .get(backend)
            .unwrap_or_else(|| panic!("missing origin for {backend}"));
        adapted = adapted.replace(
            &format!("server = \"{old}\""),
            &format!("server = \"{addr}\""),
        );
    }
    let tail = format!(
        "\n[metrics]\ndetailed = true\n\n[admin]\nlisten = \"127.0.0.1:0\"\ntoken = \"{READ_TOKEN}\"\n"
    );
    adapted.push_str(&tail);
    adapted
}

fn explain_request(config: &Path, host: &str, path: &str, header: Option<(&str, &str)>) -> String {
    let mut command = bin();
    command
        .current_dir(workspace_root())
        .args(["config", "explain", "--config"])
        .arg(config)
        .args([
            "--listener",
            "web",
            "--method",
            "GET",
            "--host",
            host,
            "--path",
            path,
        ]);
    if let Some((name, value)) = header {
        command.arg("--header").arg(format!("{name}={value}"));
    }
    let output = command.output().expect("run eqproxy config explain");
    assert!(
        output.status.success(),
        "explain exits 0: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// One journey row: name, host, path, optional request header, expected
/// winning rule, backend label of the real origin and explain backend.
type Journey<'a> = (
    &'a str,
    &'a str,
    &'a str,
    Option<(&'a str, &'a str)>,
    Option<&'a str>,
    &'a str,
    &'a str,
);

#[test]
#[allow(clippy::too_many_lines)]
fn explain_agrees_with_real_traffic_and_route_metrics_on_migration_journeys() {
    let origins: BTreeMap<&str, SocketAddr> = [
        ("web", start_origin("web")),
        ("api", start_origin("api")),
        ("admin", start_origin("admin")),
        ("canary", start_origin("canary")),
        ("fallback", start_origin("fallback")),
        ("tls_origin", start_origin("tls_origin")),
    ]
    .into_iter()
    .collect();
    let dir: PathBuf =
        std::env::temp_dir().join(format!("eqproxy-explain-traffic-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create test dir");
    let config_path = dir.join("eqproxy.toml");
    std::fs::write(&config_path, adapted_migration(&origins)).expect("write adapted config");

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
        "dataplane bind not announced; stderr:\n{captured}"
    );
    assert!(
        !admin.is_empty(),
        "admin bind not announced; stderr:\n{captured}"
    );

    // (journey, host, path, optional request header, expected winning rule,
    //  expected backend label, expected explain backend). m12 has no matching
    //  rule and falls back to the default backend.
    let journeys: [Journey<'_>; 4] = [
        (
            "m1",
            "shop.example.com",
            "/",
            None,
            Some("shop"),
            "web",
            "web",
        ),
        (
            "m2",
            "shop.example.com",
            "/api/x",
            Some(("Cookie", "canary=on")),
            Some("canary-cookie"),
            "canary",
            "canary",
        ),
        (
            "m3",
            "shop.example.com",
            "/",
            Some(("X-Canary", "on")),
            Some("canary-header"),
            "canary",
            "canary",
        ),
        (
            "m12",
            "other.example.com",
            "/x",
            None,
            None,
            "fallback",
            "fallback",
        ),
    ];

    let mut previous = route_counts(&admin_metrics(&admin));
    for (name, host, path, header, expected_rule, backend_label, explain_backend) in journeys {
        let extra = header.map(|(h, v)| format!("{h}: {v}"));
        let (status, body) = proxy_get(&proxy, host, path, extra.as_deref());
        assert_eq!(status, 200, "{name}: proxied request failed: {body}");
        assert!(
            body.contains(backend_label),
            "{name}: expected the {backend_label} origin body, got {body:?}"
        );

        let after = route_counts(&admin_metrics(&admin));
        match expected_rule {
            Some(rule) => {
                let before_count = previous.get(rule).copied().unwrap_or(0);
                let after_count = after.get(rule).copied().unwrap_or(0);
                assert_eq!(
                    after_count,
                    before_count + 1,
                    "{name}: the real route metric must attribute the request to rule {rule}; before={previous:?} after={after:?}"
                );
                for (other, count) in &after {
                    if other != rule {
                        let before_other = previous.get(other).copied().unwrap_or(0);
                        assert_eq!(
                            *count, before_other,
                            "{name}: rule {other} must not gain traffic; before={previous:?} after={after:?}"
                        );
                    }
                }
            }
            None => {
                assert_eq!(
                    after, previous,
                    "{name}: a fallback request must not attribute any rule; before={previous:?} after={after:?}"
                );
            }
        }
        previous = after;

        let report = explain_request(&config_path, host, path, header);
        match expected_rule {
            Some(rule) => {
                assert!(
                    report.contains(&format!("route_decision: first matching rule -> use_backend \"{explain_backend}\" (rule \"{rule}\" at ")),
                    "{name}: explain must name rule {rule} and backend {explain_backend}:\n{report}"
                );
                // The winning rule's own line names the same backend and the
                // rule line carries its source location.
                assert!(
                    report
                        .lines()
                        .any(|line| line.contains(&format!("\"{rule}\""))
                            && line.contains(&format!("use_backend \"{explain_backend}\""))
                            && line.contains("[source: ")),
                    "{name}: winning rule line must name rule {rule}, backend {explain_backend} and its source:\n{report}"
                );
            }
            None => {
                assert!(
                    report.contains("route_decision: no rule matched -> default backend \"fallback\" (backend \"fallback\" at "),
                    "{name}: explain must name the default backend and its backend-table location:\n{report}"
                );
            }
        }
    }

    let _ = child.kill();
    let _ = child.wait();
    let _ = reader_handle.join();
    let _ = std::fs::remove_dir_all(&dir);
}
