//! CLI contract for `eqproxy config import` after the v0.10.5 importer audit.
//!
//! Runs the real binary on temporary Caddyfile/Traefik inputs and on the
//! published Envoy and ingress-nginx migration fixtures, and asserts the
//! announced exit code, report presence and generated-TOML validity.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn bin(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_eqproxy"))
        .args(args)
        .output()
        .expect("run the eqproxy binary")
}

fn workspace(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "eqproxy-import-contract-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp workspace");
    dir
}

fn write(dir: &Path, name: &str, text: &str) -> String {
    let path = dir.join(name);
    fs::write(&path, text).expect("write temp input");
    path.display().to_string()
}

fn code(output: &Output) -> i32 {
    output
        .status
        .code()
        .expect("the binary exited with a status code")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn fixture(path: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(path)
        .display()
        .to_string()
}

fn import(input: &str, output: &str, report: &str, extra: &[&str]) -> Output {
    let mut args = vec![
        "config", "import", "--input", input, "--output", output, "--report", report,
    ];
    args.extend_from_slice(extra);
    bin(&args)
}

fn validate(config: &str) -> Output {
    bin(&["config", "validate", "--config", config])
}

#[test]
fn import_help_announces_all_six_sources_and_the_partial_envoy_support() {
    let output = bin(&["config", "import", "--help"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let help = stdout(&output)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for needle in [
        "Caddy, Traefik",
        "traefik-labels",
        "Envoy is converted partially",
        "Exit 0 = no rejected or degraded directive",
    ] {
        assert!(help.contains(needle), "help misses {needle:?}:\n{help}");
    }
}

#[test]
fn caddy_wildcard_reverse_proxy_exits_zero_and_validates() {
    let dir = workspace("caddy-wildcard");
    let input = write(
        &dir,
        "Caddyfile",
        ":8080 {\n\treverse_proxy * 127.0.0.1:9000\n}\n",
    );
    let output_toml = dir.join("eqproxy.toml").display().to_string();
    let report = dir.join("report.md").display().to_string();
    let output = import(&input, &output_toml, &report, &[]);
    assert_eq!(
        code(&output),
        0,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let toml = fs::read_to_string(&output_toml).expect("TOML written");
    assert!(toml.contains("127.0.0.1:9000"), "{toml}");
    assert!(!toml.contains("*:80"), "{toml}");
    let valid = validate(&output_toml);
    assert_eq!(code(&valid), 0, "{}", stderr(&valid));
    assert!(stdout(&valid).contains("config OK:"), "{}", stdout(&valid));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn caddy_placeholder_blocked_site_exits_two_with_report_and_no_toml() {
    let dir = workspace("caddy-placeholder");
    let input = write(
        &dir,
        "Caddyfile",
        ":8080 {\n\theader X-Host {http.request.host}\n\treverse_proxy 127.0.0.1:9000\n}\n",
    );
    let output_toml = dir.join("eqproxy.toml").display().to_string();
    let report = dir.join("report.md").display().to_string();
    let output = import(&input, &output_toml, &report, &[]);
    assert_eq!(
        code(&output),
        2,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(!Path::new(&output_toml).exists(), "no TOML may be written");
    let report_text = fs::read_to_string(&report).expect("the report is written");
    assert!(report_text.contains("http.request.host"), "{report_text}");
    assert!(report_text.contains("sitio no emitido"), "{report_text}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn caddy_blocking_directive_exits_two_with_report_and_no_toml() {
    let dir = workspace("caddy-file-server");
    let input = write(
        &dir,
        "Caddyfile",
        ":8080 {\n\treverse_proxy 127.0.0.1:9000\n\tfile_server\n}\n",
    );
    let output_toml = dir.join("eqproxy.toml").display().to_string();
    let report = dir.join("report.md").display().to_string();
    let output = import(&input, &output_toml, &report, &[]);
    assert_eq!(
        code(&output),
        2,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(!Path::new(&output_toml).exists(), "no TOML may be written");
    assert!(
        stderr(&output).contains("file_server"),
        "{}",
        stderr(&output)
    );
    let report_text = fs::read_to_string(&report).expect("the report is written");
    assert!(report_text.contains("file_server"), "{report_text}");
    assert!(
        report_text.contains(&input) && report_text.contains(&output_toml),
        "the rejected-only report must name the real input and output paths: {report_text}"
    );
    assert!(
        !report_text.contains("@input@") && !report_text.contains("@output@"),
        "the rejected-only report must not keep template placeholders: {report_text}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn traefik_tls_entrypoint_is_rejected_and_plain_listener_still_validates() {
    let dir = workspace("traefik-tls");
    let dynamic = write(
        &dir,
        "dynamic.yaml",
        "http:\n  routers:\n    app:\n      rule: Host(`a.example`)\n      service: s\n  services:\n    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:19001\n",
    );
    let static_cfg = write(
        &dir,
        "static.yaml",
        "entryPoints:\n  web:\n    address: \":18080\"\n  websecure:\n    address: \":18443\"\n    http:\n      tls: {}\n",
    );
    let output_toml = dir.join("eqproxy.toml").display().to_string();
    let report = dir.join("report.md").display().to_string();
    let output = import(
        &dynamic,
        &output_toml,
        &report,
        &["--from", "traefik", "--static", &static_cfg],
    );
    assert_eq!(
        code(&output),
        2,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let toml = fs::read_to_string(&output_toml).expect("the web listener is written");
    assert!(toml.contains("0.0.0.0:18080"), "{toml}");
    assert!(!toml.contains("18443"), "{toml}");
    let report_text = fs::read_to_string(&report).expect("the report is written");
    assert!(
        report_text.contains("entryPoints.websecure.http.tls"),
        "{report_text}"
    );
    let valid = validate(&output_toml);
    assert_eq!(code(&valid), 0, "{}", stderr(&valid));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn traefik_missing_middleware_exits_one_without_toml_or_report() {
    let dir = workspace("traefik-missing");
    let dynamic = write(
        &dir,
        "dynamic.yaml",
        "http:\n  routers:\n    app:\n      rule: Host(`a.example`)\n      service: s\n      middlewares: [missing]\n  services:\n    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:19001\n",
    );
    let static_cfg = write(
        &dir,
        "static.yaml",
        "entryPoints:\n  web:\n    address: \":18080\"\n",
    );
    let output_toml = dir.join("eqproxy.toml").display().to_string();
    let report = dir.join("report.md").display().to_string();
    let output = import(
        &dynamic,
        &output_toml,
        &report,
        &["--from", "traefik", "--static", &static_cfg],
    );
    assert_eq!(
        code(&output),
        1,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(!Path::new(&output_toml).exists(), "no TOML may be written");
    assert!(
        !Path::new(&report).exists(),
        "no report is written for a missing reference"
    );
    assert!(stderr(&output).contains("missing"), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("middleware"),
        "{}",
        stderr(&output)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn traefik_without_static_exits_two_with_report_and_no_toml() {
    let dir = workspace("traefik-no-static");
    let dynamic = write(
        &dir,
        "dynamic.yaml",
        "http:\n  routers:\n    app:\n      rule: Host(`a.example`)\n      service: s\n  services:\n    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:19001\n",
    );
    let output_toml = dir.join("eqproxy.toml").display().to_string();
    let report = dir.join("report.md").display().to_string();
    let output = import(&dynamic, &output_toml, &report, &["--from", "traefik"]);
    assert_eq!(
        code(&output),
        2,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(!Path::new(&output_toml).exists(), "no TOML may be written");
    let report_text = fs::read_to_string(&report).expect("the report is written");
    assert!(report_text.contains("entryPoints"), "{report_text}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn envoy_migration_fixture_exits_two_with_valid_partial_toml() {
    let dir = workspace("envoy-migration");
    let input = fixture("docs/migration/envoy.yaml");
    let output_toml = dir.join("eqproxy.toml").display().to_string();
    let report = dir.join("report.md").display().to_string();
    let output = import(&input, &output_toml, &report, &[]);
    assert_eq!(
        code(&output),
        2,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let report_text = fs::read_to_string(&report).expect("the report is written");
    assert!(report_text.contains("safe_regex"), "{report_text}");
    let valid = validate(&output_toml);
    assert_eq!(code(&valid), 0, "{}", stderr(&valid));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ingress_migration_fixture_exits_two_with_valid_file_import_and_fail_closed_snippets() {
    let dir = workspace("ingress-migration");
    let input = fixture("docs/migration/ingress.yaml");
    let output_toml = dir.join("eqproxy.toml").display().to_string();
    let report = dir.join("report.md").display().to_string();
    let output = import(&input, &output_toml, &report, &["--from", "ingress"]);
    assert_eq!(
        code(&output),
        2,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let report_text = fs::read_to_string(&report).expect("the report is written");
    assert!(
        report_text.contains("configuration-snippet"),
        "{report_text}"
    );
    let toml = fs::read_to_string(&output_toml).expect("TOML written");
    assert!(
        toml.contains("status = 503"),
        "the snippet host stays fail-closed: {toml}"
    );
    let valid = validate(&output_toml);
    assert_eq!(code(&valid), 0, "{}", stderr(&valid));
    let _ = fs::remove_dir_all(&dir);
}

/// A real loopback TCP origin: answers every request with its label and
/// records the request line it actually received.
fn start_origin(label: &'static str) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let addr = listener.local_addr().expect("origin address");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 2048];
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            while let Ok(n) = stream.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let request = String::from_utf8_lossy(&buf);
            if let Some(line) = request.lines().next() {
                recorded
                    .lock()
                    .expect("record origin request")
                    .push(line.to_owned());
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{label}",
                label.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (addr, seen)
}

/// A real origin that closes `/fail` without a response and answers `/ok`
/// without a Date header. The imported `HAProxy` policy must turn the first
/// into the raw error page (headers included) and give the second a current
/// proxy Date.
fn start_fail_or_ok_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let addr = listener.local_addr().expect("origin address");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 2048];
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            while let Ok(n) = stream.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let request = String::from_utf8_lossy(&buf);
            let body = if request.starts_with("GET /fail ") {
                // Close without any bytes: the proxy has to serve its raw 502.
                continue;
            } else if request.starts_with("GET /ok ") {
                "ok"
            } else {
                "other"
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    addr
}

/// Starts the candidate binary on the imported config and returns the first
/// announced listener address; a detached drain keeps stderr from blocking.
fn spawn_proxy(config: &Path) -> (Child, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_eqproxy"))
        .arg("run")
        .arg("--config")
        .arg(config)
        .args(["--metrics-interval", "1h"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn eqproxy run");
    let mut reader = BufReader::new(child.stderr.take().expect("stderr piped"));
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut line = String::new();
    let mut address = None;
    while Instant::now() < deadline {
        line.clear();
        let read = reader.read_line(&mut line).expect("read eqproxy stderr");
        if read == 0 {
            break;
        }
        if let Some(rest) = line.split("listening on ").nth(1) {
            address = Some(rest.trim().to_owned());
            break;
        }
    }
    thread::spawn(move || {
        let mut sink = String::new();
        while reader.read_line(&mut sink).unwrap_or(0) > 0 {
            sink.clear();
        }
    });
    let address = address.unwrap_or_else(|| {
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "eqproxy did not announce a listener for {}",
            config.display()
        );
    });
    (child, address)
}

fn http_response(address: &str, host: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(address).expect("connect proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .expect("write request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    response
}

fn rewrite_listen(toml_path: &Path, from: &str, to: &str) {
    let toml = fs::read_to_string(toml_path).expect("read imported TOML");
    let rewritten = toml.replace(from, to);
    assert_ne!(rewritten, toml, "expected listener {from} in the import");
    fs::write(toml_path, rewritten).expect("write runtime TOML");
}

#[test]
fn caddy_wildcard_and_response_header_reach_the_real_binary() {
    let (origin, seen) = start_origin("caddy-origin");
    let dir = workspace("caddy-live");
    let input = write(
        &dir,
        "Caddyfile",
        &format!(":0 {{\n\theader X-Added yes\n\treverse_proxy * {origin}\n}}\n"),
    );
    let output_toml = dir.join("eqproxy.toml");
    let report = dir.join("report.md");
    let output = import(
        &input,
        &output_toml.display().to_string(),
        &report.display().to_string(),
        &[],
    );
    assert_eq!(
        code(&output),
        0,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    rewrite_listen(
        &output_toml,
        "listen = \"0.0.0.0:0\"",
        "listen = \"127.0.0.1:0\"",
    );
    let valid = validate(&output_toml.display().to_string());
    assert_eq!(code(&valid), 0, "{}", stderr(&valid));
    let (mut proxy, address) = spawn_proxy(&output_toml);
    let response = http_response(&address, "app.example.test", "/hello?x=1");
    let _ = proxy.kill();
    let _ = proxy.wait();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.to_ascii_lowercase().contains("x-added: yes"),
        "single-line Caddy response header was not emitted: {response}"
    );
    let requests = seen.lock().expect("origin requests").clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(
        requests[0], "GET /hello?x=1 HTTP/1.1",
        "wildcard reverse_proxy changed the request target"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines)]
fn v0107_corpus_import_reaches_real_traffic_and_keeps_100_boundary() {
    let dir = workspace("v0107-corpus");

    // 1. nginx map with hostnames/volatile is a native map, not a review.
    let nginx_input = fs::read_to_string(fixture(
        "eqproxy-config/tests/fixtures/v0107-import/nginx-map-hostnames.conf",
    ))
    .expect("read nginx fixture");
    let nginx_path = write(&dir, "nginx.conf", &nginx_input);
    let nginx_toml = dir.join("nginx.toml");
    let nginx_report = dir.join("nginx.report.md");
    let output = import(
        &nginx_path,
        &nginx_toml.display().to_string(),
        &nginx_report.display().to_string(),
        &["--from", "nginx"],
    );
    assert_eq!(
        code(&output),
        0,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let imported = fs::read_to_string(&nginx_toml).expect("nginx TOML written");
    assert!(
        imported.contains("[maps.backend_name]")
            && imported.contains("hostnames = true")
            && imported.contains("volatile = true")
            && imported.contains("default = \"api\""),
        "{imported}"
    );
    let report = fs::read_to_string(&nginx_report).expect("nginx report written");
    assert!(
        report.contains("map $http_host $backend_name")
            && !report.contains("map no traducido")
            && report.contains("[maps.backend_name]"),
        "{report}"
    );
    let valid = validate(&nginx_toml.display().to_string());
    assert_eq!(code(&valid), 0, "{}", stderr(&valid));

    // 2. HAProxy raw error page + current-Date policy, imported and exercised
    // against a real origin through the freshly built candidate binary.
    let origin = start_fail_or_ok_origin();
    let haproxy_input = fs::read_to_string(fixture(
        "eqproxy-config/tests/fixtures/v0107-import/haproxy-errorfile-date.cfg",
    ))
    .expect("read HAProxy fixture")
    .replace("127.0.0.1:19000", &origin.to_string());
    let haproxy_path = write(&dir, "haproxy.cfg", &haproxy_input);
    fs::create_dir_all(dir.join("errors")).expect("create errors dir");
    let raw_page = fs::read_to_string(fixture(
        "eqproxy-config/tests/fixtures/v0107-import/errors/502.http",
    ))
    .expect("read raw error page fixture");
    fs::write(dir.join("errors/502.http"), raw_page.replace('\n', "\r\n"))
        .expect("materialize the CRLF raw error page");
    let haproxy_toml = dir.join("haproxy.toml");
    let haproxy_report = dir.join("haproxy.report.md");
    let output = import(
        &haproxy_path,
        &haproxy_toml.display().to_string(),
        &haproxy_report.display().to_string(),
        &["--from", "haproxy"],
    );
    assert_eq!(
        code(&output),
        0,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let imported = fs::read_to_string(&haproxy_toml).expect("HAProxy TOML written");
    assert!(
        imported.contains("force_proxy_date = true")
            && imported.contains("codes = [502]")
            && imported.contains("file = \"errors/502.http\"")
            && imported.contains("format = \"raw\""),
        "{imported}"
    );
    let report = fs::read_to_string(&haproxy_report).expect("HAProxy report written");
    assert!(
        report.contains("force_proxy_date = true")
            && report.contains("format = \"raw\"")
            && !report.contains("no copia el fichero"),
        "{report}"
    );
    let valid = validate(&haproxy_toml.display().to_string());
    assert_eq!(code(&valid), 0, "{}", stderr(&valid));
    let (mut proxy, address) = spawn_proxy(&haproxy_toml);
    let ok = http_response(&address, "probe.test", "/ok");
    let failed = http_response(&address, "probe.test", "/fail");
    let _ = proxy.kill();
    let _ = proxy.wait();
    assert!(
        ok.starts_with("HTTP/1.1 200") && ok.to_ascii_lowercase().contains("date:"),
        "the imported force_proxy_date policy must emit the current proxy Date: {ok}"
    );
    let lower = failed.to_ascii_lowercase();
    assert!(failed.starts_with("HTTP/1.1 502"), "{failed}");
    assert!(
        lower.contains("x-page: preserved")
            && lower.contains("cache-control: no-store")
            && failed.ends_with("busy"),
        "the raw page's end-to-end headers and body must survive: {failed}"
    );
    assert!(
        !lower.contains("page-owned") && !failed.contains("Sun, 06 Nov 1994"),
        "the emitter owns Server/Date: {failed}"
    );

    // 3. Generic response headers stay final-response actions. HAProxy's real
    // `http-response` does not transform its 100 Continue; no importer source
    // syntax exposes that interim, so none may become `continue_headers`.
    let boundary_input = fs::read_to_string(fixture(
        "eqproxy-config/tests/fixtures/v0107-import/haproxy-response-header-boundary.cfg",
    ))
    .expect("read boundary fixture");
    let boundary_path = write(&dir, "haproxy-boundary.cfg", &boundary_input);
    let boundary_toml = dir.join("haproxy-boundary.toml");
    let boundary_report = dir.join("haproxy-boundary.report.md");
    let output = import(
        &boundary_path,
        &boundary_toml.display().to_string(),
        &boundary_report.display().to_string(),
        &["--from", "haproxy"],
    );
    assert_eq!(
        code(&output),
        0,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let imported = fs::read_to_string(&boundary_toml).expect("boundary TOML written");
    assert!(!imported.contains("continue_headers"), "{imported}");
    let report = fs::read_to_string(&boundary_report).expect("boundary report written");
    assert!(
        report.contains("http-response set-header X-Final yes")
            && report.contains("response_headers"),
        "{report}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ingress_default_backend_and_host_rules_route_real_traffic() {
    let (app, app_seen) = start_origin("app-origin");
    let (default, default_seen) = start_origin("default-origin");
    let dir = workspace("ingress-live");
    let manifest = format!(
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: app-svc\n  namespace: default\nspec:\n  ports:\n    - port: {}\n---\napiVersion: v1\nkind: Endpoints\nmetadata:\n  name: app-svc\n  namespace: default\nsubsets:\n  - addresses:\n      - ip: 127.0.0.1\n    ports:\n      - port: {}\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: default-svc\n  namespace: default\nspec:\n  ports:\n    - port: {}\n---\napiVersion: v1\nkind: Endpoints\nmetadata:\n  name: default-svc\n  namespace: default\nsubsets:\n  - addresses:\n      - ip: 127.0.0.1\n    ports:\n      - port: {}\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: app\n  namespace: default\nspec:\n  defaultBackend:\n    service:\n      name: default-svc\n      port:\n        number: {}\n  rules:\n    - host: app.example.test\n      http:\n        paths:\n          - path: /api\n            pathType: Prefix\n            backend:\n              service:\n                name: app-svc\n                port:\n                  number: {}\n",
        app.port(),
        app.port(),
        default.port(),
        default.port(),
        default.port(),
        app.port(),
    );
    let input = write(&dir, "manifest.yaml", &manifest);
    let output_toml = dir.join("eqproxy.toml");
    let report = dir.join("report.md");
    let output = import(
        &input,
        &output_toml.display().to_string(),
        &report.display().to_string(),
        &["--from", "ingress"],
    );
    assert_eq!(
        code(&output),
        0,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    rewrite_listen(
        &output_toml,
        "listen = \"0.0.0.0:80\"",
        "listen = \"127.0.0.1:0\"",
    );
    let valid = validate(&output_toml.display().to_string());
    assert_eq!(code(&valid), 0, "{}", stderr(&valid));
    let (mut proxy, address) = spawn_proxy(&output_toml);
    let declared = http_response(&address, "app.example.test", "/api/x");
    let wrong_path = http_response(&address, "app.example.test", "/other");
    let unknown_host = http_response(&address, "other.example.test", "/anything");
    let _ = proxy.kill();
    let _ = proxy.wait();
    assert!(
        declared.starts_with("HTTP/1.1 200") && declared.ends_with("app-origin"),
        "declared host+path must reach the app backend: {declared}"
    );
    assert!(
        wrong_path.starts_with("HTTP/1.1 200") && wrong_path.ends_with("default-origin"),
        "an unmatched path on a declared host must use defaultBackend: {wrong_path}"
    );
    assert!(
        unknown_host.starts_with("HTTP/1.1 200") && unknown_host.ends_with("default-origin"),
        "an unknown host must use defaultBackend: {unknown_host}"
    );
    let app_requests = app_seen.lock().expect("app requests").clone();
    let default_requests = default_seen.lock().expect("default requests").clone();
    assert_eq!(app_requests, vec!["GET /api/x HTTP/1.1".to_owned()]);
    assert_eq!(
        default_requests,
        vec![
            "GET /other HTTP/1.1".to_owned(),
            "GET /anything HTTP/1.1".to_owned()
        ]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn envoy_converted_subset_reaches_real_origins() {
    let (web, web_seen) = start_origin("web-origin");
    let (api, api_seen) = start_origin("api-origin");
    let dir = workspace("envoy-live");
    let source = "static_resources:\n  listeners:\n    - name: edge\n      address:\n        socket_address: { address: 127.0.0.1, port_value: 0 }\n      filter_chains:\n        - filters:\n            - name: envoy.filters.network.http_connection_manager\n              typed_config:\n                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n                stat_prefix: edge\n                route_config:\n                  name: local\n                  virtual_hosts:\n                    - name: site\n                      domains: [\"shop.example.test\"]\n                      routes:\n                        - match: { path: \"/healthz\" }\n                          direct_response: { status: 200, body: { inline_string: \"ok\" } }\n                        - match: { path: \"/old\" }\n                          redirect: { path_redirect: \"/new\" }\n                        - match: { prefix: \"/api/\" }\n                          route: { cluster: api, prefix_rewrite: \"/v2/\" }\n                        - match: { prefix: \"/\" }\n                          route: { cluster: web }\n  clusters:\n    - name: web\n      type: STATIC\n      load_assignment:\n        cluster_name: web\n        endpoints:\n          - lb_endpoints:\n              - endpoint:\n                  address:\n                    socket_address: { address: 127.0.0.1, port_value: __WEB_PORT__ }\n    - name: api\n      type: STATIC\n      load_assignment:\n        cluster_name: api\n        endpoints:\n          - lb_endpoints:\n              - endpoint:\n                  address:\n                    socket_address: { address: 127.0.0.1, port_value: __API_PORT__ }\n"
        .replace("__WEB_PORT__", &web.port().to_string())
        .replace("__API_PORT__", &api.port().to_string());
    let input = write(&dir, "envoy.yaml", &source);
    let output_toml = dir.join("eqproxy.toml");
    let report = dir.join("report.md");
    let output = import(
        &input,
        &output_toml.display().to_string(),
        &report.display().to_string(),
        &[],
    );
    assert_eq!(
        code(&output),
        0,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let valid = validate(&output_toml.display().to_string());
    assert_eq!(code(&valid), 0, "{}", stderr(&valid));
    let (mut proxy, address) = spawn_proxy(&output_toml);
    let local = http_response(&address, "shop.example.test", "/healthz");
    let redirect = http_response(&address, "shop.example.test", "/old");
    let rewritten = http_response(&address, "shop.example.test", "/api/x?y=1");
    let fallback = http_response(&address, "shop.example.test", "/hello");
    let _ = proxy.kill();
    let _ = proxy.wait();
    assert!(
        local.starts_with("HTTP/1.1 200") && local.ends_with("ok"),
        "{local}"
    );
    assert!(redirect.starts_with("HTTP/1.1 301"), "{redirect}");
    assert!(
        redirect.to_ascii_lowercase().contains("location: /new"),
        "{redirect}"
    );
    assert!(
        rewritten.starts_with("HTTP/1.1 200") && rewritten.ends_with("api-origin"),
        "{rewritten}"
    );
    assert!(
        fallback.starts_with("HTTP/1.1 200") && fallback.ends_with("web-origin"),
        "{fallback}"
    );
    assert_eq!(
        api_seen.lock().expect("api requests").clone(),
        vec!["GET /v2/x?y=1 HTTP/1.1".to_owned()]
    );
    assert_eq!(
        web_seen.lock().expect("web requests").clone(),
        vec!["GET /hello HTTP/1.1".to_owned()]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn envoy_xds_is_rejected_with_report_paths_and_no_toml() {
    let dir = workspace("envoy-xds");
    let input = write(
        &dir,
        "xds.yaml",
        "dynamic_resources:\n  ads_config:\n    api_type: GRPC\n    grpc_services:\n      - envoy_grpc:\n          cluster_name: xds\nstatic_resources:\n  clusters:\n    - name: xds\n      type: STRICT_DNS\n      load_assignment:\n        cluster_name: xds\n        endpoints:\n          - lb_endpoints:\n              - endpoint:\n                  address:\n                    socket_address: { address: 127.0.0.1, port_value: 18000 }\n",
    );
    let output_toml = dir.join("eqproxy.toml");
    let report = dir.join("report.md");
    let output = import(
        &input,
        &output_toml.display().to_string(),
        &report.display().to_string(),
        &[],
    );
    assert_eq!(
        code(&output),
        2,
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        !output_toml.exists(),
        "xDS is rejected and no TOML may be written"
    );
    let report_text = fs::read_to_string(&report).expect("the report is written");
    assert!(report_text.contains("xDS"), "{report_text}");
    assert!(report_text.contains(&input), "{report_text}");
    assert!(
        !report_text.contains("@input@") && !report_text.contains("@output@"),
        "{report_text}"
    );
    let _ = fs::remove_dir_all(&dir);
}
