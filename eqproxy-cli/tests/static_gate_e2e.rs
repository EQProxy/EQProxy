//! D-09 static gate E2E: every statically detectable failure is reported
//! before the proxy keeps serving, with an actionable error, a non-zero exit
//! and no socket left open. Runs the real built binary and re-binds the
//! configured port afterwards to prove nothing was left listening.

use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_eqproxy"))
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate directory has a parent")
        .to_path_buf()
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("eqproxy-static-gate-{}-{name}", std::process::id()))
}

/// Picks a free loopback port and releases it immediately, so the config can
/// claim it and the test can bind it again after the process exits.
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

/// Runs `eqproxy run` for a configuration that must fail statically. The
/// process must exit non-zero on its own within a short deadline; a process
/// that keeps running (would have bound a socket) is killed and fails the
/// test. Returns the exit status and stderr.
fn run_expect_static_failure(config: &Path) -> (Option<i32>, String) {
    let mut child = bin()
        .current_dir(workspace_root())
        .args(["run", "--config"])
        .arg(config)
        .args(["--metrics-interval", "1h"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn eqproxy run");
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "eqproxy run kept running for {}: the configuration must fail before serving",
                    config.display()
                );
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let mut errors = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        use std::io::Read as _;
        let _ = pipe.read_to_string(&mut errors);
    }
    (status.code(), errors)
}

/// Proves the configured port is free after the process exited (nothing was
/// left bound) and that before, while no process serves it, connecting fails.
fn assert_port_released(port: u16) {
    if TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().expect("socket addr"),
        Duration::from_millis(300),
    )
    .is_ok()
    {
        panic!("something is still serving on 127.0.0.1:{port} after eqproxy exited");
    }
    let rebound = TcpListener::bind(("127.0.0.1", port))
        .unwrap_or_else(|err| panic!("port {port} was left bound: {err}"));
    drop(rebound);
}

fn write_config(name: &str, port: u16, body: &str) -> PathBuf {
    let path = temp_path(name);
    std::fs::write(&path, body.replace("%PORT%", &port.to_string()))
        .unwrap_or_else(|err| panic!("write {name}: {err}"));
    path
}

#[test]
fn unreadable_tls_certificate_fails_before_serving() {
    let port = free_port();
    let config = write_config(
        "bad-cert.toml",
        port,
        "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:%PORT%\"\nmode = \"http\"\nbackend = \"api\"\n[listener.web.tls]\ncert = \"/nonexistent/eqproxy-cert.pem\"\nkey = \"/nonexistent/eqproxy-key.pem\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n",
    );
    let (code, errors) = run_expect_static_failure(&config);
    assert_ne!(code, Some(0), "a missing certificate must fail: {errors}");
    let config_text = config.display().to_string();
    for expected in [
        config_text.as_str(),
        ":7:1",
        "field `listener.web.tls.cert`",
        "[E_TLS]",
        "could not read",
        "/nonexistent/eqproxy-cert.pem",
    ] {
        assert!(
            errors.contains(expected),
            "missing {expected:?} in:\n{errors}"
        );
    }
    assert_port_released(port);
    let _ = std::fs::remove_file(&config);
}

#[test]
fn duplicate_listener_ports_fail_with_file_line_and_cause() {
    let port = free_port();
    let config = write_config(
        "dup-ports.toml",
        port,
        "schema_version = 1\n[listener.a]\nlisten = \"127.0.0.1:%PORT%\"\nbackend = \"api\"\n[listener.b]\nlisten = \"127.0.0.1:%PORT%\"\nbackend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n",
    );
    let (code, errors) = run_expect_static_failure(&config);
    assert_ne!(code, Some(0), "duplicate ports must fail: {errors}");
    let config_text = config.display().to_string();
    for expected in [
        config_text.as_str(),
        ":6:1",
        "field `listener.b.listen`",
        "[E_LISTENER_ADDRESS]",
        "both listen on",
        "cannot share one address",
    ] {
        assert!(
            errors.contains(expected),
            "missing {expected:?} in:\n{errors}"
        );
    }
    assert_port_released(port);
    let _ = std::fs::remove_file(&config);
}

#[test]
fn dangling_backend_reference_fails_with_file_line_and_field() {
    let port = free_port();
    let config = write_config(
        "dangling-backend.toml",
        port,
        "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:%PORT%\"\nmode = \"http\"\nbackend = \"missing\"\n",
    );
    let (code, errors) = run_expect_static_failure(&config);
    assert_ne!(code, Some(0), "a dangling backend must fail: {errors}");
    let config_text = config.display().to_string();
    for expected in [
        config_text.as_str(),
        ":5:1",
        "field `listener.web.backend`",
        "[E_BACKEND]",
        "backend \"missing\" does not exist",
    ] {
        assert!(
            errors.contains(expected),
            "missing {expected:?} in:\n{errors}"
        );
    }
    assert_port_released(port);
    let _ = std::fs::remove_file(&config);
}

#[test]
fn empty_map_without_default_fails_with_file_line_and_field() {
    let port = free_port();
    let config = write_config(
        "empty-map.toml",
        port,
        "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:%PORT%\"\nmode = \"http\"\nbackend = \"api\"\n[[listener.web.rules]]\nname = \"m\"\nhost = \"shop.example.com\"\nmap = { name = \"m\", key = \"host\" }\nuse_backend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n[maps.m]\nentries = {}\n",
    );
    let (code, errors) = run_expect_static_failure(&config);
    assert_ne!(
        code,
        Some(0),
        "an empty map without default must fail: {errors}"
    );
    let config_text = config.display().to_string();
    for expected in [
        config_text.as_str(),
        ":14:1",
        "field `maps.m.entries`",
        "[E_MAP]",
        "no entries and no default",
    ] {
        assert!(
            errors.contains(expected),
            "missing {expected:?} in:\n{errors}"
        );
    }
    assert_port_released(port);
    let _ = std::fs::remove_file(&config);
}

#[test]
fn missing_map_file_fails_before_serving() {
    let port = free_port();
    let map_file = temp_path("missing-map.txt");
    let _ = std::fs::remove_file(&map_file);
    assert!(!map_file.exists(), "the map file must not exist");
    let config = write_config(
        "missing-map.toml",
        port,
        "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:%PORT%\"\nmode = \"http\"\nbackend = \"api\"\n[[listener.web.rules]]\nname = \"m\"\nhost = \"shop.example.com\"\nmap = { name = \"m\", key = \"host\" }\nuse_backend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n[maps.m]\nfile = \"eqproxy-static-gate-missing-map-file.txt\"\n",
    );
    let (code, errors) = run_expect_static_failure(&config);
    assert_ne!(code, Some(0), "a missing map file must fail: {errors}");
    let config_text = config.display().to_string();
    for expected in [
        config_text.as_str(),
        ":14:1",
        "field `maps.m.file`",
        "[E_MAP]",
        "cannot be read",
    ] {
        assert!(
            errors.contains(expected),
            "missing {expected:?} in:\n{errors}"
        );
    }
    assert_port_released(port);
    let _ = std::fs::remove_file(&config);
}

#[test]
fn resolution_errors_carry_file_line_and_json() {
    // validate --json must carry the same located contract as text mode for
    // a resource that only resolution reads (the certificate file).
    let port = free_port();
    let config = write_config(
        "json-bad-cert.toml",
        port,
        "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:%PORT%\"\nmode = \"http\"\nbackend = \"api\"\n[listener.web.tls]\ncert = \"/nonexistent/eqproxy-cert.pem\"\nkey = \"/nonexistent/eqproxy-key.pem\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n",
    );
    let output = bin()
        .args(["config", "validate", "--config"])
        .arg(&config)
        .arg("--json")
        .output()
        .expect("run validate --json");
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("validate --json is JSON");
    assert_eq!(report["ok"], false);
    let error = &report["errors"][0];
    assert_eq!(error["code"], "E_TLS");
    assert_eq!(error["file"], config.display().to_string());
    assert_eq!(error["line"], 7);
    assert_eq!(error["column"], 1);
    assert_eq!(error["field"], "listener.web.tls.cert");
    assert!(
        error["cause"]
            .as_str()
            .is_some_and(|cause| cause.contains("could not read")),
        "cause: {error}"
    );
    assert!(
        error["example"]
            .as_str()
            .is_some_and(|example| !example.is_empty()),
        "example: {error}"
    );
    let _ = std::fs::remove_file(&config);
}
