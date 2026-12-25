//! ACME **local flow through the real `eqproxy` binary**, with no external CA
//! and no network beyond loopback: the configured directory is an unreachable
//! loopback port, so the ACME manager records a failing order. What is
//! asserted is the local contract the docs promise before the first
//! certificate exists:
//!
//! * a listener referencing an ACME set starts with a **self-signed bootstrap**
//!   certificate that covers the requested name, and a normal verifying client
//!   rejects it (`EQProxy` never presents a self-signed cert as trusted);
//! * the TLS listener keeps serving the backend while issuance fails;
//! * an unknown `/.well-known/acme-challenge/` path is not intercepted by the
//!   empty HTTP-01 board (it routes normally); and
//! * the ACME task reports its failing state on stderr without exiting.
//!
//! Real issuance is NOT exercised here: it needs an authorised CA. The
//! HTTP-01 board + ACME manager issuance against a local in-process test CA
//! is covered by `acme_http01_local_ca_e2e.rs`.

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use eqproxy_net::tls::{self, TlsVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const WAIT: Duration = Duration::from_secs(15);
const FIXTURE_CERT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/cert.pem"));

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_eqproxy"))
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "eqproxy-acme-bootstrap-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create fixture dir");
    dir
}

/// A plain HTTP/1.1 origin answering every request with `origin-ok`.
fn start_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\norigin-ok",
                );
            });
        }
    });
    addr
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Reads stderr lines on a thread and returns a channel; the test never blocks
/// forever on a child that stopped logging before it announced its address.
fn stderr_lines(child: &mut ChildGuard) -> Receiver<String> {
    let stderr = child.0.stderr.take().expect("stderr piped");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines() {
            if tx.send(line.unwrap_or_default()).is_err() {
                break;
            }
        }
    });
    rx
}

fn recv_line(rx: &Receiver<String>, seen: &mut Vec<String>, deadline: Instant) -> String {
    let left = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(left) {
        Ok(line) => {
            seen.push(line.clone());
            line
        }
        Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
            panic!("eqproxy did not log the expected line; seen: {seen:?}")
        }
    }
}

fn address_from(line: &str, needle: &str) -> Option<SocketAddr> {
    let rest = line.split(needle).nth(1)?;
    let token = rest.split_whitespace().next()?;
    token.parse().ok()
}

#[test]
#[allow(clippy::too_many_lines)]
fn acme_bootstrap_serves_self_signed_until_issuance_and_reports_failure() {
    let origin = start_origin();
    let dir = temp_dir("run");
    let config_path = dir.join("eqproxy.toml");
    let config = format!(
        "schema_version = 1\n\
         shutdown_grace = \"1s\"\n\
         \n\
         [acme]\n\
         directory = \"https://127.0.0.1:9/directory\"\n\
         contact = [\"ops@example.com\"]\n\
         accept_terms = true\n\
         storage = \"acme-state\"\n\
         \n\
         [acme.sets.main]\n\
         names = [\"acme.example.test\"]\n\
         challenge = \"http-01\"\n\
         ari = false\n\
         \n\
         [listener.https]\n\
         listen = \"127.0.0.1:0\"\n\
         mode = \"http\"\n\
         backend = \"api\"\n\
         \n\
         [listener.https.tls]\n\
         acme = \"main\"\n\
         alpn = [\"http/1.1\"]\n\
         \n\
         [listener.http]\n\
         listen = \"127.0.0.1:0\"\n\
         mode = \"http\"\n\
         backend = \"api\"\n\
         \n\
         [backend.api]\n\
         server = \"{origin}\"\n"
    );
    std::fs::write(&config_path, &config).expect("write config");

    // The real binary must accept this ACME configuration before starting.
    let validated = bin()
        .args(["config", "validate", "--config"])
        .arg(&config_path)
        .output()
        .expect("run eqproxy config validate");
    assert!(
        validated.status.success(),
        "the ACME bootstrap config must validate: stdout={} stderr={}",
        String::from_utf8_lossy(&validated.stdout),
        String::from_utf8_lossy(&validated.stderr)
    );

    let mut child = ChildGuard(
        bin()
            .args(["run", "--config"])
            .arg(&config_path)
            .args(["--metrics-interval", "1h"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn eqproxy run"),
    );
    let rx = stderr_lines(&mut child);
    let mut seen = Vec::new();
    let deadline = Instant::now() + WAIT;
    let mut https = None;
    let mut http = None;
    let mut acme_started = false;
    let mut acme_state_failing = false;
    while https.is_none() || http.is_none() || !acme_started || !acme_state_failing {
        let line = recv_line(&rx, &mut seen, deadline);
        if let Some(addr) = address_from(&line, "listener https listening on ") {
            https = Some(addr);
        }
        if let Some(addr) = address_from(&line, "listener http listening on ") {
            http = Some(addr);
        }
        if line.contains("ACME set main:") && line.contains("http-01 challenge") {
            acme_started = true;
        }
        if line.contains("ACME set main: state=Failing") {
            acme_state_failing = true;
        }
    }
    let https = https.expect("https listener announced");
    let http = http.expect("http listener announced");
    assert!(
        acme_state_failing,
        "the unreachable local directory must surface as a failing ACME state, not exit: {seen:?}"
    );

    let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");

    // A non-verifying client can inspect the bootstrap leaf the handshake serves.
    let (leaf, bootstrap_answer) = runtime.block_on(async move {
        let cfg = tls::client_config(
            None,
            false,
            Some("acme.example.test"),
            &["http/1.1".to_owned()],
            TlsVersion::V1_2,
        )
        .expect("non-verifying client config");
        let name = tls::server_name_for(&cfg, https);
        let tcp = TcpStream::connect(https)
            .await
            .expect("connect TLS listener");
        let mut stream = tokio::time::timeout(WAIT, cfg.connector.connect(name, tcp))
            .await
            .expect("bootstrap handshake in time")
            .expect("bootstrap handshake");
        let leaf = stream.get_ref().1.peer_certificates().expect("peer certs")[0]
            .as_ref()
            .to_vec();
        stream
            .write_all(
                b"GET /bootstrap HTTP/1.1\r\nHost: acme.example.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write request");
        let mut answer = Vec::new();
        tokio::time::timeout(WAIT, stream.read_to_end(&mut answer))
            .await
            .expect("answer in time")
            .expect("read answer");
        (leaf, String::from_utf8_lossy(&answer).into_owned())
    });
    let info = weirdnet_tls::cert::info(&leaf).expect("bootstrap leaf parses as X.509");
    assert!(
        info.names.iter().any(|n| n == "acme.example.test"),
        "the bootstrap leaf must cover the ACME set name: {:?}",
        info.names
    );
    assert!(
        bootstrap_answer.starts_with("HTTP/1.1 200 "),
        "the TLS listener must serve the backend while issuance is failing: {bootstrap_answer:?}"
    );
    assert!(
        bootstrap_answer.ends_with("origin-ok"),
        "{bootstrap_answer:?}"
    );

    // A normal verifying client (only the throwaway fixture root is trusted)
    // must refuse the self-signed bootstrap: it is never presented as trusted.
    runtime.block_on(async move {
        let verifying = tls::client_config(
            Some(FIXTURE_CERT),
            true,
            Some("acme.example.test"),
            &["http/1.1".to_owned()],
            TlsVersion::V1_2,
        )
        .expect("verifying client config");
        let name = tls::server_name_for(&verifying, https);
        let tcp = TcpStream::connect(https)
            .await
            .expect("connect TLS listener");
        let result = tokio::time::timeout(WAIT, verifying.connector.connect(name, tcp))
            .await
            .expect("verification failure in time");
        assert!(
            result.is_err(),
            "a verifying client must reject the self-signed ACME bootstrap certificate"
        );
    });

    // The HTTP-01 board is empty while issuance fails: an unknown challenge
    // token must not be answered by EQProxy and goes through normal routing.
    runtime.block_on(async move {
        let mut stream = TcpStream::connect(http).await.expect("connect HTTP listener");
        stream
            .write_all(
                b"GET /.well-known/acme-challenge/not-a-published-token HTTP/1.1\r\nHost: acme.example.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write challenge path");
        let mut answer = Vec::new();
        tokio::time::timeout(WAIT, stream.read_to_end(&mut answer))
            .await
            .expect("answer in time")
            .expect("read answer");
        let text = String::from_utf8_lossy(&answer);
        assert!(
            text.starts_with("HTTP/1.1 200 "),
            "an unpublished token must route to the backend: {text:?}"
        );
        assert!(
            text.ends_with("origin-ok"),
            "the origin, not an empty board, answered the challenge path: {text:?}"
        );
    });

    // The process must still be running after the failed ACME attempt.
    assert!(
        child.0.try_wait().expect("poll eqproxy").is_none(),
        "a failing ACME order must not stop the proxy"
    );

    // SIGINT: clean shutdown (exit 0) with the ACME task alive.
    let pid = child.0.id();
    let killed = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .expect("run kill");
    assert!(killed.success(), "SIGINT must be accepted");
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.0.try_wait().expect("try_wait") {
            assert_eq!(status.code(), Some(0), "clean shutdown with ACME active");
            break;
        }
        assert!(Instant::now() < deadline, "eqproxy did not stop on SIGINT");
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A TLS-ALPN-01 listener must advertise `acme-tls/1` (RFC 8737) in addition
/// to its configured ALPN list so the CA can reach a challenge certificate on
/// the same port. With the unreachable directory no challenge is published
/// yet: a handshake offering only `acme-tls/1` must pass ALPN selection and be
/// refused by the resolver (`AccessDenied`) instead of failing ALPN
/// (`NoApplicationProtocol`) — the listener advertises the protocol and does
/// not present a certificate without a published challenge token.
#[test]
fn tls_alpn01_listener_advertises_acme_alpn_and_refuses_without_a_challenge() {
    let origin = start_origin();
    let dir = temp_dir("alpn01");
    let config_path = dir.join("eqproxy.toml");
    let config = format!(
        "schema_version = 1\n\
         shutdown_grace = \"1s\"\n\
         \n\
         [acme]\n\
         directory = \"https://127.0.0.1:9/directory\"\n\
         contact = [\"ops@example.com\"]\n\
         accept_terms = true\n\
         storage = \"acme-state\"\n\
         \n\
         [acme.sets.main]\n\
         names = [\"acme.example.test\"]\n\
         challenge = \"tls-alpn-01\"\n\
         ari = false\n\
         \n\
         [listener.https]\n\
         listen = \"127.0.0.1:0\"\n\
         mode = \"http\"\n\
         backend = \"api\"\n\
         \n\
         [listener.https.tls]\n\
         acme = \"main\"\n\
         alpn = [\"http/1.1\"]\n\
         \n\
         [backend.api]\n\
         server = \"{origin}\"\n"
    );
    std::fs::write(&config_path, &config).expect("write config");

    let mut child = ChildGuard(
        bin()
            .args(["run", "--config"])
            .arg(&config_path)
            .args(["--metrics-interval", "1h"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn eqproxy run"),
    );
    let rx = stderr_lines(&mut child);
    let mut seen = Vec::new();
    let deadline = Instant::now() + WAIT;
    let mut https = None;
    while https.is_none() {
        let line = recv_line(&rx, &mut seen, deadline);
        if let Some(addr) = address_from(&line, "listener https listening on ") {
            https = Some(addr);
        }
    }
    let https = https.expect("https listener announced");

    let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
    let failure = runtime.block_on(async move {
        let cfg = tls::client_config(
            None,
            false,
            Some("acme.example.test"),
            &["acme-tls/1".to_owned()],
            TlsVersion::V1_2,
        )
        .expect("non-verifying client config");
        let name = tls::server_name_for(&cfg, https);
        let tcp = TcpStream::connect(https)
            .await
            .expect("connect TLS listener");
        tokio::time::timeout(WAIT, cfg.connector.connect(name, tcp))
            .await
            .expect("handshake in time")
            .expect_err("no challenge is published: the resolver must not present a certificate")
    });
    let text = format!("{failure:?}");
    assert!(
        text.contains("AccessDenied"),
        "the failure must be resolver AccessDenied after ALPN selected acme-tls/1, not NoApplicationProtocol: {text}"
    );
    assert!(
        !text.contains("NoApplicationProtocol"),
        "the listener must advertise acme-tls/1 for a tls-alpn-01 set: {text}"
    );

    let pid = child.0.id();
    let killed = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .expect("run kill");
    assert!(killed.success(), "SIGINT must be accepted");
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.0.try_wait().expect("try_wait") {
            assert_eq!(status.code(), Some(0), "clean shutdown");
            break;
        }
        assert!(Instant::now() < deadline, "eqproxy did not stop on SIGINT");
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
