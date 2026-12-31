//! S-05 E2E: configured fields on the proxy-generated `100 Continue`.
//!
//! A real TCP client sends only the request head, reads the complete interim
//! block, then sends the body. The real TCP origin records the exact body and
//! answers with the final 200. The tests cover configured fields, omitted
//! option compatibility, no-Expect behavior, an upstream redundant 100, and
//! validation diagnostics. The H2/H3 tests use the same real binary and
//! origin through real h2c and QUIC/HTTP/3 clients: H2 exposes the 100
//! informational response status-only, while H3's first response is the final
//! 200 and no configured interim field reaches it.
//!
//! S-07 permanent regression for the `100 Continue` row of
//! [docs/v0107-semantics-matrix.md](../../docs/v0107-semantics-matrix.md) and
//! the [`KNOWN_GAPS.md`](../../KNOWN_GAPS.md) residual protocol limits (the
//! former row was retired by S-09).

use std::future::poll_fn;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use http::{Request, StatusCode};
use rustls::pki_types::pem::PemObject;

const FIXTURE_CERT: &str = concat!(env!("OUT_DIR"), "/fixtures/cert.pem");
const FIXTURE_KEY: &str = concat!(env!("OUT_DIR"), "/fixtures/key.pem");

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "eqproxy-cli-continue-{}-{name}",
        std::process::id()
    ))
}

#[derive(Clone)]
struct Origin {
    addr: SocketAddr,
    received: Arc<Mutex<Vec<u8>>>,
}

impl Origin {
    fn start(upstream_100: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind continue origin");
        let addr = listener.local_addr().expect("origin address");
        let received = Arc::new(Mutex::new(Vec::new()));
        let thread_received = Arc::clone(&received);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let received = Arc::clone(&thread_received);
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let mut head = Vec::new();
                    let mut byte = [0_u8; 1];
                    loop {
                        match stream.read(&mut byte) {
                            Ok(0) | Err(_) => return,
                            Ok(_) => head.push(byte[0]),
                        }
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head_text = String::from_utf8_lossy(&head);
                    let length = head_text
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .expect("origin Content-Length");
                    if upstream_100 && stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() {
                        return;
                    }
                    let mut body = vec![0_u8; length];
                    if stream.read_exact(&mut body).is_err() {
                        return;
                    }
                    received
                        .lock()
                        .expect("received body lock")
                        .clone_from(&body);
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Origin: real\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.write_all(&body);
                });
            }
        });
        Self { addr, received }
    }

    fn received(&self) -> Vec<u8> {
        self.received.lock().expect("received body lock").clone()
    }
}

struct RunningProxy {
    child: Child,
    stderr: BufReader<ChildStderr>,
    config: PathBuf,
}

impl RunningProxy {
    fn spawn(name: &str, origin: SocketAddr, configured: bool) -> Self {
        Self::spawn_with(name, origin, configured, false)
    }

    fn spawn_h3(name: &str, origin: SocketAddr, configured: bool) -> Self {
        Self::spawn_with(name, origin, configured, true)
    }

    fn spawn_with(name: &str, origin: SocketAddr, configured: bool, h3: bool) -> Self {
        let config = temp_path(&format!("{name}.toml"));
        let continue_line = if configured {
            "continue_headers = [{ name = \"X-Request-Id\", value = \"req-s05\" }]\n"
        } else {
            ""
        };
        let quic_and_tls = if h3 {
            format!(
                "quic = true\n\
                 [listener.web.tls]\n\
                 cert = \"{FIXTURE_CERT}\"\n\
                 key = \"{FIXTURE_KEY}\"\n\
                 alpn = [\"h2\", \"http/1.1\"]\n"
            )
        } else {
            String::new()
        };
        std::fs::write(
            &config,
            format!(
                "schema_version = 1\n\
                 shutdown_grace = \"1s\"\n\n\
                 [listener.web]\n\
                 listen = \"127.0.0.1:0\"\n\
                 mode = \"http\"\n\
                 backend = \"api\"\n\
                 {continue_line}\
                 {quic_and_tls}\n\
                 [backend.api]\n\
                 server = \"{origin}\"\n"
            ),
        )
        .expect("write test config");
        let mut child = Command::new(env!("CARGO_BIN_EXE_eqproxy"))
            .args(["run", "--config"])
            .arg(&config)
            .args(["--metrics-interval", "1h"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn real eqproxy binary");
        let stderr = BufReader::new(child.stderr.take().expect("piped stderr"));
        Self {
            child,
            stderr,
            config,
        }
    }

    fn wait_for_listener(&mut self) -> SocketAddr {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seen = String::new();
        while Instant::now() < deadline {
            let mut line = String::new();
            let read = self.stderr.read_line(&mut line).expect("read proxy stderr");
            assert!(
                read > 0,
                "eqproxy exited before announcing its listener; stderr:\n{seen}"
            );
            seen.push_str(&line);
            if let Some(addr) = line.split("listener web listening on ").nth(1) {
                return addr
                    .split_whitespace()
                    .next()
                    .expect("listener address")
                    .parse()
                    .expect("listener address");
            }
        }
        panic!("eqproxy did not announce its listener; stderr:\n{seen}");
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config);
    }
}

fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        stream.read_exact(&mut byte).expect("bounded read of head");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return head;
        }
    }
}

fn content_length(head: &[u8]) -> usize {
    let text = std::str::from_utf8(head).expect("UTF-8 head");
    text.lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .expect("final response Content-Length")
}

fn has_header(head: &[u8], name: &str) -> bool {
    let text = String::from_utf8_lossy(head).to_ascii_lowercase();
    text.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(field, _)| field.trim() == name)
    })
}

fn read_final(stream: &mut TcpStream, expected_body: &[u8]) {
    let final_head = read_head(stream);
    let text = String::from_utf8_lossy(&final_head);
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "expected the final 200, got: {text:?}"
    );
    assert!(
        !has_header(&final_head, "x-request-id"),
        "the interim field must not leak into the final response: {text:?}"
    );
    let length = content_length(&final_head);
    let mut body = vec![0_u8; length];
    stream.read_exact(&mut body).expect("read final body");
    assert_eq!(body, expected_body, "the origin must echo the exact body");
}

fn request_head(body: &[u8], with_expect: bool) -> Vec<u8> {
    let expect = if with_expect {
        "Expect: 100-continue\r\n"
    } else {
        ""
    };
    format!(
        "POST /upload HTTP/1.1\r\nHost: continue.test\r\nContent-Length: {}\r\n{expect}Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes()
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn configured_continue_headers_release_body_and_suppress_upstream_100() {
    let body = b"hello-s05-body";
    let origin = Origin::start(true);
    let mut proxy = RunningProxy::spawn("configured", origin.addr, true);
    let addr = proxy.wait_for_listener();
    let mut client = TcpStream::connect(addr).expect("connect client");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");

    client
        .write_all(&request_head(body, true))
        .expect("write request head only");
    client.flush().expect("flush request head");
    let interim = read_head(&mut client);
    assert_eq!(
        interim, b"HTTP/1.1 100 Continue\r\nX-Request-Id: req-s05\r\n\r\n",
        "the configured field is in the complete interim block"
    );

    client.write_all(body).expect("write body after interim");
    client.flush().expect("flush body");
    read_final(&mut client, body);
    assert_eq!(origin.received(), body, "origin received the exact bytes");
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn omitted_continue_headers_keep_the_bare_interim() {
    let body = b"plain-s05";
    let origin = Origin::start(false);
    let mut proxy = RunningProxy::spawn("omitted", origin.addr, false);
    let addr = proxy.wait_for_listener();
    let mut client = TcpStream::connect(addr).expect("connect client");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");

    client
        .write_all(&request_head(body, true))
        .expect("write request head only");
    let interim = read_head(&mut client);
    assert_eq!(
        interim, b"HTTP/1.1 100 Continue\r\n\r\n",
        "omitting the option preserves the previous interim bytes"
    );
    client.write_all(body).expect("write body");
    read_final(&mut client, body);
    assert_eq!(origin.received(), body);
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn configured_headers_without_expect_do_not_create_an_interim() {
    let body = b"no-expect-s05";
    let origin = Origin::start(false);
    let mut proxy = RunningProxy::spawn("no-expect", origin.addr, true);
    let addr = proxy.wait_for_listener();
    let mut client = TcpStream::connect(addr).expect("connect client");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");

    let mut request = request_head(body, false);
    request.extend_from_slice(body);
    client.write_all(&request).expect("write full request");
    let first = read_head(&mut client);
    assert!(
        String::from_utf8_lossy(&first).starts_with("HTTP/1.1 200 OK"),
        "without Expect the first block must be the final 200: {:?}",
        String::from_utf8_lossy(&first)
    );
    assert!(
        !has_header(&first, "x-request-id"),
        "configured interim fields must not appear without an interim"
    );
    let length = content_length(&first);
    let mut echoed = vec![0_u8; length];
    client.read_exact(&mut echoed).expect("read final body");
    assert_eq!(echoed, body);
    assert_eq!(origin.received(), body);
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn h2_continue_interim_is_status_only_and_never_carries_configured_fields() {
    let body = b"hello-h2-body";
    let origin = Origin::start(true);
    let mut proxy = RunningProxy::spawn("h2-configured", origin.addr, true);
    let addr = proxy.wait_for_listener();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build h2 test runtime");
    runtime.block_on(async move {
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect h2c listener");
        let (send, connection) = h2::client::handshake(tcp).await.expect("h2 handshake");
        let _driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut h2 = send.ready().await.expect("h2 client ready");
        let request = Request::builder()
            .method("POST")
            .uri("http://continue.test/upload")
            .header("expect", "100-continue")
            .header("content-length", body.len().to_string())
            .body(())
            .expect("h2 request with Expect");
        let (response_future, mut send_stream) = h2
            .send_request(request, false)
            .expect("send h2 request head");
        let mut response_future = Box::pin(response_future);
        let interim = tokio::time::timeout(
            Duration::from_secs(10),
            poll_fn(|cx| response_future.as_mut().poll_informational(cx)),
        )
        .await
        .expect("H2 informational response within deadline")
        .expect("H2 informational response present")
        .expect("H2 informational response");
        assert_eq!(
            interim.status(),
            StatusCode::CONTINUE,
            "the proxy's HTTP/2 interim must have status 100"
        );
        assert!(
            interim.headers().is_empty(),
            "HTTP/2 delivered configured 100 fields: {:?}",
            interim.headers()
        );
        send_stream.reserve_capacity(body.len());
        let _capacity = tokio::time::timeout(
            Duration::from_secs(2),
            poll_fn(|cx| send_stream.poll_capacity(cx)),
        )
        .await
        .expect("h2 send capacity within deadline")
        .expect("h2 send capacity present")
        .expect("h2 send capacity");
        send_stream
            .send_data(Bytes::from_static(body), true)
            .expect("send h2 request body after the interim");
        let response = response_future.await.expect("final H2 response");
        assert_eq!(response.status(), StatusCode::OK, "final H2 response");
        assert!(
            !response.headers().contains_key("x-request-id"),
            "the configured interim field leaked into the final H2 response: {:?}",
            response.headers()
        );
        let mut stream = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = stream.data().await {
            let chunk = chunk.expect("H2 response data");
            let _ = stream.flow_control().release_capacity(chunk.len());
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received, body, "final H2 body");
    });
    assert_eq!(origin.received(), body, "the origin received the H2 body");
}

#[cfg_attr(
    miri,
    ignore = "needs processes and QUIC: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn h3_continue_headers_are_not_delivered_and_first_response_is_final() {
    let body = b"hello-h3-body";
    let origin = Origin::start(true);
    let mut proxy = RunningProxy::spawn_h3("h3-configured", origin.addr, true);
    let addr = proxy.wait_for_listener();
    let cert_pem = std::fs::read(FIXTURE_CERT).expect("read fixture certificate");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build h3 test runtime");
    runtime.block_on(async move {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&cert_pem) {
            roots
                .add(cert.expect("fixture certificate"))
                .expect("trusted fixture root");
        }
        let mut tls =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))
            .expect("QUIC client config");
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("client bind"))
            .expect("QUIC client endpoint");
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let connection = endpoint
            .connect(addr, "localhost")
            .expect("QUIC connect")
            .await
            .expect("QUIC handshake");
        let (mut driver, mut send_request) =
            h3::client::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .expect("HTTP/3 client");
        let driver_task = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        let request = Request::builder()
            .method("POST")
            .uri("https://localhost/upload")
            .header("expect", "100-continue")
            .header("content-length", body.len().to_string())
            .body(())
            .expect("H3 request with Expect");
        let mut stream = send_request
            .send_request(request)
            .await
            .expect("send H3 request head");
        stream
            .send_data(Bytes::from_static(body))
            .await
            .expect("send H3 request body");
        stream.finish().await.expect("finish H3 request");
        let response = stream.recv_response().await.expect("H3 final response");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "HTTP/3 must expose the final 200 as its first response, with no interim"
        );
        assert!(
            !response.headers().contains_key("x-request-id"),
            "the configured interim field leaked into the final H3 response: {:?}",
            response.headers()
        );
        let mut received = Vec::new();
        loop {
            let Some(mut chunk) = stream.recv_data().await.expect("H3 response data") else {
                break;
            };
            let remaining = chunk.remaining();
            received.extend_from_slice(&chunk.copy_to_bytes(remaining));
        }
        assert_eq!(received, body, "final H3 body");
        endpoint.close(0_u32.into(), b"done");
        let _ = driver_task.await;
    });
    assert_eq!(origin.received(), body, "the origin received the H3 body");
}

fn validate_config(name: &str, continue_headers: &str) -> (i32, String) {
    let config = temp_path(&format!("{name}.toml"));
    std::fs::write(
        &config,
        format!(
            "schema_version = 1\n\
             [listener.web]\n\
             listen = \"127.0.0.1:0\"\n\
             mode = \"http\"\n\
             backend = \"api\"\n\
             {continue_headers}\n\
             [backend.api]\n\
             server = \"127.0.0.1:9\"\n"
        ),
    )
    .expect("write validation config");
    let output = Command::new(env!("CARGO_BIN_EXE_eqproxy"))
        .args(["config", "validate", "--config"])
        .arg(&config)
        .output()
        .expect("run real config validate");
    let _ = std::fs::remove_file(&config);
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[cfg_attr(
    miri,
    ignore = "needs processes and the filesystem: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn continue_headers_reject_framing_connection_and_invalid_values() {
    for forbidden in ["Content-Length", "Transfer-Encoding", "Connection"] {
        let (code, stderr) = validate_config(
            &format!("forbidden-{}", forbidden.to_ascii_lowercase()),
            &format!("continue_headers = [{{ name = \"{forbidden}\", value = \"x\" }}]"),
        );
        assert_eq!(code, 1, "{forbidden} must reject: {stderr}");
        let lower = stderr.to_ascii_lowercase();
        assert!(
            lower.contains(&forbidden.to_ascii_lowercase())
                && lower.contains("framing or connection")
                && lower.contains("100 continue"),
            "clear diagnostic for {forbidden}: {stderr}"
        );
    }
    let (code, stderr) = validate_config(
        "bad-name",
        "continue_headers = [{ name = \"Bad Name\", value = \"x\" }]",
    );
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("not a valid header name"), "{stderr}");

    let (code, stderr) = validate_config(
        "bad-value",
        "continue_headers = [{ name = \"X-Request-Id\", value = \"$request_uri\" }]",
    );
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("unknown placeholder"), "{stderr}");
}
