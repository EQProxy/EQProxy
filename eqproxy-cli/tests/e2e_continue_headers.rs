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
use eqproxy_net::tls::{self, TlsVersion};
use http::{HeaderMap, HeaderValue, Request, StatusCode};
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

    fn spawn_grpc(name: &str, origin: SocketAddr, configured: bool) -> Self {
        let continue_line = if configured {
            "continue_headers = [{ name = \"X-Request-Id\", value = \"req-s05\" }]\n"
        } else {
            ""
        };
        Self::launch(
            name,
            &format!(
                "schema_version = 1\n\
                 shutdown_grace = \"1s\"\n\n\
                 [listener.web]\n\
                 listen = \"127.0.0.1:0\"\n\
                 mode = \"http\"\n\
                 backend = \"api\"\n\
                 server_header_timeout = \"5s\"\n\
                 {continue_line}\n\
                 [backend.api]\n\
                 server = \"{origin}\"\n\
                 [backend.api.tls]\n\
                 verify = false\n\
                 alpn = [\"h2\"]\n"
            ),
        )
    }

    fn spawn_with(name: &str, origin: SocketAddr, configured: bool, h3: bool) -> Self {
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
        Self::launch(
            name,
            &format!(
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
    }

    fn launch(name: &str, config_text: &str) -> Self {
        let config = temp_path(&format!("{name}.toml"));
        std::fs::write(&config, config_text).expect("write test config");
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

/// Minimal real TLS HTTP/2 gRPC origin: records whether it saw
/// `Expect: 100-continue`, waits for the request frame, echoes it as DATA and
/// finishes with `grpc-status: 0` trailers.
async fn start_grpc_origin() -> (SocketAddr, Arc<Mutex<Option<String>>>) {
    let cert = std::fs::read(FIXTURE_CERT).expect("read fixture certificate");
    let key = std::fs::read(FIXTURE_KEY).expect("read fixture key");
    let server = tls::server_config(&cert, &key, None, &["h2".to_owned()], TlsVersion::V1_2)
        .expect("gRPC origin TLS");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gRPC origin");
    let addr = listener.local_addr().expect("gRPC origin address");
    let seen_expect = Arc::new(Mutex::new(None));
    let recorded = Arc::clone(&seen_expect);
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = server.clone();
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                let Ok(stream) = acceptor.acceptor.accept(socket).await else {
                    return;
                };
                assert_eq!(
                    stream.get_ref().1.alpn_protocol(),
                    Some(&b"h2"[..]),
                    "the proxy must negotiate h2 with the gRPC backend"
                );
                let Ok(mut connection) = h2::server::handshake(stream).await else {
                    return;
                };
                while let Some(accepted) = connection.accept().await {
                    let Ok((request, respond)) = accepted else {
                        break;
                    };
                    let recorded = Arc::clone(&recorded);
                    tokio::spawn(async move {
                        let mut respond = respond;
                        *recorded.lock().expect("expect record") = request
                            .headers()
                            .get("expect")
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_owned);
                        let mut body = request.into_body();
                        let mut received = Vec::new();
                        while let Some(chunk) = body.data().await {
                            let Ok(chunk) = chunk else { break };
                            let _ = body.flow_control().release_capacity(chunk.len());
                            received.extend_from_slice(&chunk);
                        }
                        let mut response = http::Response::new(());
                        *response.status_mut() = StatusCode::OK;
                        response
                            .headers_mut()
                            .insert("content-type", HeaderValue::from_static("application/grpc"));
                        response
                            .headers_mut()
                            .insert("server", HeaderValue::from_static("grpc-origin/1.0"));
                        let Ok(mut send) = respond.send_response(response, false) else {
                            return;
                        };
                        if h2_send_all(&mut send, &received).await.is_err() {
                            return;
                        }
                        let mut trailers = HeaderMap::new();
                        trailers.insert("grpc-status", HeaderValue::from_static("0"));
                        let _ = send.send_trailers(trailers);
                    });
                }
            });
        }
    });
    (addr, seen_expect)
}

async fn h2_send_all(send: &mut h2::SendStream<Bytes>, data: &[u8]) -> Result<(), ()> {
    let mut offset = 0;
    while offset < data.len() {
        send.reserve_capacity((data.len() - offset).min(16 * 1024));
        let capacity = loop {
            match poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(available)) if available > 0 => break available,
                Some(Ok(_)) => {}
                Some(Err(_)) | None => return Err(()),
            }
        };
        let take = capacity.min(data.len() - offset);
        if send
            .send_data(Bytes::copy_from_slice(&data[offset..offset + take]), false)
            .is_err()
        {
            return Err(());
        }
        offset += take;
    }
    Ok(())
}

/// Real raw TCP origin that answers an upgrade with 101 or a CONNECT with
/// 200 and then echoes every tunnel byte unchanged.
fn start_switch_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind switch origin");
    let addr = listener.local_addr().expect("switch origin address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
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
                let response: &[u8] = if head.starts_with(b"CONNECT ") {
                    b"HTTP/1.1 200 Connection established\r\n\r\n"
                } else {
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                };
                if stream.write_all(response).is_err() {
                    return;
                }
                let mut buf = [0_u8; 1024];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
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

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[allow(clippy::too_many_lines)]
#[test]
fn grpc_path_never_emits_configured_100_fields_or_leaks_them_into_the_final() {
    let frame: &'static [u8] = b"\x00\x00\x00\x00\x02hi";
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build gRPC test runtime");
    runtime.block_on(async move {
        let (origin_addr, seen_expect) = start_grpc_origin().await;
        let mut proxy = RunningProxy::spawn_grpc("grpc-configured", origin_addr, true);
        let addr = proxy.wait_for_listener();
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect gRPC listener");
        let (send, connection) = h2::client::handshake(tcp)
            .await
            .expect("H2 handshake to the gRPC listener");
        let _driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut h2 = send.ready().await.expect("H2 client ready");
        let request = Request::builder()
            .method("POST")
            .uri("http://grpc.test/pkg.Service/Echo")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("expect", "100-continue")
            .header("content-length", frame.len().to_string())
            .body(())
            .expect("gRPC request with Expect");
        let (response_future, mut send_stream) = h2
            .send_request(request, false)
            .expect("send gRPC request head");
        let mut response_future = Box::pin(response_future);
        send_stream.reserve_capacity(frame.len());
        let _capacity = tokio::time::timeout(
            Duration::from_secs(2),
            poll_fn(|cx| send_stream.poll_capacity(cx)),
        )
        .await
        .expect("gRPC send capacity within deadline")
        .expect("gRPC send capacity present")
        .expect("gRPC send capacity");
        send_stream
            .send_data(Bytes::from_static(frame), true)
            .expect("send gRPC frame");
        match tokio::time::timeout(
            Duration::from_millis(500),
            poll_fn(|cx| response_future.as_mut().poll_informational(cx)),
        )
        .await
        {
            Err(_) | Ok(None) => {}
            Ok(Some(Ok(response))) => panic!(
                "the gRPC path emitted an unexpected interim status {}",
                response.status()
            ),
            Ok(Some(Err(err))) => panic!("gRPC informational poll failed: {err}"),
        }
        let response = response_future.await.expect("final gRPC response");
        if response.status() != StatusCode::OK {
            let _ = proxy.child.kill();
            let _ = proxy.child.wait();
            let mut log = String::new();
            let _ = proxy.stderr.read_to_string(&mut log);
            panic!(
                "gRPC proxy did not answer 200 (got {}); proxy stderr:\n{log}",
                response.status()
            );
        }
        assert_eq!(response.status(), StatusCode::OK, "gRPC HTTP status");
        assert_eq!(
            response.headers().get("content-type"),
            Some(&HeaderValue::from_static("application/grpc")),
            "gRPC content-type"
        );
        assert!(
            !response.headers().contains_key("x-request-id"),
            "configured 100 Continue field leaked into the gRPC final response: {:?}",
            response.headers()
        );
        let mut recv = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = recv.data().await {
            let chunk = chunk.expect("gRPC response DATA");
            let _ = recv.flow_control().release_capacity(chunk.len());
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received, frame, "gRPC echoed frame");
        let trailers = tokio::time::timeout(Duration::from_secs(5), recv.trailers())
            .await
            .expect("gRPC trailers within deadline")
            .expect("gRPC trailers")
            .expect("gRPC trailer map");
        assert_eq!(
            trailers
                .get("grpc-status")
                .and_then(|value| value.to_str().ok()),
            Some("0"),
            "gRPC trailers"
        );
        assert_eq!(
            seen_expect.lock().expect("expect record").as_deref(),
            Some("100-continue"),
            "the gRPC backend must have seen the Expect header"
        );
    });
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn configured_continue_headers_never_enter_upgrade_or_connect_tunnels() {
    let backend = start_switch_origin();
    let mut proxy = RunningProxy::spawn("tunnels", backend, true);
    let addr = proxy.wait_for_listener();
    let cases: [(&[u8], &str, &[u8]); 2] = [
        (
            b"GET /ws HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            "HTTP/1.1 101",
            b"X-Request-Id: tunnel-upgrade\r\npayload",
        ),
        (
            b"CONNECT target:443 HTTP/1.1\r\nHost: target:443\r\nExpect: 100-continue\r\n\r\n",
            "HTTP/1.1 200",
            b"X-Request-Id: tunnel-connect\r\npayload",
        ),
    ];
    for (request, expected_head, payload) in cases {
        let mut client = TcpStream::connect(addr).expect("connect tunnel listener");
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("tunnel read timeout");
        client
            .write_all(request)
            .expect("write bodyless switch request");
        let head = read_head(&mut client);
        let text = String::from_utf8_lossy(&head);
        assert!(
            text.starts_with(expected_head),
            "expected {expected_head}, got: {text:?}"
        );
        assert!(
            !has_header(&head, "x-request-id"),
            "configured 100 Continue field reached the switch head: {text:?}"
        );
        client.write_all(payload).expect("write tunnel payload");
        let mut echoed = vec![0_u8; payload.len()];
        client.read_exact(&mut echoed).expect("read tunnel echo");
        assert_eq!(echoed, payload, "tunnel bytes must cross unchanged");
    }

    // A pre-switch H1 request with a body follows the HTTP/1.1 interim row:
    // its own 100 carries the configured field; the later 101 does not, and
    // the body is forwarded before the tunnel bytes.
    let body = b"pre-switch-body";
    let mut client = TcpStream::connect(addr).expect("connect pre-switch listener");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("pre-switch read timeout");
    client
        .write_all(
            format!(
                "GET /ws HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .expect("write pre-switch request head");
    let interim = read_head(&mut client);
    let interim_text = String::from_utf8_lossy(&interim);
    assert!(
        interim_text.starts_with("HTTP/1.1 100 Continue"),
        "the pre-switch H1 interim must follow the HTTP/1.1 row: {interim_text:?}"
    );
    assert!(
        has_header(&interim, "x-request-id"),
        "the HTTP/1.1 interim must carry the configured field: {interim_text:?}"
    );
    client
        .write_all(body)
        .expect("write pre-switch request body");
    let switch = read_head(&mut client);
    let switch_text = String::from_utf8_lossy(&switch);
    assert!(
        switch_text.starts_with("HTTP/1.1 101"),
        "the switch head must follow the pre-switch interim: {switch_text:?}"
    );
    assert!(
        !has_header(&switch, "x-request-id"),
        "the switch head must not carry the interim field: {switch_text:?}"
    );
    let mut echoed = vec![0_u8; body.len()];
    client
        .read_exact(&mut echoed)
        .expect("read pre-switch body echo");
    assert_eq!(echoed, body, "the pre-switch body must cross intact");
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
