//! HTTP/2 **malformed input** E2E over real TCP + TLS with ALPN `h2`.
//!
//! `e2e_http2.rs` covers valid h2 traffic (multiplexing, trailers, ALPN
//! negotiation, Host/:authority 421, pool sizing). Here the bytes on the
//! wire are invalid HTTP/2: a non-preface on an ALPN-h2 connection, a
//! SETTINGS frame whose length is not a multiple of six, and a HEADERS block
//! carrying an uppercase header name / missing `:method`. The contract
//! asserted is the observable one: the peer gets a protocol-level refusal
//! (GOAWAY or `RST_STREAM` with a non-zero error code), the origin receives
//! nothing from the malformed exchange, `http_requests_rejected` accounts for
//! the failed handshake, and the same listener keeps serving a valid client.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http::{Request, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::client::TlsStream;

use eqproxy_core::Metrics;
use eqproxy_net::tls::{self, TlsVersion};
use eqproxy_net::{BoundProxy, ProxyMode, ResolvedListener, bind};

const WAIT: Duration = Duration::from_secs(5);
const CERT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/cert.pem"));
const KEY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/key.pem"));
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Clone)]
struct OriginHits(Arc<AtomicUsize>);

impl OriginHits {
    fn get(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

async fn start_origin() -> (SocketAddr, OriginHits) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    let hits = OriginHits(Arc::new(AtomicUsize::new(0)));
    let seen = Arc::clone(&hits.0);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            head.extend_from_slice(&chunk[..n]);
                            if head.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                seen.fetch_add(1, Ordering::SeqCst);
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (addr, hits)
}

async fn start_h2_proxy() -> (BoundProxy, SocketAddr, Arc<Metrics>, OriginHits) {
    let (origin, hits) = start_origin().await;
    let alpn = vec!["h2".to_owned(), "http/1.1".to_owned()];
    let server = tls::server_config(CERT, KEY, None, &alpn, TlsVersion::V1_2).expect("server tls");
    let cfg = ResolvedListener::new(
        "web",
        "127.0.0.1:0".parse().expect("listener addr"),
        "api",
        origin,
        ProxyMode::Http,
        64,
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .with_server_tls(server);
    let metrics = Arc::new(Metrics::default());
    let bound = bind(vec![cfg], Arc::clone(&metrics))
        .await
        .expect("bind proxy");
    let addr = bound.local_addrs()[0].1;
    (bound, addr, metrics, hits)
}

async fn tls_h2(addr: SocketAddr) -> TlsStream<TcpStream> {
    let alpn = vec!["h2".to_owned(), "http/1.1".to_owned()];
    let client = tls::client_config(Some(CERT), true, Some("localhost"), &alpn, TlsVersion::V1_2)
        .expect("client tls");
    let name = tls::server_name_for(&client, addr);
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let stream = tokio::time::timeout(WAIT, client.connector.connect(name, tcp))
        .await
        .expect("tls handshake before the deadline")
        .expect("tls handshake");
    assert_eq!(
        stream.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "this fixture must negotiate h2"
    );
    stream
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("a 24-bit frame length");
    let len = len.to_be_bytes();
    let mut out = vec![
        len[1],
        len[2],
        len[3],
        kind,
        flags,
        stream.to_be_bytes()[0],
        stream.to_be_bytes()[1],
        stream.to_be_bytes()[2],
        stream.to_be_bytes()[3],
    ];
    out.extend_from_slice(payload);
    out
}

#[derive(Debug)]
struct Frame {
    kind: u8,
    flags: u8,
    payload: Vec<u8>,
}

impl Frame {
    fn error_code(&self) -> Option<u32> {
        match self.kind {
            // GOAWAY: last-stream-id (4) then error code (4).
            7 if self.payload.len() >= 8 => Some(u32::from_be_bytes(
                self.payload[4..8].try_into().expect("four bytes"),
            )),
            // RST_STREAM: one 4-byte error code.
            3 if self.payload.len() >= 4 => Some(u32::from_be_bytes(
                self.payload[0..4].try_into().expect("four bytes"),
            )),
            _ => None,
        }
    }
}

/// Reads frames until EOF or `deadline`, returning what the server sent.
async fn read_frames(stream: &mut TlsStream<TcpStream>) -> Vec<Frame> {
    let mut frames = Vec::new();
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let mut header = [0u8; 9];
        let read = tokio::time::timeout_at(deadline, stream.read_exact(&mut header)).await;
        match read {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => break,
        }
        let len =
            (usize::from(header[0]) << 16) | (usize::from(header[1]) << 8) | usize::from(header[2]);
        let mut payload = vec![0u8; len];
        if tokio::time::timeout_at(deadline, stream.read_exact(&mut payload))
            .await
            .is_err()
        {
            break;
        }
        let frame = Frame {
            kind: header[3],
            flags: header[4],
            payload,
        };
        let stop = matches!(frame.kind, 7 | 3) && frame.error_code().is_some_and(|code| code != 0);
        frames.push(frame);
        if stop {
            break;
        }
    }
    frames
}

/// A valid h2 request on a fresh connection: proves the listener still
/// serves and that the origin is reachable.
async fn valid_h2_get(addr: SocketAddr) -> (StatusCode, Vec<u8>) {
    let stream = tls_h2(addr).await;
    let (mut send, connection) = tokio::time::timeout(WAIT, h2::client::handshake(stream))
        .await
        .expect("h2 handshake before the deadline")
        .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .uri("https://localhost/ok")
        .body(())
        .expect("request");
    let (response, _) = send.send_request(request, true).expect("send request");
    let response = tokio::time::timeout(WAIT, response)
        .await
        .expect("response before the deadline")
        .expect("response");
    let status = response.status();
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.expect("DATA frame");
        let _ = body.flow_control().release_capacity(chunk.len());
        bytes.extend_from_slice(&chunk);
    }
    (status, bytes)
}

async fn wait_for_rejected(metrics: &Metrics, at_least: u64) {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if metrics.http_requests_rejected.load(Ordering::Relaxed) >= at_least {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "http_requests_rejected never reached {at_least}: {:?}",
            metrics.snapshot()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// An ALPN-h2 connection that sends an HTTP/1.1 request instead of the h2
/// client preface is a failed h2 handshake: the server closes it, counts it
/// as rejected, never relays it to the origin, and keeps serving h2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_handshake_refuses_a_non_h2_preface_and_keeps_serving() {
    let (proxy, addr, metrics, hits) = start_h2_proxy().await;
    let mut stream = tls_h2(addr).await;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write h1 bytes on the h2 stream");
    let mut answer = Vec::new();
    let closed = tokio::time::timeout(WAIT, stream.read_to_end(&mut answer))
        .await
        .expect("the server must close the failed h2 connection before the deadline");
    match closed {
        Ok(_) => {}
        // The listener drops the failed h2/TLS stream without a TLS
        // close_notify; that is still the expected close (the log carries the
        // h2 handshake error), not a timeout or a proxy failure.
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(error) => panic!("unexpected read error after the malformed preface: {error}"),
    }
    let text = String::from_utf8_lossy(&answer);
    assert!(
        !text.contains("HTTP/1.1 200") || text.starts_with("HTTP/2"),
        "a malformed preface must never be answered as an HTTP/1.1 request: {text:?}"
    );
    wait_for_rejected(&metrics, 1).await;
    assert_eq!(
        hits.get(),
        0,
        "the malformed exchange must not reach the origin"
    );

    let (status, body) = valid_h2_get(addr).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok");
    assert_eq!(hits.get(), 1);
    drop(proxy);
}

/// The client's first frame must be SETTINGS: a frame with an invalid length
/// (not a multiple of six) is a connection error. The server answers GOAWAY
/// with a non-zero error code, the origin gets nothing, and a new client is
/// served afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_malformed_settings_frame_gets_goaway_and_listener_keeps_serving() {
    let (proxy, addr, metrics, hits) = start_h2_proxy().await;
    let mut stream = tls_h2(addr).await;
    let mut wire = Vec::new();
    wire.extend_from_slice(PREFACE);
    // SETTINGS frame whose payload length is 3: RFC 9113 §6.5 requires a
    // multiple of six, so this is FRAME_SIZE_ERROR (0x6).
    wire.extend_from_slice(&frame(4, 0, 0, &[0, 0, 0]));
    stream
        .write_all(&wire)
        .await
        .expect("write invalid SETTINGS");

    let frames = read_frames(&mut stream).await;
    let refusal = frames
        .iter()
        .find_map(Frame::error_code)
        .filter(|code| *code != 0);
    assert!(
        refusal.is_some(),
        "the server must send GOAWAY/RST_STREAM with a non-zero error code; frames: {:?}",
        frames
            .iter()
            .map(|f| (f.kind, f.flags, f.payload.len()))
            .collect::<Vec<_>>()
    );
    let goaway = frames.iter().find(|f| f.kind == 7);
    assert!(
        goaway.is_some(),
        "a connection-level SETTINGS error must be GOAWAY, frames: {:?}",
        frames.iter().map(|f| f.kind).collect::<Vec<_>>()
    );
    // RFC 9113 §6.5 prescribes FRAME_SIZE_ERROR (0x6) for a SETTINGS frame
    // whose length is not a multiple of six; h2 0.4.20 maps its
    // InvalidPayloadAckSettings to PROTOCOL_ERROR (0x1). EQProxy refuses the
    // connection either way; the delegated-library code-point deviation is
    // recorded in the coverage report (reproducer: this test).
    assert!(
        matches!(goaway.and_then(Frame::error_code), Some(1 | 6)),
        "expected a GOAWAY connection error for the malformed SETTINGS frame, got {:?}",
        goaway.and_then(Frame::error_code)
    );
    // Post-handshake protocol errors count as rejected requests just like a
    // failed h2 handshake; the origin receives nothing from the bad exchange.
    wait_for_rejected(&metrics, 1).await;
    assert_eq!(
        metrics.http_requests_rejected.load(Ordering::Relaxed),
        1,
        "one refused h2 connection is counted once"
    );
    assert_eq!(hits.get(), 0, "no HTTP request may reach the origin");

    let (status, body) = valid_h2_get(addr).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok");
    assert_eq!(hits.get(), 1);
    drop(proxy);
}

fn hpack_literal_new_name(out: &mut Vec<u8>, name: &str, value: &str) {
    let name_len = u8::try_from(name.len()).expect("HPACK test name fits one byte");
    let value_len = u8::try_from(value.len()).expect("HPACK test value fits one byte");
    assert!(name_len < 127 && value_len < 127);
    out.push(0x00);
    out.push(name_len);
    out.extend_from_slice(name.as_bytes());
    out.push(value_len);
    out.extend_from_slice(value.as_bytes());
}

/// HPACK for a syntactically valid request: :method GET, :scheme https,
/// :path /, :authority localhost. `extra` is appended before the block is
/// framed, so a test can add a header the protocol forbids.
fn hpack_request(extra: Option<(&str, &str)>) -> Vec<u8> {
    let mut block = vec![0x82, 0x87, 0x84];
    block.push(0x01);
    block.push(9);
    block.extend_from_slice(b"localhost");
    if let Some((name, value)) = extra {
        hpack_literal_new_name(&mut block, name, value);
    }
    block
}

fn assert_refused(frames: &[Frame], hits: usize, label: &str) {
    let refusal = frames
        .iter()
        .filter_map(Frame::error_code)
        .find(|code| *code != 0);
    assert!(
        refusal.is_some(),
        "{label}: the server must refuse with GOAWAY or RST_STREAM (non-zero code); frames: {:?}",
        frames
            .iter()
            .map(|f| (f.kind, f.flags, f.payload.len()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        hits, 0,
        "{label}: the malformed request must not reach the origin"
    );
}

/// A header name with uppercase letters is a protocol error (RFC 9113
/// §8.2.1): the stream/connection is reset with a non-zero error, the origin
/// sees no request, and a fresh valid client is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_request_with_an_uppercase_header_name_is_refused_before_the_origin() {
    let (_proxy, addr, _metrics, hits) = start_h2_proxy().await;
    let mut stream = tls_h2(addr).await;
    let mut wire = Vec::new();
    wire.extend_from_slice(PREFACE);
    wire.extend_from_slice(&frame(4, 0, 0, &[]));
    let block = hpack_request(Some(("Bad", "x")));
    wire.extend_from_slice(&frame(1, 0x5, 1, &block));
    stream.write_all(&wire).await.expect("write HEADERS");
    let frames = read_frames(&mut stream).await;
    assert_refused(&frames, hits.get(), "uppercase header name");

    let (status, body) = valid_h2_get(addr).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok");
}

/// A request HEADERS block without `:method` is malformed. It must be
/// refused before the origin; the connection or stream carries a non-zero
/// HTTP/2 error code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_request_without_the_method_pseudo_header_is_refused() {
    let (_proxy, addr, _metrics, hits) = start_h2_proxy().await;
    let mut stream = tls_h2(addr).await;
    let mut wire = Vec::new();
    wire.extend_from_slice(PREFACE);
    wire.extend_from_slice(&frame(4, 0, 0, &[]));
    // :scheme https, :path /, :authority localhost — no :method.
    let mut block = vec![0x87, 0x84, 0x01, 9];
    block.extend_from_slice(b"localhost");
    wire.extend_from_slice(&frame(1, 0x5, 1, &block));
    stream.write_all(&wire).await.expect("write HEADERS");
    let frames = read_frames(&mut stream).await;
    assert_refused(&frames, hits.get(), "missing :method");

    let (status, body) = valid_h2_get(addr).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok");
}
