//! HTTP/3 / QUIC **negotiation and malformed input** E2E with a real QUIC
//! endpoint (`quinn`) and a real h3 client over loopback UDP.
//!
//! `e2e_http3.rs` covers valid h3 journeys and close classification (plus a
//! reload test with a rotated root). This file covers the negotiation
//! boundary and hostile bytes: ALPN mismatch, wrong root / hostname
//! verification, arbitrary UDP datagrams and an HTTP/3 request stream whose
//! first frame is DATA instead of HEADERS. The contract is observable on the
//! wire: refused handshakes, zero origin hits for malformed requests, and
//! the same listener keeps serving a valid h3 client.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::{Request, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

use eqproxy_core::Metrics;
use eqproxy_net::tls::{self, TlsVersion};
use eqproxy_net::{BoundProxy, ProxyMode, ResolvedListener, bind};

const WAIT: Duration = Duration::from_secs(10);
const CERT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/cert.pem"));
const KEY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/key.pem"));
const MTLS_CA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/mtls-ca.pem"));

// ---------------------------------------------------------------- harness ---

fn listener(server: SocketAddr) -> ResolvedListener {
    ResolvedListener::new(
        "h3",
        "127.0.0.1:0".parse().expect("addr"),
        "api",
        server,
        ProxyMode::Http,
        64,
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
}

fn server_tls(alpn: &[&str]) -> tls::ServerTls {
    let alpn: Vec<String> = alpn.iter().map(|p| (*p).to_owned()).collect();
    tls::server_config_with_sni(CERT, KEY, &[], None, &alpn, TlsVersion::V1_3).expect("server tls")
}

async fn start_origin() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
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

async fn start_proxy_with_origin(
    alpn: &[&str],
) -> (BoundProxy, SocketAddr, Arc<Metrics>, Arc<AtomicUsize>) {
    let (origin, hits) = start_origin().await;
    let cfg = listener(origin)
        .with_server_tls(server_tls(alpn))
        .with_quic(true);
    let metrics = Arc::new(Metrics::default());
    let bound = bind(vec![cfg], Arc::clone(&metrics))
        .await
        .expect("bind proxy");
    let addr = bound.local_addrs()[0].1;
    (bound, addr, metrics, hits)
}

fn client_config(root_pem: &[u8], alpn: &[&str]) -> quinn::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in tls::parse_certs(root_pem).expect("fixture certificates") {
        roots.add(certificate).expect("fixture root");
    }
    let mut config =
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(config).expect("quic client");
    quinn::ClientConfig::new(Arc::new(crypto))
}

/// A QUIC handshake only (no h3 layer): used to assert that a bad ALPN,
/// root or server name is refused before anything above QUIC is reached.
async fn try_quic_connect(
    addr: SocketAddr,
    config: quinn::ClientConfig,
    name: &str,
) -> Result<quinn::Connection, String> {
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("client addr"))
        .map_err(|err| format!("client endpoint: {err}"))?;
    let connection = endpoint
        .connect_with(config, addr, name)
        .map_err(|err| format!("connect: {err}"))?
        .await
        .map_err(|err| format!("quic handshake: {err}"))?;
    Ok(connection)
}

struct Client {
    endpoint: quinn::Endpoint,
    send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    drive: JoinHandle<()>,
    /// The same QUIC connection, kept so a test can inject a malformed stream
    /// into the h3 session a real client just established.
    raw: quinn::Connection,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"test done");
        self.drive.abort();
    }
}

async fn try_connect(
    addr: SocketAddr,
    config: quinn::ClientConfig,
    name: &str,
) -> Result<Client, String> {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("client addr"))
        .map_err(|err| format!("client endpoint: {err}"))?;
    endpoint.set_default_client_config(config);
    let connection = endpoint
        .connect(addr, name)
        .map_err(|err| format!("connect: {err}"))?
        .await
        .map_err(|err| format!("quic handshake: {err}"))?;
    let raw = connection.clone();
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .map_err(|err| format!("h3 client: {err}"))?;
    let drive = tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    Ok(Client {
        endpoint,
        send,
        drive,
        raw,
    })
}

async fn connect(addr: SocketAddr) -> Client {
    tokio::time::timeout(
        WAIT,
        try_connect(addr, client_config(CERT, &["h3"]), "localhost"),
    )
    .await
    .expect("connect in time")
    .expect("h3 connection")
}

async fn h3_get(client: &mut Client, path: &str) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method("GET")
        .uri(format!("https://localhost{path}"))
        .body(())
        .expect("request");
    let mut stream = tokio::time::timeout(WAIT, client.send.send_request(request))
        .await
        .expect("request sent in time")
        .expect("send request");
    stream.finish().await.expect("finish request");
    let response = tokio::time::timeout(WAIT, stream.recv_response())
        .await
        .expect("response in time")
        .expect("response");
    let status = response.status();
    let mut body = Vec::new();
    loop {
        let chunk = tokio::time::timeout(WAIT, stream.recv_data())
            .await
            .expect("data in time")
            .expect("data");
        match chunk {
            Some(mut chunk) => {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                body.extend_from_slice(&bytes);
            }
            None => break,
        }
    }
    (status, body)
}

// ---------------------------------------------------------------- journeys ---

/// QUIC ALPN is forced to `h3` by `quic_server_config` (RFC 9114 §3.1) even
/// when the listener's TCP ALPN list names another protocol. A client
/// offering only `h2` gets no QUIC connection; offering `h3` is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_requires_h3_alpn_and_refuses_other_offers() {
    let (proxy, addr, metrics, hits) = start_proxy_with_origin(&["http/1.1"]).await;

    let refused = tokio::time::timeout(
        WAIT,
        try_quic_connect(addr, client_config(CERT, &["h2"]), "localhost"),
    )
    .await
    .expect("refusal must be prompt, not a hang");
    assert!(
        refused.is_err(),
        "a client offering only h2 must not get a QUIC connection: {:?}",
        refused.map(|c| c.close_reason())
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    // The client observes the TLS alert before the server task necessarily
    // returns from `incoming` and increments the counter; wait for the
    // observable server-side accounting instead of racing it (this raced on
    // the Linux x86_64 CI runner).
    let deadline = tokio::time::Instant::now() + WAIT;
    while metrics.tls_handshake_failures.load(Ordering::Relaxed) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the TLS-alert refusal is counted as a failed QUIC handshake: {:?}",
            metrics.snapshot()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let mut client = connect(addr).await;
    let (status, body) = h3_get(&mut client, "/ok").await;
    assert_eq!(status, StatusCode::OK, "h3 was negotiated: {body:?}");
    assert_eq!(body, b"ok");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    drop(proxy);
}

/// The QUIC handshake verifies the certificate like TLS: a client trusting
/// another CA or asking for an uncovered name fails before h3 framing; the
/// correct root/name gets an h3 response on the same endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_verifies_root_and_hostname_before_http3() {
    let (proxy, addr, _metrics, hits) = start_proxy_with_origin(&["h3"]).await;

    let wrong_root = tokio::time::timeout(
        WAIT,
        try_quic_connect(addr, client_config(MTLS_CA, &["h3"]), "localhost"),
    )
    .await
    .expect("refusal in time");
    let wrong_root = wrong_root.expect_err("a client trusting another CA must be refused");
    let text = wrong_root.to_ascii_lowercase();
    assert!(
        text.contains("certificate") || text.contains("unknownissuer"),
        "the refusal must be certificate verification: {wrong_root}"
    );

    let wrong_name = tokio::time::timeout(
        WAIT,
        try_quic_connect(addr, client_config(CERT, &["h3"]), "other.example.test"),
    )
    .await
    .expect("refusal in time");
    let wrong_name =
        wrong_name.expect_err("a certificate for localhost must not verify other.example.test");
    let text = wrong_name.to_ascii_lowercase();
    assert!(
        text.contains("certificate") || text.contains("name"),
        "the refusal must be hostname verification: {wrong_name}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "no HTTP request may be relayed"
    );

    let mut client = connect(addr).await;
    let (status, body) = h3_get(&mut client, "/ok").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    drop(proxy);
}

/// Arbitrary UDP datagrams on the QUIC port (random bytes, a too-short
/// datagram and a long-header-looking packet with an unknown version) are
/// not valid QUIC Initials: they must be dropped without disrupting the
/// endpoint. A real client still completes a handshake and gets its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn garbage_udp_datagrams_do_not_disrupt_the_quic_listener() {
    let (proxy, addr, metrics, hits) = start_proxy_with_origin(&["h3"]).await;
    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp client");
    let mut unknown_version = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a];
    unknown_version.push(8);
    unknown_version.extend_from_slice(&[0x11; 8]);
    unknown_version.push(8);
    unknown_version.extend_from_slice(&[0x22; 8]);
    unknown_version.extend_from_slice(&[0x00, 0x40]);
    unknown_version.extend_from_slice(&[0x33; 64]);
    let payloads: Vec<Vec<u8>> = vec![
        vec![0x00],
        vec![0xff; 4],
        vec![0xab; 1200],
        unknown_version,
        (0..1200u32)
            .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
            .collect(),
    ];
    for payload in &payloads {
        udp.send_to(payload, addr).await.expect("send garbage UDP");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut client = connect(addr).await;
    let (status, body) = h3_get(&mut client, "/ok").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "only the real request reached the origin"
    );
    assert!(
        metrics.connections_accepted.load(Ordering::Relaxed) >= 1,
        "a valid QUIC connection was accepted after the garbage"
    );
    drop(proxy);
}

/// A raw H3 request stream whose first frame is DATA (not HEADERS) violates
/// RFC 9114 §7.2.1. The h3 server rejects the stream/session; the origin
/// receives nothing; a fresh valid h3 client is served by the same listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_before_headers_is_refused_and_the_listener_keeps_serving() {
    let (proxy, addr, metrics, hits) = start_proxy_with_origin(&["h3"]).await;
    let mut client = connect(addr).await;
    let (status, body) = h3_get(&mut client, "/ok").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Same QUIC connection, new bidirectional stream, DATA frame first:
    // type 0x00, length 1, payload "x".
    let (mut send, mut recv) = client.raw.open_bi().await.expect("open raw bidi stream");
    send.write_all(&[0x00, 0x01, b'x'])
        .await
        .expect("write DATA frame");
    let _ = send.finish();
    // The stream must never deliver response DATA for DATA-before-HEADERS.
    // Whether the close surfaces first as EOF or as a stream error is a
    // scheduling detail; the connection close below is the real assertion.
    let stream_read = tokio::time::timeout(WAIT, async {
        let mut buf = [0u8; 64];
        recv.read(&mut buf)
            .await
            .map(|n| n.map(|n| buf[..n].to_vec()))
    })
    .await
    .expect("the server must refuse the malformed stream before the deadline");
    if let Ok(Some(bytes)) = &stream_read {
        panic!("DATA before HEADERS must not be answered with data: {bytes:?}");
    }
    let closed = tokio::time::timeout(WAIT, client.raw.closed())
        .await
        .expect("the connection-level refusal must arrive before the deadline");
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => assert_eq!(
            close.error_code.into_inner(),
            0x0105,
            "the refusal must be H3_FRAME_UNEXPECTED (0x0105), reason {:?}",
            close.reason
        ),
        other => panic!("expected ApplicationClosed(H3_FRAME_UNEXPECTED), got {other:?}"),
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "the malformed request must not reach the origin"
    );
    // The server's close classification counts the protocol error: poll the
    // live metric (the accept loop observes the close asynchronously).
    let deadline = tokio::time::Instant::now() + WAIT;
    while metrics.h3_connection_errors.load(Ordering::Relaxed) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the malformed request close must be counted in h3_connection_errors: {:?}",
            metrics.snapshot()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // The listener keeps serving a fresh h3 client after the refusal.
    let mut fresh = connect(addr).await;
    let (status, body) = h3_get(&mut fresh, "/ok").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    drop(proxy);
}
