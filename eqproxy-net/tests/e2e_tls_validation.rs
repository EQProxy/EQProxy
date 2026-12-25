//! TLS / mTLS **client-side validation** E2E over real TCP and real rustls
//! handshakes: the listener's certificate must be refused by a client that
//! trusts the wrong CA or asks for a name the certificate does not cover,
//! ALPN mismatch must fail the handshake, and an SNI-selected leaf must be
//! the one a verifying client accepts.
//!
//! The existing suites cover the listener's own checks (mTLS client
//! certificates in `e2e_resilience.rs`, SNI leaf selection in
//! `e2e_sni.rs`, Host/:authority 421 in `e2e_http2.rs` and the hybrid key
//! policy in `eqproxy-cli/tests/e2e_tls_hybrid.rs`). These tests exercise the
//! other side: a standard verifying client never gets a usable connection
//! when trust, name or protocol do not line up.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::client::TlsStream;

use eqproxy_core::Metrics;
use eqproxy_net::tls::{self, SniCertPem, TlsVersion};
use eqproxy_net::{
    BoundProxy, ProxyMode, ResolvedBackend, ResolvedListener, ResolvedServer, ServerAddr, bind,
};

const WAIT: Duration = Duration::from_secs(5);
const CERT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/cert.pem"));
const KEY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/key.pem"));
const ALPHA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/alpha.pem"));
const ALPHA_KEY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/alpha.key"));
const MTLS_CA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/mtls-ca.pem"));

async fn start_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    addr
}

async fn start_http_tls_proxy(server_tls: tls::ServerTls) -> (BoundProxy, SocketAddr) {
    let origin = start_origin().await;
    let backend = Arc::new(ResolvedBackend::new(
        "api",
        vec![ResolvedServer {
            addr: ServerAddr::Ip(origin),
            source: None,
            weight: 1,
            backup: false,
            priority: 0,
            maxconn: 0,
        }],
        3,
        2,
    ));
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
    .with_backend(backend)
    .with_server_tls(server_tls);
    let bound = bind(vec![cfg], Arc::new(Metrics::default()))
        .await
        .expect("bind proxy");
    let addr = bound.local_addrs()[0].1;
    (bound, addr)
}

fn server_tls(cert: &[u8], key: &[u8], alpn: &[&str], min: TlsVersion) -> tls::ServerTls {
    let alpn: Vec<String> = alpn.iter().map(|p| (*p).to_owned()).collect();
    tls::server_config(cert, key, None, &alpn, min).expect("server tls")
}

fn client_tls(root: &[u8], name: &str, alpn: &[&str]) -> tls::ClientTls {
    let alpn: Vec<String> = alpn.iter().map(|p| (*p).to_owned()).collect();
    tls::client_config(Some(root), true, Some(name), &alpn, TlsVersion::V1_2).expect("client tls")
}

async fn connect(
    addr: SocketAddr,
    client: &tls::ClientTls,
) -> Result<TlsStream<TcpStream>, std::io::Error> {
    let name = tls::server_name_for(client, addr);
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    tokio::time::timeout(WAIT, client.connector.connect(name, tcp))
        .await
        .expect("handshake before the deadline")
}

async fn http_get(stream: &mut TlsStream<TcpStream>, host: &str) -> String {
    stream
        .write_all(
            format!("GET /ok HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .expect("write request");
    let mut got = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut got))
        .await
        .expect("response before the deadline")
        .expect("read response");
    String::from_utf8_lossy(&got).into_owned()
}

/// The wrong CA must fail **the handshake**: no HTTP bytes are exchanged and
/// the same listener accepts the client that trusts the issuing root.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verifying_client_refuses_a_listener_certificate_from_an_unknown_ca() {
    let (proxy, addr) =
        start_http_tls_proxy(server_tls(CERT, KEY, &["http/1.1"], TlsVersion::V1_2)).await;

    let wrong_root = client_tls(MTLS_CA, "localhost", &["http/1.1"]);
    let error = tokio::time::timeout(WAIT, connect(addr, &wrong_root))
        .await
        .expect("refusal before the deadline")
        .expect_err("a client that trusts another CA must refuse the certificate");
    let text = format!("{error:?}");
    assert!(
        text.contains("UnknownIssuer") || text.to_ascii_lowercase().contains("unknown issuer"),
        "the refusal must be certificate verification, not a network error: {text}"
    );

    let right_root = client_tls(CERT, "localhost", &["http/1.1"]);
    let mut stream = connect(addr, &right_root)
        .await
        .expect("the same listener serves a client trusting its root");
    let answer = http_get(&mut stream, "localhost").await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(answer.ends_with("ok"), "{answer}");
    drop(proxy);
}

/// A correctly rooted client still fails when the name it verifies is not
/// covered by the leaf; the matching name on the same listener works.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verifying_client_refuses_a_hostname_the_certificate_does_not_cover() {
    let (proxy, addr) =
        start_http_tls_proxy(server_tls(CERT, KEY, &["http/1.1"], TlsVersion::V1_2)).await;

    let wrong_name = client_tls(CERT, "other.example.test", &["http/1.1"]);
    let error = tokio::time::timeout(WAIT, connect(addr, &wrong_name))
        .await
        .expect("refusal before the deadline")
        .expect_err("a certificate for localhost must not satisfy other.example.test");
    let text = format!("{error:?}");
    assert!(
        text.contains("NotValidForName")
            || text.to_ascii_lowercase().contains("not valid for name"),
        "the refusal must be hostname verification, not a network error: {text}"
    );

    let right_name = client_tls(CERT, "localhost", &["http/1.1"]);
    let mut stream = connect(addr, &right_name)
        .await
        .expect("the matching name must handshake");
    assert!(
        http_get(&mut stream, "localhost")
            .await
            .starts_with("HTTP/1.1 200 ")
    );
    drop(proxy);
}

/// An SNI-selected certificate is verified against the name the client asked
/// for: alpha's root + alpha' name succeeds, while a client trusting default
/// CERT for an unknown name fails because the listener falls back to CERT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sni_selected_certificate_is_the_one_a_verifying_client_accepts() {
    let server = tls::server_config_with_sni(
        CERT,
        KEY,
        &[SniCertPem {
            names: vec!["alpha.example.test".to_owned()],
            cert_chain_pem: ALPHA.to_vec(),
            key_pem: ALPHA_KEY.to_vec(),
        }],
        None,
        &["http/1.1".to_owned()],
        TlsVersion::V1_2,
    )
    .expect("SNI listener");
    let (proxy, addr) = start_http_tls_proxy(server).await;

    let alpha = client_tls(ALPHA, "alpha.example.test", &["http/1.1"]);
    let mut stream = connect(addr, &alpha)
        .await
        .expect("a client trusting alpha's root must accept alpha's leaf");
    let answer = http_get(&mut stream, "alpha.example.test").await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");

    // Unknown SNI falls back to the default self-signed CERT, which does not
    // cover this name: a verifying client refuses it in the handshake.
    let unknown = client_tls(CERT, "unknown.example.test", &["http/1.1"]);
    let error = tokio::time::timeout(WAIT, connect(addr, &unknown))
        .await
        .expect("refusal before the deadline")
        .expect_err("the default certificate does not cover the unknown name");
    let text = format!("{error:?}");
    assert!(
        text.contains("NotValidForName")
            || text.to_ascii_lowercase().contains("not valid for name"),
        "{text}"
    );

    // The default certificate still authenticates a client that verifies a
    // name it does cover (localhost).
    let default_ok = client_tls(CERT, "localhost", &["http/1.1"]);
    let mut stream = connect(addr, &default_ok)
        .await
        .expect("default certificate covers localhost");
    assert!(
        http_get(&mut stream, "localhost")
            .await
            .starts_with("HTTP/1.1 200 ")
    );
    drop(proxy);
}

/// ALPN is part of the handshake: a client offering only a protocol the
/// listener does not serve is refused with `no_application_protocol` before
/// any HTTP byte; offering the served protocol works.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn alpn_mismatch_is_refused_in_the_handshake() {
    let (proxy, addr) =
        start_http_tls_proxy(server_tls(CERT, KEY, &["http/1.1"], TlsVersion::V1_2)).await;

    let h2_only = client_tls(CERT, "localhost", &["h2"]);
    let error = tokio::time::timeout(WAIT, connect(addr, &h2_only))
        .await
        .expect("refusal before the deadline")
        .expect_err("a listener with only http/1.1 must not negotiate h2");
    let text = format!("{error:?}");
    assert!(
        text.contains("NoApplicationProtocol")
            || text
                .to_ascii_lowercase()
                .contains("no application protocol"),
        "the refusal must be ALPN, not a network error: {text}"
    );

    let h1 = client_tls(CERT, "localhost", &["http/1.1"]);
    let mut stream = connect(addr, &h1)
        .await
        .expect("the served ALPN must handshake");
    assert_eq!(
        stream.get_ref().1.alpn_protocol(),
        Some(&b"http/1.1"[..]),
        "the negotiated protocol is observable on the wire"
    );
    assert!(
        http_get(&mut stream, "localhost")
            .await
            .starts_with("HTTP/1.1 200 ")
    );
    drop(proxy);
}
