//! Admin API input-boundary integration tests over **real TCP sockets**.
//!
//! These complement `e2e_admin.rs` (which covers the route/auth matrix, a
//! 9 KiB head and a valid JSON state write): here the bytes on the wire are
//! the malformed/oversized bodies and ambiguous framing the admin reader must
//! refuse before any state changes. Every case also re-reads the live state
//! afterwards, so a refusal that silently applied something fails the test.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use eqproxy_core::Metrics;
use eqproxy_net::admin::{
    self, AdminEndpoint, AdminHandle, AdminState, AdminTopology, ListenerInfo, UnixSocketOptions,
};
use eqproxy_net::{ResolvedBackend, ResolvedServer, ServerAddr, ServerMode, ServerModes};

const TOKEN: &str = "e2e-admin-input-token-0123456789";
const WRITE: &str = "e2e-admin-input-write-token-9876543210";
const WAIT: Duration = Duration::from_secs(5);
const BACKEND: &str = "api";
const SERVER_A: &str = "127.0.0.1:19000";

fn state(metrics: Arc<Metrics>, modes: Arc<ServerModes>) -> AdminState {
    let backend = Arc::new(
        ResolvedBackend::new(
            BACKEND,
            vec![ResolvedServer {
                addr: ServerAddr::Ip(SERVER_A.parse().expect("server addr")),
                source: None,
                weight: 1,
                backup: false,
                priority: 0,
                maxconn: 0,
            }],
            3,
            2,
        )
        .with_server_modes(Arc::clone(&modes)),
    );
    AdminState {
        version: "0.0.0-test",
        started: std::time::Instant::now(),
        topology: Arc::new(std::sync::RwLock::new(AdminTopology {
            revision: "v1".to_owned(),
            listeners: vec![ListenerInfo {
                name: "web".to_owned(),
                listen: "127.0.0.1:18080".to_owned(),
                mode: "http".to_owned(),
                backend: BACKEND.to_owned(),
                maxconn: 2048,
                tls_fingerprint: None,
            }],
            backends: vec![backend],
            caches: Vec::new(),
        })),
        modes,
        metrics,
        apply: None,
        apply_state: None,
        panel: None,
    }
}

async fn start_admin() -> (SocketAddr, AdminHandle, Arc<ServerModes>) {
    let metrics = Arc::new(Metrics::default());
    let modes = Arc::new(ServerModes::new());
    let cfg = admin::ResolvedAdmin {
        endpoint: AdminEndpoint::Tcp("127.0.0.1:0".parse().expect("admin addr")),
        unix: UnixSocketOptions::default(),
        token: Arc::from(TOKEN),
        write_token: Some(Arc::from(WRITE)),
        panel: false,
    };
    let handle = admin::bind(cfg, Arc::new(state(metrics, Arc::clone(&modes))))
        .await
        .expect("bind admin");
    let addr = handle.local_addr().expect("tcp admin endpoint");
    (addr, handle, modes)
}

/// Sends exactly `bytes` on a fresh connection, half-closes the write side
/// and reads the complete answer (the admin plane answers with
/// `connection: close`).
async fn exchange(addr: SocketAddr, bytes: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect admin");
    stream.write_all(bytes).await.expect("write admin request");
    stream.shutdown().await.expect("half-close admin request");
    let mut answer = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut answer))
        .await
        .expect("answer before the deadline")
        .expect("read answer");
    String::from_utf8_lossy(&answer).into_owned()
}

fn status_line(answer: &str) -> &str {
    answer.lines().next().unwrap_or("")
}

fn body(answer: &str) -> &str {
    answer.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

fn error_code(answer: &str) -> String {
    let parsed: serde_json::Value = serde_json::from_str(body(answer)).expect("JSON error body");
    parsed["error"].as_str().expect("error code").to_owned()
}

/// The state the status route reports for the single server, read over TCP.
async fn server_state(addr: SocketAddr) -> String {
    let request = format!(
        "GET /api/v1/status HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {TOKEN}\r\n\r\n"
    );
    let answer = exchange(addr, request.as_bytes()).await;
    assert_eq!(status_line(&answer), "HTTP/1.1 200 OK", "{answer}");
    let parsed: serde_json::Value = serde_json::from_str(body(&answer)).expect("status json");
    parsed["backends"][0]["servers"][0]["state"]
        .as_str()
        .expect("server state")
        .to_owned()
}

fn state_path() -> String {
    format!("/api/v1/backends/{BACKEND}/servers/{SERVER_A}/state")
}

fn state_request(content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut head = format!(
        "PUT {} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {WRITE}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\r\n",
        state_path(),
        body.len()
    )
    .into_bytes();
    head.extend_from_slice(body);
    head
}

#[tokio::test]
async fn malformed_state_bodies_are_400_and_change_nothing() {
    let (addr, handle, modes) = start_admin().await;
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("literally not json", b"not json".to_vec(), "invalid_body"),
        (
            "truncated object",
            b"{\"state\":\"drain\"".to_vec(),
            "invalid_body",
        ),
        ("missing state", b"{}".to_vec(), "invalid_body"),
        (
            "unknown field",
            b"{\"state\":\"drain\",\"extra\":true}".to_vec(),
            "invalid_body",
        ),
        ("wrong type", b"{\"state\":7}".to_vec(), "invalid_body"),
        ("empty body", b"".to_vec(), "invalid_body"),
        (
            "invalid utf-8",
            vec![0xff, 0xfe, 0xfd, 0xfc],
            "invalid_body",
        ),
        (
            "unknown state",
            b"{\"state\":\"pause\"}".to_vec(),
            "invalid_state",
        ),
    ];
    for (label, request_body, expected) in cases {
        let answer = exchange(addr, &state_request("application/json", &request_body)).await;
        assert_eq!(
            status_line(&answer),
            "HTTP/1.1 400 Bad Request",
            "{label}: {answer}"
        );
        assert_eq!(error_code(&answer), expected, "{label}: {answer}");
        assert_eq!(
            modes.get(BACKEND, SERVER_A),
            ServerMode::Ready,
            "{label}: a refused body must not change the mode"
        );
        assert!(
            !answer.contains(WRITE) && !answer.contains(TOKEN),
            "{label}: the answer leaks a token: {answer}"
        );
    }
    assert_eq!(server_state(addr).await, "ready");
    handle.shutdown().await;
}

/// A body larger than `MAX_ADMIN_BODY_BYTES` (1024) is refused with 413
/// **before** the state router parses it; the state slot stays ready. Both
/// shapes matter: 1025 bytes is read (under the transport cap) and refused by
/// the route, while a length above the 64 KiB transport cap is refused from
/// the head without waiting for body bytes.
#[tokio::test]
async fn oversized_state_bodies_are_413_and_change_nothing() {
    let (addr, handle, modes) = start_admin().await;

    let mut body = vec![b' '; 1025];
    body[..17].copy_from_slice(b"{\"state\":\"drain\"}");
    let answer = exchange(addr, &state_request("application/json", &body)).await;
    assert_eq!(
        status_line(&answer),
        "HTTP/1.1 413 Content Too Large",
        "{answer}"
    );
    assert_eq!(error_code(&answer), "content_too_large");

    let head_only = format!(
        "PUT {} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {WRITE}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
        state_path(),
        64 * 1024 + 1
    );
    let answer = exchange(addr, head_only.as_bytes()).await;
    assert_eq!(
        status_line(&answer),
        "HTTP/1.1 413 Content Too Large",
        "{answer}"
    );
    assert_eq!(error_code(&answer), "content_too_large");

    assert_eq!(modes.get(BACKEND, SERVER_A), ServerMode::Ready);
    assert_eq!(server_state(addr).await, "ready");
    handle.shutdown().await;
}

/// Configuration table writes have their own 64 KiB body cap
/// (`MAX_CONFIG_BODY_BYTES`); above it the head's declared length is
/// refused with 413 without reading or parsing a table.
#[tokio::test]
async fn oversized_config_table_bodies_are_413() {
    let (addr, handle, _modes) = start_admin().await;
    let request = format!(
        "PUT /api/v1/backends/{BACKEND} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {WRITE}\r\ncontent-type: application/toml\r\nif-match: \"v1\"\r\ncontent-length: {}\r\n\r\n",
        64 * 1024 + 1
    );
    let answer = exchange(addr, request.as_bytes()).await;
    assert_eq!(
        status_line(&answer),
        "HTTP/1.1 413 Content Too Large",
        "{answer}"
    );
    assert_eq!(error_code(&answer), "content_too_large");

    // The same route still answers a syntactically valid TOML only as far as
    // its missing applier allows: 503, never a 200 it cannot back.
    let table = format!("server = \"{SERVER_A}\"\n");
    let request = format!(
        "PUT /api/v1/backends/{BACKEND} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {WRITE}\r\ncontent-type: application/toml\r\nif-match: \"v1\"\r\ncontent-length: {}\r\n\r\n{table}",
        table.len()
    );
    let answer = exchange(addr, request.as_bytes()).await;
    assert_eq!(status_line(&answer), "HTTP/1.1 503 Error", "{answer}");
    assert_eq!(error_code(&answer), "config_unavailable");
    handle.shutdown().await;
}

/// Ambiguous or unsupported framing never reaches the JSON parser: duplicate
/// `content-length`, a chunked body without a declared length, and a short
/// body all get an explicit refusal and leave the server ready.
#[tokio::test]
async fn ambiguous_or_truncated_framing_is_refused() {
    let (addr, handle, modes) = start_admin().await;

    // Two content-length headers are ambiguous (RFC 9112 §6.3): the reader
    // refuses to pick one and reports the missing length.
    let duplicate = format!(
        "PUT {} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {WRITE}\r\ncontent-type: application/json\r\ncontent-length: 17\r\ncontent-length: 18\r\n\r\n{{\"state\":\"drain\"}}",
        state_path()
    );
    let answer = exchange(addr, duplicate.as_bytes()).await;
    assert_eq!(
        status_line(&answer),
        "HTTP/1.1 411 Length Required",
        "{answer}"
    );
    assert_eq!(error_code(&answer), "length_required");

    // Chunked request bodies are not accepted on the admin plane.
    let chunked = format!(
        "PUT {} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {WRITE}\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n11\r\n{{\"state\":\"drain\"}}\r\n0\r\n\r\n",
        state_path()
    );
    let answer = exchange(addr, chunked.as_bytes()).await;
    assert_eq!(
        status_line(&answer),
        "HTTP/1.1 411 Length Required",
        "{answer}"
    );
    assert_eq!(error_code(&answer), "length_required");

    // A declared 40-byte body that ends after 5 bytes: the short read is not
    // a transport error for the plane, it reaches validation as an empty body.
    let truncated = format!(
        "PUT {} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {WRITE}\r\ncontent-type: application/json\r\ncontent-length: 40\r\n\r\n{{\"sta",
        state_path()
    );
    let answer = exchange(addr, truncated.as_bytes()).await;
    assert_eq!(status_line(&answer), "HTTP/1.1 400 Bad Request", "{answer}");
    assert_eq!(error_code(&answer), "invalid_body");

    // Non-numeric and negative lengths are no length at all.
    for bad in ["abc", "-1", ""] {
        let request = format!(
            "PUT {} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {WRITE}\r\ncontent-type: application/json\r\ncontent-length: {bad}\r\n\r\n",
            state_path()
        );
        let answer = exchange(addr, request.as_bytes()).await;
        assert_eq!(
            status_line(&answer),
            "HTTP/1.1 411 Length Required",
            "content-length {bad:?}: {answer}"
        );
    }

    assert_eq!(modes.get(BACKEND, SERVER_A), ServerMode::Ready);
    assert_eq!(server_state(addr).await, "ready");
    handle.shutdown().await;
}

/// Malformed authentication headers are indistinguishable from a missing
/// token (401), never a 500 or a partial match; duplicate Authorization
/// headers are refused rather than first/last-wins.
#[tokio::test]
async fn malformed_authorization_is_401() {
    let (addr, handle, _modes) = start_admin().await;
    let good = format!("Bearer {TOKEN}");
    let headers: Vec<(&str, String)> = vec![
        ("no scheme", TOKEN.to_owned()),
        ("wrong scheme", format!("Basic {TOKEN}")),
        ("empty bearer", "Bearer ".to_owned()),
        ("trailing junk", format!("Bearer {TOKEN} extra")),
        ("wrong token", "Bearer not-the-token".to_owned()),
        (
            "duplicate",
            format!("Bearer {TOKEN}\r\nauthorization: Bearer {WRITE}"),
        ),
    ];
    for (label, header) in headers {
        let request = format!(
            "GET /api/v1/status HTTP/1.1\r\nhost: admin\r\nauthorization: {header}\r\n\r\n"
        );
        let answer = exchange(addr, request.as_bytes()).await;
        // "trailing junk" after the scheme is the one form whose extra text
        // must not turn into a valid secret either.
        assert_eq!(
            status_line(&answer),
            "HTTP/1.1 401 Unauthorized",
            "{label}: {answer}"
        );
        assert_eq!(error_code(&answer), "unauthorized");
        assert!(
            !answer.contains(TOKEN) && !answer.contains(WRITE),
            "{label}: the answer leaks a secret: {answer}"
        );
    }
    let ok = format!("GET /api/v1/status HTTP/1.1\r\nhost: admin\r\nauthorization: {good}\r\n\r\n");
    assert_eq!(
        status_line(&exchange(addr, ok.as_bytes()).await),
        "HTTP/1.1 200 OK"
    );
    handle.shutdown().await;
}

/// Wrong paths stay distinct from wrong bodies: an authenticated request to
/// an unknown state-ish path is 404, and the method gate is 405 with an
/// Allow list; neither touches the mode.
#[tokio::test]
async fn wrong_path_and_method_stay_404_and_405() {
    let (addr, handle, modes) = start_admin().await;
    let unknown = format!(
        "PUT /api/v1/backends/{BACKEND}/servers/{SERVER_A}/status HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {WRITE}\r\ncontent-type: application/json\r\ncontent-length: 17\r\n\r\n{{\"state\":\"drain\"}}"
    );
    let answer = exchange(addr, unknown.as_bytes()).await;
    assert_eq!(status_line(&answer), "HTTP/1.1 404 Not Found", "{answer}");
    assert_eq!(error_code(&answer), "not_found");

    let trailing = format!(
        "PUT {} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {WRITE}\r\ncontent-type: application/json\r\ncontent-length: 17\r\n\r\n{{\"state\":\"drain\"}}",
        state_path() + "/"
    );
    let answer = exchange(addr, trailing.as_bytes()).await;
    assert_eq!(status_line(&answer), "HTTP/1.1 404 Not Found", "{answer}");

    let post = format!(
        "POST {} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {WRITE}\r\ncontent-length: 0\r\n\r\n",
        state_path()
    );
    let answer = exchange(addr, post.as_bytes()).await;
    assert_eq!(
        status_line(&answer),
        "HTTP/1.1 405 Method Not Allowed",
        "{answer}"
    );
    assert!(
        answer
            .to_ascii_lowercase()
            .contains("allow: get, put, post"),
        "the Allow list names the methods the plane serves: {answer}"
    );
    assert_eq!(modes.get(BACKEND, SERVER_A), ServerMode::Ready);
    handle.shutdown().await;
}
