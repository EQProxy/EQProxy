//! EXT-M-10: one **process-wide** budget for HTTP/2 + HTTP/3 request streams.
//!
//! Before 0.10.1 the dataplane only bounded streams per connection
//! (`SETTINGS_MAX_CONCURRENT_STREAMS = 128`): a peer that opened N sessions
//! could run `128 * N` backend exchanges at once, each holding a task and a
//! bounded pipe, and nothing bounded that product. The fix adds
//! `proxy::MAX_PROCESS_STREAMS = 1024`, taken by every h2/h3 stream when it is
//! accepted and released when its exchange ends. A stream over the budget is
//! answered `503` **explicitly**; the connection and the process keep
//! serving.
//!
//! The budget is resolved once per process, with an internal environment
//! override (`EQPROXY_MAX_PROCESS_STREAMS`) so a test can reach the ceiling
//! with a handful of streams instead of 1024. Cargo already runs this file in
//! its own process, but the override must be in the environment *before* the
//! first stream is accepted, and `std::env::set_var` is unsafe in edition
//! 2024 while this workspace forbids unsafe code (`unsafe_code = "forbid"`,
//! not overridable). The harness test therefore re-executes this same test
//! binary with the variable set, and [`stream_budget_worker`] does the real
//! work in that child process:
//!
//! - a real HTTP/1.1 origin on loopback TCP that **holds** its answer until
//!   the test releases it, so every accepted stream is genuinely active;
//! - two real h2c connections for the accepted half (the budget is per
//!   process, not per connection) and a third one for the over-budget half,
//!   driven by the same `h2` client a production client uses;
//! - one real QUIC endpoint speaking h3 with a real `quinn`/`h3` client for
//!   the HTTP/3 half;
//! - measured numbers (RSS via `ps`, refusal latency via `Instant`) printed
//!   for the operator, plus the assertions that the origin was dialed exactly
//!   `BUDGET` times, that every over-budget stream got `503`, and that normal
//!   traffic still gets `200` afterwards.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use http::{Request, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use eqproxy_core::{Metrics, shutdown};
use eqproxy_net::tls::{self, TlsVersion};
use eqproxy_net::{BoundProxy, ProxyMode, ResolvedListener, bind};

const WAIT: Duration = Duration::from_secs(10);
/// Budget the child process runs with (the default is 1024).
const BUDGET: usize = 8;
/// Streams sent on top of the budget: every one must be refused.
const EXCESS: usize = 4;
const ENV: &str = "EQPROXY_MAX_PROCESS_STREAMS";
const WORKER: &str = "stream_budget_worker";
const CERT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/cert.pem"));
const KEY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/key.pem"));

// --------------------------------------------------------------- harness ---

/// Runs the real journey in a child process with a low budget.
///
/// The budget is read once per process, so the override cannot be applied
/// after the test starts (and `set_var` is unavailable: edition 2024 marks it
/// unsafe and the workspace forbids unsafe code). Re-executing this same
/// binary with `Command::env` gives the child a clean process with the
/// override in place from the first instruction.
#[test]
fn process_stream_budget_rejects_excess_streams() {
    if std::env::var_os(ENV).is_some() {
        // Already the child: the worker below owns every assertion.
        return;
    }
    let exe = std::env::current_exe().expect("test binary path");
    let output = std::process::Command::new(&exe)
        .args(["--exact", WORKER, "--test-threads", "1"])
        .env(ENV, BUDGET.to_string())
        .output()
        .expect("spawn the child test process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stream-budget worker failed ({}):\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        output.status
    );
}

/// The real journey; only meaningful in the child process (budget override
/// present), so a plain `cargo test --workspace` runs it through the harness
/// above instead of skipping it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_budget_worker() {
    if std::env::var_os(ENV).is_none() {
        return;
    }
    assert_eq!(
        std::env::var(ENV).expect("override present"),
        BUDGET.to_string(),
        "the child must run with the test budget"
    );
    h2_phase().await;
    // The last h2 exchange releases its slot when its task ends, which can be
    // up to its bounded one-second engine wait; the h3 phase reuses the same
    // process budget and must start from zero.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    h3_phase().await;
}

// -------------------------------------------------------------- fixtures ---

fn http_listener(server: SocketAddr) -> ResolvedListener {
    ResolvedListener::new(
        "web",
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

fn quic_listener(server: SocketAddr) -> ResolvedListener {
    let alpn: Vec<String> = Vec::new();
    let server_tls = tls::server_config_with_sni(CERT, KEY, &[], None, &alpn, TlsVersion::V1_3)
        .expect("server tls");
    http_listener(server)
        .with_server_tls(server_tls)
        .with_quic(true)
}

async fn start_proxy(
    cfg: ResolvedListener,
) -> (
    SocketAddr,
    Arc<Metrics>,
    shutdown::ShutdownHandle,
    JoinHandle<()>,
) {
    let metrics = Arc::new(Metrics::default());
    let bound: BoundProxy = bind(vec![cfg], Arc::clone(&metrics))
        .await
        .expect("bind proxy");
    let addr = bound.local_addrs()[0].1;
    let (handle, signal) = shutdown::channel();
    let serve = tokio::spawn(async move {
        bound.serve(signal, WAIT).await.expect("serve");
    });
    (addr, metrics, handle, serve)
}

async fn stop_proxy(handle: shutdown::ShutdownHandle, serve: JoinHandle<()>) {
    handle.trigger();
    tokio::time::timeout(WAIT + Duration::from_secs(5), serve)
        .await
        .expect("serve must finish")
        .expect("join");
}

/// RSS of this process in KiB. `ps` is the portable Unix way (Linux also has
/// `/proc/self/statm`); the test reports the number, it does not assert a
/// threshold the CI machine cannot guarantee.
fn rss_kib() -> u64 {
    let pid = std::process::id().to_string();
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .expect("run ps");
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .expect("rss in KiB")
}

/// Origin that answers only once the test releases it: every accepted stream
/// is pinned inside the backend, so the process budget is genuinely held.
struct HoldingOrigin {
    addr: SocketAddr,
    dials: Arc<AtomicUsize>,
    release: watch::Sender<bool>,
}

async fn start_holding_origin() -> HoldingOrigin {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    let dials = Arc::new(AtomicUsize::new(0));
    let (release, release_rx) = watch::channel(false);
    let seen = Arc::clone(&dials);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            let mut released = release_rx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut total = 0usize;
                loop {
                    match socket.read(&mut buf[total..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => total += n,
                    }
                    if buf[..total].windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                seen.fetch_add(1, Ordering::SeqCst);
                while !*released.borrow() {
                    if released.changed().await.is_err() {
                        return;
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
    HoldingOrigin {
        addr,
        dials,
        release,
    }
}

async fn wait_for_dials(origin: &HoldingOrigin, want: usize) {
    let deadline = Instant::now() + WAIT;
    while origin.dials.load(Ordering::Acquire) < want {
        assert!(
            Instant::now() < deadline,
            "only {} of {want} streams reached the origin: the budget did not admit them",
            origin.dials.load(Ordering::Acquire)
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Checks the over-budget half and returns its refusal latencies.
async fn assert_refused(
    refused: Vec<JoinHandle<(StatusCode, Duration, Vec<u8>)>>,
) -> Vec<Duration> {
    let mut latencies = Vec::with_capacity(refused.len());
    for task in refused {
        let (status, latency, body) = task.await.expect("refused task");
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "a stream over the process budget must be refused explicitly"
        );
        assert!(body.is_empty(), "the refusal carries no body");
        latencies.push(latency);
    }
    latencies
}

async fn assert_accepted(
    accepted: Vec<JoinHandle<(StatusCode, Duration, Vec<u8>)>>,
) -> Vec<Duration> {
    let mut latencies = Vec::with_capacity(accepted.len());
    for task in accepted {
        let (status, latency, body) = task.await.expect("accepted task");
        assert_eq!(
            status,
            StatusCode::OK,
            "a stream under the process budget must complete"
        );
        assert_eq!(body, b"ok");
        latencies.push(latency);
    }
    latencies
}

fn summarize(
    label: &str,
    accepted: &[Duration],
    refused: &[Duration],
    rss_peak: u64,
    rss_idle: u64,
) {
    println!(
        "{label}: budget={BUDGET} accepted={} refused={} \
         accepted_latency={:?}..{:?} refused_latency={:?}..{:?} \
         rss_peak_kib={rss_peak} rss_idle_kib={rss_idle}",
        accepted.len(),
        refused.len(),
        accepted.iter().min().expect("accepted"),
        accepted.iter().max().expect("accepted"),
        refused.iter().min().expect("refused"),
        refused.iter().max().expect("refused"),
    );
}

// ------------------------------------------------------------------- h2 ---

async fn h2_connect(addr: SocketAddr) -> Arc<Mutex<h2::client::SendRequest<Bytes>>> {
    let socket = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect proxy");
    let (send, connection) = tokio::time::timeout(WAIT, h2::client::handshake(socket))
        .await
        .expect("h2 handshake in time")
        .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Arc::new(Mutex::new(send))
}

async fn h2_get(
    send: Arc<Mutex<h2::client::SendRequest<Bytes>>>,
    path: &str,
) -> (StatusCode, Duration, Vec<u8>) {
    let started = Instant::now();
    let response = {
        let mut guard = send.lock().await;
        let request = Request::builder()
            .uri(format!("https://h2.test{path}"))
            .body(())
            .expect("request");
        let (response, _stream) = guard.send_request(request, true).expect("send request");
        response
    };
    let response = tokio::time::timeout(WAIT, response)
        .await
        .expect("response in time")
        .expect("response");
    let status = response.status();
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.expect("DATA frame");
        let _ = body.flow_control().release_capacity(chunk.len());
        bytes.extend_from_slice(&chunk);
    }
    (status, started.elapsed(), bytes)
}

async fn h2_phase() {
    let origin = start_holding_origin().await;
    let (proxy, metrics, handle, serve) = start_proxy(http_listener(origin.addr)).await;
    let rss_idle = rss_kib();

    // Half the budget on each of two connections: the ceiling is per process,
    // not per connection, so both must be admitted together.
    let one = h2_connect(proxy).await;
    let two = h2_connect(proxy).await;
    let mut accepted = Vec::new();
    for (index, connection) in [one, two].into_iter().enumerate() {
        for slot in 0..BUDGET / 2 {
            let connection = Arc::clone(&connection);
            let path = format!("/held/{index}-{slot}");
            accepted.push(tokio::spawn(async move { h2_get(connection, &path).await }));
        }
    }
    wait_for_dials(&origin, BUDGET).await;
    let rss_peak = rss_kib();

    // A third connection on top of the full budget: every stream over it is
    // refused at once, without reaching the origin and without closing the
    // connection.
    let three = h2_connect(proxy).await;
    let mut refused = Vec::new();
    for slot in 0..EXCESS {
        let connection = Arc::clone(&three);
        let path = format!("/over/{slot}");
        refused.push(tokio::spawn(async move { h2_get(connection, &path).await }));
    }
    // In the budget-less baseline every over-budget stream was admitted and
    // reached the origin; with the budget it is stopped before any backend
    // byte. Waiting a moment makes the red state fail on this line, with the
    // real number, instead of on a backend-header timeout.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        origin.dials.load(Ordering::Acquire),
        BUDGET,
        "an over-budget h2 stream reached the origin instead of being refused"
    );
    let refused_latency = assert_refused(refused).await;

    // The accepted streams were held while the refusals happened; releasing
    // the origin now proves they were active, not queued behind the ceiling.
    origin.release.send(true).expect("release origin");
    let accepted_latency = assert_accepted(accepted).await;
    assert_eq!(
        origin.dials.load(Ordering::Acquire),
        BUDGET,
        "exactly the budget reached the origin: an over-budget stream is refused before any backend byte"
    );
    assert_eq!(
        metrics.http_requests_rejected.load(Ordering::Relaxed),
        u64::try_from(EXCESS).expect("excess fits"),
        "every refusal is counted, none is silent"
    );

    // The process keeps serving normal traffic after the refusal burst.
    let after = h2_get(h2_connect(proxy).await, "/after").await;
    assert_eq!(
        after.0,
        StatusCode::OK,
        "the process keeps serving after the burst"
    );

    summarize(
        "h2",
        &accepted_latency,
        &refused_latency,
        rss_peak,
        rss_idle,
    );
    stop_proxy(handle, serve).await;
}

// ------------------------------------------------------------------- h3 ---

type H3ClientSend = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

struct H3Client {
    endpoint: quinn::Endpoint,
    send: Arc<Mutex<H3ClientSend>>,
    drive: JoinHandle<()>,
}

impl Drop for H3Client {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"test done");
        self.drive.abort();
    }
}

fn quic_client_config() -> quinn::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in tls::parse_certs(CERT).expect("fixture certificates") {
        roots.add(certificate).expect("fixture root");
    }
    let mut config =
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(config).expect("quic client");
    quinn::ClientConfig::new(Arc::new(crypto))
}

async fn h3_connect(addr: SocketAddr) -> H3Client {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("client addr"))
        .expect("client endpoint");
    endpoint.set_default_client_config(quic_client_config());
    let connection = endpoint
        .connect(addr, "localhost")
        .expect("connect")
        .await
        .expect("quic handshake");
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .expect("h3 client");
    let drive = tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    H3Client {
        endpoint,
        send: Arc::new(Mutex::new(send)),
        drive,
    }
}

async fn h3_get(client: Arc<H3Client>, path: &str) -> (StatusCode, Duration, Vec<u8>) {
    let started = Instant::now();
    let mut stream = {
        let mut guard = client.send.lock().await;
        let request = Request::builder()
            .uri(format!("https://localhost{path}"))
            .body(())
            .expect("request");
        tokio::time::timeout(WAIT, guard.send_request(request))
            .await
            .expect("request sent in time")
            .expect("send request")
    };
    // An over-budget stream is answered and closed immediately, so this FIN
    // can race the answer: the contract asserted below is the response.
    if let Err(err) = stream.finish().await {
        eprintln!("request FIN raced the server's answer: {err:?}");
    }
    let response = tokio::time::timeout(WAIT, stream.recv_response())
        .await
        .expect("response in time")
        .expect("response");
    let status = response.status();
    let mut bytes = Vec::new();
    loop {
        let chunk = tokio::time::timeout(WAIT, stream.recv_data())
            .await
            .expect("data in time")
            .expect("data");
        match chunk {
            Some(mut chunk) => bytes.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining())),
            None => break,
        }
    }
    (status, started.elapsed(), bytes)
}

async fn h3_phase() {
    let origin = start_holding_origin().await;
    let (proxy, metrics, handle, serve) = start_proxy(quic_listener(origin.addr)).await;
    let rss_idle = rss_kib();
    let client = Arc::new(h3_connect(proxy).await);

    let mut accepted = Vec::new();
    for slot in 0..BUDGET {
        let client = Arc::clone(&client);
        let path = format!("/held/{slot}");
        accepted.push(tokio::spawn(async move { h3_get(client, &path).await }));
    }
    wait_for_dials(&origin, BUDGET).await;
    let rss_peak = rss_kib();

    let mut refused = Vec::new();
    for slot in 0..EXCESS {
        let client = Arc::clone(&client);
        let path = format!("/over/{slot}");
        refused.push(tokio::spawn(async move { h3_get(client, &path).await }));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        origin.dials.load(Ordering::Acquire),
        BUDGET,
        "an over-budget h3 stream reached the origin instead of being refused"
    );
    let refused_latency = assert_refused(refused).await;

    origin.release.send(true).expect("release origin");
    let accepted_latency = assert_accepted(accepted).await;
    assert_eq!(
        origin.dials.load(Ordering::Acquire),
        BUDGET,
        "exactly the budget reached the origin: an over-budget h3 stream is refused before any backend byte"
    );
    assert_eq!(
        metrics.http_requests_rejected.load(Ordering::Relaxed),
        u64::try_from(EXCESS).expect("excess fits"),
        "every h3 refusal is counted, none is silent"
    );

    let after = h3_get(Arc::clone(&client), "/after").await;
    assert_eq!(
        after.0,
        StatusCode::OK,
        "the QUIC session keeps serving after the burst"
    );

    summarize(
        "h3",
        &accepted_latency,
        &refused_latency,
        rss_peak,
        rss_idle,
    );
    drop(client);
    stop_proxy(handle, serve).await;
}
