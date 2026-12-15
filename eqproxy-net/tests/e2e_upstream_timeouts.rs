//! E2E: upstream read/send operation timeouts over real sockets.
//!
//! The origin is a real TCP server: one stalls between response chunks, the
//! other stops reading the request body and lets the kernel buffers fill. The
//! listener must cut the exchange on the configured pause, not on a total
//! response duration.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eqproxy_core::Metrics;
use eqproxy_core::rules::{Rule, RuleSpec};
use eqproxy_core::shutdown;
use eqproxy_net::{
    BoundProxy, ProxyMode, ResolvedBackend, ResolvedListener, ResolvedRoute, RouteAction, bind,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const WAIT: Duration = Duration::from_secs(10);

async fn start_proxy(
    cfg: ResolvedListener,
) -> (
    SocketAddr,
    shutdown::ShutdownHandle,
    tokio::task::JoinHandle<()>,
) {
    let metrics = Arc::new(Metrics::default());
    let bound: BoundProxy = bind(vec![cfg], Arc::clone(&metrics))
        .await
        .expect("bind proxy");
    let addr = bound.local_addrs()[0].1;
    let (handle, signal) = shutdown::channel();
    let serve = tokio::spawn(async move {
        bound
            .serve(signal, Duration::from_secs(1))
            .await
            .expect("serve");
    });
    (addr, handle, serve)
}

async fn stop(handle: shutdown::ShutdownHandle, serve: tokio::task::JoinHandle<()>) {
    handle.trigger();
    let _ = tokio::time::timeout(WAIT, serve).await;
}

#[tokio::test]
async fn read_timeout_cuts_a_stalled_upstream_between_reads() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let origin_addr = origin.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut head = [0u8; 4096];
                let _ = socket.read(&mut head).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\nconnection: close\r\n\r\na",
                    )
                    .await;
                // No further byte for well past the listener's 100 ms bound.
                tokio::time::sleep(Duration::from_millis(800)).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    let cfg = ResolvedListener::new(
        "web",
        "127.0.0.1:0".parse().expect("listen"),
        "api",
        origin_addr,
        ProxyMode::Http,
        16,
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .with_backend_timeouts(Duration::from_millis(100), Duration::from_secs(5));
    let (addr, handle, serve) = start_proxy(cfg).await;

    let started = Instant::now();
    let mut client = TcpStream::connect(addr).await.expect("client");
    client
        .write_all(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
        .await
        .expect("request");
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut got)).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(700),
        "the read timeout must cut at ~100 ms, took {elapsed:?}"
    );
    assert!(
        got.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&got)
    );

    stop(handle, serve).await;
    origin_task.abort();
}

#[tokio::test]
async fn send_timeout_cuts_a_backend_that_stops_reading() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let origin_addr = origin.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        while let Ok((socket, _)) = origin.accept().await {
            // Hold the connection open without reading: the proxy's send
            // side has to hit its own bound, not an absent client.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                drop(socket);
            });
        }
    });
    let cfg = ResolvedListener::new(
        "web",
        "127.0.0.1:0".parse().expect("listen"),
        "api",
        origin_addr,
        ProxyMode::Http,
        16,
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .with_backend_timeouts(Duration::from_secs(5), Duration::from_millis(100));
    let (addr, handle, serve) = start_proxy(cfg).await;

    let started = Instant::now();
    let mut client = TcpStream::connect(addr).await.expect("client");
    let mut head =
        b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 8388608\r\nconnection: close\r\n\r\n"
            .to_vec();
    head.extend(std::iter::repeat_n(b'x', 8 * 1024 * 1024));
    let _ = tokio::time::timeout(Duration::from_secs(2), client.write_all(&head)).await;
    let mut answer = [0u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut answer)).await;
    let elapsed = started.elapsed();
    assert!(
        read.is_ok(),
        "the cut connection must be observable to the client, took {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(900),
        "the send timeout must cut at ~100 ms, took {elapsed:?}"
    );

    stop(handle, serve).await;
    origin_task.abort();
}

/// A chunked request body must use the matched route's `send_timeout`, not
/// the listener's client `idle_timeout`. The origin stops reading; the route
/// override is 100 ms while the listener idle is 2 s.
#[tokio::test]
async fn chunked_send_timeout_uses_the_route_override() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let origin_addr = origin.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        while let Ok((socket, _)) = origin.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                drop(socket);
            });
        }
    });
    let backend = Arc::new(ResolvedBackend::single("api", origin_addr));
    let route = ResolvedRoute {
        rule: Rule::compile(&RuleSpec {
            name: "chunked-send".to_owned(),
            path_prefix: Some("/chunked".to_owned()),
            ..RuleSpec::default()
        })
        .expect("rule compiles"),
        action: RouteAction::Backend {
            backend,
            rewrite: None,
        },
        headers: None,
        overrides: eqproxy_net::RouteOverrides {
            send_timeout: Some(Duration::from_millis(100)),
            ..eqproxy_net::RouteOverrides::default()
        },
    };
    let cfg = ResolvedListener::new(
        "web",
        "127.0.0.1:0".parse().expect("listen"),
        "api",
        origin_addr,
        ProxyMode::Http,
        16,
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .with_routes(vec![route]);
    let (addr, handle, serve) = start_proxy(cfg).await;

    let started = Instant::now();
    let mut client = TcpStream::connect(addr).await.expect("client");
    client
        .write_all(
            b"POST /chunked HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
        )
        .await
        .expect("head");
    let body = vec![b'x'; 16 * 1024];
    let writer = async {
        for _ in 0..512 {
            if client
                .write_all(format!("{:x}\r\n", body.len()).as_bytes())
                .await
                .is_err()
            {
                break;
            }
            if client.write_all(&body).await.is_err() {
                break;
            }
            if client.write_all(b"\r\n").await.is_err() {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    let mut answer = [0u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut answer)).await;
    let elapsed = started.elapsed();
    assert!(
        read.is_ok(),
        "the cut connection must be observable to the client, took {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(900),
        "the route send timeout must cut at ~100 ms, took {elapsed:?}"
    );

    stop(handle, serve).await;
    origin_task.abort();
}
