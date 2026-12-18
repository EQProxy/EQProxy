//! E2E tests of the HTTP/1.1 proxy with **real sockets** (no network mocks):
//! strict framing (T01–T03), per-phase timeouts (A17) and streaming with
//! cancellation (A19).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use eqproxy_core::{Metrics, shutdown};
use eqproxy_net::http1::MAX_LINE_BYTES;
use eqproxy_net::{BoundProxy, ProxyMode, ResolvedListener, bind};

mod common;

const WAIT: Duration = Duration::from_secs(5);

/// Minimal real HTTP backend: answers 200 echoing the request body.
async fn start_http_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let addr = listener.local_addr().expect("addr backend");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                loop {
                    // Reads the full head (fixture: waits for the body per
                    // framing to echo it byte by byte).
                    let mut total = 0usize;
                    let head_end = loop {
                        match socket.read(&mut buf[total..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => total += n,
                        }
                        if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        if total == buf.len() {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                    let body_needed = if head.contains("transfer-encoding: chunked") {
                        // Up to the full terminal chunk: "0\r\n\r\n".
                        usize::MAX
                    } else if let Some(len) =
                        head.lines().find_map(|l| l.strip_prefix("content-length:"))
                    {
                        head_end + len.trim().parse::<usize>().unwrap_or(0)
                    } else {
                        head_end
                    };
                    while total < body_needed {
                        if body_needed == usize::MAX
                            && buf[..total].windows(5).any(|w| w == b"0\r\n\r\n")
                        {
                            break;
                        }
                        if body_needed != usize::MAX && total == buf.len() {
                            return;
                        }
                        match socket.read(&mut buf[total..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => total += n,
                        }
                    }
                    let body = &buf[head_end..total];
                    let response =
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    if socket.write_all(response.as_bytes()).await.is_err()
                        || socket.write_all(body).await.is_err()
                    {
                        return;
                    }
                    if buf[..head_end].windows(7).any(|w| w == b"close\r\n") {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// Backend that answers each request with the next scripted raw response.
/// Reads every request in full (head + `Content-Length` body) to stay
/// message-aligned for keep-alive and pool reuse, and pops the script per
/// request across all connections (the tests are strictly sequential).
///
/// `chunked_writes` sends one chunk per message head with a pause in
/// between (stale bytes then arrive *after* a buggy proxy would pool the
/// connection); `false` writes each response atomically so over-sent bytes
/// land in the same read as the head.
async fn start_scripted_backend(script: Vec<Vec<u8>>, chunked_writes: bool) -> SocketAddr {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind scripted");
    let addr = listener.local_addr().expect("addr scripted");
    let script = Arc::new(Mutex::new(VecDeque::from(script)));
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let script = Arc::clone(&script);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                loop {
                    let mut total = 0usize;
                    let head_end = loop {
                        match socket.read(&mut buf[total..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => total += n,
                        }
                        if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        if total == buf.len() {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                    let body_needed = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    while total < head_end + body_needed {
                        match socket.read(&mut buf[total..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => total += n,
                        }
                    }
                    let response = {
                        let mut queue = script.lock().expect("script lock");
                        queue.pop_front().unwrap_or_default()
                    };
                    if chunked_writes {
                        // One chunk per message head (a pause between
                        // chunks keeps a stale final response un-read at
                        // the moment a buggy proxy would pool the
                        // connection: the desync then shows up as a
                        // cross-exchange mix-up).
                        for chunk in split_at_heads(&response) {
                            if socket.write_all(chunk).await.is_err() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(30)).await;
                        }
                    } else if socket.write_all(&response).await.is_err() {
                        return;
                    }
                    if head.contains("close") {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// Splits a scripted response into chunks at each `\r\n\r\n` head end.
fn split_at_heads(response: &[u8]) -> Vec<&[u8]> {
    let mut chunks = Vec::new();
    let mut start = 0;
    for (pos, window) in response.windows(4).enumerate() {
        if window == b"\r\n\r\n" {
            let end = pos + 4;
            chunks.push(&response[start..end]);
            start = end;
        }
    }
    if start < response.len() {
        chunks.push(&response[start..]);
    }
    chunks
}

/// Backend that accepts and never answers (for response-head timeout).
async fn start_silent_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind silent");
    let addr = listener.local_addr().expect("addr silent");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    addr
}

fn http_listener_cfg(
    listen: SocketAddr,
    server: SocketAddr,
    client_header_timeout: Duration,
    server_header_timeout: Duration,
) -> ResolvedListener {
    ResolvedListener::new(
        "web",
        listen,
        "api",
        server,
        ProxyMode::Http,
        64,
        // 5 s (not 2 s): under cargo-llvm-cov nextest the shared worker pool
        // can delay a live loopback connect past 2 s; these tests assert
        // protocol behaviour, not a 2 s connect budget.
        Duration::from_secs(5),
        Duration::from_secs(5),
        client_header_timeout,
        server_header_timeout,
    )
}

async fn start_proxy(
    cfg: ResolvedListener,
    metrics: Arc<Metrics>,
) -> (SocketAddr, shutdown::ShutdownHandle, JoinHandle<()>) {
    let bound: BoundProxy = bind(vec![cfg], Arc::clone(&metrics))
        .await
        .expect("bind proxy");
    let addr = bound.local_addrs()[0].1;
    let (handle, signal) = shutdown::channel();
    let serve = tokio::spawn(async move {
        bound
            .serve(signal, Duration::from_secs(2))
            .await
            .expect("serve");
    });
    (addr, handle, serve)
}

/// Reads a full response (up to the end of head), tolerating short TCP
/// reads: a single `read()` does not guarantee a whole response. Fixture
/// responses to GET are `Content-Length: 0`, so end of head is also end
/// of message.
async fn read_one_response(client: &mut TcpStream) -> String {
    let mut acc = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let n = tokio::time::timeout(WAIT, client.read(&mut buf))
            .await
            .expect("response in time")
            .expect("read");
        assert!(n > 0, "EOF before a full response: {acc:?}");
        acc.extend_from_slice(&buf[..n]);
        if acc.windows(4).any(|w| w == b"\r\n\r\n") {
            return String::from_utf8_lossy(&acc).into_owned();
        }
    }
}

/// Reads one complete message head (through `\r\n\r\n`), returning the
/// exact head bytes and anything read past the terminator.
async fn read_head_exact(client: &mut TcpStream) -> (String, Vec<u8>) {
    let mut acc = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let n = tokio::time::timeout(WAIT, client.read(&mut buf))
            .await
            .expect("head in time")
            .expect("read head");
        assert!(n > 0, "EOF before a complete head: {acc:?}");
        acc.extend_from_slice(&buf[..n]);
        if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&acc[..pos + 4]).into_owned();
            let rest = acc[pos + 4..].to_vec();
            return (head, rest);
        }
    }
}

/// Reads `len` body bytes, consuming `carry` first (short TCP reads).
/// Returns the body plus anything read past it: at a message boundary the
/// extra must be empty (a non-empty extra means bytes leaked downstream).
async fn read_body_bytes(
    client: &mut TcpStream,
    mut carry: Vec<u8>,
    len: usize,
) -> (String, Vec<u8>) {
    let mut buf = [0u8; 256];
    while carry.len() < len {
        let n = tokio::time::timeout(WAIT, client.read(&mut buf))
            .await
            .expect("body in time")
            .expect("read body");
        assert!(n > 0, "EOF before the response body was complete");
        carry.extend_from_slice(&buf[..n]);
    }
    let extra = carry.split_off(len);
    (String::from_utf8_lossy(&carry).into_owned(), extra)
}

/// Value of `name` in a response head (case-insensitive).
fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

/// Reads one full message (head + `Content-Length` body) from `buffer`,
/// which may already hold bytes of the next pipelined response. Returns
/// the head, the body and whatever belongs to the next message.
async fn read_message(client: &mut TcpStream, mut buffer: Vec<u8>) -> (String, String, Vec<u8>) {
    let mut chunk = [0u8; 512];
    loop {
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..pos + 4]).into_owned();
            let len = header_value(&head, "content-length")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
            if buffer.len() >= pos + 4 + len {
                let body = String::from_utf8_lossy(&buffer[pos + 4..pos + 4 + len]).into_owned();
                let rest = buffer.split_off(pos + 4 + len);
                return (head, body, rest);
            }
        }
        let n = tokio::time::timeout(WAIT, client.read(&mut chunk))
            .await
            .expect("message in time")
            .expect("read message");
        assert!(n > 0, "EOF before a complete message: {buffer:?}");
        buffer.extend_from_slice(&chunk[..n]);
    }
}

async fn send_and_read(addr: SocketAddr, request: &[u8]) -> String {
    let mut client = tokio::time::timeout(WAIT, TcpStream::connect(addr))
        .await
        .expect("connect in time")
        .expect("connect al proxy");
    client.write_all(request).await.expect("write request");
    client.shutdown().await.expect("half-close");
    let mut response = Vec::new();
    tokio::time::timeout(WAIT, client.read_to_end(&mut response))
        .await
        .expect("response in time")
        .expect("read response");
    String::from_utf8_lossy(&response).into_owned()
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_header_is_the_product_banner_not_the_origin() {
    let backend = start_scripted_backend(
        vec![
            b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nContent-Length: 2\r\n\r\nok"
                .to_vec(),
        ],
        false,
    )
    .await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let response = send_and_read(
        proxy_addr,
        b"GET /banner HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "response: {response:?}"
    );
    assert_eq!(
        header_value(&response, "server").as_deref(),
        Some("EQProxy")
    );
    let server_lines = response
        .lines()
        .skip(1)
        .filter(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("server"))
        })
        .count();
    assert_eq!(server_lines, 1, "exactly one Server line: {response:?}");
    assert!(
        !response.to_ascii_lowercase().contains("nginx"),
        "the origin's banner never ships: {response:?}"
    );
    assert_eq!(
        header_value(&response, "date").as_deref(),
        Some("Sun, 06 Nov 1994 08:49:37 GMT"),
        "a proxied response keeps the origin's Date: {response:?}"
    );
    assert_eq!(
        response
            .lines()
            .skip(1)
            .filter(|line| line.to_ascii_lowercase().starts_with("date:"))
            .count(),
        1,
        "the proxy must not add a second Date: {response:?}"
    );
    assert!(
        response.ends_with("\r\n\r\nok"),
        "body unchanged: {response:?}"
    );

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_get_roundtrip_and_keepalive() {
    let backend = start_http_backend().await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    let get = b"GET /x HTTP/1.1\r\nHost: t\r\n\r\n";
    client.write_all(get).await.expect("write");
    let first = read_one_response(&mut client).await;
    assert!(first.starts_with("HTTP/1.1 200 OK"), "respuesta: {first:?}");

    // Keep-alive: second request over the SAME client connection.
    client.write_all(get).await.expect("write 2");
    let second = read_one_response(&mut client).await;
    assert!(
        second.starts_with("HTTP/1.1 200 OK"),
        "response 2: {second:?} metrics={:?}",
        metrics.snapshot()
    );

    drop(client);
    common::wait_for_counter("http_requests_proxied", 2, || {
        metrics.snapshot().http_requests_proxied
    })
    .await;
    assert_eq!(metrics.snapshot().http_requests_rejected, 0);

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipelined_requests_are_served_in_order_from_the_carry() {
    let backend = start_scripted_backend(
        vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo".to_vec(),
        ],
        false,
    )
    .await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    client
        .write_all(b"GET /one HTTP/1.1\r\nHost: t\r\n\r\nGET /two HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .expect("write both requests");

    let (first_head, first_body, carry) = read_message(&mut client, Vec::new()).await;
    assert_eq!(
        first_body, "one",
        "the first pipelined response is out of order"
    );
    assert_eq!(
        header_value(&first_head, "server").as_deref(),
        Some("EQProxy")
    );
    let (second_head, second_body, rest) = read_message(&mut client, carry).await;
    assert_eq!(
        second_body, "two",
        "the request read past the first head was lost instead of carried"
    );
    assert_eq!(
        header_value(&second_head, "server").as_deref(),
        Some("EQProxy")
    );
    assert!(rest.is_empty(), "unexpected extra bytes: {rest:?}");

    drop(client);
    common::wait_for_counter("http_requests_proxied", 2, || {
        metrics.snapshot().http_requests_proxied
    })
    .await;
    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipelined_get_after_a_post_body_stays_aligned() {
    let backend = start_scripted_backend(
        vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo".to_vec(),
        ],
        false,
    )
    .await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    client
        .write_all(
            b"POST /one HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\n\r\nabcdGET /two HTTP/1.1\r\nHost: t\r\n\r\n",
        )
        .await
        .expect("write both requests");

    let (_, first_body, carry) = read_message(&mut client, Vec::new()).await;
    assert_eq!(first_body, "one");
    let (_, second_body, rest) = read_message(&mut client, carry).await;
    assert_eq!(
        second_body, "two",
        "bytes past the request body were consumed as body instead of carried"
    );
    assert!(rest.is_empty(), "unexpected extra bytes: {rest:?}");

    drop(client);
    common::wait_for_counter("http_requests_proxied", 2, || {
        metrics.snapshot().http_requests_proxied
    })
    .await;
    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_post_body_streams_end_to_end() {
    let backend = start_http_backend().await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let body = "test body with bytes";
    let request = format!(
        "POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let response = send_and_read(proxy_addr, request.as_bytes()).await;
    assert!(
        response.ends_with(body),
        "the body must forward byte for byte: {response}"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    let snap = metrics.snapshot();
    assert_eq!(snap.http_requests_proxied, 1);
    assert!(snap.bytes_client_to_backend > 0);
    assert!(snap.bytes_backend_to_client > 0);

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_chunked_body_streams_end_to_end() {
    let backend = start_http_backend().await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let request = b"POST /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nhello!\r\n0\r\n\r\n";
    let response = send_and_read(proxy_addr, request).await;
    assert!(response.contains("hello!"), "chunked echo: {response}");

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http10_client_gets_dechunked_close_delimited_response() {
    let backend = start_scripted_backend(
        vec![
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: x-checksum\r\nX-Origin: yes\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nx-checksum: abc123\r\n\r\n"
                .to_vec(),
        ],
        false,
    )
    .await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    // Keep-alive on purpose: the forced close must come from the dechunked
    // response, not from the request's version default.
    client
        .write_all(b"GET /chunked HTTP/1.0\r\nHost: t\r\nConnection: keep-alive\r\n\r\n")
        .await
        .expect("write request");
    let mut response = Vec::new();
    tokio::time::timeout(WAIT, client.read_to_end(&mut response))
        .await
        .expect("the response must close the HTTP/1.0 connection")
        .expect("read response");
    let response = String::from_utf8_lossy(&response);
    let (head, body) = response.split_once("\r\n\r\n").expect("head terminator");
    assert!(
        head.starts_with("HTTP/1.0 200 OK"),
        "the client must see a 1.0 status line: {head:?}"
    );
    assert_eq!(body, "hello world", "body framing leaked: {response:?}");
    assert!(
        !body.contains("x-checksum"),
        "trailers must not leak into a HTTP/1.0 body: {body:?}"
    );
    assert_eq!(
        header_value(head, "connection").as_deref(),
        Some("close"),
        "dechunked bodies are delimited by connection close: {head:?}"
    );
    assert!(
        header_value(head, "transfer-encoding").is_none(),
        "HTTP/1.0 must not receive Transfer-Encoding: {head:?}"
    );
    assert!(
        header_value(head, "trailer").is_none(),
        "HTTP/1.0 must not receive a trailer section: {head:?}"
    );
    assert_eq!(
        header_value(head, "x-origin").as_deref(),
        Some("yes"),
        "end-to-end headers stay intact: {head:?}"
    );

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http10_head_response_never_advertises_chunked_framing() {
    let backend = start_scripted_backend(
        vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Origin: yes\r\n\r\n".to_vec()],
        false,
    )
    .await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    client
        .write_all(b"HEAD /head HTTP/1.0\r\nHost: t\r\nConnection: keep-alive\r\n\r\n")
        .await
        .expect("write request");
    let mut response = Vec::new();
    tokio::time::timeout(WAIT, client.read_to_end(&mut response))
        .await
        .expect("a 1.0 HEAD response must not keep a chunked head open")
        .expect("read response");
    let response = String::from_utf8_lossy(&response);
    let (head, body) = response.split_once("\r\n\r\n").expect("head terminator");
    assert!(
        head.starts_with("HTTP/1.0 200 OK"),
        "the client must see a 1.0 status line: {head:?}"
    );
    assert!(body.is_empty(), "HEAD must not carry a body: {body:?}");
    assert_eq!(
        header_value(head, "connection").as_deref(),
        Some("close"),
        "the rewritten bodyless response must close: {head:?}"
    );
    assert!(
        header_value(head, "transfer-encoding").is_none(),
        "HTTP/1.0 HEAD must not receive Transfer-Encoding: {head:?}"
    );
    assert!(
        header_value(head, "trailer").is_none(),
        "HTTP/1.0 HEAD must not receive a trailer section: {head:?}"
    );
    assert_eq!(
        header_value(head, "x-origin").as_deref(),
        Some("yes"),
        "end-to-end headers stay intact: {head:?}"
    );

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_smuggling_corpus_is_rejected_before_backend() {
    let backend = start_http_backend().await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    // T01–T02 corpus: each case must get 400/431/505 and never reach
    // the backend as a processable request.
    let corpus: &[&[u8]] = &[
        b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        b"POST / HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n",
        b"GET / HTTP/1.1\r\nFoo : x\r\nHost: y\r\n\r\n",
        b"GET / HTTP/1.1\r\n Host: x\r\n\r\n",
        b"GET http://evil/ HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET / HTTP/2.0\r\nHost: x\r\n\r\n",
    ];
    for request in corpus {
        let response = send_and_read(proxy_addr, request).await;
        assert!(
            response.starts_with("HTTP/1.1 4") || response.starts_with("HTTP/1.1 5"),
            "must be rejected, not served: {}",
            String::from_utf8_lossy(request)
        );
        assert!(
            !response.contains("200 OK"),
            "never200 for: {}",
            String::from_utf8_lossy(request)
        );
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        usize::try_from(metrics.snapshot().http_requests_rejected).expect("fits usize"),
        corpus.len(),
        "every rejection counts"
    );
    assert_eq!(metrics.snapshot().http_requests_proxied, 0);

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

/// Backend that answers the handshake with `status_line` (e.g. "101
/// Switching Protocols" or "200 Connection established") and then
/// echoes every raw byte it receives (A7/A8 tunnel shape).
async fn start_switch_echo_backend(status_line: &'static str) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind switch backend");
    let addr = listener.local_addr().expect("addr switch backend");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                // Reads the request head (the tests never send bodies).
                let mut buf = vec![0u8; 8192];
                let mut total = 0usize;
                loop {
                    match socket.read(&mut buf[total..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => total += n,
                    }
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if total == buf.len() {
                        return;
                    }
                }
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                );
                if socket.write_all(response.as_bytes()).await.is_err() {
                    return;
                }
                // Echo tunnel: every byte back.
                let mut buf = [0u8; 1024];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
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

/// Reads from `socket` until the head terminator, returning the head and
/// any bytes read past it.
async fn read_head_until_blank(socket: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
    use tokio::io::AsyncReadExt;
    let mut collected: Vec<u8> = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let n = tokio::time::timeout(WAIT, socket.read(&mut buf))
            .await
            .expect("head timeout")
            .expect("head read");
        assert!(n > 0, "EOF before the head terminator");
        collected.extend_from_slice(&buf[..n]);
        if let Some(end) = collected.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&collected[..end + 4]).into_owned();
            let rest = collected[end + 4..].to_vec();
            return (head, rest);
        }
    }
}

/// A7: an upgrade handshake (WebSocket shape) is forwarded and on `101`
/// the exchange becomes a raw bidirectional tunnel — bytes flow both
/// ways until close. The connection is consumed: never pooled.
#[tokio::test]
async fn upgrade_handshake_opens_a_bidirectional_tunnel() {
    let backend = start_switch_echo_backend("101 Switching Protocols").await;
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let metrics = Arc::new(Metrics::default());
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut socket = tokio::time::timeout(WAIT, tokio::net::TcpStream::connect(proxy_addr))
        .await
        .expect("connect timeout")
        .expect("proxy up");
    {
        use tokio::io::AsyncWriteExt;
        socket
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .expect("handshake write");
    }
    let (head, rest) = read_head_until_blank(&mut socket).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(head.to_lowercase().contains("upgrade: websocket"), "{head}");
    assert!(rest.is_empty(), "nothing tunneled yet: {rest:?}");

    // Tunnel: raw bytes to the backend and back.
    {
        use tokio::io::AsyncWriteExt;
        socket
            .write_all(b"ping-tunnel-bytes")
            .await
            .expect("tunnel write");
    }
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(WAIT, socket.read(&mut buf))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(
        &buf[..n],
        b"ping-tunnel-bytes",
        "the tunnel echoes both ways"
    );

    drop(socket);
    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

/// A8: CONNECT routes on its authority host and on backend `2xx` becomes
/// the same raw bidirectional tunnel.
#[tokio::test]
async fn connect_opens_a_raw_tunnel_on_2xx() {
    let backend = start_switch_echo_backend("200 Connection established").await;
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let metrics = Arc::new(Metrics::default());
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut socket = tokio::time::timeout(WAIT, tokio::net::TcpStream::connect(proxy_addr))
        .await
        .expect("connect timeout")
        .expect("proxy up");
    {
        use tokio::io::AsyncWriteExt;
        socket
            .write_all(b"CONNECT target:443 HTTP/1.1\r\nHost: target:443\r\n\r\n")
            .await
            .expect("connect write");
    }
    let (head, _) = read_head_until_blank(&mut socket).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");

    // Tunnel: a TLS-client-hello shape flows both ways.
    {
        use tokio::io::AsyncWriteExt;
        socket
            .write_all(b"tunneled-payload")
            .await
            .expect("tunnel write");
    }
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(WAIT, socket.read(&mut buf))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(
        &buf[..n],
        b"tunneled-payload",
        "the tunnel echoes both ways"
    );

    drop(socket);
    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_client_header_timeout_returns_408_and_counts() {
    let backend = start_http_backend().await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_millis(150),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    // Incomplete request head: the phase timeout must fire.
    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n")
        .await
        .expect("write");
    let mut buf = vec![0u8; 128];
    let n = tokio::time::timeout(WAIT, client.read(&mut buf))
        .await
        .expect("408 in time")
        .expect("read");
    let response = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(
        response.starts_with("HTTP/1.1 408"),
        "respuesta: {response}"
    );
    assert_eq!(metrics.snapshot().header_timeouts, 1);

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keepalive_wait_is_bounded_by_idle_timeout_not_the_header_one() {
    let backend = start_http_backend().await;
    let metrics = Arc::new(Metrics::default());
    // Header phase 150 ms, connection inactivity 1200 ms: the two bounds
    // differ so the test can tell which one closed the connection.
    let cfg = ResolvedListener::new(
        "web",
        "127.0.0.1:0".parse().expect("addr"),
        "api",
        backend,
        ProxyMode::Http,
        64,
        Duration::from_secs(2),
        Duration::from_millis(1200),
        Duration::from_millis(150),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .expect("first request");
    let first = read_one_response(&mut client).await;
    assert!(first.starts_with("HTTP/1.1 200"), "respuesta: {first}");

    // Idle longer than the header phase but inside the inactivity window:
    // the keep-alive connection must survive and serve the next request.
    tokio::time::sleep(Duration::from_millis(450)).await;
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .expect("second request");
    let second = read_one_response(&mut client).await;
    assert!(second.starts_with("HTTP/1.1 200"), "respuesta: {second}");
    assert_eq!(
        metrics.snapshot().header_timeouts,
        0,
        "time between keep-alive requests is inactivity, not a header-phase failure"
    );

    // Past the inactivity window the proxy closes the connection silently:
    // a keep-alive client that went away must never receive a 408.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut buf = [0u8; 64];
    let read = tokio::time::timeout(WAIT, client.read(&mut buf))
        .await
        .expect("close in time")
        .expect("read");
    assert_eq!(read, 0, "the idle connection must be closed by the proxy");
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.header_timeouts, 0);
    assert_eq!(
        snapshot.idle_timeouts, 1,
        "one idle close, counted as inactivity"
    );

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_server_header_timeout_returns_504() {
    let backend = start_silent_backend().await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_millis(200),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let response = send_and_read(
        proxy_addr,
        b"GET /x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 504"),
        "respuesta: {response}"
    );
    assert_eq!(metrics.snapshot().header_timeouts, 1);

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_max_stream_duration_cuts_the_exchange_with_504() {
    // B-H11/B-E12: the total exchange cap fires even while every
    // per-phase timeout would still wait (duration ≠ inactivity, Q5).
    let backend = start_silent_backend().await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(30),
    )
    .with_max_stream_duration(Duration::from_millis(200));
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let start = std::time::Instant::now();
    let response = send_and_read(
        proxy_addr,
        b"GET /x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 504"),
        "respuesta: {response}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "the cap must fire before the phase timeouts: {:?}",
        start.elapsed()
    );

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_client_abort_cancels_upstream_promptly() {
    // A19: the mid-body client abort must cancel the upstream
    // instantly (the backend sees the close), without waiting for the idle timeout (10s).
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept backend");
        let mut buf = vec![0u8; 4096];
        // Reads the head and part of the body; the premature close is the cancel.
        let _ = socket.read(&mut buf).await;
        let _ = socket.read(&mut buf).await;
        let mut tx = Some(closed_tx);
        loop {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    if let Some(tx) = tx.take() {
                        let _ = tx.send(());
                    }
                    return;
                }
                Ok(_) => {}
            }
        }
    });

    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    // high idle: the close cannot come from the timeout, it must be the abort.
    let mut cfg = cfg;
    cfg.idle_timeout = Duration::from_secs(10);
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    let head = b"POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\n\r\n";
    client.write_all(head).await.expect("write head");
    client
        .write_all(&[0xAB; 10])
        .await
        .expect("partial body write");
    drop(client); // mid-body abort

    // The backend must observe the upstream connection close promptly.
    tokio::time::timeout(Duration::from_secs(2), closed_rx)
        .await
        .expect("the client abort must cancel the upstream immediately")
        .expect("backend close signal");

    common::wait_for_counter("connections_active", 0, || {
        metrics.snapshot().connections_active
    })
    .await;
    assert_eq!(
        metrics.snapshot().connections_active,
        0,
        "no task leaks after the abort"
    );

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_response_without_framing_is_eof_delimited() {
    // HTTP/1.0-style backend: response without Content-Length → body until EOF.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil-eof")
                .await;
        }
    });

    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let response = send_and_read(proxy_addr, b"GET /x HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(response.contains("until-eof"), "response: {response}");

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expect_100_continue_releases_client_and_streams_body() {
    let backend = start_http_backend().await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    let body = "hello";
    let head = format!(
        "POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
        body.len()
    );
    client.write_all(head.as_bytes()).await.expect("write head");

    // The real interim response releases the client: without it the client
    // waits forever and the body never flows (deadlock by timeout).
    let (interim, _) = read_head_exact(&mut client).await;
    assert_eq!(
        interim, "HTTP/1.1 100 Continue\r\n\r\n",
        "the client must receive the interim response before sending the body"
    );

    client.write_all(body.as_bytes()).await.expect("write body");
    let (final_head, carry) = read_head_exact(&mut client).await;
    assert!(
        final_head.starts_with("HTTP/1.1 200 OK"),
        "final response: {final_head:?}"
    );
    let (echoed, extra) = read_body_bytes(&mut client, carry, body.len()).await;
    assert_eq!(
        echoed, body,
        "the body must reach the backend byte for byte"
    );
    assert!(extra.is_empty(), "nothing past the body: {extra:?}");

    drop(client);
    common::wait_for_counter("http_requests_proxied", 1, || {
        metrics.snapshot().http_requests_proxied
    })
    .await;
    assert_eq!(metrics.snapshot().http_requests_rejected, 0);

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interim_1xx_is_forwarded_and_never_desyncs_keepalive() {
    let backend = start_scripted_backend(
        vec![
            // Interim then final: the interim must never be mistaken for
            // the final response, or the 200 stays queued for the next
            // exchange.
            b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                .to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nbye".to_vec(),
        ],
        true,
    )
    .await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    let get = b"GET /x HTTP/1.1\r\nHost: t\r\n\r\n";

    // Exchange 1: interim forwarded first, then the real final response.
    client.write_all(get).await.expect("write 1");
    let (interim, _) = read_head_exact(&mut client).await;
    assert_eq!(
        interim,
        "HTTP/1.1 103 Early Hints\r\nLink: </s.css>\r\n\r\n"
    );
    let (final_head, carry) = read_head_exact(&mut client).await;
    assert!(
        final_head.starts_with("HTTP/1.1 200 OK"),
        "final head: {final_head:?}"
    );
    let (body, extra) = read_body_bytes(&mut client, carry, 2).await;
    assert_eq!(body, "ok");
    assert!(extra.is_empty(), "nothing past the body: {extra:?}");

    // Exchange 2 on the SAME client connection: it must get its own
    // response — not the stale one left over from the interim handling.
    client.write_all(get).await.expect("write 2");
    let (second_head, carry) = read_head_exact(&mut client).await;
    assert!(
        second_head.starts_with("HTTP/1.1 200 OK"),
        "second head: {second_head:?}"
    );
    let (body, extra) = read_body_bytes(&mut client, carry, 3).await;
    assert_eq!(
        body, "bye",
        "the second exchange must never receive the first response (desync)"
    );
    assert!(extra.is_empty(), "nothing past the body: {extra:?}");

    drop(client);
    common::wait_for_counter("http_requests_proxied", 2, || {
        metrics.snapshot().http_requests_proxied
    })
    .await;

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backend_redundant_100_is_consumed_exactly_once() {
    // The backend answers with its own `100 Continue` before the final
    // response. Since the proxy already released the client with its own
    // interim, the backend's must be consumed, never duplicated downstream.
    let backend = start_scripted_backend(
        vec![
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nxyz"
                .to_vec(),
        ],
        true,
    )
    .await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    let head = "POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n";
    client.write_all(head.as_bytes()).await.expect("write head");

    let (interim, _) = read_head_exact(&mut client).await;
    assert_eq!(interim, "HTTP/1.1 100 Continue\r\n\r\n");
    client.write_all(b"xyz").await.expect("write body");

    // Exactly one interim: the next head must be the final response.
    let (final_head, carry) = read_head_exact(&mut client).await;
    assert!(
        final_head.starts_with("HTTP/1.1 200 OK"),
        "the backend's redundant 100 must be consumed, not forwarded: {final_head:?}"
    );
    let (body, extra) = read_body_bytes(&mut client, carry, 3).await;
    assert_eq!(body, "xyz");
    assert!(extra.is_empty(), "nothing past the body: {extra:?}");

    drop(client);
    common::wait_for_counter("http_requests_proxied", 1, || {
        metrics.snapshot().http_requests_proxied
    })
    .await;

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsupported_expectation_is_rejected_with_417() {
    let backend = start_http_backend().await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let response = send_and_read(
        proxy_addr,
        b"GET /x HTTP/1.1\r\nHost: t\r\nExpect: the-unexpected\r\n\r\n",
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 417"),
        "unsupported expectations must be refused explicitly: {response}"
    );
    let date = header_value(&response, "date").expect("a local 417 carries Date");
    common::assert_http_date(&date);
    assert_eq!(
        response
            .lines()
            .filter(|line| line.to_ascii_lowercase().starts_with("date:"))
            .count(),
        1,
        "exactly one Date: {response}"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(metrics.snapshot().http_requests_rejected, 1);

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversent_backend_bytes_are_never_forwarded_or_pooled() {
    // The backend sends bytes past the end of the declared body ("XX"
    // after `Content-Length: 2`). They must never reach the client, and
    // the connection must be dropped instead of pooled (A16 contract: a
    // pooled connection is byte-aligned at a message boundary). If it were
    // pooled, the second exchange could consume the stale "XX" and desync.
    let backend = start_scripted_backend(
        vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokXX".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nbye".to_vec(),
        ],
        false,
    )
    .await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    let get = b"GET /x HTTP/1.1\r\nHost: t\r\n\r\n";

    client.write_all(get).await.expect("write 1");
    let (head, carry) = read_head_exact(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "head: {head:?}");
    let (body, extra) = read_body_bytes(&mut client, carry, 2).await;
    assert_eq!(body, "ok");
    assert!(
        extra.is_empty(),
        "bytes past the body must never be forwarded to the client: {extra:?}"
    );

    // The second exchange must get a clean, freshly-dialed connection and
    // its own response byte for byte.
    client.write_all(get).await.expect("write 2");
    let (head2, carry2) = read_head_exact(&mut client).await;
    assert!(head2.starts_with("HTTP/1.1 200 OK"), "head 2: {head2:?}");
    let (body2, extra2) = read_body_bytes(&mut client, carry2, 3).await;
    assert_eq!(body2, "bye");
    assert!(extra2.is_empty(), "nothing past body 2: {extra2:?}");

    drop(client);
    common::wait_for_counter("backend_connections_discarded", 1, || {
        metrics.snapshot().backend_connections_discarded
    })
    .await;
    let snap = metrics.snapshot();
    assert_eq!(
        snap.backend_connections_opened, 2,
        "the polluted connection must be dropped and a new one dialed (never reused)"
    );
    assert_eq!(
        snap.backend_connections_reused, 0,
        "a connection holding bytes past the message must never return to the pool"
    );
    assert_eq!(
        snap.backend_connections_discarded, 1,
        "the drop must be counted exactly once so operators can alert on it (the clean second exchange must not count)"
    );

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_log_records_parsed_and_unparsed_requests() {
    let backend = start_http_backend().await;
    let metrics = Arc::new(Metrics::default());
    let (log, mut entries) = eqproxy_net::AccessLog::channel(Arc::clone(&metrics));
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .with_access(Arc::clone(&log));
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    client
        .write_all(
            b"GET /hello?token=secret HTTP/1.1\r\nHost: example.test\r\nUser-Agent: curl/8.7\r\n\r\n",
        )
        .await
        .expect("write");
    let response = read_one_response(&mut client).await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response:?}");

    let entry = tokio::time::timeout(WAIT, entries.recv())
        .await
        .expect("entry in time")
        .expect("entry");
    assert_eq!(entry.listener, "web");
    assert_eq!(entry.protocol, eqproxy_net::ClientProtocol::Http1);
    assert_eq!(entry.method, "GET");
    assert_eq!(entry.path, "/hello", "the query string is never logged");
    assert_eq!(entry.host, "example.test");
    assert_eq!(entry.status, 200);
    assert_eq!(entry.backend.as_deref(), Some("api"));
    assert_eq!(entry.server, Some(backend.to_string()));
    assert_eq!(entry.user_agent.as_deref(), Some("curl/8.7"));
    assert_eq!(entry.bytes, Some(0));
    assert!(
        !format!("{entry:?}").contains("secret"),
        "no query in the entry"
    );

    // A request whose head never parses is still one line, with `-` fields.
    client
        .write_all(b"BROKEN\r\n\r\n")
        .await
        .expect("write broken");
    let _ = read_one_response(&mut client).await;
    let rejected = tokio::time::timeout(WAIT, entries.recv())
        .await
        .expect("rejected entry in time")
        .expect("rejected entry");
    assert_eq!(rejected.status, 400);
    assert_eq!(rejected.method, "-");
    assert_eq!(rejected.path, "-");
    assert_eq!(rejected.backend, None);
    assert_eq!(log.dropped(), 0);

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve stops")
        .expect("serve");
}

fn gzip_for_trailers() -> eqproxy_net::compression::ResolvedCompression {
    eqproxy_net::compression::ResolvedCompression::new(
        true,
        false,
        6,
        5,
        0,
        &["text/plain".to_owned()],
    )
    .expect("gzip compression settings")
}

/// Real chunked origin that emits a small body followed by `trailers`
/// generated lines. It never stores the whole section: the proxy must cut it.
async fn start_trailer_backend(trailers: usize, padding: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind trailer backend");
    let addr = listener.local_addr().expect("trailer backend addr");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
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
                if socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                          Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                          4\r\nbody\r\n0\r\n",
                    )
                    .await
                    .is_err()
                {
                    return;
                }
                for index in 0..trailers {
                    let mut line = format!("x-trailer-{index}: ");
                    line.push_str(&"x".repeat(padding));
                    line.push_str("\r\n");
                    if socket.write_all(line.as_bytes()).await.is_err() {
                        return;
                    }
                }
                let _ = socket.write_all(b"\r\n").await;
            });
        }
    });
    addr
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compressed_h1_trailer_section_is_cut_at_the_budget() {
    // Keep each line below MAX_LINE_BYTES (8 KiB): the budget, not the
    // per-line parser, must be what stops this section.
    let backend = start_trailer_backend(100_000, 8 * 1024 - 64).await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .with_compression(gzip_for_trailers());
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    client
        .write_all(
            b"GET /trailers HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write GET");
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
        .await
        .expect("the proxy must cut and close the exchange");
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "the committed response head must remain visible: {text:?}"
    );
    common::wait_for_counter("trailer_limit_exceeded", 1, || {
        metrics.trailer_limit_exceeded()
    })
    .await;

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve stops")
        .expect("serve");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_trailer_section_still_crosses_compression() {
    let backend = start_trailer_backend(2, 8).await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .with_compression(gzip_for_trailers());
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    client
        .write_all(
            b"GET /trailers HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write GET");
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
        .await
        .expect("the normal response must finish")
        .expect("read normal response");
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "head: {text:?}");
    assert_eq!(metrics.trailer_limit_exceeded(), 0);

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve stops")
        .expect("serve");
}

#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_trailer_over_budget_is_a_client_error() {
    let backend = start_http_backend().await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let mut request = b"POST /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nbody\r\n0\r\n".to_vec();
    for index in 0..129 {
        request.extend_from_slice(format!("x-trailer-{index}: v\r\n").as_bytes());
    }
    request.extend_from_slice(b"\r\n");
    let response = send_and_read(proxy_addr, &request).await;
    assert!(
        response.starts_with("HTTP/1.1 400"),
        "the request trailer budget must be an explicit 400: {response:?}"
    );
    assert_eq!(metrics.trailer_limit_exceeded(), 1);

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve stops")
        .expect("serve");
}

/// Backend that records every request head it receives (through the
/// `\r\n\r\n` terminator) and answers an empty `200`, so a test can assert
/// exactly what the origin saw — and whether it was dialed at all.
async fn start_recording_backend() -> (SocketAddr, Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind recorder");
    let addr = listener.local_addr().expect("addr recorder");
    let recorded: Arc<std::sync::Mutex<Vec<Vec<u8>>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&recorded);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                loop {
                    let mut total = 0usize;
                    let head_end = loop {
                        match socket.read(&mut buf[total..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => total += n,
                        }
                        if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        if total == buf.len() {
                            return;
                        }
                    };
                    recorded
                        .lock()
                        .expect("recorded lock")
                        .push(buf[..head_end].to_vec());
                    if socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    if buf[..head_end].windows(7).any(|w| w == b"close\r\n") {
                        return;
                    }
                }
            });
        }
    });
    (addr, seen)
}

/// EXT-M-02: the origin's hop-by-hop fields never cross the proxy. The
/// origin's `Connection` (and every field it nominates), `Keep-Alive`,
/// `Proxy-Connection`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`,
/// `Trailer` and `Upgrade` are removed before the head is forwarded. An
/// HTTP/1.1 close needs no field (the proxy ends the exchange by closing the
/// socket), so the client sees no `Connection` at all. End-to-end headers and
/// the body are untouched.
#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn origin_hop_by_hop_fields_never_reach_the_client() {
    let backend = start_scripted_backend(
        vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive, X-Hop\r\nX-Hop: secret\r\nKeep-Alive: timeout=5\r\nProxy-Connection: keep-alive\r\nProxy-Authenticate: Basic\r\nProxy-Authorization: Basic\r\nTE: trailers\r\nTrailer: x-trailer\r\nUpgrade: h2c\r\nX-Keep: yes\r\n\r\nok"
                .to_vec(),
        ],
        false,
    )
    .await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let response = send_and_read(
        proxy_addr,
        b"GET /hop HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "response: {response:?}"
    );
    assert_eq!(
        header_value(&response, "x-keep").as_deref(),
        Some("yes"),
        "an end-to-end header must survive: {response:?}"
    );
    // The client asked for `Connection: close` and the proxy closes the
    // socket; it does not forward the origin's option nor synthesize its own
    // (HTTP/1.1 needs no field to close). Nothing hop-by-hop reaches it.
    assert_eq!(
        header_value(&response, "connection"),
        None,
        "no connection option may reach the client: {response:?}"
    );
    for forbidden in [
        "x-hop",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
    ] {
        assert!(
            header_value(&response, forbidden).is_none(),
            "{forbidden} reached the client: {response:?}"
        );
    }
    assert!(
        !response.to_ascii_lowercase().contains("keep-alive"),
        "the origin's Connection value leaked: {response:?}"
    );
    assert!(
        response.ends_with("\r\n\r\nok"),
        "the body must be untouched: {response:?}"
    );

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

/// EXT-M-05: a non-UTF-8 field value cannot be represented in the rule
/// engine's text form, so it is refused explicitly (400) before the origin is
/// dialed — never truncated into U+FFFD and never forwarded with a divergent
/// value. No panic, no silent recoding.
#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_utf8_header_value_is_refused_before_the_origin() {
    let (backend, seen) = start_recording_backend().await;
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let response = send_and_read(
        proxy_addr,
        b"GET /bad HTTP/1.1\r\nHost: t\r\nX-Tenant: \xff\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 400"),
        "a non-UTF-8 field value must be an explicit 400: {response:?}"
    );
    assert_eq!(
        seen.lock().expect("recorded lock").len(),
        0,
        "the origin must never receive a value the rules could not evaluate"
    );

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}

/// EXT-M-14: `MAX_LINE_BYTES` bounds every header line, not just chunk lines.
/// A line at exactly the limit parses and is proxied; one byte more is refused
/// with the documented 431 before the head is assigned to a request.
#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn header_line_bound_applies_at_the_exact_limit() {
    // A dedicated origin whose head buffer is larger than the fixture: the
    // bound under test is the proxy parser's, not the test backend's buffer.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind big backend");
    let backend = listener.local_addr().expect("addr big backend");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let mut total = 0usize;
                    let head_end = loop {
                        match socket.read(&mut buf[total..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => total += n,
                        }
                        if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    if socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    if buf[..head_end].windows(7).any(|w| w == b"close\r\n") {
                        return;
                    }
                }
            });
        }
    });
    let metrics = Arc::new(Metrics::default());
    let cfg = http_listener_cfg(
        "127.0.0.1:0".parse().expect("addr"),
        backend,
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let (proxy_addr, handle, serve) = start_proxy(cfg, Arc::clone(&metrics)).await;

    let name = "x-long: ";
    let exact_value = "a".repeat(MAX_LINE_BYTES - name.len());
    let exact =
        format!("GET /big HTTP/1.1\r\nHost: t\r\n{name}{exact_value}\r\nConnection: close\r\n\r\n");
    assert_eq!(
        exact.split("\r\n").nth(2).expect("header line").len(),
        MAX_LINE_BYTES,
        "the fixture must sit exactly on the boundary"
    );
    let over_value = "a".repeat(MAX_LINE_BYTES - name.len() + 1);
    let over =
        format!("GET /big HTTP/1.1\r\nHost: t\r\n{name}{over_value}\r\nConnection: close\r\n\r\n");

    let response = send_and_read(proxy_addr, over.as_bytes()).await;
    assert!(
        response.starts_with("HTTP/1.1 431"),
        "one byte over the header-line bound must be a 431: {response:?}"
    );

    let response = send_and_read(proxy_addr, exact.as_bytes()).await;
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "a header line at the bound must still parse: {response:?}"
    );

    handle.trigger();
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve finishes")
        .expect("serve task without panic");
}
