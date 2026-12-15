//! HTTP response cache E2E journeys (B-N7/H1, ADR-0034) with real sockets.
//!
//! The origin is a real TCP server with programmable routes; "served from
//! the cache" is a fact about the socket (the origin saw one request), not
//! a mock. Every H1 guarantee has a journey: session isolation, `Set-Cookie`
//! exclusion, `Vary` variants, `ETag`/`304` revalidation, the cache lock,
//! disk persistence across a restart, and the admin inventory.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use eqproxy_core::Metrics;
use eqproxy_core::shutdown;
use eqproxy_net::{
    BoundProxy, Cache, CacheSettings, ProxyMode, ResolvedBackend, ResolvedListener, ResolvedServer,
    bind, cache,
};

const WAIT: Duration = Duration::from_secs(10);

/// Chunked origin body for the assembly-budget journeys: 512 frames of
/// 16 KiB, 8 MiB in total — eight times the smallest cache memory budget.
const CHUNKED_CHUNK_BYTES: usize = 16 * 1024;
const CHUNKED_CHUNKS: usize = 512;
static CHUNKED_PAYLOAD: [u8; CHUNKED_CHUNK_BYTES] = [b'c'; CHUNKED_CHUNK_BYTES];

/// Programmable origin route.
#[derive(Clone)]
struct Behavior {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    etag: Option<String>,
    delay: Duration,
    /// Extra headers the origin attaches only to a `304`.
    revalidate_headers: Vec<(String, String)>,
}

impl Behavior {
    fn ok(body: &str) -> Self {
        Self {
            status: 200,
            headers: vec![
                ("content-type".to_owned(), "text/plain".to_owned()),
                ("content-length".to_owned(), body.len().to_string()),
                // A versioned origin banner the product must replace, cached
                // or not.
                ("server".to_owned(), "nginx/1.24.0".to_owned()),
            ],
            body: body.as_bytes().to_vec(),
            etag: None,
            delay: Duration::ZERO,
            revalidate_headers: Vec::new(),
        }
    }
}

struct Origin {
    addr: SocketAddr,
    dials: Arc<AtomicUsize>,
    /// Requests per path.
    path_hits: Arc<Mutex<HashMap<String, usize>>>,
    /// `If-None-Match` values the origin saw, in order.
    conditionals: Arc<Mutex<Vec<String>>>,
    behaviors: Arc<Mutex<HashMap<String, Behavior>>>,
}

impl Origin {
    fn dials(&self) -> usize {
        self.dials.load(Ordering::Relaxed)
    }

    fn hits(&self, path: &str) -> usize {
        self.path_hits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    fn set_body(&self, path: &str, body: &str, etag: Option<&str>) {
        let mut behaviors = self
            .behaviors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(behavior) = behaviors.get_mut(path) {
            behavior.body = body.as_bytes().to_vec();
            behavior.etag = etag.map(str::to_owned);
            for (name, value) in &mut behavior.headers {
                if name == "content-length" {
                    *value = body.len().to_string();
                }
            }
        }
    }
}

fn head_value(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim().eq_ignore_ascii_case(name)).then(|| value.trim().to_owned())
    })
}

fn head_path(head: &str) -> String {
    head.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_owned()
}

/// Real TCP origin: programmable per-path responses with `ETag`/`304`
/// support, per-path counters and conditional-header recording.
#[allow(clippy::too_many_lines)]
async fn start_origin() -> Origin {
    let behaviors: Arc<Mutex<HashMap<String, Behavior>>> = Arc::new(Mutex::new(HashMap::from([
        (
            "/static".to_owned(),
            Behavior {
                etag: Some("\"v1\"".to_owned()),
                ..Behavior::ok("static-body-v1")
            },
        ),
        (
            "/login".to_owned(),
            Behavior {
                status: 200,
                headers: vec![
                    ("content-type".to_owned(), "text/plain".to_owned()),
                    ("content-length".to_owned(), "5".to_owned()),
                    ("set-cookie".to_owned(), "session=abc; Path=/".to_owned()),
                ],
                body: b"login".to_vec(),
                etag: None,
                delay: Duration::ZERO,
                revalidate_headers: Vec::new(),
            },
        ),
        (
            "/auth-headers".to_owned(),
            Behavior {
                status: 200,
                headers: vec![
                    ("content-type".to_owned(), "text/plain".to_owned()),
                    (
                        "www-authenticate".to_owned(),
                        "Basic realm=\"private\"".to_owned(),
                    ),
                    (
                        "proxy-authenticate".to_owned(),
                        "Basic realm=\"proxy\"".to_owned(),
                    ),
                ],
                body: b"auth".to_vec(),
                etag: None,
                delay: Duration::ZERO,
                revalidate_headers: Vec::new(),
            },
        ),
        (
            "/vary".to_owned(),
            Behavior {
                status: 200,
                headers: vec![("vary".to_owned(), "accept-language".to_owned())],
                body: Vec::new(),
                etag: None,
                delay: Duration::ZERO,
                revalidate_headers: Vec::new(),
            },
        ),
        (
            "/slow".to_owned(),
            Behavior {
                delay: Duration::from_millis(300),
                ..Behavior::ok("slow-body")
            },
        ),
        (
            "/nostore".to_owned(),
            Behavior {
                status: 200,
                headers: vec![
                    ("content-type".to_owned(), "text/plain".to_owned()),
                    ("cache-control".to_owned(), "no-store".to_owned()),
                ],
                body: b"nostore".to_vec(),
                etag: None,
                delay: Duration::ZERO,
                revalidate_headers: Vec::new(),
            },
        ),
        (
            "/flaky".to_owned(),
            Behavior {
                status: 500,
                headers: vec![("content-length".to_owned(), "5".to_owned())],
                body: b"error".to_vec(),
                etag: None,
                delay: Duration::ZERO,
                revalidate_headers: Vec::new(),
            },
        ),
        (
            "/poison".to_owned(),
            Behavior {
                status: 200,
                headers: vec![
                    ("content-type".to_owned(), "text/plain".to_owned()),
                    ("cache-control".to_owned(), "max-age=60".to_owned()),
                ],
                body: b"poison-body".to_vec(),
                etag: Some("\"p1\"".to_owned()),
                delay: Duration::ZERO,
                revalidate_headers: vec![
                    ("set-cookie".to_owned(), "leak=1; Path=/".to_owned()),
                    ("cache-control".to_owned(), "private".to_owned()),
                    ("x-audit-304".to_owned(), "yes".to_owned()),
                ],
            },
        ),
        (
            "/poison-sticky".to_owned(),
            Behavior {
                status: 200,
                headers: vec![
                    ("content-type".to_owned(), "text/plain".to_owned()),
                    ("cache-control".to_owned(), "max-age=60".to_owned()),
                ],
                body: b"poison-body".to_vec(),
                etag: Some("\"pst1\"".to_owned()),
                delay: Duration::ZERO,
                revalidate_headers: vec![
                    ("set-cookie".to_owned(), "leak=1; Path=/".to_owned()),
                    ("cache-control".to_owned(), "private".to_owned()),
                    ("x-audit-304".to_owned(), "yes".to_owned()),
                ],
            },
        ),
        (
            // Same revocation, slow enough for a second client to become a
            // cache-lock waiter while the owner is at the origin.
            "/poison-slow".to_owned(),
            Behavior {
                status: 200,
                headers: vec![
                    ("content-type".to_owned(), "text/plain".to_owned()),
                    ("cache-control".to_owned(), "max-age=60".to_owned()),
                ],
                body: b"poison-body".to_vec(),
                etag: Some("\"ps1\"".to_owned()),
                delay: Duration::from_millis(250),
                revalidate_headers: vec![
                    ("set-cookie".to_owned(), "leak=1; Path=/".to_owned()),
                    ("cache-control".to_owned(), "private".to_owned()),
                    ("x-audit-304".to_owned(), "yes".to_owned()),
                ],
            },
        ),
        (
            // Exactly the smallest cache memory budget (1 MiB) declared with
            // `Content-Length`: the assembled entry weighs more than its body
            // (headers + accounting overhead), so it can never fit and must
            // not be stored (EXT-M-13).
            "/big".to_owned(),
            Behavior {
                status: 200,
                headers: vec![
                    ("content-type".to_owned(), "text/plain".to_owned()),
                    ("cache-control".to_owned(), "max-age=60".to_owned()),
                ],
                body: vec![b'a'; 1024 * 1024],
                etag: None,
                delay: Duration::ZERO,
                revalidate_headers: Vec::new(),
            },
        ),
        (
            "/cors-origin".to_owned(),
            Behavior {
                status: 200,
                headers: vec![
                    ("content-type".to_owned(), "text/plain".to_owned()),
                    ("access-control-allow-origin".to_owned(), "*".to_owned()),
                    ("cache-control".to_owned(), "max-age=60".to_owned()),
                ],
                body: b"cors-body".to_vec(),
                etag: None,
                delay: Duration::ZERO,
                revalidate_headers: Vec::new(),
            },
        ),
        (
            "/vary-change".to_owned(),
            Behavior {
                status: 200,
                headers: vec![
                    ("content-type".to_owned(), "text/plain".to_owned()),
                    ("cache-control".to_owned(), "max-age=60".to_owned()),
                    ("vary".to_owned(), "accept-language".to_owned()),
                ],
                body: b"vary-body".to_vec(),
                etag: Some("\"vc1\"".to_owned()),
                delay: Duration::ZERO,
                revalidate_headers: vec![("vary".to_owned(), "accept-encoding".to_owned())],
            },
        ),
    ])));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    let dials = Arc::new(AtomicUsize::new(0));
    let path_hits = Arc::new(Mutex::new(HashMap::new()));
    let conditionals = Arc::new(Mutex::new(Vec::new()));
    let task_dials = Arc::clone(&dials);
    let task_hits = Arc::clone(&path_hits);
    let task_conditionals = Arc::clone(&conditionals);
    let task_behaviors = Arc::clone(&behaviors);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            task_dials.fetch_add(1, Ordering::Relaxed);
            let hits = Arc::clone(&task_hits);
            let conditionals = Arc::clone(&task_conditionals);
            let behaviors = Arc::clone(&task_behaviors);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let Ok(read) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    head.extend_from_slice(&chunk[..read]);
                    if head.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let head_text = String::from_utf8_lossy(&head).into_owned();
                let path = head_path(&head_text);
                hits.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entry(path.clone())
                    .and_modify(|count| *count += 1)
                    .or_insert(1);
                let seen = hits
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&path)
                    .copied()
                    .unwrap_or(0);
                if let Some(value) = head_value(&head_text, "if-none-match") {
                    conditionals
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(value);
                }
                let behavior = behaviors
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&path)
                    .cloned()
                    .unwrap_or_else(|| Behavior::ok("default"));
                if !behavior.delay.is_zero() {
                    tokio::time::sleep(behavior.delay).await;
                }
                // Deliberately broken origin: after the first 200, every
                // request gets a 304, including the proxy's unconditional
                // retry. The proxy must answer 502, not forward the 304.
                if path == "/poison-sticky" && seen >= 2 {
                    let etag = behavior.etag.clone().unwrap_or_default();
                    let mut reply = format!("HTTP/1.1 304 Not Modified\r\netag: {etag}\r\n");
                    for (name, value) in &behavior.revalidate_headers {
                        write!(reply, "{name}: {value}\r\n")
                            .expect("writing into a String cannot fail");
                    }
                    reply.push_str("content-length: 0\r\n\r\n");
                    let _ = socket.write_all(reply.as_bytes()).await;
                    let _ = socket.shutdown().await;
                    return;
                }
                // Conditional request against a matching ETag: 304 with the
                // validators, no body — the exact exchange the proxy must
                // turn into a refresh instead of a download.
                let inm = head_value(&head_text, "if-none-match");
                if let (Some(inm), Some(etag)) = (inm, behavior.etag.clone())
                    && cache::client_fresh(&inm, Some(&etag))
                {
                    let mut reply = format!("HTTP/1.1 304 Not Modified\r\netag: {etag}\r\n");
                    for (name, value) in &behavior.revalidate_headers {
                        write!(reply, "{name}: {value}\r\n")
                            .expect("writing into a String cannot fail");
                    }
                    reply.push_str("content-length: 0\r\n\r\n");
                    let _ = socket.write_all(reply.as_bytes()).await;
                    let _ = socket.shutdown().await;
                    return;
                }
                // Conditional request against a matching ETag: 304 with the
                // validators, no body — the exact exchange the proxy must
                // turn into a refresh instead of a download.
                let inm = head_value(&head_text, "if-none-match");
                if let (Some(inm), Some(etag)) = (inm, behavior.etag.clone())
                    && cache::client_fresh(&inm, Some(&etag))
                {
                    let mut reply = format!("HTTP/1.1 304 Not Modified\r\netag: {etag}\r\n");
                    for (name, value) in &behavior.revalidate_headers {
                        write!(reply, "{name}: {value}\r\n")
                            .expect("writing into a String cannot fail");
                    }
                    reply.push_str("content-length: 0\r\n\r\n");
                    let _ = socket.write_all(reply.as_bytes()).await;
                    let _ = socket.shutdown().await;
                    return;
                }
                // An 8 MiB chunked body, written frame by frame so the
                // origin itself never holds it: the cache must stream it
                // (no `Content-Length` to assemble) even though it is eight
                // times the configured budget, and the client must receive
                // every byte (EXT-M-13).
                if path == "/chunked-large" {
                    let reply = b"HTTP/1.1 200 test\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\ncache-control: max-age=60\r\n\r\n";
                    if socket.write_all(reply).await.is_err() {
                        return;
                    }
                    let frame = format!("{CHUNKED_CHUNK_BYTES:x}\r\n");
                    for _ in 0..CHUNKED_CHUNKS {
                        if socket.write_all(frame.as_bytes()).await.is_err()
                            || socket.write_all(&CHUNKED_PAYLOAD).await.is_err()
                            || socket.write_all(b"\r\n").await.is_err()
                        {
                            return;
                        }
                    }
                    let _ = socket.write_all(b"0\r\n\r\n").await;
                    let _ = socket.shutdown().await;
                    return;
                }
                // `/vary` answers in the client's language: the proxy must
                // key the variants, not the path alone.
                let mut body = behavior.body.clone();
                let mut headers = behavior.headers.clone();
                if path == "/vary" {
                    let lang = head_value(&head_text, "accept-language").unwrap_or_default();
                    body = format!("lang={lang}").into_bytes();
                    headers.push(("content-length".to_owned(), body.len().to_string()));
                }
                if let Some(etag) = &behavior.etag {
                    headers.push(("etag".to_owned(), etag.clone()));
                }
                let mut reply = format!("HTTP/1.1 {} test\r\n", behavior.status).into_bytes();
                for (name, value) in &headers {
                    reply.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
                }
                if !headers.iter().any(|(n, _)| n == "content-length") {
                    reply.extend_from_slice(
                        format!("content-length: {}\r\n", body.len()).as_bytes(),
                    );
                }
                reply.extend_from_slice(b"\r\n");
                reply.extend_from_slice(&body);
                let _ = socket.write_all(&reply).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Origin {
        addr,
        dials,
        path_hits,
        conditionals,
        behaviors,
    }
}

fn cache_settings(listener: &str) -> CacheSettings {
    CacheSettings {
        listener: listener.to_owned(),
        ..CacheSettings::test_defaults()
    }
}

async fn start_proxy(
    origin: SocketAddr,
    cache: CacheSettings,
) -> (
    SocketAddr,
    Arc<Metrics>,
    shutdown::ShutdownHandle,
    tokio::task::JoinHandle<()>,
) {
    start_proxy_with(origin, cache, None).await
}

async fn start_proxy_with(
    origin: SocketAddr,
    cache: CacheSettings,
    backend: Option<Arc<ResolvedBackend>>,
) -> (
    SocketAddr,
    Arc<Metrics>,
    shutdown::ShutdownHandle,
    tokio::task::JoinHandle<()>,
) {
    let (addr, metrics, _cache, handle, serve) =
        start_proxy_with_cache(origin, cache, backend).await;
    (addr, metrics, handle, serve)
}

async fn start_proxy_with_cache(
    origin: SocketAddr,
    cache: CacheSettings,
    backend: Option<Arc<ResolvedBackend>>,
) -> (
    SocketAddr,
    Arc<Metrics>,
    Arc<Cache>,
    shutdown::ShutdownHandle,
    tokio::task::JoinHandle<()>,
) {
    start_cached_proxy(origin, cache, backend, None).await
}

/// The cache proxy with response compression enabled: the pair whose
/// interaction this file has to prove can never corrupt a stored entry.
async fn start_compressing_proxy(
    origin: SocketAddr,
    cache: CacheSettings,
) -> (
    SocketAddr,
    Arc<Metrics>,
    Arc<Cache>,
    shutdown::ShutdownHandle,
    tokio::task::JoinHandle<()>,
) {
    start_cached_proxy(origin, cache, None, Some(gzip_and_brotli())).await
}

fn gzip_and_brotli() -> eqproxy_net::compression::ResolvedCompression {
    eqproxy_net::compression::ResolvedCompression::new(
        true,
        true,
        6,
        5,
        1024,
        &["text/plain".to_owned()],
    )
    .expect("gzip+brotli settings")
}

/// Payload of a `chunked` response body: the compressor's output arrives
/// framed, so decoding it starts by removing the framing (strictly: a
/// malformed section fails the test instead of silently truncating).
fn dechunk(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let line_end = rest
            .windows(2)
            .position(|window| window == b"\r\n")
            .expect("chunk size line");
        let line = std::str::from_utf8(&rest[..line_end]).expect("ascii chunk size");
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("0").trim(), 16)
            .expect("hex chunk size");
        rest = &rest[line_end + 2..];
        if size == 0 {
            return out;
        }
        assert!(rest.len() >= size + 2, "chunk data is truncated");
        out.extend_from_slice(&rest[..size]);
        assert_eq!(&rest[size..size + 2], b"\r\n", "chunk data terminator");
        rest = &rest[size + 2..];
    }
}

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    use std::io::Read as _;
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_end(&mut out)
        .expect("the gzip member decodes");
    out
}

fn unbrotli(bytes: &[u8]) -> Vec<u8> {
    use std::io::Read as _;
    let mut out = Vec::new();
    brotli::Decompressor::new(bytes, 4096)
        .read_to_end(&mut out)
        .expect("the brotli stream decodes");
    out
}

async fn start_cached_proxy(
    origin: SocketAddr,
    cache: CacheSettings,
    backend: Option<Arc<ResolvedBackend>>,
    compression: Option<eqproxy_net::compression::ResolvedCompression>,
) -> (
    SocketAddr,
    Arc<Metrics>,
    Arc<Cache>,
    shutdown::ShutdownHandle,
    tokio::task::JoinHandle<()>,
) {
    let metrics = Arc::new(Metrics::default());
    let cache = Cache::load(cache, Arc::clone(&metrics)).expect("cache builds");
    let mut cfg = ResolvedListener::new(
        "web",
        "127.0.0.1:0".parse().expect("listen"),
        "api",
        origin,
        ProxyMode::Http,
        64,
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .with_cache(Arc::clone(&cache));
    if let Some(backend) = backend {
        cfg = cfg.with_backend(backend);
    }
    if let Some(compression) = compression {
        cfg = cfg.with_compression(compression);
    }
    let bound: BoundProxy = bind(vec![cfg], Arc::clone(&metrics))
        .await
        .expect("bind proxy");
    let addr = bound.local_addrs()[0].1;
    let (handle, signal) = shutdown::channel();
    let serve = tokio::spawn(async move {
        bound.serve(signal, WAIT).await.expect("serve");
    });
    (addr, metrics, cache, handle, serve)
}

/// Cache proxy whose listener matches one catch-all rule carrying both a
/// response header and a CORS policy: the pair whose re-application a HIT must
/// not duplicate (EXT-M-01).
async fn start_ruled_cached_proxy(
    origin: SocketAddr,
    cache: CacheSettings,
) -> (
    SocketAddr,
    Arc<Metrics>,
    Arc<Cache>,
    shutdown::ShutdownHandle,
    tokio::task::JoinHandle<()>,
) {
    use eqproxy_core::rules::{Rule, RuleSpec};
    use eqproxy_net::{ResolvedCors, ResolvedHeaders, ResolvedRoute, RouteAction};

    let metrics = Arc::new(Metrics::default());
    let cache = Cache::load(cache, Arc::clone(&metrics)).expect("cache builds");
    let routes = vec![ResolvedRoute {
        rule: Rule::compile(&RuleSpec {
            name: "cors".to_owned(),
            path_prefix: Some("/".to_owned()),
            ..RuleSpec::default()
        })
        .expect("rule compiles"),
        action: RouteAction::Backend {
            backend: Arc::new(ResolvedBackend::single("api", origin)),
            rewrite: None,
        },
        headers: Some(ResolvedHeaders {
            response: vec![("x-rule-tag".to_owned(), "once".to_owned())],
            cors: Some(ResolvedCors {
                allow_origin: "*".to_owned(),
                allow_methods: "GET".to_owned(),
                allow_headers: None,
                expose_headers: None,
                max_age: Duration::ZERO,
                allow_credentials: false,
            }),
            ..ResolvedHeaders::default()
        }),
        overrides: eqproxy_net::RouteOverrides::default(),
    }];
    let cfg = ResolvedListener::new(
        "web",
        "127.0.0.1:0".parse().expect("listen"),
        "api",
        origin,
        ProxyMode::Http,
        64,
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .with_routes(routes)
    .with_cache(Arc::clone(&cache));
    let bound: BoundProxy = bind(vec![cfg], Arc::clone(&metrics))
        .await
        .expect("bind proxy");
    let addr = bound.local_addrs()[0].1;
    let (handle, signal) = shutdown::channel();
    let serve = tokio::spawn(async move {
        bound.serve(signal, WAIT).await.expect("serve");
    });
    (addr, metrics, cache, handle, serve)
}

fn cookie_backend(origin: SocketAddr) -> Arc<ResolvedBackend> {
    use eqproxy_net::{AffinityMode, ResolvedAffinity};
    Arc::new(
        ResolvedBackend::new(
            "api",
            vec![ResolvedServer {
                addr: origin.into(),
                source: None,
                weight: 1,
                backup: false,
                priority: 0,
                maxconn: 0,
            }],
            3,
            2,
        )
        .with_affinity(ResolvedAffinity {
            mode: AffinityMode::Cookie,
            cookie: "eq_aff".to_owned(),
        }),
    )
}

/// Sends one request with `connection: close` and returns status, head and
/// body separately.
async fn fetch(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
) -> (u16, String, Vec<u8>) {
    let mut socket = TcpStream::connect(addr).await.expect("connect proxy");
    let mut request = format!("{method} {path} HTTP/1.1\r\nhost: api\r\nconnection: close\r\n");
    for (name, value) in extra {
        write!(request, "{name}: {value}\r\n").expect("writing into a String cannot fail");
    }
    request.push_str("\r\n");
    socket
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let mut response = Vec::new();
    tokio::time::timeout(WAIT, socket.read_to_end(&mut response))
        .await
        .expect("response in time")
        .expect("read response");
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map_or(response.len(), |pos| pos + 4);
    let head = String::from_utf8_lossy(&response[..split]).into_owned();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .expect("status line");
    (status, head, response[split..].to_vec())
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim().eq_ignore_ascii_case(name)).then(|| value.trim().to_owned())
    })
}

/// How many header lines the response carries under `name` (case-insensitive):
/// the duplicate count EXT-M-01 has to be able to observe.
fn header_count(head: &str, name: &str) -> usize {
    head.lines()
        .skip(1)
        .filter(|line| {
            line.split_once(':')
                .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case(name))
        })
        .count()
}

/// Every repeated header name in a head, if any: "cada cabecera UNA sola vez".
fn repeated_header_names(head: &str) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let mut repeated: Vec<String> = Vec::new();
    for line in head.lines().skip(1) {
        let Some((key, _)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        if seen.contains(&key) {
            if !repeated.contains(&key) {
                repeated.push(key);
            }
        } else {
            seen.push(key);
        }
    }
    repeated
}

/// Current process RSS in KiB, read from `ps` exactly like the AUD-03
/// journey: the measurement is real, not a claim about the allocator.
fn rss_kib(pid: u32) -> u64 {
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .expect("run ps for RSS");
    assert!(
        output.status.success(),
        "ps failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u64>()
        .expect("parse RSS in KiB")
}

/// Sends one request and drains the body without keeping it, counting the
/// payload bytes (`c`, the chunked origin's) and the framing bytes (`\r\n`,
/// hex sizes): an HTTP/1.1 client receives the origin's chunked framing
/// verbatim, and the RSS journey must not pay for the client's own copy of an
/// 8 MiB body.
async fn fetch_counting(addr: SocketAddr, path: &str) -> (u16, String, usize, usize) {
    let mut socket = TcpStream::connect(addr).await.expect("connect proxy");
    let request = format!("GET {path} HTTP/1.1\r\nhost: api\r\nconnection: close\r\n\r\n");
    socket
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while head.len() < 64 * 1024 {
        let read = tokio::time::timeout(WAIT, socket.read(&mut byte))
            .await
            .expect("head in time")
            .expect("read head");
        if read == 0 {
            break;
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head_text = String::from_utf8_lossy(&head).into_owned();
    let status = head_text
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .expect("status line");
    let mut buffer = vec![0u8; 16 * 1024];
    let mut payload = 0usize;
    let mut other = 0usize;
    loop {
        let read = tokio::time::timeout(WAIT, socket.read(&mut buffer))
            .await
            .expect("body in time")
            .expect("read body");
        if read == 0 {
            break;
        }
        for &byte in &buffer[..read] {
            if byte == b'c' {
                payload += 1;
            } else {
                other += 1;
            }
        }
    }
    (status, head_text, payload, other)
}

#[tokio::test]
async fn miss_then_hit_serves_identical_bytes() {
    let origin = start_origin().await;
    let (proxy, metrics, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    let (status, head, first) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(header(&head, "x-cache"), Some("MISS".to_owned()));
    assert_eq!(header(&head, "server").as_deref(), Some("EQProxy"));
    assert_eq!(origin.hits("/static"), 1);

    let (status, head, second) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(first, second);
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    assert_eq!(
        header(&head, "server").as_deref(),
        Some("EQProxy"),
        "a cached entry serves the product banner, not the stored nginx one"
    );
    assert!(header(&head, "age").is_some(), "a hit carries its age");
    assert_eq!(origin.hits("/static"), 1, "the second request never dialed");

    let snap = metrics.snapshot();
    assert_eq!(snap.cache_hits, 1);
    assert_eq!(snap.cache_misses, 1);
    assert_eq!(snap.cache_stores, 1);
    assert_eq!(snap.http_requests_proxied, 2);
}

#[tokio::test]
async fn sessions_never_share_an_entry() {
    let origin = start_origin().await;
    let (proxy, _, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    // Ten concurrent sessions plus one anonymous request: every sessioned
    // request bypasses, so the origin sees all eleven.
    let mut tasks = Vec::new();
    for index in 0..10 {
        tasks.push(tokio::spawn(async move {
            fetch(
                proxy,
                "GET",
                "/static",
                &[("cookie", &format!("session={index}"))],
            )
            .await
        }));
    }
    tasks.push(tokio::spawn(async move {
        fetch(proxy, "GET", "/static", &[]).await
    }));
    for task in tasks {
        let (status, _, _) = task.await.expect("request finishes");
        assert_eq!(status, 200);
    }
    assert_eq!(origin.hits("/static"), 11, "no session saw another's bytes");

    // The anonymous request stored its entry: the next one hits.
    let (_, head, _) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    assert_eq!(origin.hits("/static"), 11);
}

#[tokio::test]
async fn set_cookie_responses_are_never_stored() {
    let origin = start_origin().await;
    let (proxy, metrics, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    for _ in 0..2 {
        let (status, head, _) = fetch(proxy, "GET", "/login", &[]).await;
        assert_eq!(status, 200);
        assert_eq!(header(&head, "x-cache"), Some("MISS".to_owned()));
    }
    assert_eq!(origin.hits("/login"), 2);
    assert_eq!(metrics.snapshot().cache_stores, 0);
}

#[tokio::test]
async fn authentication_challenges_are_never_stored_or_served() {
    let origin = start_origin().await;
    let (proxy, metrics, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    for _ in 0..2 {
        let (status, head, body) = fetch(proxy, "GET", "/auth-headers", &[]).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"auth");
        assert_eq!(header(&head, "x-cache"), Some("MISS".to_owned()));
        // `WWW-Authenticate` is end-to-end and reaches each direct response;
        // `Proxy-Authenticate` is hop-by-hop and never crosses an
        // intermediary (EXT-M-02). What matters is that neither response
        // came from the shared cache.
        assert_eq!(
            header(&head, "www-authenticate").as_deref(),
            Some("Basic realm=\"private\"")
        );
        assert_eq!(
            header(&head, "proxy-authenticate"),
            None,
            "a hop-by-hop proxy challenge must not be forwarded: {head:?}"
        );
    }
    assert_eq!(
        origin.hits("/auth-headers"),
        2,
        "both requests reached the origin"
    );
    assert_eq!(metrics.snapshot().cache_stores, 0);
}

#[tokio::test]
async fn vary_selects_the_variant() {
    let origin = start_origin().await;
    let (proxy, _, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    let (_, _, english) = fetch(proxy, "GET", "/vary", &[("accept-language", "en")]).await;
    assert_eq!(english, b"lang=en");
    let (_, head, english_again) = fetch(proxy, "GET", "/vary", &[("accept-language", "en")]).await;
    assert_eq!(english_again, b"lang=en");
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));

    let (_, _, french) = fetch(proxy, "GET", "/vary", &[("accept-language", "fr")]).await;
    assert_eq!(french, b"lang=fr");
    assert_eq!(origin.hits("/vary"), 2, "one fetch per variant");

    // No language at all is its own variant, not the English one.
    let (_, _, empty) = fetch(proxy, "GET", "/vary", &[]).await;
    assert_eq!(empty, b"lang=");
    assert_eq!(origin.hits("/vary"), 3);
}

#[tokio::test]
async fn etag_revalidation_refreshes_without_a_body() {
    let origin = start_origin().await;
    let (proxy, metrics, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    let (_, _, first) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(first, b"static-body-v1");

    // A client `no-cache` forces the revalidation path deterministically
    // (no sleeps): the origin answers `304`, the client keeps the body.
    let (_, head, second) = fetch(proxy, "GET", "/static", &[("cache-control", "no-cache")]).await;
    assert_eq!(second, b"static-body-v1");
    assert_eq!(header(&head, "x-cache"), Some("REVALIDATED".to_owned()));
    assert_eq!(origin.hits("/static"), 2);
    let conditionals = origin
        .conditionals
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(conditionals, vec!["\"v1\"".to_owned()]);
    assert_eq!(metrics.snapshot().cache_revalidations, 1);

    // The origin rotates the representation: the next revalidation
    // replaces the entry instead of refreshing it.
    origin.set_body("/static", "static-body-v2", Some("\"v2\""));
    let (_, _, third) = fetch(proxy, "GET", "/static", &[("cache-control", "no-cache")]).await;
    assert_eq!(third, b"static-body-v2");
    assert_eq!(origin.hits("/static"), 3);

    // And the new representation serves from the store now.
    let (_, head, fourth) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(fourth, b"static-body-v2");
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    assert_eq!(origin.hits("/static"), 3);
}

#[tokio::test]
async fn client_max_age_zero_revalidates_without_poisoning_the_shared_entry() {
    let origin = start_origin().await;
    let (proxy, metrics, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    let (_, _, warm) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(warm, b"static-body-v1");
    assert_eq!(origin.hits("/static"), 1);

    // max-age=0 asks for an origin check even though the entry is fresh.
    let (status, head, body) =
        fetch(proxy, "GET", "/static", &[("cache-control", "max-age=0")]).await;
    assert_eq!(status, 200);
    assert_eq!(body, b"static-body-v1");
    assert_eq!(header(&head, "x-cache"), Some("REVALIDATED".to_owned()));
    assert_eq!(origin.hits("/static"), 2);
    assert_eq!(metrics.snapshot().cache_revalidations, 1);

    // The directive was scoped to that request: the next anonymous client
    // still receives the shared fresh entry, not a forced revalidation.
    let (_, head, body) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(body, b"static-body-v1");
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    assert_eq!(origin.hits("/static"), 2);

    // A max-age above the stored age is also a HIT, not a revalidation.
    let (_, head, body) = fetch(proxy, "GET", "/static", &[("cache-control", "max-age=120")]).await;
    assert_eq!(body, b"static-body-v1");
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    assert_eq!(origin.hits("/static"), 2);
}

#[tokio::test]
async fn client_min_fresh_revalidates_only_when_the_remaining_lifetime_is_too_short() {
    let origin = start_origin().await;
    let (proxy, _, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(origin.hits("/static"), 1);

    // Default TTL is 60s: 30s of remaining freshness is satisfiable.
    let (_, head, body) = fetch(
        proxy,
        "GET",
        "/static",
        &[("cache-control", "min-fresh=30")],
    )
    .await;
    assert_eq!(body, b"static-body-v1");
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    assert_eq!(origin.hits("/static"), 1);

    // 120s cannot be satisfied by a 60s entry: revalidate at the origin.
    let (status, head, body) = fetch(
        proxy,
        "GET",
        "/static",
        &[("cache-control", "min-fresh=120")],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, b"static-body-v1");
    assert_eq!(header(&head, "x-cache"), Some("REVALIDATED".to_owned()));
    assert_eq!(origin.hits("/static"), 2);
}

#[tokio::test]
async fn client_max_stale_serves_only_within_the_requested_margin() {
    let origin = start_origin().await;
    let (proxy, _, _handle, _serve) = start_proxy(
        origin.addr,
        CacheSettings {
            default_ttl: Duration::from_secs(1),
            ..cache_settings("web")
        },
    )
    .await;

    fetch(proxy, "GET", "/static", &[]).await;
    tokio::time::sleep(Duration::from_secs(2)).await;

    // The entry is stale by roughly one second; the client accepts stale up
    // to ten seconds, so it is served without dialing the origin.
    let (status, head, body) = fetch(
        proxy,
        "GET",
        "/static",
        &[("cache-control", "max-stale=10")],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, b"static-body-v1");
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    assert_eq!(origin.hits("/static"), 1);

    // max-stale=0 accepts no staleness: the stale entry is revalidated.
    let (status, head, body) =
        fetch(proxy, "GET", "/static", &[("cache-control", "max-stale=0")]).await;
    assert_eq!(status, 200);
    assert_eq!(body, b"static-body-v1");
    assert_eq!(header(&head, "x-cache"), Some("REVALIDATED".to_owned()));
    assert_eq!(origin.hits("/static"), 2);
}

#[tokio::test]
async fn max_age_zero_is_per_request_even_for_lock_waiters() {
    let origin = start_origin().await;
    let (proxy, _, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    let (_, _, warm) = fetch(proxy, "GET", "/slow", &[]).await;
    assert_eq!(warm, b"slow-body");
    assert_eq!(origin.hits("/slow"), 1);

    // The owner re-fetches under max-age=0. `/slow` has no validators, so
    // the request takes the full-fetch path while the entry stays fresh.
    let owner = tokio::spawn(async move {
        fetch(proxy, "GET", "/slow", &[("cache-control", "max-age=0")]).await
    });
    // `/slow` sleeps 300 ms after the origin receives the request. Wait for
    // that receipt instead of guessing with a sleep: the waiter below is
    // then guaranteed to meet the owner's in-flight cache lock.
    let mut owner_at_origin = false;
    for _ in 0..200 {
        if origin.hits("/slow") >= 2 {
            owner_at_origin = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        owner_at_origin,
        "owner reached the origin before the waiter"
    );
    // A second max-age=0 client must wait on the cache lock, while an
    // anonymous client may keep serving the still-fresh shared entry.
    let waiter = tokio::spawn(async move {
        fetch(proxy, "GET", "/slow", &[("cache-control", "max-age=0")]).await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (status, head, body) = fetch(proxy, "GET", "/slow", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(body, b"slow-body");
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));

    let (_, owner_head, owner_body) = owner.await.expect("owner finishes");
    let (_, waiter_head, waiter_body) = waiter.await.expect("waiter finishes");
    assert_eq!(owner_body, b"slow-body");
    assert_eq!(waiter_body, b"slow-body");
    assert_eq!(header(&owner_head, "x-cache"), Some("MISS".to_owned()));
    assert_eq!(header(&waiter_head, "x-cache"), Some("MISS".to_owned()));
    assert_eq!(origin.hits("/slow"), 3, "warm + owner + waiter");

    // The waiter's directive did not shorten the replacement's freshness.
    let (_, head, body) = fetch(proxy, "GET", "/slow", &[]).await;
    assert_eq!(body, b"slow-body");
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    assert_eq!(origin.hits("/slow"), 3);
}

#[tokio::test]
async fn a_304_with_session_headers_never_pollutes_the_shared_entry() {
    let origin = start_origin().await;
    let (proxy, metrics, cache, _handle, _serve) =
        start_proxy_with_cache(origin.addr, cache_settings("web"), None).await;

    let (_, head, body) = fetch(proxy, "GET", "/poison", &[]).await;
    assert_eq!(body, b"poison-body");
    assert_eq!(header(&head, "x-cache"), Some("MISS".to_owned()));
    assert_eq!(origin.hits("/poison"), 1);

    // The 304 revokes shared storability. The proxy must not serve the old
    // body under the new policy: it removes the entry and fetches in full.
    let (_, head, body) = fetch(proxy, "GET", "/poison", &[("cache-control", "no-cache")]).await;
    assert_eq!(body, b"poison-body");
    assert_eq!(header(&head, "x-cache"), Some("MISS".to_owned()));
    assert_eq!(header(&head, "set-cookie"), None);
    assert_eq!(
        header(&head, "cache-control").as_deref(),
        Some("max-age=60")
    );
    assert_eq!(header(&head, "x-audit-304"), None);
    assert_eq!(origin.hits("/poison"), 3, "304 + unconditional fetch");

    // The clean 200 is stored without the 304's headers: the next anonymous
    // client gets a hit that cannot contain the session material.
    let (_, head, body) = fetch(proxy, "GET", "/poison", &[]).await;
    assert_eq!(body, b"poison-body");
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    assert_eq!(header(&head, "set-cookie"), None);
    assert_eq!(header(&head, "x-audit-304"), None);
    assert_eq!(origin.hits("/poison"), 3);
    assert_eq!(metrics.snapshot().cache_revalidations, 0);
    assert_eq!(cache.cache_304_invalidations(), 1);
    assert_eq!(metrics.snapshot().cache_stores, 2);
}

#[tokio::test]
async fn a_second_304_to_the_unconditional_retry_is_a_bad_gateway() {
    let origin = start_origin().await;
    let (proxy, _metrics, cache, _handle, _serve) =
        start_proxy_with_cache(origin.addr, cache_settings("web"), None).await;

    let (_, _, first) = fetch(proxy, "GET", "/poison-sticky", &[]).await;
    assert_eq!(first, b"poison-body");

    // The 304 revokes storability. The retry is unconditional, but this
    // origin answers 304 again: the proxy must fail explicitly, not forward
    // a 304 to a client that never sent a conditional request.
    // Client freshness directives are present, but the revoked `304` still
    // wins: the unconditional retry is made and its second `304` is a 502.
    let (status, head, _) = fetch(
        proxy,
        "GET",
        "/poison-sticky",
        &[("cache-control", "max-age=0, min-fresh=60, max-stale=600")],
    )
    .await;
    assert_eq!(status, 502);
    assert_eq!(header(&head, "set-cookie"), None);
    assert_eq!(origin.hits("/poison-sticky"), 3, "warm + 304 + retry");
    assert_eq!(cache.cache_304_invalidations(), 1);
}

#[tokio::test]
async fn a_304_that_changes_vary_invalidates_the_entry() {
    let origin = start_origin().await;
    let (proxy, metrics, cache, _handle, _serve) =
        start_proxy_with_cache(origin.addr, cache_settings("web"), None).await;

    let (_, _, first) = fetch(proxy, "GET", "/vary-change", &[]).await;
    assert_eq!(first, b"vary-body");
    assert_eq!(origin.hits("/vary-change"), 1);

    // The 304 announces a different Vary. The stored key cannot be
    // re-keyed in place: the entry is removed and the proxy fetches the
    // 200 in full, whose own Vary keys the replacement.
    let (_, head, second) = fetch(
        proxy,
        "GET",
        "/vary-change",
        &[("cache-control", "no-cache")],
    )
    .await;
    assert_eq!(second, b"vary-body");
    assert_eq!(header(&head, "x-cache"), Some("MISS".to_owned()));
    assert_eq!(header(&head, "vary").as_deref(), Some("accept-language"));
    assert_eq!(origin.hits("/vary-change"), 3);

    // A different language is a different variant of the clean 200, not a
    // reuse of the empty-negotiation entry.
    let (_, head, third) = fetch(proxy, "GET", "/vary-change", &[("accept-language", "fr")]).await;
    assert_eq!(third, b"vary-body");
    assert_eq!(header(&head, "x-cache"), Some("MISS".to_owned()));
    assert_eq!(origin.hits("/vary-change"), 4);
    assert_eq!(metrics.snapshot().cache_revalidations, 0);
    assert_eq!(cache.cache_304_invalidations(), 1);
    assert_eq!(metrics.snapshot().cache_stores, 3);
}

#[tokio::test]
async fn a_revoking_304_never_serves_new_headers_to_a_lock_waiter() {
    let origin = start_origin().await;
    let (proxy, metrics, cache, _handle, _serve) =
        start_proxy_with_cache(origin.addr, cache_settings("web"), None).await;

    let (_, _, warm) = fetch(proxy, "GET", "/poison-slow", &[]).await;
    assert_eq!(warm, b"poison-body");
    assert_eq!(origin.hits("/poison-slow"), 1);

    // The owner sleeps in the origin; the second client must wait on the
    // cache lock rather than start a second revalidation. When the owner
    // publishes `Gone`, the waiter fetches directly (or wakes to the clean
    // replacement) — never the old body under the revoked headers.
    let owner = tokio::spawn(async move {
        fetch(
            proxy,
            "GET",
            "/poison-slow",
            &[("cache-control", "no-cache")],
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    let waiter = tokio::spawn(async move {
        fetch(
            proxy,
            "GET",
            "/poison-slow",
            &[("cache-control", "no-cache")],
        )
        .await
    });

    let (_, owner_head, owner_body) = owner.await.expect("owner finishes");
    let (_, waiter_head, waiter_body) = waiter.await.expect("waiter finishes");
    assert_eq!(owner_body, b"poison-body");
    assert_eq!(waiter_body, b"poison-body");
    assert_eq!(header(&owner_head, "x-cache"), Some("MISS".to_owned()));
    for head in [&owner_head, &waiter_head] {
        assert_eq!(header(head, "set-cookie"), None, "{head}");
        assert_eq!(header(head, "x-audit-304"), None, "{head}");
        assert_eq!(
            header(head, "cache-control").as_deref(),
            Some("max-age=60"),
            "{head}"
        );
        assert!(
            matches!(header(head, "x-cache").as_deref(), Some("MISS" | "HIT")),
            "{head}"
        );
    }
    assert!(
        origin.hits("/poison-slow") >= 3,
        "warm + 304 + at least one full fetch"
    );
    assert_eq!(cache.cache_304_invalidations(), 1);
    assert_eq!(metrics.snapshot().cache_revalidations, 0);
}

#[tokio::test]
async fn entries_expire_after_their_ttl() {
    let origin = start_origin().await;
    let (proxy, _, _handle, _serve) = start_proxy(
        origin.addr,
        CacheSettings {
            default_ttl: Duration::from_secs(1),
            ..cache_settings("web")
        },
    )
    .await;

    fetch(proxy, "GET", "/static", &[]).await;
    let (_, head, _) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    tokio::time::sleep(Duration::from_secs(2)).await;
    // Expired with validators: the origin revalidates with a `304` and the
    // client never sees the expiry.
    let (status, head, body) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(body, b"static-body-v1");
    assert_eq!(header(&head, "x-cache"), Some("REVALIDATED".to_owned()));
    assert_eq!(origin.hits("/static"), 2);
}

#[tokio::test]
async fn concurrent_requests_share_one_origin_fetch() {
    let origin = start_origin().await;
    let (proxy, _, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    let mut tasks = Vec::new();
    for _ in 0..10 {
        tasks.push(tokio::spawn(async move {
            fetch(proxy, "GET", "/slow", &[]).await
        }));
    }
    let mut hits = 0;
    for task in tasks {
        let (status, head, body) = task.await.expect("request finishes");
        assert_eq!(status, 200);
        assert_eq!(body, b"slow-body");
        if header(&head, "x-cache") == Some("HIT".to_owned()) {
            hits += 1;
        }
    }
    assert_eq!(origin.hits("/slow"), 1, "the lock coalesced the burst");
    assert_eq!(origin.dials(), 1, "one pooled connection served the burst");
    assert_eq!(hits, 9, "every waiter served from the store");
}

#[tokio::test]
async fn head_is_served_from_the_get_entry() {
    let origin = start_origin().await;
    let (proxy, _, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    fetch(proxy, "GET", "/static", &[]).await;
    let (status, head, body) = fetch(proxy, "HEAD", "/static", &[]).await;
    assert_eq!(status, 200);
    assert!(body.is_empty(), "a HEAD has no body");
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    assert_eq!(
        header(&head, "content-length"),
        Some("static-body-v1".len().to_string())
    );
    assert_eq!(origin.hits("/static"), 1);
}

#[tokio::test]
async fn authorization_and_ranges_bypass() {
    let origin = start_origin().await;
    let (proxy, metrics, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    for _ in 0..2 {
        let (status, head, _) = fetch(
            proxy,
            "GET",
            "/static",
            &[("authorization", "Bearer secret")],
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(header(&head, "x-cache"), None);
    }
    let (status, _, _) = fetch(proxy, "GET", "/static", &[("range", "bytes=0-3")]).await;
    assert_eq!(status, 200);
    assert_eq!(origin.hits("/static"), 3, "nothing was served nor stored");
    assert_eq!(metrics.snapshot().cache_bypasses, 3);
    assert_eq!(metrics.snapshot().cache_stores, 0);

    // The bypasses poisoned nothing: a plain request stores and hits.
    fetch(proxy, "GET", "/static", &[]).await;
    let (_, head, _) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
}

#[tokio::test]
async fn unstorable_statuses_and_directives_stream_through() {
    let origin = start_origin().await;
    let (proxy, metrics, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    for _ in 0..2 {
        let (status, _, _) = fetch(proxy, "GET", "/flaky", &[]).await;
        assert_eq!(status, 500);
    }
    assert_eq!(origin.hits("/flaky"), 2, "errors are never stored");
    for _ in 0..2 {
        fetch(proxy, "GET", "/nostore", &[]).await;
    }
    assert_eq!(origin.hits("/nostore"), 2);
    assert_eq!(metrics.snapshot().cache_stores, 0);
}

#[tokio::test]
async fn oversized_bodies_stream_through_uncached() {
    let origin = start_origin().await;
    let (proxy, _, _handle, _serve) = start_proxy(
        origin.addr,
        CacheSettings {
            // Below the 14-byte `/static` body: nothing is ever stored.
            max_entry_bytes: 4,
            ..cache_settings("web")
        },
    )
    .await;

    let (_, head, body) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(body, b"static-body-v1");
    assert_eq!(header(&head, "x-cache"), Some("MISS".to_owned()));
    let (_, head, _) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(header(&head, "x-cache"), Some("MISS".to_owned()));
    assert_eq!(origin.hits("/static"), 2);
}

#[tokio::test]
async fn cookie_affinity_disables_the_cache_at_runtime() {
    let origin = start_origin().await;
    let (proxy, metrics, _handle, _serve) = start_proxy_with(
        origin.addr,
        cache_settings("web"),
        Some(cookie_backend(origin.addr)),
    )
    .await;

    for _ in 0..3 {
        let (status, head, _) = fetch(proxy, "GET", "/static", &[]).await;
        assert_eq!(status, 200);
        // No marker at all: the lookup never ran, so the answer is not a
        // "miss" either — it bypassed entirely.
        assert_eq!(header(&head, "x-cache"), None);
    }
    assert_eq!(origin.hits("/static"), 3);
    assert_eq!(metrics.snapshot().cache_bypasses, 3);
    assert_eq!(metrics.snapshot().cache_stores, 0);
}

#[tokio::test]
async fn disk_entries_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("eqproxy-cache-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let origin = start_origin().await;

    let (proxy, _, handle, serve) = start_proxy(
        origin.addr,
        CacheSettings {
            disk_dir: Some(dir.clone()),
            ..cache_settings("web")
        },
    )
    .await;
    let (_, _, first) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(first, b"static-body-v1");
    handle.trigger();
    serve.await.expect("proxy stops");

    // "Restart": a new cache on the same directory, with the origin gone
    // dark (every dial fails). A hit proves the bytes came from disk.
    origin.set_body("/static", "static-body-v2", Some("\"v2\""));
    let failing = {
        use eqproxy_net::ResolvedServer;
        Arc::new(ResolvedBackend::new(
            "api",
            vec![ResolvedServer {
                addr: eqproxy_net::ServerAddr::Ip(
                    "127.0.0.2:9".parse::<SocketAddr>().expect("dead addr"),
                ),
                source: None,
                weight: 1,
                backup: false,
                priority: 0,
                maxconn: 0,
            }],
            3,
            2,
        ))
    };
    let metrics = Arc::new(Metrics::default());
    let cache = Cache::load(
        CacheSettings {
            disk_dir: Some(dir.clone()),
            ..cache_settings("web")
        },
        Arc::clone(&metrics),
    )
    .expect("disk reloads");
    let cfg = ResolvedListener::new(
        "web",
        "127.0.0.1:0".parse().expect("listen"),
        "api",
        origin.addr,
        ProxyMode::Http,
        64,
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .with_cache(cache)
    .with_backend(failing);
    let bound: BoundProxy = bind(vec![cfg], Arc::clone(&metrics))
        .await
        .expect("bind proxy");
    let addr = bound.local_addrs()[0].1;
    let (handle, signal) = shutdown::channel();
    let serve = tokio::spawn(async move {
        bound.serve(signal, WAIT).await.expect("serve");
    });
    let (status, head, body) = fetch(addr, "GET", "/static", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(body, b"static-body-v1", "the bytes came from disk, not v2");
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    assert!(
        metrics.snapshot().cache_disk_loads >= 1,
        "the reload restored the entry"
    );
    handle.trigger();
    serve.await.expect("proxy stops");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_revoked_304_entry_does_not_resurrect_from_disk() {
    let dir =
        std::env::temp_dir().join(format!("eqproxy-cache-e2e-revoked-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let origin = start_origin().await;

    let (proxy, _, handle, serve) = start_proxy(
        origin.addr,
        CacheSettings {
            disk_dir: Some(dir.clone()),
            ..cache_settings("web")
        },
    )
    .await;
    let (_, _, first) = fetch(proxy, "GET", "/poison", &[]).await;
    assert_eq!(first, b"poison-body");
    let (_, _, second) = fetch(proxy, "GET", "/poison", &[("cache-control", "no-cache")]).await;
    assert_eq!(second, b"poison-body");
    assert_eq!(origin.hits("/poison"), 3);

    // The 304's cookie/private/x-* must not have reached disk either.
    let mut persisted = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("disk dir") {
        let path = entry.expect("dir entry").path();
        if path.is_file() {
            persisted.extend_from_slice(&std::fs::read(&path).expect("read cache file"));
        }
    }
    let persisted = String::from_utf8_lossy(&persisted);
    assert!(!persisted.contains("leak=1"), "304 cookie persisted");
    assert!(!persisted.contains("x-audit-304"), "304 header persisted");

    handle.trigger();
    serve.await.expect("proxy stops");

    // Restart with the origin dark: the clean 200 must load from disk; a
    // revoked entry would either be absent or carry the poison.
    let failing = {
        use eqproxy_net::ResolvedServer;
        Arc::new(ResolvedBackend::new(
            "api",
            vec![ResolvedServer {
                addr: eqproxy_net::ServerAddr::Ip(
                    "127.0.0.2:9".parse::<SocketAddr>().expect("dead addr"),
                ),
                source: None,
                weight: 1,
                backup: false,
                priority: 0,
                maxconn: 0,
            }],
            3,
            2,
        ))
    };
    let metrics = Arc::new(Metrics::default());
    let cache = Cache::load(
        CacheSettings {
            disk_dir: Some(dir.clone()),
            ..cache_settings("web")
        },
        Arc::clone(&metrics),
    )
    .expect("disk reloads");
    let cfg = ResolvedListener::new(
        "web",
        "127.0.0.1:0".parse().expect("listen"),
        "api",
        origin.addr,
        ProxyMode::Http,
        64,
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .with_cache(cache)
    .with_backend(failing);
    let bound: BoundProxy = bind(vec![cfg], Arc::clone(&metrics))
        .await
        .expect("bind proxy");
    let addr = bound.local_addrs()[0].1;
    let (handle, signal) = shutdown::channel();
    let serve = tokio::spawn(async move {
        bound.serve(signal, WAIT).await.expect("serve");
    });
    let (status, head, body) = fetch(addr, "GET", "/poison", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(body, b"poison-body");
    assert_eq!(header(&head, "x-cache"), Some("HIT".to_owned()));
    assert_eq!(header(&head, "set-cookie"), None);
    assert_eq!(
        header(&head, "cache-control").as_deref(),
        Some("max-age=60")
    );
    assert_eq!(header(&head, "x-audit-304"), None);
    assert!(metrics.snapshot().cache_disk_loads >= 1);
    handle.trigger();
    serve.await.expect("proxy stops");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Pulls one full message (head + `Content-Length` body) out of `buffer`,
/// which may already hold bytes of the next pipelined response. `None`
/// means the buffer does not yet carry a complete message.
fn take_message(buffer: &mut Vec<u8>) -> Option<(String, Vec<u8>)> {
    let split = buffer.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&buffer[..split]).into_owned();
    let len = head
        .lines()
        .skip(1)
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .expect("served responses carry a content-length");
    if buffer.len() < split + len {
        return None;
    }
    let body = buffer[split..split + len].to_vec();
    buffer.drain(..split + len);
    Some((head, body))
}

#[tokio::test]
async fn pipelined_hits_keep_the_next_request_on_the_connection() {
    let origin = start_origin().await;
    let (proxy, metrics, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    // Warm the entry over a throwaway connection.
    let (status, _, _) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(origin.hits("/static"), 1);

    // Both GETs travel in one write. The first is answered from the cache
    // without dialing, and the bytes already queued for the second must
    // survive that local reply instead of being dropped with the exchange.
    let mut socket = TcpStream::connect(proxy).await.expect("connect proxy");
    socket
        .write_all(
            b"GET /static HTTP/1.1\r\nhost: api\r\n\r\n\
              GET /static HTTP/1.1\r\nhost: api\r\nconnection: close\r\n\r\n",
        )
        .await
        .expect("write pipeline");

    let mut buffer = Vec::new();
    let mut responses: Vec<(String, Vec<u8>)> = Vec::new();
    while responses.len() < 2 {
        let mut chunk = [0u8; 4096];
        let read = tokio::time::timeout(WAIT, socket.read(&mut chunk))
            .await
            .expect("response in time")
            .expect("read response");
        assert!(
            read > 0,
            "connection ended after {} of two pipelined responses",
            responses.len()
        );
        buffer.extend_from_slice(&chunk[..read]);
        while let Some(message) = take_message(&mut buffer) {
            responses.push(message);
        }
    }

    assert_eq!(header(&responses[0].0, "x-cache").as_deref(), Some("HIT"));
    assert_eq!(header(&responses[1].0, "x-cache").as_deref(), Some("HIT"));
    assert_eq!(responses[0].1, b"static-body-v1");
    assert_eq!(responses[1].1, b"static-body-v1");
    assert_eq!(
        origin.hits("/static"),
        1,
        "neither cached reply may dial the origin"
    );
    assert_eq!(metrics.snapshot().cache_hits, 2);
    assert_eq!(metrics.snapshot().cache_misses, 1);
}

#[tokio::test]
async fn a_hit_serves_the_stored_bytes_after_the_origin_changes() {
    let origin = start_origin().await;
    let (proxy, metrics, _handle, _serve) = start_proxy(origin.addr, cache_settings("web")).await;

    let (status, _, first) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(first, b"static-body-v1");
    assert_eq!(origin.hits("/static"), 1);

    // The origin changes; the stored entry must keep the bytes the proxy
    // assembled on the miss, not pick up the new body behind its back.
    origin.set_body("/static", "static-body-v2", Some("\"v2\""));

    let (status, head, second) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(header(&head, "x-cache").as_deref(), Some("HIT"));
    assert_eq!(second, b"static-body-v1");
    assert_eq!(origin.hits("/static"), 1, "the hit must not dial");
    assert_eq!(metrics.snapshot().cache_stores, 1);
    assert_eq!(metrics.snapshot().cache_hits, 1);
}

/// EXT-H-01 (P0-10): one stored entry, every coding intact. A compressed miss
/// must store the origin's bytes with the origin's framing, so a later hit is
/// negotiated from scratch: gzip, brotli and identity all serve the same 2 KiB
/// plaintext, and none of them can be a head from one representation glued to
/// the body of another.
#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test]
async fn a_compressed_miss_stores_identity_and_every_coding_serves_it_intact() {
    let origin = start_origin().await;
    let plaintext = "0123456789abcdef".repeat(128);
    assert_eq!(plaintext.len(), 2048, "the origin body is 2 KiB");
    origin.set_body("/poison", &plaintext, Some("\"p1\""));
    let (proxy, metrics, _cache, _handle, _serve) =
        start_compressing_proxy(origin.addr, cache_settings("web")).await;

    // (1) gzip miss: the client gets a real gzip member of the origin body.
    let (status, head, gz) = fetch(proxy, "GET", "/poison", &[("accept-encoding", "gzip")]).await;
    assert_eq!(status, 200);
    assert_eq!(header(&head, "x-cache").as_deref(), Some("MISS"));
    assert_eq!(header(&head, "content-encoding").as_deref(), Some("gzip"));
    assert_eq!(
        header(&head, "vary").as_deref(),
        Some("Accept-Encoding"),
        "a compressed reply must say what it varies on"
    );
    assert_eq!(gunzip(&dechunk(&gz)), plaintext.as_bytes());
    assert_eq!(origin.hits("/poison"), 1);

    // (2) the same coding again: this is the corruption EXT-H-01 described —
    // a hit labeled gzip must still be a gzip member of the same plaintext.
    let (status, head, gz_hit) =
        fetch(proxy, "GET", "/poison", &[("accept-encoding", "gzip")]).await;
    assert_eq!(status, 200);
    assert_eq!(header(&head, "x-cache").as_deref(), Some("HIT"));
    assert_eq!(
        head.matches("content-encoding:").count(),
        1,
        "exactly one coding per response: {head}"
    );
    assert_eq!(gunzip(&dechunk(&gz_hit)), plaintext.as_bytes());

    // (3) brotli hit: same entry, coded on the fly, no second origin dial.
    let (status, head, br) = fetch(proxy, "GET", "/poison", &[("accept-encoding", "br")]).await;
    assert_eq!(status, 200);
    assert_eq!(header(&head, "x-cache").as_deref(), Some("HIT"));
    assert_eq!(header(&head, "content-encoding").as_deref(), Some("br"));
    assert_eq!(unbrotli(&dechunk(&br)), plaintext.as_bytes());

    // (4) identity hit: the stored representation is the origin's own bytes,
    // with the origin's declared length and no coding.
    let (status, head, body) = fetch(proxy, "GET", "/poison", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(header(&head, "x-cache").as_deref(), Some("HIT"));
    assert_eq!(header(&head, "content-encoding"), None);
    assert_eq!(
        header(&head, "content-length").as_deref(),
        Some("2048"),
        "the served length is the stored body's length"
    );
    assert_eq!(body, plaintext.as_bytes());

    assert_eq!(
        origin.hits("/poison"),
        1,
        "one entry serves every coding: the key must not include Accept-Encoding"
    );
    assert_eq!(metrics.snapshot().cache_stores, 1);
    assert_eq!(
        metrics.snapshot().cache_hits,
        3,
        "gzip, brotli and identity all hit the one entry"
    );
}

/// EXT-M-01: a cache HIT re-applies the rule's response header and its CORS
/// policy on top of the headers the entry stored from the origin. The CORS
/// header the origin emitted is already in the entry, so appending the policy
/// again advertises two `Access-Control-Allow-Origin` values — a CORS error in
/// every browser. The policy must be applied exactly once, on the MISS and on
/// the HIT alike, and a rule without a CORS conflict must keep working.
#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test]
async fn a_hit_applies_rule_and_cors_headers_exactly_once() {
    let origin = start_origin().await;
    let (proxy, metrics, _cache, handle, serve) =
        start_ruled_cached_proxy(origin.addr, cache_settings("web")).await;

    // (1) The origin's own CORS header and the rule's policy name the same
    // field: the MISS already has to serialize one value, not two.
    let (status, miss_head, miss_body) = fetch(proxy, "GET", "/cors-origin", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(header(&miss_head, "x-cache").as_deref(), Some("MISS"));
    assert_eq!(miss_body, b"cors-body");
    assert_eq!(
        header_count(&miss_head, "access-control-allow-origin"),
        1,
        "the MISS advertises one CORS policy: {miss_head}"
    );
    assert_eq!(
        header_count(&miss_head, "x-rule-tag"),
        1,
        "the rule header is stamped once: {miss_head}"
    );

    // (2) The HIT serves the entry, which holds the origin's CORS header, and
    // re-applies the rule: no header may appear twice.
    let (status, hit_head, hit_body) = fetch(proxy, "GET", "/cors-origin", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(header(&hit_head, "x-cache").as_deref(), Some("HIT"));
    assert_eq!(hit_body, b"cors-body");
    assert_eq!(
        header_count(&hit_head, "access-control-allow-origin"),
        1,
        "the HIT applies the CORS policy once: {hit_head}"
    );
    assert_eq!(
        header(&hit_head, "access-control-allow-origin").as_deref(),
        Some("*")
    );
    assert_eq!(
        header_count(&hit_head, "x-rule-tag"),
        1,
        "the HIT applies the rule header once: {hit_head}"
    );
    assert_eq!(
        repeated_header_names(&hit_head),
        Vec::<String>::new(),
        "every header appears exactly once on a HIT: {hit_head}"
    );
    assert_eq!(
        origin.hits("/cors-origin"),
        1,
        "the HIT must not dial the origin"
    );

    // (3) Legitimate CORS is not broken: a representation that carries no CORS
    // header of its own still gets the rule's policy from the cache entry.
    let (_, plain_miss, _) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(
        header(&plain_miss, "access-control-allow-origin").as_deref(),
        Some("*"),
        "the rule's CORS policy reaches an origin without one: {plain_miss}"
    );
    let (_, plain_hit, _) = fetch(proxy, "GET", "/static", &[]).await;
    assert_eq!(header(&plain_hit, "x-cache").as_deref(), Some("HIT"));
    assert_eq!(
        header_count(&plain_hit, "access-control-allow-origin"),
        1,
        "the HIT serves the rule's CORS policy once: {plain_hit}"
    );

    assert_eq!(metrics.snapshot().cache_stores, 2);
    assert_eq!(metrics.snapshot().cache_hits, 2);
    handle.trigger();
    serve.await.expect("serve ends");
}

/// EXT-M-13: the entry's weight is its body plus its stored headers plus the
/// accounting overhead, and the cache may only keep what fits
/// `max_memory_bytes`. A body of exactly `max_entry_bytes` (and therefore
/// exactly the smallest memory budget) assembles into an entry that is
/// already over budget, so planning has to cut it before the assembly
/// allocates anything: the client still receives the whole body, uncached.
#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test]
async fn an_entry_heavier_than_the_memory_budget_is_never_stored() {
    let origin = start_origin().await;
    // The smallest legal budget: 1 MiB total and 1 MiB per entry. The body
    // alone reaches the entry bound; headers and overhead push the entry over.
    let budget = 1024 * 1024;
    let (proxy, metrics, cache, handle, serve) = start_proxy_with_cache(
        origin.addr,
        CacheSettings {
            max_memory_bytes: budget,
            max_entry_bytes: budget,
            ..cache_settings("web")
        },
        None,
    )
    .await;

    let (status, head, body) = fetch(proxy, "GET", "/big", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(header(&head, "x-cache").as_deref(), Some("MISS"));
    assert_eq!(body.len(), budget, "the client receives the whole body");
    assert!(body.iter().all(|byte| *byte == b'a'));

    let snapshot = cache.snapshot();
    assert_eq!(
        snapshot.entries, 0,
        "an entry that can never fit the memory budget is not stored"
    );
    assert_eq!(
        snapshot.bytes, 0,
        "the cache memory stays inside its budget, stored bytes: {}",
        snapshot.bytes
    );
    assert!(
        snapshot.bytes <= budget,
        "stored bytes {} exceed max_memory_bytes {budget}",
        snapshot.bytes
    );
    assert_eq!(metrics.snapshot().cache_stores, 0);

    // Nothing was stored: the next request is a MISS again, not a HIT.
    let (_, again, _) = fetch(proxy, "GET", "/big", &[]).await;
    assert_eq!(header(&again, "x-cache").as_deref(), Some("MISS"));
    assert_eq!(cache.snapshot().bytes, 0);

    handle.trigger();
    serve.await.expect("serve ends");
}

/// EXT-M-13: a chunked body has no declared length to gate on, so the cache
/// must never assemble it: it streams through uncached whatever its size. With
/// an 8 MiB body and a 1 MiB budget, the client receives every byte, nothing
/// is stored, and the process RSS stays bounded — measured, not claimed.
#[cfg_attr(
    miri,
    ignore = "needs TCP sockets: miri does not support networking (rust-lang/miri#3449)"
)]
#[tokio::test]
async fn a_chunked_body_over_the_budget_streams_whole_and_uncached() {
    let origin = start_origin().await;
    let budget = 1024 * 1024;
    let (proxy, _metrics, cache, handle, serve) = start_proxy_with_cache(
        origin.addr,
        CacheSettings {
            max_memory_bytes: budget,
            max_entry_bytes: 64 * 1024,
            ..cache_settings("web")
        },
        None,
    )
    .await;

    let expected = CHUNKED_CHUNK_BYTES * CHUNKED_CHUNKS;
    // An HTTP/1.1 client receives the chunked framing verbatim: each 16 KiB
    // frame costs its hex size line plus the data CRLF, and the last frame is
    // the `0\r\n\r\n` terminator.
    let hex_len = format!("{CHUNKED_CHUNK_BYTES:x}").len();
    let framing = CHUNKED_CHUNKS * (hex_len + 2 + 2) + 5;
    let baseline = rss_kib(std::process::id());
    let (status, head, payload, other) = fetch_counting(proxy, "/chunked-large").await;
    let peak = rss_kib(std::process::id());
    eprintln!(
        "CACHE_ASSEMBLY_RSS budget_bytes={budget} body_bytes={expected} framing_bytes={framing} \
         baseline_kib={baseline} peak_kib={peak} growth_kib={}",
        peak.saturating_sub(baseline)
    );

    assert_eq!(status, 200, "head: {head}");
    assert_eq!(header(&head, "x-cache").as_deref(), Some("MISS"));
    assert_eq!(
        payload, expected,
        "the client receives every payload byte of the chunked body"
    );
    assert_eq!(
        other, framing,
        "the chunked framing arrives verbatim and nothing else does"
    );
    assert_eq!(
        cache.snapshot().entries,
        0,
        "a chunked body is never assembled into an entry"
    );
    assert_eq!(cache.snapshot().bytes, 0);
    // Eight times the budget streamed without being accumulated: had the
    // engine assembled the body, the live process would have grown by at
    // least the body size.
    let growth = peak.saturating_sub(baseline);
    assert!(
        growth < (expected as u64) / 2,
        "RSS grew {growth} KiB, half the {expected}-byte body; the cache \
         assembled a body it must stream"
    );

    handle.trigger();
    serve.await.expect("serve ends");
}
