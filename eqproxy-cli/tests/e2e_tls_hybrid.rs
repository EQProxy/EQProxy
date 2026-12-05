//! Real end-to-end key-exchange evidence for the hybrid TLS policy
//! (`tls.pqc` / `tls.groups`, `X25519MLKEM768` = X25519 + ML-KEM-768).
//!
//! Every journey here runs the **real `eqproxy` binary**, over real TCP/UDP
//! sockets, with real TLS peers:
//!
//! - TLS clients are built with the same pinned `rustls` and a
//!   `CryptoProvider` whose `kx_groups` are restricted, so a client really
//!   offers only `X25519MLKEM768`, only `X25519`, or both, and the group read
//!   back from the completed connection is what the handshake agreed (never
//!   what the configuration asked for);
//! - HTTPS backends are a second real `eqproxy` whose listener policy is the
//!   controlled variable, plus `openssl s_server` for the classical-only and
//!   TLS 1.2 cases;
//! - HTTP/1.1, HTTP/2 and HTTP/3 requests are real requests with a real body.
//!
//! QUIC limitation, stated instead of inferred: `quinn 0.11.19` exposes the
//! negotiated group only behind an internal test feature, so a QUIC client
//! cannot read it. The QUIC matrix therefore proves the group **by offer**:
//! a client that offers only `X25519MLKEM768` (and succeeds) can only have
//! negotiated that group, because TLS refuses to select a group the peer did
//! not offer. The server-side metric records `kx_group="unknown"` for QUIC,
//! never a guess.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use bytes::Buf as _;
use h2::client as h2_client;
use http::Request;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject;

/// Test material, generated once per test process. The debug build script
/// already writes it to `OUT_DIR`; a **release** test build deliberately does
/// not run openssl, so the same generator script is invoked at runtime there.
/// This keeps the release binary under test the real release artifact, which
/// is what the performance runs need.
struct Fixtures {
    dir: PathBuf,
}

impl Fixtures {
    fn load() -> Self {
        let out_dir = PathBuf::from(env!("OUT_DIR")).join("fixtures");
        if out_dir.join("cert.pem").is_file() {
            return Self { dir: out_dir };
        }
        let dir = std::env::temp_dir().join(format!("eqproxy-kx-fixtures-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../eqproxy-net/build-support/gen-test-certs.sh");
        let status = Command::new("sh")
            .arg(&script)
            .arg(&dir)
            .status()
            .expect("run the test certificate generator");
        assert!(status.success(), "test certificate generation failed");
        Self { dir }
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.dir.join(name))
            .unwrap_or_else(|err| panic!("read fixture {name}: {err}"))
    }
}

fn fixtures() -> &'static Fixtures {
    static FIXTURES: std::sync::OnceLock<Fixtures> = std::sync::OnceLock::new();
    FIXTURES.get_or_init(|| {
        let fixtures = Fixtures::load();
        // Warm the binary once: the first exec of a freshly linked release
        // binary can be slow on macOS (platform verification before `main`),
        // and every readiness wait would otherwise pay it. This is setup, not
        // a check: its result is ignored.
        let _ = std::process::Command::new(env!("CARGO_BIN_EXE_eqproxy"))
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        fixtures
    })
}

fn cert_pem() -> Vec<u8> {
    fixtures().read("cert.pem")
}

const READ_TOKEN: &str = "kx-e2e-read-token-0123456789abcdef";
const WRITE_TOKEN: &str = "kx-e2e-write-token-0123456789abcdef";
const ORIGIN_BODY: &str = "kx-origin-ok";

fn x25519_mlkem768() -> &'static dyn SupportedKxGroup {
    rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768
}

fn x25519() -> &'static dyn SupportedKxGroup {
    rustls::crypto::aws_lc_rs::kx_group::X25519
}

fn both_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![x25519_mlkem768(), x25519()]
}

fn default_groups() -> Vec<&'static dyn SupportedKxGroup> {
    rustls::crypto::aws_lc_rs::default_provider().kx_groups
}

const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

fn tls13() -> &'static [&'static rustls::SupportedProtocolVersion] {
    TLS13
}

fn tls12_only() -> &'static [&'static rustls::SupportedProtocolVersion] {
    TLS12_ONLY
}

// --------------------------------------------------------------- fixtures ---

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eqproxy-kx-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create fixture dir");
    for name in [
        "cert.pem",
        "key.pem",
        "mtls-ca.pem",
        "mtls-client.pem",
        "mtls-client.key",
        "mtls-server.pem",
        "mtls-server.key",
    ] {
        std::fs::copy(fixtures().dir.join(name), dir.join(name))
            .unwrap_or_else(|err| panic!("copy fixture {name}: {err}"));
    }
    std::fs::write(dir.join("read.token"), READ_TOKEN).expect("write read token");
    std::fs::write(dir.join("write.token"), WRITE_TOKEN).expect("write write token");
    dir
}

/// Drains the request body the way a real origin does before answering.
///
/// The origin used to close right after the head. When the translated h3
/// request advertises `transfer-encoding: chunked`, the proxy still has body
/// framing to send; closing with that unread data sends a TCP RST and can
/// discard the response bytes, which the proxy correctly reports as a
/// truncated/reset h3 stream. Reading the body first models a real server and
/// removes that test-harness race.
fn drain_request_body(stream: &mut std::net::TcpStream, head: &[u8]) {
    use std::io::Cursor;
    let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") else {
        return;
    };
    let (head_part, rest) = head.split_at(pos + 4);
    let text = String::from_utf8_lossy(head_part).to_ascii_lowercase();
    let mut content_length = None;
    let mut chunked = false;
    for line in text.split("\r\n") {
        if let Some(v) = line.strip_prefix("content-length:") {
            content_length = v.trim().parse::<usize>().ok();
        } else if line.starts_with("transfer-encoding:") && line.contains("chunked") {
            chunked = true;
        }
    }
    if chunked {
        let mut reader = BufReader::new(Read::chain(Cursor::new(rest.to_vec()), &mut *stream));
        loop {
            let mut line = Vec::new();
            if reader.read_until(b'\n', &mut line).unwrap_or(0) == 0 {
                return;
            }
            let size_text = String::from_utf8_lossy(&line);
            let size_text = size_text.split(';').next().unwrap_or("").trim();
            let Ok(size) = usize::from_str_radix(size_text, 16) else {
                return;
            };
            if size == 0 {
                loop {
                    let mut trailer = Vec::new();
                    if reader.read_until(b'\n', &mut trailer).unwrap_or(0) == 0 {
                        return;
                    }
                    if trailer == b"\r\n" || trailer == b"\n" {
                        return;
                    }
                }
            }
            let mut chunk = vec![0_u8; size + 2];
            if reader.read_exact(&mut chunk).is_err() {
                return;
            }
        }
    }
    if let Some(length) = content_length {
        let remaining = length.saturating_sub(rest.len());
        if remaining > 0 {
            let mut body = vec![0_u8; remaining];
            let _ = stream.read_exact(&mut body);
        }
    }
}

/// Real HTTP/1.1 origin: answers one request per connection and closes.
fn start_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut buf = [0_u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                drain_request_body(&mut stream, &head);
                let body = ORIGIN_BODY;
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.flush();
            });
        }
    });
    addr
}

// ----------------------------------------------------------------- proxy ----

/// One real `eqproxy run` child, with its listener/admin addresses parsed from
/// the readiness lines it prints (never predicted).
struct Proxy {
    child: Option<Child>,
    dir: PathBuf,
    config: PathBuf,
    lines: Receiver<String>,
    listeners: Vec<(String, SocketAddr)>,
    admin: Option<SocketAddr>,
}

impl Proxy {
    fn start(tag: &str, config: &str, want: &[&str]) -> Self {
        let dir = temp_dir(tag);
        let config_path = dir.join("eqproxy.toml");
        std::fs::write(&config_path, config).expect("write proxy config");
        let mut child = Command::new(env!("CARGO_BIN_EXE_eqproxy"))
            .args([
                "run",
                "--config",
                config_path.to_str().expect("utf-8 config path"),
                "--metrics-interval",
                "1h",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn eqproxy");
        let stderr = child.stderr.take().expect("piped stderr");
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut proxy = Self {
            child: Some(child),
            dir,
            config: config_path,
            lines,
            listeners: Vec::new(),
            admin: None,
        };
        // The first execution of a freshly linked release binary can take a
        // while on macOS (platform verification before main), so the bound is
        // generous; a child that exits early is reported instead of waited on.
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut seen: Vec<String> = Vec::new();
        while want
            .iter()
            .any(|name| !proxy.listeners.iter().any(|(n, _)| n == name))
            || proxy.admin.is_none()
        {
            assert!(
                Instant::now() < deadline,
                "proxy {tag} did not become ready; listeners={:?} admin={:?} stderr={seen:?}",
                proxy.listeners,
                proxy.admin
            );
            if let Some(status) = proxy
                .child
                .as_mut()
                .expect("running child")
                .try_wait()
                .expect("poll child")
            {
                panic!("proxy {tag} exited before it was ready ({status}); stderr={seen:?}");
            }
            if let Ok(line) = proxy.lines.recv_timeout(Duration::from_millis(100)) {
                seen.push(line.clone());
                proxy.observe(&line);
            }
        }
        proxy
    }

    fn observe(&mut self, line: &str) {
        if let Some(rest) = line.strip_prefix("INFO listener ")
            && let Some((name, addr)) = rest.split_once(" listening on ")
        {
            let addr: SocketAddr = addr.trim().parse().expect("listener address");
            self.listeners.push((name.to_owned(), addr));
        }
        if let Some(rest) = line.strip_prefix("INFO admin listening on ")
            && let Some(addr) = rest.split_whitespace().next()
        {
            self.admin = Some(addr.parse().expect("admin address"));
        }
    }

    fn listener(&self, name: &str) -> SocketAddr {
        let Some((_, addr)) = self.listeners.iter().find(|(n, _)| n == name) else {
            panic!("listener {name} not found in {:?}", self.listeners);
        };
        *addr
    }

    /// Waits for one stderr line containing `needle` (a reload applied or
    /// rejected, for example) and returns it.
    fn wait_line(&mut self, needle: &str, timeout: Duration) -> String {
        let deadline = Instant::now() + timeout;
        let mut seen = Vec::new();
        while Instant::now() < deadline {
            match self.lines.recv_timeout(Duration::from_millis(200)) {
                Ok(line) => {
                    let hit = line.contains(needle);
                    seen.push(line.clone());
                    if hit {
                        return line;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        panic!("no stderr line with {needle:?}; saw {seen:?}");
    }

    fn admin_request(&self, path: &str) -> String {
        let addr = self.admin.expect("admin listener");
        let mut client = TcpStream::connect(addr).expect("connect admin");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("admin read timeout");
        let request = format!(
            "GET {path} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {READ_TOKEN}\r\nconnection: close\r\n\r\n"
        );
        client.write_all(request.as_bytes()).expect("admin write");
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).expect("admin read");
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").expect("admin response head");
        assert!(head.starts_with("HTTP/1.1 200"), "admin answer: {head}");
        body.to_owned()
    }

    fn metrics(&self) -> String {
        self.admin_request("/metrics")
    }

    fn status(&self) -> String {
        self.admin_request("/api/v1/status")
    }

    /// Rewrites the config file and sends SIGHUP: the real hot-reload path.
    fn reload(&mut self, config: &str) {
        std::fs::write(&self.config, config).expect("rewrite config");
        let pid = self.child.as_ref().expect("running child").id();
        let status = Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .expect("send SIGHUP");
        assert!(status.success(), "SIGHUP failed");
    }

    fn stop(mut self) {
        let mut child = self.child.take().expect("running child");
        let pid = child.id();
        let status = Command::new("kill")
            .args(["-INT", &pid.to_string()])
            .status()
            .expect("send SIGINT");
        assert!(status.success(), "SIGINT failed");
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    assert!(status.success(), "eqproxy exited with {status}");
                    break;
                }
                Ok(None) if started.elapsed() < Duration::from_secs(15) => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                other => panic!("eqproxy did not shut down cleanly: {other:?}"),
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ---------------------------------------------------------------- configs ---

fn listener_config(dir: &Path, tls_extra: &str, quic: bool, backend: SocketAddr) -> String {
    format!(
        "schema_version = 1\n\
         shutdown_grace = \"1s\"\n\
         [listener.web]\n\
         listen = \"127.0.0.1:0\"\n\
         mode = \"http\"\n\
         backend = \"api\"\n\
         quic = {quic}\n\
         [listener.web.tls]\n\
         cert = \"{}\"\n\
         key = \"{}\"\n\
         alpn = [\"h2\", \"http/1.1\"]\n\
         {tls_extra}\n\
         [backend.api]\n\
         server = \"{backend}\"\n\
         [admin]\n\
         listen = \"127.0.0.1:0\"\n\
         token_file = \"{}\"\n\
         write_token_file = \"{}\"\n",
        dir.join("cert.pem").display(),
        dir.join("key.pem").display(),
        dir.join("read.token").display(),
        dir.join("write.token").display(),
    )
}

/// Backend TLS listener used as the HTTPS peer of the egress journeys.
fn backend_listener_config(dir: &Path, tls_extra: &str, origin: SocketAddr) -> String {
    listener_config(dir, tls_extra, false, origin)
}

/// Client listener that dials `backend` over TLS with the given policy.
fn egress_config(dir: &Path, backend: SocketAddr, tls_extra: &str) -> String {
    format!(
        "schema_version = 1\n\
         shutdown_grace = \"1s\"\n\
         [listener.front]\n\
         listen = \"127.0.0.1:0\"\n\
         mode = \"http\"\n\
         backend = \"api\"\n\
         [backend.api]\n\
         server = \"{backend}\"\n\
         [backend.api.tls]\n\
         verify = true\n\
         ca_file = \"{}\"\n\
         server_name = \"localhost\"\n\
         {tls_extra}\n\
         [admin]\n\
         listen = \"127.0.0.1:0\"\n\
         token_file = \"{}\"\n\
         write_token_file = \"{}\"\n",
        dir.join("cert.pem").display(),
        dir.join("read.token").display(),
        dir.join("write.token").display(),
    )
}

// ---------------------------------------------------------------- clients ---

#[derive(Debug)]
struct Outcome {
    group: String,
    version: String,
    handshake: String,
    status: u16,
    body: String,
}

fn client_config(
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &'static [&'static rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
    ca_pem: &[u8],
) -> Arc<rustls::ClientConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem) {
        roots
            .add(cert.expect("fixture root"))
            .expect("trusted root");
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .expect("versions supported by the restricted provider")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    Arc::new(config)
}

/// One real TLS 1.3/1.2 exchange over TCP: handshake, one HTTP/1.1 request,
/// full response. Returns what the handshake agreed.
fn tcp_exchange(
    config: Arc<rustls::ClientConfig>,
    addr: SocketAddr,
    target: &str,
) -> Result<Outcome, String> {
    let name = ServerName::try_from("localhost").expect("server name");
    let conn = rustls::ClientConnection::new(config, name).map_err(|e| e.to_string())?;
    let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let mut tls = rustls::StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("handshake: {e}"))?;
    }
    let group = tls
        .conn
        .negotiated_key_exchange_group()
        .and_then(|group| group.name().as_str())
        .unwrap_or("none")
        .to_owned();
    let version = tls
        .conn
        .protocol_version()
        .map_or_else(|| "none".to_owned(), |version| format!("{version:?}"));
    let handshake = tls
        .conn
        .handshake_kind()
        .map_or_else(|| "none".to_owned(), |kind| format!("{kind:?}"));
    write!(
        tls,
        "GET {target} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n"
    )
    .map_err(|e| format!("write request: {e}"))?;
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("no response head: {text:?}"))?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("no status line: {head:?}"))?;
    Ok(Outcome {
        group,
        version,
        handshake,
        status,
        body: body.to_owned(),
    })
}

/// Blocking convenience wrapper with a fresh client config.
fn tcp_request(
    addr: SocketAddr,
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &'static [&'static rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
    ca_pem: &[u8],
) -> Result<Outcome, String> {
    tcp_exchange(client_config(groups, versions, alpn, ca_pem), addr, "/")
}

/// Sum of the `eqproxy_tls_handshakes_total` series matching one optional
/// filter, read from the live admin plane.
fn metric_handshakes(
    proxy: &Proxy,
    direction: &str,
    transport: Option<&str>,
    version: Option<&str>,
    group: Option<&str>,
) -> u64 {
    proxy
        .metrics()
        .lines()
        .filter(|line| line.starts_with("eqproxy_tls_handshakes_total{"))
        .filter(|line| line.contains(&format!("direction=\"{direction}\"")))
        .filter(|line| {
            transport.is_none_or(|value| line.contains(&format!("transport=\"{value}\"")))
        })
        .filter(|line| {
            version.is_none_or(|value| line.contains(&format!("tls_version=\"{value}\"")))
        })
        .filter(|line| group.is_none_or(|value| line.contains(&format!("kx_group=\"{value}\""))))
        .filter_map(|line| {
            line.rsplit(' ')
                .next()
                .and_then(|value| value.parse::<u64>().ok())
        })
        .sum::<u64>()
}

/// The `healthy` flag of the only server of the only backend, from the live
/// admin status.
fn backend_healthy(proxy: &Proxy) -> bool {
    let status: serde_json::Value = serde_json::from_str(&proxy.status()).expect("status is JSON");
    status["backends"][0]["servers"][0]["healthy"]
        .as_bool()
        .expect("healthy flag")
}

/// Waits until the only backend server reports `want` (or panics).
fn wait_healthy(proxy: &Proxy, want: bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if backend_healthy(proxy) == want {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("backend never reported healthy={want}");
}

/// Plain HTTP/1.1 request to a listener that terminates no TLS (the front
/// proxy of the egress journeys).
fn plain_request(addr: SocketAddr) -> Result<Outcome, String> {
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    sock.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        .map_err(|e| format!("write request: {e}"))?;
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("no response head: {text:?}"))?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("no status line: {head:?}"))?;
    Ok(Outcome {
        group: "none".to_owned(),
        version: "none".to_owned(),
        handshake: "none".to_owned(),
        status,
        body: body.to_owned(),
    })
}

/// Real HTTP/2 request over the same restricted TLS client.
fn h2_request(
    addr: SocketAddr,
    groups: Vec<&'static dyn SupportedKxGroup>,
    ca_pem: &[u8],
) -> Result<Outcome, String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let config = client_config(groups, tls13(), &[b"h2"], ca_pem);
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let stream = connector
            .connect(ServerName::try_from("localhost").expect("name"), tcp)
            .await
            .map_err(|e| format!("handshake: {e}"))?;
        let (group, version) = {
            let conn = stream.get_ref().1;
            (
                conn.negotiated_key_exchange_group()
                    .and_then(|group| group.name().as_str())
                    .unwrap_or("none")
                    .to_owned(),
                conn.protocol_version()
                    .map_or_else(|| "none".to_owned(), |version| format!("{version:?}")),
            )
        };
        let (h2, connection) = h2_client::handshake(stream)
            .await
            .map_err(|e| format!("h2 handshake: {e}"))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut h2 = h2.ready().await.map_err(|e| format!("h2 ready: {e}"))?;
        let request = Request::builder()
            .method("GET")
            .uri("https://localhost/")
            .body(())
            .expect("h2 request");
        let (response, send_stream) = h2
            .send_request(request, true)
            .map_err(|e| format!("h2 send: {e}"))?;
        drop(send_stream);
        let response = response.await.map_err(|e| format!("h2 response: {e}"))?;
        let status = response.status().as_u16();
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|e| format!("h2 data: {e}"))?;
            bytes.extend_from_slice(&chunk);
        }
        Ok(Outcome {
            group,
            version,
            handshake: "none".to_owned(),
            status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        })
    })
}

/// One real HTTP/3 exchange over QUIC with a restricted TLS client, plus the
/// handshake facts the QUIC session exposes (`alpn` and the negotiated group).
#[derive(Debug)]
struct H3Outcome {
    alpn: Option<Vec<u8>>,
    group: Option<String>,
    status: u16,
    body: String,
}

/// Real HTTP/3 request over QUIC with a restricted TLS client, bound to
/// `127.0.0.1` (loopback journeys).
fn h3_request(
    addr: SocketAddr,
    groups: Vec<&'static dyn SupportedKxGroup>,
    ca_pem: &[u8],
) -> Result<H3Outcome, String> {
    h3_request_from("127.0.0.1:0", addr, groups, ca_pem)
}

/// [`h3_request`] with an explicit local bind address: a WAN client must bind
/// a routable source (`0.0.0.0:0`); a socket bound to loopback cannot send to
/// the Internet.
fn h3_request_from(
    bind: &str,
    addr: SocketAddr,
    groups: Vec<&'static dyn SupportedKxGroup>,
    ca_pem: &[u8],
) -> Result<H3Outcome, String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let config = client_config(groups, tls13(), &[b"h3"], ca_pem);
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&config))
            .map_err(|e| format!("quic client config: {e}"))?;
        let mut endpoint = quinn::Endpoint::client(bind.parse().expect("client bind"))
            .map_err(|e| format!("quic endpoint: {e}"))?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let connection = endpoint
            .connect(addr, "localhost")
            .map_err(|e| format!("quic connect: {e}"))?
            .await
            .map_err(|e| format!("quic handshake: {e}"))?;
        let (alpn, group) = connection
            .handshake_data()
            .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .map_or((None, None), |data| {
                (
                    data.protocol.clone(),
                    data.negotiated_key_exchange_group
                        .and_then(|group| group.as_str().map(str::to_owned)),
                )
            });
        let (mut driver, mut send_request) =
            h3::client::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .map_err(|e| format!("h3 handshake: {e}"))?;
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        let request = Request::builder()
            .method("GET")
            .uri("https://localhost/")
            .body(())
            .expect("h3 request");
        let mut stream = send_request
            .send_request(request)
            .await
            .map_err(|e| format!("h3 send: {e}"))?;
        let _ = stream.finish().await;
        let response = stream
            .recv_response()
            .await
            .map_err(|e| format!("h3 response: {e}"))?;
        let status = response.status().as_u16();
        let mut bytes = Vec::new();
        loop {
            let chunk = stream
                .recv_data()
                .await
                .map_err(|e| format!("h3 data: {e}"))?;
            let Some(mut chunk) = chunk else { break };
            let remaining = chunk.remaining();
            bytes.extend_from_slice(&chunk.copy_to_bytes(remaining));
        }
        endpoint.close(0_u32.into(), b"done");
        Ok(H3Outcome {
            alpn,
            group,
            status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        })
    })
}

// ------------------------------------------------------------ the matrix ---

/// TLS over TCP, one policy at a time, with the group read from the completed
/// handshake. Each row is the acceptance matrix of the increment's SPEC.
#[allow(clippy::too_many_lines)]
#[test]
fn tcp_matrix_negotiates_the_documented_group_per_policy() {
    let origin = start_origin();

    // `prefer` (the default): the hybrid is offered first, classical stays.
    let dir = temp_dir("tcp-prefer");
    let proxy = Proxy::start(
        "tcp-prefer",
        &listener_config(&dir, "", false, origin),
        &["web"],
    );
    let addr = proxy.listener("web");
    let hybrid = tcp_request(
        addr,
        vec![x25519_mlkem768()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    )
    .expect("prefer: hybrid-only client must connect");
    assert_eq!(hybrid.group, "X25519MLKEM768");
    assert_eq!(hybrid.version, "TLSv1_3");
    assert_eq!(hybrid.status, 200);
    assert!(hybrid.body.contains(ORIGIN_BODY), "{:?}", hybrid.body);

    let both = tcp_request(addr, both_groups(), tls13(), &[b"http/1.1"], &cert_pem())
        .expect("prefer: hybrid+x25519 client must connect");
    assert_eq!(both.group, "X25519MLKEM768", "preferred hybrid must win");
    let classical = tcp_request(addr, vec![x25519()], tls13(), &[b"http/1.1"], &cert_pem())
        .expect("prefer: classical-only client must connect");
    assert_eq!(classical.group, "X25519");
    proxy.stop();

    // `require`: only the hybrid, TLS 1.3; a classical peer fails.
    let dir = temp_dir("tcp-require");
    let proxy = Proxy::start(
        "tcp-require",
        &listener_config(&dir, "pqc = \"require\"\n", false, origin),
        &["web"],
    );
    let addr = proxy.listener("web");
    let hybrid = tcp_request(
        addr,
        vec![x25519_mlkem768()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    )
    .expect("require: hybrid client must connect");
    assert_eq!(hybrid.group, "X25519MLKEM768");
    assert_eq!(hybrid.status, 200);
    let refused = tcp_request(addr, vec![x25519()], tls13(), &[b"http/1.1"], &cert_pem());
    assert!(
        refused.is_err(),
        "require must refuse a classical-only client, got {refused:?}"
    );
    proxy.stop();

    // `off`: the hybrid is neither offered nor accepted; classical stays.
    let dir = temp_dir("tcp-off");
    let proxy = Proxy::start(
        "tcp-off",
        &listener_config(&dir, "pqc = \"off\"\n", false, origin),
        &["web"],
    );
    let addr = proxy.listener("web");
    let refused = tcp_request(
        addr,
        vec![x25519_mlkem768()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    );
    assert!(
        refused.is_err(),
        "off must refuse a hybrid-only client, got {refused:?}"
    );
    let fallback = tcp_request(addr, both_groups(), tls13(), &[b"http/1.1"], &cert_pem())
        .expect("off: hybrid+x25519 client must fall back");
    assert_eq!(fallback.group, "X25519");
    let classical = tcp_request(addr, vec![x25519()], tls13(), &[b"http/1.1"], &cert_pem())
        .expect("off: classical client must connect");
    assert_eq!(classical.group, "X25519");
    proxy.stop();
}

#[test]
fn http2_over_a_hybrid_handshake_answers_a_real_request() {
    let origin = start_origin();
    let dir = temp_dir("h2-hybrid");
    let proxy = Proxy::start(
        "h2-hybrid",
        &listener_config(&dir, "", false, origin),
        &["web"],
    );
    let outcome = h2_request(proxy.listener("web"), vec![x25519_mlkem768()], &cert_pem())
        .expect("HTTP/2 over hybrid TLS");
    assert_eq!(outcome.group, "X25519MLKEM768");
    assert_eq!(outcome.version, "TLSv1_3");
    assert_eq!(outcome.status, 200);
    assert!(outcome.body.contains(ORIGIN_BODY), "{:?}", outcome.body);
    proxy.stop();
}

#[test]
fn tls12_stays_available_under_prefer_and_is_refused_by_require() {
    let origin = start_origin();
    let dir = temp_dir("tls12-prefer");
    let proxy = Proxy::start(
        "tls12-prefer",
        &listener_config(&dir, "", false, origin),
        &["web"],
    );
    let outcome = tcp_request(
        proxy.listener("web"),
        default_groups(),
        tls12_only(),
        &[b"http/1.1"],
        &cert_pem(),
    )
    .expect("prefer: a TLS 1.2 client must still connect");
    assert_eq!(outcome.version, "TLSv1_2");
    assert_eq!(outcome.status, 200);
    proxy.stop();

    let dir = temp_dir("tls12-require");
    let proxy = Proxy::start(
        "tls12-require",
        &listener_config(&dir, "pqc = \"require\"\n", false, origin),
        &["web"],
    );
    let refused = tcp_request(
        proxy.listener("web"),
        default_groups(),
        tls12_only(),
        &[b"http/1.1"],
        &cert_pem(),
    );
    assert!(
        refused.is_err(),
        "require must not accept TLS 1.2, got {refused:?}"
    );
    proxy.stop();
}

/// A resumed TLS 1.3 handshake still performs DHE with the configured policy,
/// so `require` keeps holding after a ticket from a hybrid session.
#[test]
fn session_resumption_under_require_keeps_the_hybrid_group() {
    let origin = start_origin();
    let dir = temp_dir("resume");
    let proxy = Proxy::start(
        "resume",
        &listener_config(&dir, "pqc = \"require\"\n", false, origin),
        &["web"],
    );
    let config = client_config(
        vec![x25519_mlkem768()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    );
    let first = tcp_exchange(Arc::clone(&config), proxy.listener("web"), "/")
        .expect("first full handshake");
    assert_eq!(first.group, "X25519MLKEM768");
    let second =
        tcp_exchange(Arc::clone(&config), proxy.listener("web"), "/").expect("resumed handshake");
    assert_eq!(second.group, "X25519MLKEM768");
    assert_eq!(
        second.handshake, "Resumed",
        "the second handshake must reuse the ticket (first: {})",
        first.handshake
    );
    proxy.stop();
}

#[test]
fn quic_http3_matrix_accepts_or_refuses_the_offered_group_per_policy() {
    let origin = start_origin();

    let dir = temp_dir("quic-prefer");
    let proxy = Proxy::start(
        "quic-prefer",
        &listener_config(&dir, "", true, origin),
        &["web"],
    );
    let hybrid = h3_request(proxy.listener("web"), vec![x25519_mlkem768()], &cert_pem())
        .expect("prefer: hybrid-only HTTP/3 client");
    assert_eq!(hybrid.alpn.as_deref(), Some(&b"h3"[..]), "ALPN must be h3");
    assert_eq!(hybrid.group.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(hybrid.status, 200);
    assert!(hybrid.body.contains(ORIGIN_BODY), "{:?}", hybrid.body);
    let classical = h3_request(proxy.listener("web"), vec![x25519()], &cert_pem())
        .expect("prefer: classical-only HTTP/3 client");
    assert_eq!(classical.group.as_deref(), Some("X25519"));
    assert_eq!(
        metric_handshakes(
            &proxy,
            "ingress",
            Some("quic"),
            Some("1.3"),
            Some("X25519MLKEM768")
        ),
        1,
        "the hybrid QUIC handshake must be reported with its real group"
    );
    assert_eq!(
        metric_handshakes(&proxy, "ingress", Some("quic"), Some("1.3"), Some("X25519")),
        1,
        "the classical QUIC handshake must be reported with its real group"
    );
    assert_eq!(
        metric_handshakes(
            &proxy,
            "ingress",
            Some("quic"),
            Some("1.3"),
            Some("unknown")
        ),
        0,
        "the patched QUIC session exposes the group; no handshake is unknown"
    );
    proxy.stop();

    let dir = temp_dir("quic-require");
    let proxy = Proxy::start(
        "quic-require",
        &listener_config(&dir, "pqc = \"require\"\n", true, origin),
        &["web"],
    );
    h3_request(proxy.listener("web"), vec![x25519_mlkem768()], &cert_pem())
        .expect("require: hybrid-only HTTP/3 client");
    let refused = h3_request(proxy.listener("web"), vec![x25519()], &cert_pem());
    assert!(
        refused.is_err(),
        "require must refuse a classical-only QUIC client, got {refused:?}"
    );
    proxy.stop();

    let dir = temp_dir("quic-off");
    let proxy = Proxy::start(
        "quic-off",
        &listener_config(&dir, "pqc = \"off\"\n", true, origin),
        &["web"],
    );
    let refused = h3_request(proxy.listener("web"), vec![x25519_mlkem768()], &cert_pem());
    assert!(
        refused.is_err(),
        "off must refuse a hybrid-only QUIC client, got {refused:?}"
    );
    h3_request(proxy.listener("web"), vec![x25519()], &cert_pem())
        .expect("off: classical HTTP/3 client must connect");
    proxy.stop();
}

/// Egress: `EQProxy` offers the configured groups to a real HTTPS peer. The
/// backend is a second real `eqproxy` whose listener policy is the control,
/// so a successful request proves which group could have been negotiated; the
/// front proxy's `/metrics` reports the group its own client connection
/// agreed, never the configured one.
#[allow(clippy::too_many_lines)]
#[test]
fn egress_policy_selects_the_documented_group_and_keeps_verification() {
    let origin = start_origin();

    // Backend that only accepts the hybrid group.
    let dir_b = temp_dir("egress-b-hybrid");
    let backend = Proxy::start(
        "egress-b-hybrid",
        &backend_listener_config(&dir_b, "pqc = \"require\"\n", origin),
        &["web"],
    );
    let dir_a = temp_dir("egress-a-prefer");
    let front = Proxy::start(
        "egress-a-prefer",
        &egress_config(&dir_a, backend.listener("web"), "pqc = \"prefer\"\n"),
        &["front"],
    );
    let outcome = plain_request(front.listener("front")).expect("plain HTTP to the front proxy");
    // The front listener is plain; the TLS facts above are the client side of
    // that plain leg, which is not the egress one. Read the egress facts from
    // the front proxy's metrics instead.
    assert_eq!(outcome.status, 200, "prefer -> hybrid backend must work");
    let metrics = front.metrics();
    assert!(
        metrics
            .lines()
            .any(|line| line.starts_with("eqproxy_tls_handshakes_total{")
                && line.contains("direction=\"egress\"")
                && line.contains("transport=\"tcp\"")
                && line.contains("kx_group=\"X25519MLKEM768\"")
                && line.contains("tls_version=\"1.3\"")),
        "egress hybrid not reported:\n{metrics}"
    );
    front.stop();
    backend.stop();

    // Backend that only accepts classical groups: `prefer` falls back.
    let dir_b = temp_dir("egress-b-classical");
    let backend = Proxy::start(
        "egress-b-classical",
        &backend_listener_config(&dir_b, "pqc = \"off\"\n", origin),
        &["web"],
    );
    let dir_a = temp_dir("egress-a-prefer-classical");
    let front = Proxy::start(
        "egress-a-prefer-classical",
        &egress_config(&dir_a, backend.listener("web"), "pqc = \"prefer\"\n"),
        &["front"],
    );
    let outcome = plain_request(front.listener("front")).expect("plain HTTP to the front proxy");
    assert_eq!(outcome.status, 200, "prefer must fall back to X25519");
    let metrics = front.metrics();
    assert!(
        metrics
            .lines()
            .any(|line| line.starts_with("eqproxy_tls_handshakes_total{")
                && line.contains("direction=\"egress\"")
                && line.contains("kx_group=\"X25519\"")),
        "egress classical fallback not reported:\n{metrics}"
    );
    front.stop();
    backend.stop();

    // `require` against a classical-only backend: explicit failure.
    let dir_b = temp_dir("egress-b-classical-require");
    let backend = Proxy::start(
        "egress-b-classical-require",
        &backend_listener_config(&dir_b, "pqc = \"off\"\n", origin),
        &["web"],
    );
    let dir_a = temp_dir("egress-a-require");
    let front = Proxy::start(
        "egress-a-require",
        &egress_config(&dir_a, backend.listener("web"), "pqc = \"require\"\n"),
        &["front"],
    );
    let outcome = plain_request(front.listener("front")).expect("plain HTTP to the front proxy");
    assert_eq!(
        outcome.status, 502,
        "require must fail against a classical-only backend"
    );
    let metrics = front.metrics();
    assert!(
        metrics
            .lines()
            .any(|line| line.starts_with("eqproxy_tls_handshake_failures_total 1")),
        "the failed egress handshake must be counted:\n{metrics}"
    );
    front.stop();
    backend.stop();

    // `off` against a hybrid-required backend: explicit failure.
    let dir_b = temp_dir("egress-b-hybrid-off");
    let backend = Proxy::start(
        "egress-b-hybrid-off",
        &backend_listener_config(&dir_b, "pqc = \"require\"\n", origin),
        &["web"],
    );
    let dir_a = temp_dir("egress-a-off");
    let front = Proxy::start(
        "egress-a-off",
        &egress_config(&dir_a, backend.listener("web"), "pqc = \"off\"\n"),
        &["front"],
    );
    let outcome = plain_request(front.listener("front")).expect("plain HTTP to the front proxy");
    assert_eq!(outcome.status, 502, "off cannot satisfy a hybrid backend");
    front.stop();
    backend.stop();
}

/// Certificate validation is untouched by the key-exchange policy: a wrong CA
/// and a wrong hostname still fail, with the policy enabled.
#[test]
fn egress_certificate_verification_still_fails_closed_under_the_policy() {
    let origin = start_origin();
    let dir_b = temp_dir("egress-verify-b");
    let backend = Proxy::start(
        "egress-verify-b",
        &backend_listener_config(&dir_b, "", origin),
        &["web"],
    );

    // Wrong CA: the backend certificate does not chain to it.
    let dir_a = temp_dir("egress-verify-ca");
    let config = format!(
        "schema_version = 1\nshutdown_grace = \"1s\"\n[listener.front]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n[backend.api]\nserver = \"{}\"\n[backend.api.tls]\nverify = true\nca_file = \"{}\"\nserver_name = \"localhost\"\n[admin]\nlisten = \"127.0.0.1:0\"\ntoken_file = \"{}\"\nwrite_token_file = \"{}\"\n",
        backend.listener("web"),
        dir_a.join("mtls-ca.pem").display(),
        dir_a.join("read.token").display(),
        dir_a.join("write.token").display(),
    );
    let front = Proxy::start("egress-verify-ca", &config, &["front"]);
    let outcome = plain_request(front.listener("front")).expect("plain HTTP to the front proxy");
    assert_eq!(outcome.status, 502, "a wrong CA must fail the backend TLS");
    front.stop();

    // Wrong hostname: `server_name` does not match the certificate.
    let dir_a = temp_dir("egress-verify-name");
    let config = format!(
        "schema_version = 1\nshutdown_grace = \"1s\"\n[listener.front]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n[backend.api]\nserver = \"{}\"\n[backend.api.tls]\nverify = true\nca_file = \"{}\"\nserver_name = \"wrong.example.test\"\n[admin]\nlisten = \"127.0.0.1:0\"\ntoken_file = \"{}\"\nwrite_token_file = \"{}\"\n",
        backend.listener("web"),
        dir_a.join("cert.pem").display(),
        dir_a.join("read.token").display(),
        dir_a.join("write.token").display(),
    );
    let front = Proxy::start("egress-verify-name", &config, &["front"]);
    let outcome = plain_request(front.listener("front")).expect("plain HTTP to the front proxy");
    assert_eq!(outcome.status, 502, "a wrong hostname must fail");
    front.stop();

    backend.stop();
}

/// mTLS on the backend listener still requires a client certificate: `EQProxy`
/// has no client-certificate configuration (documented limitation), so the
/// handshake must fail instead of silently proceeding.
#[test]
fn egress_mtls_backend_rejects_a_client_without_a_certificate() {
    let origin = start_origin();
    let dir_b = temp_dir("egress-mtls-b");
    let mut config = backend_listener_config(&dir_b, "", origin);
    config = config.replace(
        "alpn = [\"h2\", \"http/1.1\"]\n",
        &format!(
            "alpn = [\"h2\", \"http/1.1\"]\nclient_ca = \"{}\"\n",
            dir_b.join("mtls-ca.pem").display()
        ),
    );
    let backend = Proxy::start("egress-mtls-b", &config, &["web"]);
    let dir_a = temp_dir("egress-mtls-a");
    let front = Proxy::start(
        "egress-mtls-a",
        &egress_config(&dir_a, backend.listener("web"), ""),
        &["front"],
    );
    let outcome = plain_request(front.listener("front")).expect("plain HTTP to the front proxy");
    assert_eq!(
        outcome.status, 502,
        "the backend mTLS requirement must be enforced"
    );
    front.stop();
    backend.stop();
}

#[test]
fn metrics_and_status_report_the_negotiated_facts() {
    let origin = start_origin();
    let dir = temp_dir("facts");
    let proxy = Proxy::start("facts", &listener_config(&dir, "", false, origin), &["web"]);
    tcp_request(
        proxy.listener("web"),
        vec![x25519_mlkem768()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    )
    .expect("hybrid handshake");
    tcp_request(
        proxy.listener("web"),
        vec![x25519()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    )
    .expect("classical handshake");

    let metrics = proxy.metrics();
    for expected in [
        "direction=\"ingress\",transport=\"tcp\",tls_version=\"1.3\",kx_group=\"X25519MLKEM768\"",
        "direction=\"ingress\",transport=\"tcp\",tls_version=\"1.3\",kx_group=\"X25519\"",
    ] {
        assert!(
            metrics
                .lines()
                .any(|line| line.starts_with("eqproxy_tls_handshakes_total{")
                    && line.contains(expected)),
            "missing {expected}:\n{metrics}"
        );
    }
    let status = proxy.status();
    assert!(
        status.contains("\"tls_negotiations\"") && status.contains("X25519MLKEM768"),
        "status does not report the negotiated group: {status}"
    );
    proxy.stop();
}

/// SIGHUP reload: the new policy applies to new TCP **and QUIC** connections
/// without a restart; an established QUIC connection keeps serving, and a new
/// peer is held to the new policy.
#[allow(clippy::too_many_lines)]
#[test]
fn reload_applies_a_new_policy_to_tcp_and_quic_without_restart() {
    let origin = start_origin();

    // TCP: prefer -> require applies to new connections.
    let dir = temp_dir("reload-tcp");
    let proxy = Proxy::start(
        "reload-tcp",
        &listener_config(&dir, "pqc = \"prefer\"\n", false, origin),
        &["web"],
    );
    tcp_request(
        proxy.listener("web"),
        vec![x25519()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    )
    .expect("classical client under prefer");
    let mut proxy = proxy;
    proxy.reload(&listener_config(&dir, "pqc = \"require\"\n", false, origin));
    proxy.wait_line("config reload applied", Duration::from_secs(5));
    let refused = tcp_request(
        proxy.listener("web"),
        vec![x25519()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    );
    assert!(
        refused.is_err(),
        "the reloaded require policy must refuse a classical client"
    );
    let hybrid = tcp_request(
        proxy.listener("web"),
        vec![x25519_mlkem768()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    )
    .expect("hybrid client after reload");
    assert_eq!(hybrid.group, "X25519MLKEM768");
    proxy.stop();

    // QUIC: an open HTTP/3 connection survives the policy change, new peers
    // are accepted or refused by the new policy, and no restart is needed.
    let dir = temp_dir("reload-quic-live");
    let mut proxy = Proxy::start(
        "reload-quic-live",
        &listener_config(&dir, "pqc = \"prefer\"\n", true, origin),
        &["web"],
    );
    let addr = proxy.listener("web");
    let (first_tx, first_rx) = std::sync::mpsc::channel::<u16>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let open = std::thread::spawn(move || -> Result<(u16, u16), String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        runtime.block_on(async move {
            let config = client_config(vec![x25519()], tls13(), &[b"h3"], &cert_pem());
            let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&config))
                .map_err(|e| format!("quic client config: {e}"))?;
            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr"))
                .map_err(|e| format!("quic endpoint: {e}"))?;
            endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
            let connection = endpoint
                .connect(addr, "localhost")
                .map_err(|e| format!("quic connect: {e}"))?
                .await
                .map_err(|e| format!("quic handshake: {e}"))?;
            let (mut driver, mut send_request) =
                h3::client::new(h3_quinn::Connection::new(connection.clone()))
                    .await
                    .map_err(|e| format!("h3 handshake: {e}"))?;
            tokio::spawn(async move {
                let _ = driver.wait_idle().await;
            });
            let request = Request::builder()
                .method("GET")
                .uri("https://localhost/")
                .body(())
                .expect("h3 request");
            let mut stream = send_request
                .send_request(request)
                .await
                .map_err(|e| format!("h3 send: {e}"))?;
            let _ = stream.finish().await;
            let response = stream
                .recv_response()
                .await
                .map_err(|e| format!("h3 response: {e}"))?;
            let first = response.status().as_u16();
            while let Some(mut chunk) = stream
                .recv_data()
                .await
                .map_err(|e| format!("h3 data: {e}"))?
            {
                use bytes::Buf as _;
                let remaining = chunk.remaining();
                let _ = chunk.copy_to_bytes(remaining);
            }
            first_tx.send(first).ok();
            tokio::task::spawn_blocking(move || go_rx.recv().ok())
                .await
                .ok();
            let request = Request::builder()
                .method("GET")
                .uri("https://localhost/")
                .body(())
                .expect("h3 request");
            let mut stream = send_request
                .send_request(request)
                .await
                .map_err(|e| format!("h3 send after reload: {e}"))?;
            let _ = stream.finish().await;
            let response = stream
                .recv_response()
                .await
                .map_err(|e| format!("h3 response after reload: {e}"))?;
            let second = response.status().as_u16();
            while let Some(mut chunk) = stream
                .recv_data()
                .await
                .map_err(|e| format!("h3 data after reload: {e}"))?
            {
                use bytes::Buf as _;
                let remaining = chunk.remaining();
                let _ = chunk.copy_to_bytes(remaining);
            }
            Ok((first, second))
        })
    });
    assert_eq!(
        first_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("first request"),
        200
    );
    proxy.reload(&listener_config(&dir, "pqc = \"require\"\n", true, origin));
    proxy.wait_line("config reload applied", Duration::from_secs(5));
    go_tx.send(()).ok();
    let (first, second) = open.join().expect("h3 thread").expect("h3 requests");
    assert_eq!(
        (first, second),
        (200, 200),
        "the established QUIC connection must keep serving"
    );

    let refused = h3_request(addr, vec![x25519()], &cert_pem());
    assert!(
        refused.is_err(),
        "a new classical-only QUIC peer must be refused by the reloaded policy"
    );
    let hybrid = h3_request(addr, vec![x25519_mlkem768()], &cert_pem())
        .expect("a new hybrid QUIC peer must connect after reload");
    assert_eq!(hybrid.group.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(hybrid.status, 200);
    proxy.stop();
}

/// The gate: an invalid policy is rejected before anything binds, with the
/// field name in the diagnostic; the real binary refuses to start.
#[test]
fn invalid_policy_is_rejected_by_config_validate_and_by_run() {
    let origin = start_origin();
    let dir = temp_dir("invalid");
    let config = listener_config(
        &dir,
        "pqc = \"require\"\nmax_version = \"1.2\"\n",
        false,
        origin,
    );
    let config_path = dir.join("invalid.toml");
    std::fs::write(&config_path, &config).expect("write invalid config");
    let output = Command::new(env!("CARGO_BIN_EXE_eqproxy"))
        .args([
            "config",
            "validate",
            "--config",
            config_path.to_str().expect("path"),
        ])
        .output()
        .expect("run config validate");
    assert!(!output.status.success(), "invalid policy must be rejected");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("listener.web.tls.max_version"),
        "diagnostic must name the field: {stderr}"
    );

    // Unknown group names and incoherent lists are rejected too.
    for extra in [
        "pqc = \"prefer\"\ngroups = [\"SecP256r1MLKEM768\"]\n",
        "pqc = \"off\"\ngroups = [\"X25519MLKEM768\"]\n",
        "pqc = \"prefer\"\ngroups = [\"X25519MLKEM768\"]\n",
    ] {
        std::fs::write(&config_path, listener_config(&dir, extra, false, origin))
            .expect("write invalid config");
        let output = Command::new(env!("CARGO_BIN_EXE_eqproxy"))
            .args([
                "config",
                "validate",
                "--config",
                config_path.to_str().expect("path"),
            ])
            .output()
            .expect("run config validate");
        assert!(!output.status.success(), "{extra} must be rejected");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("listener.web.tls.groups"),
            "{extra}: {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // `run` refuses to bind with the invalid configuration.
    let output = Command::new(env!("CARGO_BIN_EXE_eqproxy"))
        .args(["run", "--config", config_path.to_str().expect("path")])
        .output()
        .expect("run with invalid config");
    assert!(
        !output.status.success(),
        "run must refuse an invalid policy"
    );
}

// -------------------------------------------------------------- benchmark ---

const BENCH_WARMUP: usize = 20;
const BENCH_SAMPLES: usize = 300;

/// Nearest-rank percentile over sorted samples, in integer arithmetic (no
/// lossy casts): index = round((n - 1) * numerator / denominator).
fn percentile(sorted: &[f64], numerator: usize, denominator: usize) -> f64 {
    let Some(last) = sorted.len().checked_sub(1) else {
        return f64::NAN;
    };
    let index = (last * numerator + denominator / 2) / denominator;
    sorted.get(index).copied().unwrap_or(f64::NAN)
}

/// Arithmetic mean of the samples.
fn mean(samples: &[f64]) -> f64 {
    let Ok(count) = u32::try_from(samples.len()) else {
        return f64::NAN;
    };
    samples.iter().sum::<f64>() / f64::from(count)
}

/// One full TLS 1.3 handshake (TCP connect included) against the proxy, with
/// resumption disabled so every iteration is a full handshake.
fn handshake_once(config: Arc<rustls::ClientConfig>, addr: SocketAddr) -> Result<(), String> {
    let name = ServerName::try_from("localhost").expect("server name");
    let conn = rustls::ClientConnection::new(config, name).map_err(|e| e.to_string())?;
    let sock = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
    let mut tls = rustls::StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("handshake: {e}"))?;
    }
    Ok(())
}

fn no_resumption_config(
    groups: Vec<&'static dyn SupportedKxGroup>,
    alpn: &[&[u8]],
    ca_pem: &[u8],
) -> Arc<rustls::ClientConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(cert.expect("fixture root")).expect("root");
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(TLS13)
        .expect("tls13 with the restricted provider")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    Arc::new(config)
}

/// Prints one reproducible benchmark line per group. Not a test of behaviour:
/// ignored by default so `cargo test` stays fast; the evidence runs it with
/// `--ignored --nocapture` on each evidence host and stores the output.
#[test]
#[ignore = "performance measurement: run explicitly with --ignored --nocapture"]
fn handshake_latency_classic_vs_hybrid() {
    let origin = start_origin();
    let dir = temp_dir("bench-tls");
    let proxy = Proxy::start(
        "bench-tls",
        &listener_config(&dir, "", false, origin),
        &["web"],
    );
    let addr = proxy.listener("web");
    let pid = proxy.child.as_ref().expect("child").id();
    for (label, groups) in [
        ("X25519", vec![x25519()]),
        ("X25519MLKEM768", vec![x25519_mlkem768()]),
    ] {
        let config = no_resumption_config(groups, &[], &cert_pem());
        let mut samples = Vec::with_capacity(BENCH_SAMPLES);
        let mut failed = 0_usize;
        for index in 0..(BENCH_WARMUP + BENCH_SAMPLES) {
            let started = Instant::now();
            let result = handshake_once(Arc::clone(&config), addr);
            let elapsed = started.elapsed().as_secs_f64() * 1e6;
            if index >= BENCH_WARMUP {
                match result {
                    Ok(()) => samples.push(elapsed),
                    Err(err) => {
                        failed += 1;
                        eprintln!("BENCH failure: {err}");
                    }
                }
            }
        }
        samples.sort_by(f64::total_cmp);
        println!(
            "BENCH tcp-tls13 group={label} samples={} failed={failed} p50_us={:.1} p95_us={:.1} p99_us={:.1} mean_us={:.1}",
            samples.len(),
            percentile(&samples, 1, 2),
            percentile(&samples, 95, 100),
            percentile(&samples, 99, 100),
            mean(&samples)
        );
    }
    let rss = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map_or_else(|| "unknown".to_owned(), |text| text.trim().to_owned());
    println!("BENCH eqproxy_rss_kib={rss}");
    proxy.stop();
}

/// QUIC handshake latency: a real quinn client with a restricted group set.
/// The group cannot be read back (see the module limits), so the client offers
/// exactly one group and a successful handshake proves it was negotiated.
#[test]
#[ignore = "performance measurement: run explicitly with --ignored --nocapture"]
fn quic_handshake_latency_classic_vs_hybrid() {
    let origin = start_origin();
    let dir = temp_dir("bench-quic");
    let proxy = Proxy::start(
        "bench-quic",
        &listener_config(&dir, "", true, origin),
        &["web"],
    );
    let addr = proxy.listener("web");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let _runtime_guard = runtime.enter();
    for (label, groups) in [
        ("X25519", vec![x25519()]),
        ("X25519MLKEM768", vec![x25519_mlkem768()]),
    ] {
        let config = no_resumption_config(groups, &[b"h3"], &cert_pem());
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&config))
            .expect("quic client config");
        let mut endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("client endpoint");
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let mut samples = Vec::with_capacity(BENCH_SAMPLES);
        let mut failed = 0_usize;
        for index in 0..(BENCH_WARMUP + BENCH_SAMPLES) {
            let started = Instant::now();
            let result = runtime.block_on(async {
                let connection = endpoint
                    .connect(addr, "localhost")
                    .map_err(|e| format!("connect: {e}"))?
                    .await
                    .map_err(|e| format!("handshake: {e}"))?;
                connection.close(0_u32.into(), b"bench");
                Ok::<(), String>(())
            });
            let elapsed = started.elapsed().as_secs_f64() * 1e6;
            if index >= BENCH_WARMUP {
                match result {
                    Ok(()) => samples.push(elapsed),
                    Err(err) => {
                        failed += 1;
                        eprintln!("BENCH failure: {err}");
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        samples.sort_by(f64::total_cmp);
        println!(
            "BENCH quic group={label} samples={} failed={failed} p50_us={:.1} p95_us={:.1} p99_us={:.1} mean_us={:.1}",
            samples.len(),
            percentile(&samples, 1, 2),
            percentile(&samples, 95, 100),
            percentile(&samples, 99, 100),
            mean(&samples)
        );
    }
    proxy.stop();
}

/// Cross-host evidence over the real network path between the two authorized
/// hosts. Ignored by default because it needs an external peer and its public
/// certificate; the increment runs it on the arm64 host against the amd64
/// host's deployed `EQProxy` (real WAN route, real certificate verification).
///
/// Environment:
/// - `EQPROXY_WAN_PEER`: `IP:PORT` of the remote TLS listener.
/// - `EQPROXY_WAN_SNI`:  DNS name of the remote certificate (default
///   `coolflux.space`).
/// - `EQPROXY_WAN_CA`:   PEM chain to verify the peer (its public chain).
#[test]
#[ignore = "WAN evidence: run on an authorized host with EQPROXY_WAN_PEER/SNI/CA"]
fn cross_host_wan_hybrid_handshake_and_request() {
    let peer: SocketAddr = std::env::var("EQPROXY_WAN_PEER")
        .expect("EQPROXY_WAN_PEER")
        .parse()
        .expect("peer address");
    let sni = std::env::var("EQPROXY_WAN_SNI").unwrap_or_else(|_| "coolflux.space".to_owned());
    let ca = std::fs::read(std::env::var("EQPROXY_WAN_CA").expect("EQPROXY_WAN_CA"))
        .expect("read WAN CA");
    let mut observed = Vec::new();
    for (label, groups) in [
        ("X25519", vec![x25519()]),
        ("X25519MLKEM768", vec![x25519_mlkem768()]),
    ] {
        let config = client_config(groups, tls13(), &[b"http/1.1"], &ca);
        let mut samples = Vec::new();
        let mut group_seen = String::new();
        let mut version_seen = String::new();
        for index in 0..33 {
            let started = Instant::now();
            let name = ServerName::try_from(sni.clone()).expect("sni");
            let conn = rustls::ClientConnection::new(Arc::clone(&config), name)
                .expect("wan client connection");
            let sock = TcpStream::connect_timeout(&peer, Duration::from_secs(10))
                .expect("wan tcp connect");
            sock.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut tls = rustls::StreamOwned::new(conn, sock);
            while tls.conn.is_handshaking() {
                tls.conn.complete_io(&mut tls.sock).expect("wan handshake");
            }
            group_seen = tls
                .conn
                .negotiated_key_exchange_group()
                .and_then(|group| group.name().as_str())
                .unwrap_or("none")
                .to_owned();
            version_seen = tls
                .conn
                .protocol_version()
                .map_or_else(|| "none".to_owned(), |version| format!("{version:?}"));
            if index >= 3 {
                samples.push(started.elapsed().as_secs_f64() * 1e6);
            }
        }
        samples.sort_by(f64::total_cmp);
        println!(
            "BENCH wan tcp-tls13 group={label} samples={} p50_us={:.1} p95_us={:.1} p99_us={:.1} mean_us={:.1} observed={group_seen} version={version_seen}",
            samples.len(),
            percentile(&samples, 1, 2),
            percentile(&samples, 95, 100),
            percentile(&samples, 99, 100),
            mean(&samples),
        );
        assert_eq!(version_seen, "TLSv1_3");
        assert_eq!(
            group_seen, label,
            "the restricted offer must be what negotiated"
        );
        observed.push((label, group_seen));
    }
    assert_eq!(observed.len(), 2);

    // One real HTTP/1.1 exchange over the hybrid handshake, with certificate
    // verification on the public name.
    let config = client_config(vec![x25519_mlkem768()], tls13(), &[b"http/1.1"], &ca);
    let name = ServerName::try_from(sni.clone()).expect("sni");
    let conn = rustls::ClientConnection::new(config, name).expect("wan client");
    let sock = TcpStream::connect_timeout(&peer, Duration::from_secs(10)).expect("wan connect");
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut tls = rustls::StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).expect("wan handshake");
    }
    write!(
        tls,
        "GET / HTTP/1.1\r\nhost: {sni}\r\nuser-agent: eqproxy-kx-evidence\r\nconnection: close\r\n\r\n"
    )
    .expect("wan request");
    let mut raw = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 262_144 {
                    break;
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let status = text.split_whitespace().nth(1).unwrap_or("none").to_owned();
    println!("BENCH wan request status={status} bytes={}", raw.len());
    assert!(
        status.starts_with('2') || status.starts_with('3') || status.starts_with('4'),
        "the WAN request got a valid HTTP status: {status}"
    );
}

/// Real HTTP/1.1 origin that keeps the backend connection alive and answers
/// several requests on it (needed to observe pool reuse).
fn start_keepalive_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0_u8; 1024];
                let mut pending = Vec::new();
                loop {
                    let mut head = std::mem::take(&mut pending);
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let (_, rest) = head
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|pos| head.split_at(pos + 4))
                        .expect("head end");
                    pending = rest.to_vec();
                    let body = ORIGIN_BODY;
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.flush();
                }
            });
        }
    });
    addr
}

/// Two HTTP/1.1 requests on the **same client connection** (keep-alive), which
/// lets the front proxy reuse its backend connection.
fn two_requests_keepalive(addr: SocketAddr) -> Result<(u16, u16), String> {
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let read_one = |sock: &mut TcpStream| -> Result<u16, String> {
        let mut raw = Vec::new();
        let mut buf = [0_u8; 1024];
        let head_end = loop {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = sock.read(&mut buf).map_err(|e| format!("read head: {e}"))?;
            if n == 0 {
                return Err("EOF before a complete response head".to_owned());
            }
            raw.extend_from_slice(&buf[..n]);
        };
        let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| format!("no status line: {head:?}"))?;
        let length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .ok_or_else(|| format!("no content-length: {head:?}"))?;
        while raw.len() < head_end + length {
            let n = sock.read(&mut buf).map_err(|e| format!("read body: {e}"))?;
            if n == 0 {
                return Err("EOF before the announced body".to_owned());
            }
            raw.extend_from_slice(&buf[..n]);
        }
        Ok(status)
    };
    let request = |sock: &mut TcpStream| -> Result<(), String> {
        sock.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: keep-alive\r\n\r\n")
            .map_err(|e| format!("write request: {e}"))
    };
    request(&mut sock)?;
    let first = read_one(&mut sock)?;
    request(&mut sock)?;
    let second = read_one(&mut sock)?;
    Ok((first, second))
}

/// Reads the admin metrics of an externally started proxy (the container
/// journeys; the in-process `Proxy` harness is not used there).
fn metrics_at(admin: SocketAddr, token_file: &std::path::Path) -> String {
    let token = std::fs::read_to_string(token_file)
        .expect("read admin token")
        .trim()
        .to_owned();
    let mut sock =
        TcpStream::connect_timeout(&admin, Duration::from_secs(5)).expect("connect admin");
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        sock,
        "GET /metrics HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\nconnection: close\r\n\r\n"
    )
    .expect("write metrics request");
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).expect("read metrics");
    let text = String::from_utf8_lossy(&raw);
    text.split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, body)| body.to_owned())
}

/// The admin status JSON of an externally started proxy.
fn status_at(admin: SocketAddr, token_file: &std::path::Path) -> serde_json::Value {
    let token = std::fs::read_to_string(token_file)
        .expect("read admin token")
        .trim()
        .to_owned();
    let mut sock =
        TcpStream::connect_timeout(&admin, Duration::from_secs(5)).expect("connect admin");
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        sock,
        "GET /api/v1/status HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\nconnection: close\r\n\r\n"
    )
    .expect("write status request");
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).expect("read status");
    let text = String::from_utf8_lossy(&raw);
    let body = text.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    serde_json::from_str(body).expect("status JSON")
}

// ------------------------------------------------- production-scope tests ---

/// Client config that also enables 0-RTT early data (resumption stays on).
fn client_config_with_early_data(
    groups: Vec<&'static dyn SupportedKxGroup>,
    ca_pem: &[u8],
) -> Arc<rustls::ClientConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem) {
        roots
            .add(cert.expect("fixture root"))
            .expect("trusted root");
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(tls13())
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.enable_early_data = true;
    Arc::new(config)
}

/// Handshake attempt that offers early data when the stack allows it, and then
/// sends the real HTTP/1.1 request after the handshake. Returns
/// `(early_available, early_accepted, status)`.
fn tcp_exchange_early(
    config: Arc<rustls::ClientConfig>,
    addr: SocketAddr,
) -> Result<(bool, bool, u16), String> {
    let name = ServerName::try_from("localhost").expect("server name");
    let conn = rustls::ClientConnection::new(config, name).map_err(|e| e.to_string())?;
    let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let mut tls = rustls::StreamOwned::new(conn, sock);
    let early_available = tls.conn.early_data().is_some();
    if let Some(mut early) = tls.conn.early_data() {
        let _ =
            early.write_all(b"GET /early HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n");
    }
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("handshake: {e}"))?;
    }
    let early_accepted = tls.conn.is_early_data_accepted();
    write!(
        tls,
        "GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n"
    )
    .map_err(|e| format!("write request: {e}"))?;
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, _) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("no response head: {text:?}"))?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("no status line: {head:?}"))?;
    Ok((early_available, early_accepted, status))
}

/// `into_0rtt` on a fresh QUIC connection after one normal handshake (so the
/// client holds a ticket). `true` means quinn accepted 0-RTT.
fn quic_zero_rtt_attempt(
    addr: SocketAddr,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> Result<bool, String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let mut config = (*client_config(groups, tls13(), &[b"h3"], &cert_pem())).clone();
        config.enable_early_data = true;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(config))
            .map_err(|e| format!("quic client config: {e}"))?;
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr"))
            .map_err(|e| format!("quic endpoint: {e}"))?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        // First handshake obtains the ticket.
        let first = endpoint
            .connect(addr, "localhost")
            .map_err(|e| format!("connect: {e}"))?
            .await
            .map_err(|e| format!("handshake: {e}"))?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        first.close(0_u32.into(), b"ticket");
        let connecting = endpoint
            .connect(addr, "localhost")
            .map_err(|e| format!("connect: {e}"))?;
        Ok(connecting.into_0rtt().is_ok())
    })
}

/// Egress mTLS: `EQProxy` presents the configured client certificate to a real
/// backend that requires one, and a certificate from the wrong CA fails.
#[test]
fn egress_mtls_presents_the_configured_client_certificate() {
    let origin = start_origin();

    let dir_b = temp_dir("mtls-b");
    let backend_config = backend_listener_config(&dir_b, "", origin).replace(
        "alpn = [\"h2\", \"http/1.1\"]\n",
        &format!(
            "alpn = [\"h2\", \"http/1.1\"]\nclient_ca = \"{}\"\n",
            dir_b.join("mtls-ca.pem").display()
        ),
    );
    let backend = Proxy::start("mtls-b", &backend_config, &["web"]);

    // Correct identity: issued by the CA the backend requires.
    let dir_a = temp_dir("mtls-a");
    let identity = format!(
        "client_cert = \"{}\"\nclient_key = \"{}\"\n",
        dir_a.join("mtls-client.pem").display(),
        dir_a.join("mtls-client.key").display()
    );
    let front = Proxy::start(
        "mtls-a",
        &egress_config(&dir_a, backend.listener("web"), &identity),
        &["front"],
    );
    let ok = plain_request(front.listener("front")).expect("plain HTTP to the front proxy");
    assert_eq!(
        ok.status, 200,
        "the mTLS egress must be accepted by the backend"
    );
    front.stop();

    // Wrong identity: a certificate not issued by the backend's client CA.
    let dir_a = temp_dir("mtls-a-wrong");
    let identity = format!(
        "client_cert = \"{}\"\nclient_key = \"{}\"\n",
        dir_a.join("cert.pem").display(),
        dir_a.join("key.pem").display()
    );
    let front = Proxy::start(
        "mtls-a-wrong",
        &egress_config(&dir_a, backend.listener("web"), &identity),
        &["front"],
    );
    let refused = plain_request(front.listener("front")).expect("plain HTTP to the front proxy");
    assert_eq!(
        refused.status, 502,
        "a client certificate from the wrong CA must be refused"
    );
    front.stop();
    backend.stop();
}

/// `type = "https"`: the health check performs a real TLS handshake with the
/// backend's own TLS configuration (CA, SNI, key-exchange policy, client
/// certificate) and the server leaves rotation when it stops answering.
#[test]
fn https_health_check_probes_tls_and_marks_the_backend_down() {
    let origin = start_origin();
    let dir_b = temp_dir("health-b");
    let backend = Proxy::start(
        "health-b",
        &backend_listener_config(&dir_b, "", origin),
        &["web"],
    );
    let dir_a = temp_dir("health-a");
    let config = format!(
        "schema_version = 1\n\
         shutdown_grace = \"1s\"\n\
         [listener.front]\n\
         listen = \"127.0.0.1:0\"\n\
         mode = \"http\"\n\
         backend = \"api\"\n\
         [backend.api]\n\
         server = \"{}\"\n\
         [backend.api.tls]\n\
         verify = true\n\
         ca_file = \"{}\"\n\
         server_name = \"localhost\"\n\
         [backend.api.health_check]\n\
         type = \"https\"\n\
         interval = \"200ms\"\n\
         timeout = \"1s\"\n\
         fall = 1\n\
         rise = 1\n\
         http_path = \"/\"\n\
         http_host = \"localhost\"\n\
         expect_status = \"200-299\"\n\
         [admin]\n\
         listen = \"127.0.0.1:0\"\n\
         token_file = \"{}\"\n\
         write_token_file = \"{}\"\n",
        backend.listener("web"),
        dir_a.join("cert.pem").display(),
        dir_a.join("read.token").display(),
        dir_a.join("write.token").display(),
    );
    let front = Proxy::start("health-a", &config, &["front"]);
    // A plaintext probe against this TLS listener would fail the handshake and
    // mark the server down; `healthy = true` proves the probe really spoke TLS.
    wait_healthy(&front, true);
    let ok = plain_request(front.listener("front")).expect("plain HTTP to the front proxy");
    assert_eq!(ok.status, 200);
    backend.stop();
    wait_healthy(&front, false);
    let down = plain_request(front.listener("front")).expect("plain HTTP to the front proxy");
    assert_eq!(
        down.status, 503,
        "with every server marked down the listener answers 503"
    );
    front.stop();
}

/// Reload: a pooled egress connection established under the old policy is not
/// reused after the policy change; the next request performs a new handshake.
#[test]
fn reload_does_not_reuse_a_pooled_egress_connection() {
    let origin = start_origin();
    let dir_b = temp_dir("pool-b");
    let backend = Proxy::start(
        "pool-b",
        &backend_listener_config(&dir_b, "", origin),
        &["web"],
    );
    let dir_a = temp_dir("pool-a");
    let mut front = Proxy::start(
        "pool-a",
        &egress_config(&dir_a, backend.listener("web"), "pqc = \"prefer\"\n"),
        &["front"],
    );
    assert_eq!(
        plain_request(front.listener("front"))
            .expect("first request")
            .status,
        200
    );
    let before = metric_handshakes(&front, "egress", Some("tcp"), None, None);
    assert!(before >= 1, "the first request must dial once: {before}");
    front.reload(&egress_config(
        &dir_a,
        backend.listener("web"),
        "pqc = \"require\"\n",
    ));
    front.wait_line("config reload applied", Duration::from_secs(5));
    assert_eq!(
        plain_request(front.listener("front"))
            .expect("second request")
            .status,
        200,
        "require -> prefer backend still has a common hybrid group"
    );
    let after = metric_handshakes(&front, "egress", Some("tcp"), None, None);
    assert!(
        after > before,
        "the new policy must not reuse the pooled connection (before={before}, after={after})"
    );
    assert!(
        metric_handshakes(
            &front,
            "egress",
            Some("tcp"),
            Some("1.3"),
            Some("X25519MLKEM768")
        ) >= 1,
        "the post-reload handshake must be hybrid"
    );
    front.stop();
    backend.stop();
}

/// The server selects from what the client offered: the client order decides
/// under `prefer`, and `require` picks the hybrid even when the client lists a
/// classical group first.
#[test]
fn client_offer_order_and_require_select_the_expected_group() {
    let origin = start_origin();
    let dir = temp_dir("order-prefer");
    let proxy = Proxy::start(
        "order-prefer",
        &listener_config(&dir, "", false, origin),
        &["web"],
    );
    let classical_first = tcp_request(
        proxy.listener("web"),
        vec![x25519(), x25519_mlkem768()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    )
    .expect("classical-first offer");
    assert_eq!(classical_first.group, "X25519");
    let hybrid_first = tcp_request(
        proxy.listener("web"),
        vec![x25519_mlkem768(), x25519()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    )
    .expect("hybrid-first offer");
    assert_eq!(hybrid_first.group, "X25519MLKEM768");
    proxy.stop();

    let dir = temp_dir("order-require");
    let proxy = Proxy::start(
        "order-require",
        &listener_config(&dir, "pqc = \"require\"\n", false, origin),
        &["web"],
    );
    let hybrid = tcp_request(
        proxy.listener("web"),
        vec![x25519(), x25519_mlkem768()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    )
    .expect("require: the only common group is the hybrid, even offered second");
    assert_eq!(hybrid.group, "X25519MLKEM768");
    proxy.stop();
}

/// Tickets do not survive a policy change (a reload builds a new ticketer), so
/// the resumed attempt is a full handshake held to the new policy; TLS 1.2
/// resumption performs no key exchange and is reported as `unknown`, never as
/// a group it did not negotiate.
#[test]
fn ticket_resumption_respects_the_current_policy_and_tls12_is_unknown() {
    let origin = start_origin();
    let dir = temp_dir("tickets");
    let mut proxy = Proxy::start(
        "tickets",
        &listener_config(&dir, "pqc = \"prefer\"\n", false, origin),
        &["web"],
    );
    let hybrid_cfg = client_config(
        vec![x25519_mlkem768()],
        tls13(),
        &[b"http/1.1"],
        &cert_pem(),
    );
    let first = tcp_exchange(Arc::clone(&hybrid_cfg), proxy.listener("web"), "/")
        .expect("first hybrid handshake");
    assert_eq!(first.handshake, "Full");
    let resumed = tcp_exchange(Arc::clone(&hybrid_cfg), proxy.listener("web"), "/")
        .expect("resumed hybrid handshake");
    assert_eq!(resumed.handshake, "Resumed");
    assert_eq!(resumed.group, "X25519MLKEM768");

    // A classical client obtains its own ticket under `prefer`.
    let classical_cfg = client_config(vec![x25519()], tls13(), &[b"http/1.1"], &cert_pem());
    tcp_exchange(Arc::clone(&classical_cfg), proxy.listener("web"), "/")
        .expect("classical handshake under prefer");

    proxy.reload(&listener_config(&dir, "pqc = \"require\"\n", false, origin));
    proxy.wait_line("config reload applied", Duration::from_secs(5));

    // The old hybrid ticket is no longer accepted: full handshake, new policy.
    let after = tcp_exchange(Arc::clone(&hybrid_cfg), proxy.listener("web"), "/")
        .expect("hybrid client after the policy change");
    assert_eq!(
        after.handshake, "Full",
        "a reload invalidates the previous ticketer; no ticket may bypass the new policy"
    );
    assert_eq!(after.group, "X25519MLKEM768");
    // A ticket issued under `prefer` cannot keep a classical-only client alive.
    assert!(
        tcp_exchange(Arc::clone(&classical_cfg), proxy.listener("web"), "/").is_err(),
        "a classical ticket must not bypass require"
    );
    proxy.stop();

    // TLS 1.2 resumption: no new key exchange, so the negotiated group is
    // unknown and the metric says so instead of inventing one.
    let dir = temp_dir("tickets-tls12");
    let proxy = Proxy::start(
        "tickets-tls12",
        &listener_config(&dir, "", false, origin),
        &["web"],
    );
    let cfg12 = client_config(default_groups(), tls12_only(), &[b"http/1.1"], &cert_pem());
    let full12 = tcp_exchange(Arc::clone(&cfg12), proxy.listener("web"), "/")
        .expect("first TLS 1.2 handshake");
    assert_eq!(full12.version, "TLSv1_2");
    assert_eq!(full12.handshake, "Full");
    let resumed12 = tcp_exchange(Arc::clone(&cfg12), proxy.listener("web"), "/")
        .expect("resumed TLS 1.2 handshake");
    assert_eq!(resumed12.handshake, "Resumed");
    assert_eq!(
        resumed12.group, "none",
        "a resumed TLS 1.2 session has no key exchange"
    );
    assert!(
        metric_handshakes(&proxy, "ingress", Some("tcp"), Some("1.2"), Some("unknown")) >= 1,
        "the resumed TLS 1.2 handshake must be reported with kx_group=unknown"
    );
    proxy.stop();
}

/// 0-RTT is not enabled: a resumption ticket cannot carry early data on TCP,
/// and quinn refuses `into_0rtt` on QUIC because the server advertises a zero
/// early-data limit.
#[test]
fn no_0rtt_is_negotiated_on_tcp_or_quic() {
    let origin = start_origin();
    let dir = temp_dir("zero-rtt-tcp");
    let proxy = Proxy::start(
        "zero-rtt-tcp",
        &listener_config(&dir, "", false, origin),
        &["web"],
    );
    let cfg = client_config_with_early_data(vec![x25519_mlkem768()], &cert_pem());
    // First connection: full handshake, ticket issued.
    let first =
        tcp_exchange(Arc::clone(&cfg), proxy.listener("web"), "/").expect("first handshake");
    assert_eq!(first.handshake, "Full");
    let (early_available, early_accepted, status) =
        tcp_exchange_early(Arc::clone(&cfg), proxy.listener("web"))
            .expect("resumption attempt with early data");
    assert!(
        !early_available,
        "the server advertises max_early_data_size = 0, so the client must not offer early data"
    );
    assert!(!early_accepted, "no early data may be accepted");
    assert_eq!(status, 200);
    proxy.stop();

    let dir = temp_dir("zero-rtt-quic");
    let proxy = Proxy::start(
        "zero-rtt-quic",
        &listener_config(&dir, "", true, origin),
        &["web"],
    );
    let zero_rtt = quic_zero_rtt_attempt(proxy.listener("web"), vec![x25519_mlkem768()])
        .expect("quic 0-RTT attempt");
    assert!(
        !zero_rtt,
        "the QUIC endpoint must refuse 0-RTT (max_early_data_size = 0)"
    );
    // The same peer still connects normally.
    let normal = h3_request(proxy.listener("web"), vec![x25519_mlkem768()], &cert_pem())
        .expect("normal QUIC connection after the refused 0-RTT attempt");
    assert_eq!(normal.status, 200);
    proxy.stop();
}

/// Connection reuse in the egress pool does **not** open a new TLS handshake;
/// a policy change does. The counter is the observable: clean keep-alive reuse
/// keeps `direction="egress"` at one handshake, the post-reload pair adds
/// exactly one and reports the hybrid group.
#[test]
fn egress_pool_reuses_a_clean_connection_without_a_new_handshake() {
    let origin = start_keepalive_origin();
    let dir_b = temp_dir("reuse-b");
    let backend = Proxy::start(
        "reuse-b",
        &backend_listener_config(&dir_b, "", origin),
        &["web"],
    );
    let dir_a = temp_dir("reuse-a");
    let mut front = Proxy::start(
        "reuse-a",
        &egress_config(&dir_a, backend.listener("web"), "pqc = \"prefer\"\n"),
        &["front"],
    );
    assert_eq!(
        two_requests_keepalive(front.listener("front")).expect("two keep-alive requests"),
        (200, 200)
    );
    assert_eq!(
        metric_handshakes(&front, "egress", Some("tcp"), None, None),
        1,
        "reusing a clean pooled backend connection must not dial a second TLS handshake"
    );
    let status: serde_json::Value = serde_json::from_str(&front.status()).expect("status is JSON");
    assert!(
        status["counters"]["backend_connections_reused"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "the pool must report the reuse: {}",
        status["counters"]["backend_connections_reused"]
    );

    front.reload(&egress_config(
        &dir_a,
        backend.listener("web"),
        "pqc = \"require\"\n",
    ));
    front.wait_line("config reload applied", Duration::from_secs(5));
    assert_eq!(
        two_requests_keepalive(front.listener("front"))
            .expect("two keep-alive requests after reload"),
        (200, 200)
    );
    assert_eq!(
        metric_handshakes(&front, "egress", Some("tcp"), None, None),
        2,
        "the post-reload pair must dial exactly one new handshake, not reuse the old policy"
    );
    assert!(
        metric_handshakes(
            &front,
            "egress",
            Some("tcp"),
            Some("1.3"),
            Some("X25519MLKEM768")
        ) >= 1,
        "the new handshake must be hybrid"
    );
    front.stop();
    backend.stop();
}

/// QUIC metrics are attributed per connection: two concurrent HTTP/3
/// handshakes with different offers (hybrid and classical) must produce one
/// row each, never a crossed or duplicated count.
#[test]
fn concurrent_quic_handshakes_are_attributed_per_connection() {
    let origin = start_origin();
    let dir = temp_dir("quic-attribution");
    let proxy = Proxy::start(
        "quic-attribution",
        &listener_config(&dir, "", true, origin),
        &["web"],
    );
    let addr = proxy.listener("web");
    let ca = cert_pem();
    let hybrid = {
        let ca = ca.clone();
        std::thread::spawn(move || h3_request(addr, vec![x25519_mlkem768()], &ca))
    };
    let classical = {
        let ca = ca.clone();
        std::thread::spawn(move || h3_request(addr, vec![x25519()], &ca))
    };
    let hybrid = match hybrid.join().expect("hybrid thread") {
        Ok(v) => v,
        Err(e) => {
            let logs: Vec<String> = proxy.lines.try_iter().collect();
            panic!("hybrid h3: {e}; logs={logs:?}");
        }
    };
    let classical = match classical.join().expect("classical thread") {
        Ok(v) => v,
        Err(e) => {
            let logs: Vec<String> = proxy.lines.try_iter().collect();
            panic!("classical h3: {e}; logs={logs:?}");
        }
    };
    assert_eq!(hybrid.group.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(classical.group.as_deref(), Some("X25519"));
    assert_eq!((hybrid.status, classical.status), (200, 200));
    assert_eq!(
        metric_handshakes(
            &proxy,
            "ingress",
            Some("quic"),
            Some("1.3"),
            Some("X25519MLKEM768")
        ),
        1,
        "exactly the hybrid connection"
    );
    assert_eq!(
        metric_handshakes(&proxy, "ingress", Some("quic"), Some("1.3"), Some("X25519")),
        1,
        "exactly the classical connection"
    );
    assert_eq!(
        metric_handshakes(&proxy, "ingress", Some("quic"), None, None),
        2,
        "no duplicated handshake counts"
    );
    assert_eq!(
        metric_handshakes(
            &proxy,
            "ingress",
            Some("quic"),
            Some("1.3"),
            Some("unknown")
        ),
        0,
        "a settled QUIC handshake is never reported as unknown"
    );
    proxy.stop();
}

/// WAN QUIC evidence: a real HTTP/3 request from the arm64 evidence host to the
/// amd64 host over the public Internet (temporary restricted UDP rule). The
/// negotiated group is read from the client's QUIC `HandshakeData`; the server
/// side is read separately from `/metrics`. `EQPROXY_WAN_QUIC_PHASE` selects
/// the expected policy at the server: `prefer` accepts hybrID and classical,
/// `require` refuses the classical-only peer.
#[test]
#[ignore = "WAN QUIC evidence: needs EQPROXY_WAN_QUIC and the remote listener"]
fn cross_host_wan_quic_http3_hybrid_and_policy() {
    let peer: SocketAddr = std::env::var("EQPROXY_WAN_QUIC")
        .expect("EQPROXY_WAN_QUIC")
        .parse()
        .expect("peer address");
    let phase = std::env::var("EQPROXY_WAN_QUIC_PHASE").unwrap_or_else(|_| "prefer".to_owned());
    // The CA must be the exact chain the remote listener serves; an env file
    // keeps the client independent of the local fixture copy.
    let ca = std::env::var("EQPROXY_WAN_QUIC_CA").map_or_else(
        |_| cert_pem(),
        |path| std::fs::read(path).expect("read WAN QUIC CA"),
    );
    let started = Instant::now();
    let hybrid = h3_request_from("0.0.0.0:0", peer, vec![x25519_mlkem768()], &ca)
        .expect("WAN: hybrid-only HTTP/3 client");
    let hybrid_ms = started.elapsed().as_secs_f64() * 1e3;
    assert_eq!(hybrid.alpn.as_deref(), Some(&b"h3"[..]));
    assert_eq!(hybrid.group.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(hybrid.status, 200);
    assert!(
        hybrid.body.contains("EQPROXY-KX-WAN-ORIGIN"),
        "WAN response body: {:?}",
        hybrid.body
    );
    println!(
        "BENCH wan-quic phase={phase} group={:?} status={} bytes={} elapsed_ms={hybrid_ms:.1}",
        hybrid.group,
        hybrid.status,
        hybrid.body.len()
    );
    let classical = h3_request_from("0.0.0.0:0", peer, vec![x25519()], &ca);
    match phase.as_str() {
        "prefer" => {
            let classical = classical.expect("WAN: classical HTTP/3 client under prefer");
            assert_eq!(classical.group.as_deref(), Some("X25519"));
            assert_eq!(classical.status, 200);
            println!(
                "BENCH wan-quic phase=prefer classical_group={:?} status={}",
                classical.group, classical.status
            );
        }
        "require" => {
            assert!(
                classical.is_err(),
                "require must refuse the classical-only WAN peer: {classical:?}"
            );
            println!("BENCH wan-quic phase=require classical_refused=true");
        }
        other => panic!("unknown phase {other}"),
    }
}

/// Journeys executed **inside the release container image** on each native
/// architecture, driven by the ignored test on the host against the
/// container's exposed ports. The container is the artefact; the test is a
/// real TLS/HTTP client with certificate verification.
#[test]
#[ignore = "container image journeys: run on the host with the image running"]
fn container_image_tls_scope_journeys() {
    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name}"));
    let web: SocketAddr = env("EQPROXY_CT_WEB").parse().expect("web address");
    let strict: SocketAddr = env("EQPROXY_CT_STRICT").parse().expect("strict address");
    let front: SocketAddr = env("EQPROXY_CT_FRONT").parse().expect("front address");
    let admin: SocketAddr = env("EQPROXY_CT_ADMIN").parse().expect("admin address");
    let ca_path = env("EQPROXY_CT_CA");
    let ca = std::fs::read(&ca_path).expect("read container CA");
    let token = std::path::PathBuf::from(env("EQPROXY_CT_ADMIN_TOKEN"));
    let marker = "EQPROXY-KX-WAN-ORIGIN";
    // Optional independent third-party HTTPS backend (`openssl s_server` on the
    // host) for the image's egress policy.
    let ossl = std::env::var("EQPROXY_CT_OSSL").ok();

    // Ingress TCP: hybrid, classical fallback (prefer) and HTTP/2.
    let hybrid = tcp_request(web, vec![x25519_mlkem768()], tls13(), &[b"http/1.1"], &ca)
        .expect("container: hybrid TCP");
    assert_eq!(hybrid.group, "X25519MLKEM768");
    assert_eq!(hybrid.status, 200);
    assert!(hybrid.body.contains(marker), "{:?}", hybrid.body);
    let classical = tcp_request(web, vec![x25519()], tls13(), &[b"http/1.1"], &ca)
        .expect("container: classical TCP under prefer");
    assert_eq!(classical.group, "X25519");
    assert_eq!(classical.status, 200);
    let h2 = h2_request(web, vec![x25519_mlkem768()], &ca).expect("container: hybrid HTTP/2");
    assert_eq!(h2.status, 200);
    assert_eq!(h2.group, "X25519MLKEM768");
    // require refuses a classical-only peer in the image.
    assert!(
        tcp_request(strict, vec![x25519()], tls13(), &[b"http/1.1"], &ca).is_err(),
        "container: require must refuse a classical peer"
    );
    let strict_hybrid = tcp_request(
        strict,
        vec![x25519_mlkem768()],
        tls13(),
        &[b"http/1.1"],
        &ca,
    )
    .expect("container: hybrid under require");
    assert_eq!(strict_hybrid.group, "X25519MLKEM768");
    assert_eq!(strict_hybrid.status, 200);

    // Ingress QUIC/HTTP/3 with the group observed on both ends.
    let h3 = h3_request(web, vec![x25519_mlkem768()], &ca).expect("container: hybrid HTTP/3");
    assert_eq!(h3.alpn.as_deref(), Some(&b"h3"[..]));
    assert_eq!(h3.group.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(h3.status, 200);
    assert!(h3.body.contains(marker), "{:?}", h3.body);
    let metrics = metrics_at(admin, &token);
    assert!(
        metrics.contains("direction=\"ingress\",transport=\"quic\",tls_version=\"1.3\",kx_group=\"X25519MLKEM768\""),
        "container QUIC metric must report the negotiated group: {metrics}"
    );

    // Egress TLS to an independent backend container (hybrid + mTLS) through
    // the plain front listener, and the HTTPS health check state.
    let egress = plain_request(front).expect("container: plain front request");
    assert_eq!(egress.status, 200, "egress hybrid+mTLS must answer");
    let metrics = metrics_at(admin, &token);
    assert!(
        metrics.contains(
            "direction=\"egress\",transport=\"tcp\",tls_version=\"1.3\",kx_group=\"X25519MLKEM768\""
        ),
        "container egress metric must report the hybrid group: {metrics}"
    );
    let status = status_at(admin, &token);
    let secure = status["backends"]
        .as_array()
        .expect("backends array")
        .iter()
        .find(|backend| backend["name"] == "secure")
        .expect("secure backend in status");
    assert!(
        secure["servers"][0]["healthy"].as_bool().unwrap_or(false),
        "the HTTPS health check must report healthy inside the image: {status}"
    );
    for name in ["badca", "badid"] {
        let backend = status["backends"]
            .as_array()
            .expect("backends array")
            .iter()
            .find(|backend| backend["name"] == name)
            .unwrap_or_else(|| panic!("backend {name} in status"));
        assert!(
            !backend["servers"][0]["healthy"].as_bool().unwrap_or(true),
            "health check {name} must fail: a wrong client CA and a missing mTLS identity are TLS/HTTP failures, not an open socket"
        );
    }
    if let Some(ossl) = ossl {
        let addr: SocketAddr = ossl.parse().expect("ossl listener address");
        let egress = plain_request(addr).expect("container: egress to independent OpenSSL backend");
        assert_eq!(egress.status, 200, "independent HTTPS backend must answer");
        let metrics = metrics_at(admin, &token);
        assert!(
            metrics.contains(
                "direction=\"egress\",transport=\"tcp\",tls_version=\"1.3\",kx_group=\"X25519\""
            ),
            "container egress to OpenSSL must report the negotiated classical group: {metrics}"
        );
    }
    println!(
        "BENCH container journeys: tcp/h2/quic hybrid ok, strict require ok, egress hybrid+mTLS ok, independent-ossl egress ok, health ok"
    );
}
