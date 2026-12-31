//! S-03 E2E: `format = "raw"` error pages preserve end-to-end response fields
//! through the real `eqproxy` binary, a raw file on disk, a real TCP origin
//! that closes without answering, and a real TCP client.
//!
//! S-07 permanent regression for the `error_pages format="raw"` row of
//! [docs/v0107-semantics-matrix.md](../../docs/v0107-semantics-matrix.md) and
//! the [`KNOWN_GAPS.md`](../../KNOWN_GAPS.md) residual protocol limits (the
//! former row was retired by S-09).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Stdio};
use std::time::{Duration, Instant};

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "eqproxy-cli-error-page-{}-{name}",
        std::process::id()
    ))
}

fn raw_page(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(format!("HTTP/1.1 {status}\r\n").as_bytes());
    for (name, value) in headers {
        raw.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(body);
    raw
}

fn write_raw(path: &Path, status: &str, headers: &[(&str, &str)], body: &[u8]) {
    std::fs::write(path, raw_page(status, headers, body)).expect("write raw error page");
}

/// A real TCP origin that accepts and immediately closes without answer, so
/// the proxy's normal backend-error path serves the configured 502 page.
fn start_drop_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind drop origin");
    let addr = listener.local_addr().expect("drop origin address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            drop(stream);
        }
    });
    addr
}

fn proxy_config(origin: SocketAddr, raw_path: &Path) -> String {
    format!(
        "schema_version = 1\n\
         shutdown_grace = \"1s\"\n\
         \n\
         [listener.web]\n\
         listen = \"127.0.0.1:0\"\n\
         mode = \"http\"\n\
         backend = \"api\"\n\
         connect_timeout = \"2s\"\n\
         \n\
         [[listener.web.error_pages]]\n\
         codes = [502]\n\
         format = \"raw\"\n\
         file = \"{}\"\n\
         \n\
         [backend.api]\n\
         server = \"{origin}\"\n",
        raw_path.display()
    )
}

struct RunningProxy {
    child: Child,
    stderr: BufReader<ChildStderr>,
    config: PathBuf,
    raw: PathBuf,
}

impl RunningProxy {
    fn spawn(name: &str, raw: &Path, contents: &str) -> Self {
        let config = temp_path(&format!("{name}.toml"));
        std::fs::write(&config, contents).expect("write test config");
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
            raw: raw.to_path_buf(),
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
                return addr.trim().parse().expect("listener address");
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
        let _ = std::fs::remove_file(&self.raw);
    }
}

fn read_response(addr: SocketAddr) -> (String, Vec<(String, String)>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect to real eqproxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    stream
        .write_all(b"GET /missing HTTP/1.1\r\nHost: error.test\r\nConnection: close\r\n\r\n")
        .expect("write client request");
    stream.flush().expect("flush client request");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read response");

    let head_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head terminator");
    let head = std::str::from_utf8(&response[..head_end]).expect("response head is UTF-8");
    let body = response[head_end + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status = lines.next().expect("status line").to_owned();
    let headers = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect();
    (status, headers, body)
}

fn values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(field, _)| field == name)
        .map(|(_, value)| value.as_str())
        .collect()
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn raw_error_page_preserves_end_to_end_fields_recalculates_length_and_filters_hop_by_hop() {
    let origin = start_drop_origin();
    let raw = temp_path("full.http");
    let body = "<h1>Backend unavailable</h1>\nline two: caída\n".as_bytes();
    let length = body.len().to_string();
    let headers = [
        ("Content-Type", "text/plain; charset=utf-8"),
        ("Content-Length", length.as_str()),
        ("X-Request-Id", "req-s03"),
        ("Cache-Control", "no-store, max-age=0"),
        ("Retry-After", "30"),
        ("X-Trace", "one"),
        ("X-Trace", "two"),
        ("X-Remove-Me", "drop-early"),
        ("Connection", "X-Remove-Me, X-Other, Keep-Alive"),
        ("X-Other", "drop-late"),
        ("X-Keep", "visible"),
        ("Keep-Alive", "timeout=5"),
        ("Proxy-Connection", "keep-alive"),
        ("Proxy-Authenticate", "Basic realm=\"error\""),
        ("Proxy-Authorization", "Basic c2VjcmV0"),
        ("TE", "trailers"),
        ("Trailer", "X-Trailer"),
        ("Upgrade", "h2c"),
        ("Server", "raw-server"),
        ("Date", "Mon, 01 Jan 2001 00:00:00 GMT"),
    ];
    write_raw(&raw, "502 Bad Gateway", &headers, body);

    let mut proxy = RunningProxy::spawn("full", &raw, &proxy_config(origin, &raw));
    let addr = proxy.wait_for_listener();
    let (status, response_headers, received_body) = read_response(addr);

    assert_eq!(
        status, "HTTP/1.1 502 bad gateway",
        "the proxy serves the 502 raw page through the normal backend-error path"
    );
    assert_eq!(received_body, body, "the body must be byte-for-byte exact");
    assert_eq!(
        values(&response_headers, "content-length"),
        vec![body.len().to_string().as_str()],
        "exactly one Content-Length, recomputed from the emitted body"
    );
    assert_eq!(
        values(&response_headers, "content-type"),
        vec!["text/plain; charset=utf-8"],
        "the raw file's Content-Type wins and is emitted once"
    );
    assert_eq!(values(&response_headers, "x-request-id"), vec!["req-s03"]);
    assert_eq!(
        values(&response_headers, "cache-control"),
        vec!["no-store, max-age=0"]
    );
    assert_eq!(values(&response_headers, "retry-after"), vec!["30"]);
    assert_eq!(
        values(&response_headers, "x-trace"),
        vec!["one", "two"],
        "a repeated valid field keeps both values in file order"
    );
    assert_eq!(values(&response_headers, "x-keep"), vec!["visible"]);

    for filtered in [
        "x-remove-me",
        "x-other",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
        "transfer-encoding",
    ] {
        assert!(
            values(&response_headers, filtered).is_empty(),
            "filtered field {filtered} must not reach the client: {response_headers:?}"
        );
    }
    assert_eq!(
        values(&response_headers, "connection"),
        vec!["close"],
        "the raw Connection line and its nominated fields are replaced by the error exchange's close"
    );
    assert_eq!(
        values(&response_headers, "server").len(),
        1,
        "the proxy owns one Server field"
    );
    assert_ne!(
        values(&response_headers, "server"),
        vec!["raw-server"],
        "the raw file cannot replace the proxy banner"
    );
    assert_eq!(values(&response_headers, "date").len(), 1);
    assert_ne!(
        values(&response_headers, "date"),
        vec!["Mon, 01 Jan 2001 00:00:00 GMT"],
        "the raw file cannot freeze the proxy Date"
    );
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn raw_error_page_with_only_content_type_keeps_the_previous_shape() {
    let origin = start_drop_origin();
    let raw = temp_path("minimal.http");
    let body = b"minimal raw page\n";
    write_raw(
        &raw,
        "502 Bad Gateway",
        &[("Content-Type", "text/plain; charset=utf-8")],
        body,
    );

    let mut proxy = RunningProxy::spawn("minimal", &raw, &proxy_config(origin, &raw));
    let addr = proxy.wait_for_listener();
    let (status, response_headers, received_body) = read_response(addr);

    assert_eq!(status, "HTTP/1.1 502 bad gateway");
    assert_eq!(received_body, body);
    assert_eq!(
        values(&response_headers, "content-length"),
        vec![body.len().to_string().as_str()]
    );
    assert_eq!(
        values(&response_headers, "content-type"),
        vec!["text/plain; charset=utf-8"]
    );
    assert_eq!(values(&response_headers, "connection"), vec!["close"]);
    for absent in [
        "x-request-id",
        "cache-control",
        "retry-after",
        "x-trace",
        "transfer-encoding",
    ] {
        assert!(
            values(&response_headers, absent).is_empty(),
            "an old minimal raw page must not invent {absent}: {response_headers:?}"
        );
    }
}

#[cfg_attr(
    miri,
    ignore = "needs processes and the filesystem: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn raw_error_page_rejects_transfer_encoding_at_load() {
    let origin = start_drop_origin();
    let raw = temp_path("chunked.http");
    let body = b"0\r\n\r\n";
    write_raw(
        &raw,
        "502 Bad Gateway",
        &[
            ("Content-Type", "text/plain"),
            ("Transfer-Encoding", "chunked"),
        ],
        body,
    );
    let config = temp_path("chunked.toml");
    std::fs::write(&config, proxy_config(origin, &raw)).expect("write test config");

    let output = Command::new(env!("CARGO_BIN_EXE_eqproxy"))
        .args(["config", "validate", "--config"])
        .arg(&config)
        .output()
        .expect("run real eqproxy config validate");
    let _ = std::fs::remove_file(&config);
    let _ = std::fs::remove_file(&raw);

    assert_eq!(
        output.status.code(),
        Some(1),
        "Transfer-Encoding is an unsupported raw input encoding and must reject the snapshot"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("transfer-encoding") && stderr.contains("identity"),
        "the load error must name Transfer-Encoding and the identity contract: {stderr}"
    );
}
