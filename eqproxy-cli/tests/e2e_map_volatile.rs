//! S-02 E2E: `map.volatile` through the real `eqproxy` binary.
//!
//! One real TCP origin and one keep-alive client connection carry two
//! requests. The matched rule reads a hostnames map during routing (first
//! consumption), rewrites `Host` to `internal.example`, and renders `$map` in
//! a response header (second consumption). With `volatile` off or omitted the
//! header keeps the route lookup; with `volatile = true` it reflects the
//! rewritten Host. The second request proves the cache belongs to one request.
//!
//! S-07 permanent regression for the `map` row of
//! [docs/v0107-semantics-matrix.md](../../docs/v0107-semantics-matrix.md) and
//! the [`KNOWN_GAPS.md`](../../KNOWN_GAPS.md) residual protocol limits (the
//! former row was retired by S-09).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::time::{Duration, Instant};

fn temp_config(name: &str, contents: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "eqproxy-cli-map-volatile-{}-{name}.toml",
        std::process::id()
    ));
    std::fs::write(&path, contents).expect("write test config");
    path
}

/// Real origin with persistent HTTP/1.1 connections. It echoes the Host it
/// received as the response body, proving `host_rewrite` reached the origin.
fn start_host_echo_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind host echo origin");
    let addr = listener.local_addr().expect("origin address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            std::thread::spawn(move || {
                let Ok(read_half) = stream.try_clone() else {
                    return;
                };
                let mut reader = BufReader::new(read_half);
                let mut writer = stream;
                loop {
                    let mut head = Vec::new();
                    loop {
                        let mut byte = [0_u8; 1];
                        match reader.read(&mut byte) {
                            Ok(0) | Err(_) => return,
                            Ok(_) => head.push(byte[0]),
                        }
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head_text = String::from_utf8_lossy(&head);
                    let host = head_text
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("host").then(|| value.trim())
                        })
                        .unwrap_or("")
                        .to_owned();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nx-origin-host: {}\r\n\r\n{}",
                        host.len(),
                        host,
                        host
                    );
                    if writer.write_all(response.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

fn proxy_config(origin: SocketAddr, volatile_line: &str) -> String {
    format!(
        "schema_version = 1\n\
         \n\
         [maps.hosts]\n\
         hostnames = true\n\
         default = \"fallback\"\n\
         {volatile_line}\n\
         entries = {{ \"example.com\" = \"apex\", \"internal.example\" = \"rewritten\", \"other.example\" = \"other\" }}\n\
         \n\
         [listener.web]\n\
         listen = \"127.0.0.1:0\"\n\
         mode = \"http\"\n\
         backend = \"fallback\"\n\
         \n\
         [[listener.web.rules]]\n\
         name = \"map-volatile\"\n\
         use_backend = \"api\"\n\
         map = {{ name = \"hosts\", key = \"host\" }}\n\
         response_headers = [{{ name = \"x-map\", value = \"$map\" }}]\n\
         \n\
         [listener.web.rules.rewrite]\n\
         host_rewrite = \"internal.example\"\n\
         \n\
         [backend.api]\n\
         server = \"{origin}\"\n\
         \n\
         [backend.fallback]\n\
         server = \"{origin}\"\n"
    )
}

struct RunningProxy {
    child: Child,
    stderr: BufReader<ChildStderr>,
    config: PathBuf,
}

impl RunningProxy {
    fn spawn(name: &str, contents: &str) -> Self {
        let config = temp_config(name, contents);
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
    }
}

fn read_response(reader: &mut BufReader<TcpStream>) -> (String, String) {
    let mut head = Vec::new();
    loop {
        let mut byte = [0_u8; 1];
        reader.read_exact(&mut byte).expect("read response head");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head_text = String::from_utf8(head).expect("response head is UTF-8");
    let head = head_text
        .strip_suffix("\r\n\r\n")
        .expect("response head terminator");
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .expect("origin response has content-length");
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body).expect("read response body");
    (
        head.to_owned(),
        String::from_utf8(body).expect("response body is UTF-8"),
    )
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn exercise(volatile_line: &str, expected_first: &str, expected_second: &str) {
    let origin = start_host_echo_origin();
    let mut proxy = RunningProxy::spawn(
        &format!("mode-{}", volatile_line.len()),
        &proxy_config(origin, volatile_line),
    );
    let addr = proxy.wait_for_listener();
    let mut writer = TcpStream::connect(addr).expect("connect to real eqproxy");
    writer
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    let reader_stream = writer.try_clone().expect("clone client stream");
    let mut reader = BufReader::new(reader_stream);

    for (index, (host, expected)) in [
        ("example.com", expected_first),
        ("other.example", expected_second),
    ]
    .into_iter()
    .enumerate()
    {
        let request = format!(
            "GET /probe-{index} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n"
        );
        writer
            .write_all(request.as_bytes())
            .expect("write client request");
        writer.flush().expect("flush client request");
        let (head, body) = read_response(&mut reader);
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "request {index} must succeed; response head:\n{head}"
        );
        assert_eq!(
            header(&head, "x-map"),
            Some(expected),
            "request {index} x-map with {volatile_line:?}; head:\n{head}"
        );
        assert_eq!(
            body, "internal.example",
            "request {index} must reach the real origin through host_rewrite"
        );
    }
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn map_volatile_omitted_keeps_first_map_result_per_request() {
    exercise("", "apex", "other");
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn map_volatile_false_keeps_first_map_result_per_request() {
    exercise("volatile = false", "apex", "other");
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn map_volatile_true_re_evaluates_after_host_rewrite() {
    exercise("volatile = true", "rewritten", "rewritten");
}
