//! S-04 E2E: origin `Date`, forced proxy `Date`, real cache and downstream
//! freshness through the real `eqproxy` binary, a real TCP origin and real
//! cache hits. No mocks or simulated cache are used.
//!
//! S-07 permanent regression for the `Date` row of
//! [docs/v0107-semantics-matrix.md](../../docs/v0107-semantics-matrix.md) and
//! the [`KNOWN_GAPS.md`](../../KNOWN_GAPS.md) residual protocol limits (the
//! former row was retired by S-09).

use std::collections::HashMap;
use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const FRESH_MAX_AGE: u64 = 120;
const OLD_MAX_AGE: u64 = 120;
const SHORT_MAX_AGE: u64 = 6;

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "eqproxy-cli-date-cache-{}-{name}",
        std::process::id()
    ))
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// IMF-fixdate formatter for the test origin; the proxy uses its own
/// implementation (`eqproxy-net/src/date.rs`).
fn http_date_at(seconds: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (seconds / 86_400).cast_signed();
    let second_of_day = seconds % 86_400;
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = (shifted - era * 146_097).cast_unsigned();
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era.cast_signed() + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    let weekday = usize::try_from((days + 4).rem_euclid(7)).expect("weekday fits");
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[weekday],
        day,
        MONTHS[usize::try_from(month).expect("month fits") - 1],
        year,
        second_of_day / 3_600,
        (second_of_day % 3_600) / 60,
        second_of_day % 60
    )
}

fn date_candidates(before: SystemTime, after: SystemTime) -> Vec<String> {
    let start = unix_secs(before).saturating_sub(1);
    let end = unix_secs(after) + 1;
    (start..=end).map(http_date_at).collect()
}

fn is_current_date(value: &str, before: SystemTime, after: SystemTime) -> bool {
    date_candidates(before, after)
        .iter()
        .any(|candidate| candidate == value)
}

fn is_offset_date(value: &str, before: SystemTime, after: SystemTime, offset: u64) -> bool {
    let start = unix_secs(before).saturating_sub(offset + 5);
    let end = unix_secs(after).saturating_sub(offset.saturating_sub(5));
    (start..=end).any(|seconds| http_date_at(seconds) == value)
}

#[derive(Clone)]
struct Origin {
    addr: SocketAddr,
    counts: Arc<Mutex<HashMap<String, usize>>>,
}

impl Origin {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind date origin");
        let addr = listener.local_addr().expect("origin address");
        let counts = Arc::new(Mutex::new(HashMap::new()));
        let thread_counts = Arc::clone(&counts);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let counts = Arc::clone(&thread_counts);
                std::thread::spawn(move || {
                    let mut head = Vec::new();
                    let mut byte = [0_u8; 1];
                    loop {
                        match stream.read(&mut byte) {
                            Ok(0) | Err(_) => return,
                            Ok(_) => head.push(byte[0]),
                        }
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head_text = String::from_utf8_lossy(&head);
                    let path = head_text
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let count = {
                        let mut guard = counts.lock().expect("origin counter lock");
                        let next = guard.entry(path.to_owned()).or_insert(0);
                        *next += 1;
                        *next
                    };
                    let now = SystemTime::now();
                    let (date, max_age, body) = match path {
                        "/fresh" => (
                            Some(http_date_at(unix_secs(now).saturating_sub(30))),
                            FRESH_MAX_AGE,
                            "fresh",
                        ),
                        "/missing" => (None, FRESH_MAX_AGE, "missing"),
                        "/old" => (
                            Some(http_date_at(unix_secs(now).saturating_sub(7_200))),
                            OLD_MAX_AGE,
                            "old",
                        ),
                        "/short" => (
                            Some(http_date_at(unix_secs(now).saturating_sub(7_200))),
                            SHORT_MAX_AGE,
                            "short",
                        ),
                        _ => (None, 0, "not-found"),
                    };
                    let date_line = date
                        .as_deref()
                        .map_or_else(String::new, |value| format!("Date: {value}\r\n"));
                    let response = format!(
                        "HTTP/1.1 200 OK\r\n{date_line}Cache-Control: max-age={max_age}\r\nContent-Length: {}\r\nConnection: close\r\nX-Origin-Count: {count}\r\nX-Origin-Date: {}\r\n\r\n{body}",
                        body.len(),
                        date.as_deref().unwrap_or("none")
                    );
                    let _ = stream.write_all(response.as_bytes());
                });
            }
        });
        Self { addr, counts }
    }

    fn count_for(&self, path: &str) -> usize {
        self.counts
            .lock()
            .expect("origin counter lock")
            .get(path)
            .copied()
            .unwrap_or(0)
    }
}

struct Response {
    status: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }

    fn one(&self, name: &str) -> Option<&str> {
        let values = self.values(name);
        (values.len() == 1).then(|| values[0])
    }
}

fn request(addr: SocketAddr, path: &str) -> Response {
    let mut stream = TcpStream::connect(addr).expect("connect to real eqproxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("set read timeout");
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: date.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .expect("write request");
    stream.flush().expect("flush request");
    let mut data = Vec::new();
    stream.read_to_end(&mut data).expect("read response");
    let head_end = data
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head terminator");
    let head = std::str::from_utf8(&data[..head_end]).expect("UTF-8 response head");
    let mut lines = head.split("\r\n");
    let status = lines.next().expect("status line").to_owned();
    let headers = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect();
    Response {
        status,
        headers,
        body: data[head_end + 4..].to_vec(),
    }
}

struct RunningProxy {
    child: Child,
    stderr: std::io::BufReader<ChildStderr>,
    config: PathBuf,
}

impl RunningProxy {
    fn spawn_with_config(name: &str, contents: &str) -> Self {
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
        let stderr = std::io::BufReader::new(child.stderr.take().expect("piped stderr"));
        Self {
            child,
            stderr,
            config,
        }
    }

    fn spawn(name: &str, origin: SocketAddr, force_proxy_date: bool) -> Self {
        let forced_line = if force_proxy_date {
            "force_proxy_date = true\n"
        } else {
            ""
        };
        Self::spawn_with_config(
            name,
            format!(
                "schema_version = 1\n\
                 shutdown_grace = \"1s\"\n\n\
                 [listener.web]\n\
                 listen = \"127.0.0.1:0\"\n\
                 mode = \"http\"\n\
                 backend = \"api\"\n\
                 {forced_line}\n\
                 [listener.web.cache]\n\
                 default_ttl = \"120s\"\n\n\
                 [backend.api]\n\
                 server = \"{origin}\"\n"
            )
            .as_str(),
        )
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
                return addr
                    .split_whitespace()
                    .next()
                    .expect("listener address")
                    .parse()
                    .expect("listener address");
            }
        }
        panic!("eqproxy did not announce its listener; stderr:\n{seen}");
    }
}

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

impl Drop for RunningProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config);
    }
}

fn assert_first(
    response: &Response,
    mode: &str,
    path: &str,
    origin: &Origin,
    before: SystemTime,
    after: SystemTime,
) {
    assert!(
        response.status.starts_with("HTTP/1.1 200"),
        "{}",
        response.status
    );
    assert_eq!(
        response.values("x-cache"),
        vec!["MISS"],
        "path {path} mode {mode}"
    );
    assert!(
        response.values("age").is_empty(),
        "a MISS must not invent Age: {path} {mode}"
    );
    let expected_max_age = match path {
        "/fresh" | "/missing" | "/old" => FRESH_MAX_AGE,
        "/short" => SHORT_MAX_AGE,
        _ => 0,
    };
    assert!(
        response
            .values("cache-control")
            .iter()
            .any(|value| value.contains(&format!("max-age={expected_max_age}"))),
        "cache-control: {:?}",
        response.values("cache-control")
    );
    let origin_date = response.one("x-origin-date").expect("origin date marker");
    let actual = origin.count_for(path);
    assert_eq!(
        response.one("x-origin-count").expect("origin count"),
        actual.to_string(),
        "MISS count for {path} {mode}"
    );
    let dates = response.values("date");
    if mode == "default" {
        match path {
            "/missing" => {
                assert!(
                    dates.is_empty(),
                    "missing origin Date must stay absent: {dates:?}"
                );
                assert_eq!(origin_date, "none");
            }
            "/fresh" | "/old" | "/short" => {
                assert_eq!(dates, vec![origin_date], "default relays the origin Date");
                if path == "/old" || path == "/short" {
                    assert!(
                        is_offset_date(origin_date, before, after, 7_200),
                        "origin date must be two hours old: {origin_date}"
                    );
                }
            }
            _ => panic!("unexpected path {path}"),
        }
    } else {
        assert_eq!(
            dates.len(),
            1,
            "forced mode emits exactly one Date: {dates:?}"
        );
        assert!(
            is_current_date(dates[0], before, after),
            "forced Date must be the proxy's current clock: {}",
            dates[0]
        );
        if origin_date != "none" {
            assert_ne!(
                dates[0], origin_date,
                "forced Date must replace the origin value"
            );
        }
        if path == "/old" || path == "/short" {
            assert!(
                is_offset_date(origin_date, before, after, 7_200),
                "origin date must be two hours old: {origin_date}"
            );
        }
    }
}

fn assert_second(
    first: &Response,
    second: &Response,
    mode: &str,
    path: &str,
    origin: &Origin,
    before: SystemTime,
    after: SystemTime,
) {
    assert!(second.status.starts_with("HTTP/1.1 200"));
    assert_eq!(
        second.values("x-cache"),
        vec!["HIT"],
        "path {path} mode {mode}"
    );
    let age_values = second.values("age");
    assert_eq!(age_values.len(), 1, "one Age on a HIT: {age_values:?}");
    let age: u64 = age_values[0].parse().expect("Age is seconds");
    assert!(age >= 1, "Age must advance on the HIT: {age}");
    assert_eq!(
        second.one("x-origin-count"),
        first.one("x-origin-count"),
        "a HIT must not dial the origin"
    );
    let actual = origin.count_for(path);
    assert_eq!(
        second.one("x-origin-count").expect("origin count"),
        actual.to_string(),
        "origin count stayed at the first fetch for {path} {mode}"
    );
    assert_eq!(
        second.body, first.body,
        "HIT body must match the stored body"
    );
    let first_dates = first.values("date");
    let second_dates = second.values("date");
    if mode == "default" {
        assert_eq!(
            second_dates, first_dates,
            "default keeps the stored Date on HIT"
        );
    } else {
        assert_eq!(second_dates.len(), 1);
        assert!(
            is_current_date(second_dates[0], before, after),
            "forced HIT Date is current proxy time: {}",
            second_dates[0]
        );
        assert_ne!(
            second_dates[0],
            first
                .values("x-origin-date")
                .first()
                .copied()
                .unwrap_or("none"),
            "forced HIT Date replaces the stored old/missing origin Date"
        );
    }
    let dates = second.values("date");
    if path == "/missing" && mode == "default" {
        assert_eq!(dates, Vec::<&str>::new());
    } else {
        assert_eq!(dates.len(), 1, "one Date on the response: {dates:?}");
    }
    if path == "/old" {
        // The origin Date is two hours old while max-age=120: a downstream
        // cache sees stale immediately in default mode. Forced mode emits the
        // current Date and an Age smaller than max-age, so the downstream
        // freshness calculation is positive for this lifetime.
        if mode == "forced" {
            assert!(age < OLD_MAX_AGE);
        }
    }
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn date_policy_matrix_missing_old_and_fresh_with_real_cache() {
    let origin = Origin::start();
    let mut default_proxy = RunningProxy::spawn("default", origin.addr, false);
    let mut forced_proxy = RunningProxy::spawn("forced", origin.addr, true);
    let default_addr = default_proxy.wait_for_listener();
    let forced_addr = forced_proxy.wait_for_listener();

    for (mode, addr) in [("default", default_addr), ("forced", forced_addr)] {
        for path in ["/fresh", "/missing", "/old"] {
            let first_before = SystemTime::now();
            let first = request(addr, path);
            let first_after = SystemTime::now();
            assert_first(&first, mode, path, &origin, first_before, first_after);
            let count_after_first = origin.count_for(path);

            std::thread::sleep(Duration::from_millis(1_300));
            let second_before = SystemTime::now();
            let second = request(addr, path);
            let second_after = SystemTime::now();
            assert_second(
                &first,
                &second,
                mode,
                path,
                &origin,
                second_before,
                second_after,
            );
            assert_eq!(
                origin.count_for(path),
                count_after_first,
                "HIT for {path} {mode} must not fetch again"
            );
        }
    }

    // Explicit downstream freshness statements for the old-date response:
    // default emitted the 2h-old Date (already outside max-age=120); forced
    // emitted one current proxy Date and kept Age < max-age on the HIT.
    // These are recorded as assertions on the real headers above and in the
    // before/after harness matrix.
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn forced_proxy_date_does_not_extend_cache_ttl() {
    let origin = Origin::start();
    let mut proxy = RunningProxy::spawn("short-ttl", origin.addr, true);
    let addr = proxy.wait_for_listener();

    let first_before = SystemTime::now();
    let first = request(addr, "/short");
    let first_after = SystemTime::now();
    let first_count = first
        .one("x-origin-count")
        .expect("first origin count")
        .to_owned();
    assert_eq!(first.values("x-cache"), vec!["MISS"]);
    assert_eq!(first.values("age"), Vec::<&str>::new());
    assert_eq!(first.values("date").len(), 1);
    assert!(is_current_date(
        first.values("date")[0],
        first_before,
        first_after
    ));
    assert_eq!(origin.count_for("/short"), 1);

    std::thread::sleep(Duration::from_millis(1_300));
    let hit_before = SystemTime::now();
    let hit = request(addr, "/short");
    let hit_after = SystemTime::now();
    assert_eq!(hit.values("x-cache"), vec!["HIT"]);
    let age: u64 = hit.values("age")[0].parse().expect("Age on HIT");
    assert!(age >= 1, "Age must show elapsed cache time: {age}");
    assert_eq!(hit.values("date").len(), 1);
    assert!(is_current_date(
        hit.values("date")[0],
        hit_before,
        hit_after
    ));
    assert_eq!(hit.one("x-origin-count"), Some(first_count.as_str()));
    assert_eq!(
        origin.count_for("/short"),
        1,
        "the HIT must not dial the origin"
    );

    // max-age=6: this sleep puts the request well past the entry TTL even
    // though forced mode stamped a current Date on every response.
    std::thread::sleep(Duration::from_millis(6_200));
    let after_before = SystemTime::now();
    let after = request(addr, "/short");
    let after_after = SystemTime::now();
    assert_eq!(
        after.values("x-cache"),
        vec!["MISS"],
        "TTL must still expire"
    );
    assert_eq!(
        after.values("age"),
        Vec::<&str>::new(),
        "a fresh MISS has no Age"
    );
    assert_eq!(after.values("date").len(), 1);
    assert!(is_current_date(
        after.values("date")[0],
        after_before,
        after_after
    ));
    assert_eq!(
        after.one("x-origin-count"),
        Some("2"),
        "the expired entry must fetch from the origin again"
    );
    assert_eq!(origin.count_for("/short"), 2);
}

#[cfg_attr(
    miri,
    ignore = "needs processes and TCP sockets: miri does not support them (rust-lang/miri#3449)"
)]
#[test]
fn forced_proxy_date_keeps_raw_error_page_emitter_date() {
    let origin = start_drop_origin();
    let raw_path = temp_path("raw-date.http");
    let body = b"raw date body\n";
    let raw = format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nDate: Mon, 01 Jan 2001 00:00:00 GMT\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut raw_bytes = raw.into_bytes();
    raw_bytes.extend_from_slice(body);
    std::fs::write(&raw_path, raw_bytes).expect("write raw error page");
    let config = format!(
        "schema_version = 1\n\
         shutdown_grace = \"1s\"\n\n\
         [listener.web]\n\
         listen = \"127.0.0.1:0\"\n\
         mode = \"http\"\n\
         backend = \"api\"\n\
         force_proxy_date = true\n\n\
         [[listener.web.error_pages]]\n\
         codes = [502]\n\
         format = \"raw\"\n\
         file = \"{}\"\n\n\
         [backend.api]\n\
         server = \"{origin}\"\n",
        raw_path.display()
    );
    let mut proxy = RunningProxy::spawn_with_config("raw-forced", &config);
    let addr = proxy.wait_for_listener();
    let before = SystemTime::now();
    let response = request(addr, "/missing");
    let after = SystemTime::now();
    let _ = std::fs::remove_file(&raw_path);

    assert_eq!(response.status, "HTTP/1.1 502 bad gateway");
    assert_eq!(response.body, body);
    assert_eq!(response.values("content-type"), vec!["text/plain"]);
    assert_eq!(
        response.values("content-length"),
        vec![body.len().to_string().as_str()]
    );
    let dates = response.values("date");
    assert_eq!(dates.len(), 1, "raw page keeps one emitter Date: {dates:?}");
    assert!(
        is_current_date(dates[0], before, after),
        "S-03 raw page keeps its emitter-owned current Date: {}",
        dates[0]
    );
    assert_ne!(dates[0], "Mon, 01 Jan 2001 00:00:00 GMT");
}
