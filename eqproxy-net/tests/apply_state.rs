//! Apply observability (D-05, v0.10.4) through the public `eqproxy-net` API
//! and a **real bound admin plane** (loopback TCP, real HTTP requests).
//!
//! Level: integration. The tracker is driven in-process and read back over
//! the admin socket (`GET /api/v1/status` and `GET /metrics`); the tracker
//! state machine and the admin handler also have unit tests inside the
//! crate. This is **not** the binary E2E: the lead exercises the built
//! `eqproxy` binary with real config files, `PUT`s and SIGHUP.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use eqproxy_core::Metrics;
use eqproxy_net::admin::{
    self, AdminEndpoint, AdminHandle, AdminState, AdminTopology, UnixSocketOptions,
};
use eqproxy_net::{ApplyTracker, CODE_INVALID_CONFIG, CODE_SWAP_REJECTED, ServerModes};

const TOKEN: &str = "apply-obs-admin-token-0123456789";
const WAIT: Duration = Duration::from_secs(5);

/// Real admin plane on an ephemeral loopback port, with the tracker attached
/// (or `None` to exercise the no-applier status).
async fn start_admin(
    metrics: Arc<Metrics>,
    apply_state: Option<Arc<ApplyTracker>>,
) -> (SocketAddr, AdminHandle) {
    let cfg = admin::ResolvedAdmin {
        endpoint: AdminEndpoint::Tcp("127.0.0.1:0".parse().expect("addr")),
        unix: UnixSocketOptions::default(),
        token: Arc::from(TOKEN),
        write_token: None,
        panel: false,
    };
    let state = AdminState {
        version: "0.0.0-test",
        started: Instant::now(),
        topology: Arc::new(std::sync::RwLock::new(AdminTopology {
            revision: "v1".to_owned(),
            listeners: Vec::new(),
            backends: Vec::new(),
            caches: Vec::new(),
        })),
        modes: Arc::new(ServerModes::new()),
        metrics,
        apply: None,
        apply_state,
        panel: None,
    };
    let handle = admin::bind(cfg, Arc::new(state)).await.expect("bind admin");
    let addr = handle.local_addr().expect("tcp admin endpoint");
    (addr, handle)
}

async fn get(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect admin");
    let head =
        format!("GET {path} HTTP/1.1\r\nhost: admin\r\nauthorization: Bearer {TOKEN}\r\n\r\n");
    stream.write_all(head.as_bytes()).await.expect("write head");
    let mut answer = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut answer))
        .await
        .expect("answer before the deadline")
        .expect("read answer");
    String::from_utf8(answer).expect("utf-8 answer")
}

fn body(answer: &str) -> &str {
    answer.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

async fn status(addr: SocketAddr) -> serde_json::Value {
    let answer = get(addr, "/api/v1/status").await;
    assert!(
        answer.starts_with("HTTP/1.1 200"),
        "status answer: {answer}"
    );
    serde_json::from_str(body(&answer)).expect("status JSON")
}

async fn metrics_text(addr: SocketAddr) -> String {
    let answer = get(addr, "/metrics").await;
    assert!(
        answer.starts_with("HTTP/1.1 200"),
        "metrics answer: {answer}"
    );
    body(&answer).to_owned()
}

fn metric_value(text: &str, result: &str) -> Option<u64> {
    let prefix = format!("eqproxy_config_apply_total{{result=\"{result}\"}} ");
    text.lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .map(|value| value.trim().parse::<u64>().expect("counter value"))
}

/// Every scrape carries the HELP/TYPE lines and all four labelled series,
/// with the given values (zero included).
fn assert_apply_series(text: &str, ok: u64, invalid: u64, rejected: u64, precondition: u64) {
    assert!(
        text.contains("# HELP eqproxy_config_apply_total"),
        "missing HELP: {text}"
    );
    assert!(
        text.contains("# TYPE eqproxy_config_apply_total counter"),
        "missing TYPE: {text}"
    );
    for (result, expected) in [
        ("ok", ok),
        ("invalid", invalid),
        ("rejected", rejected),
        ("precondition", precondition),
    ] {
        assert_eq!(
            metric_value(text, result),
            Some(expected),
            "result={result}: {text}"
        );
    }
}

#[tokio::test]
async fn status_reports_null_config_apply_without_an_applier() {
    let metrics = Arc::new(Metrics::default());
    let (addr, handle) = start_admin(Arc::clone(&metrics), None).await;
    let status = status(addr).await;
    let object = status.as_object().expect("status object");
    assert!(
        object.contains_key("config_apply"),
        "the key is always present: {status}"
    );
    assert_eq!(status["config_apply"], serde_json::Value::Null);
    // The serialized body keeps an explicit null, not a missing key.
    let raw = get(addr, "/api/v1/status").await;
    assert!(
        body(&raw).contains("\"config_apply\":null"),
        "wire body: {raw}"
    );
    // The metric family is exported even with no applier attached.
    let text = metrics_text(addr).await;
    assert_apply_series(&text, 0, 0, 0, 0);
    handle.shutdown().await;
}

#[tokio::test]
async fn a_failed_apply_is_visible_then_a_success_clears_serving_previous() {
    let metrics = Arc::new(Metrics::default());
    let tracker = Arc::new(ApplyTracker::new(Arc::clone(&metrics)));
    let (addr, handle) = start_admin(Arc::clone(&metrics), Some(Arc::clone(&tracker))).await;

    // Fresh process: nothing applied yet.
    let fresh = status(addr).await;
    assert_eq!(fresh["config_apply"]["serving_previous"], false);
    assert!(fresh["config_apply"]["last_result"].is_null());
    assert!(fresh["config_apply"]["last_failure"].is_null());
    assert_eq!(
        fresh["config_apply"]["totals"],
        serde_json::json!({"ok": 0, "invalid": 0, "rejected": 0, "precondition": 0})
    );
    let fresh_text = metrics_text(addr).await;
    assert_apply_series(&fresh_text, 0, 0, 0, 0);

    // Failed apply: the previous configuration keeps serving and the status
    // says so with the cause; the metric counts the failure.
    tracker.record_invalid(
        CODE_INVALID_CONFIG,
        "listener web: unknown backend \"ghost\"",
    );
    let failed = status(addr).await;
    assert_eq!(failed["config_apply"]["serving_previous"], true);
    assert_eq!(failed["config_apply"]["last_result"], "invalid");
    assert_eq!(
        failed["config_apply"]["last_failure"]["code"],
        "invalid_config"
    );
    assert_eq!(
        failed["config_apply"]["last_failure"]["message"],
        "listener web: unknown backend \"ghost\""
    );
    assert!(
        failed["config_apply"]["last_failure"]["seconds_ago"].is_u64(),
        "elapsed seconds are reported: {failed}"
    );
    assert_eq!(failed["config_apply"]["totals"]["invalid"], 1);
    assert_eq!(failed["config_apply"]["totals"]["ok"], 0);
    // The counters object of the status carries the same counters.
    assert_eq!(failed["counters"]["config_apply_invalid"], 1);
    assert_eq!(failed["counters"]["config_apply_ok"], 0);
    assert_eq!(
        failed["counters"]["config_reloads"], 0,
        "the apply series is independent of the reload series"
    );
    assert_eq!(failed["counters"]["config_reload_failures"], 0);
    let text = metrics_text(addr).await;
    assert_apply_series(&text, 0, 1, 0, 0);

    // A stale-revision write (precondition) is not a failed apply: it does
    // not clear serving_previous nor replace the failure history.
    tracker.record_precondition("v9");
    let precondition = status(addr).await;
    assert_eq!(precondition["config_apply"]["last_result"], "precondition");
    assert_eq!(precondition["config_apply"]["serving_previous"], true);
    assert_eq!(
        precondition["config_apply"]["last_failure"]["code"],
        "invalid_config"
    );
    assert_eq!(precondition["config_apply"]["totals"]["precondition"], 1);
    assert_eq!(precondition["config_apply"]["totals"]["invalid"], 1);
    assert_apply_series(&metrics_text(addr).await, 0, 1, 0, 1);

    // A dataplane swap rejection is the other failure that keeps serving
    // the previous configuration, with its own code and message.
    tracker.record_rejected("bind 127.0.0.1:8080 failed");
    let rejected = status(addr).await;
    assert_eq!(rejected["config_apply"]["serving_previous"], true);
    assert_eq!(rejected["config_apply"]["last_result"], "rejected");
    assert_eq!(
        rejected["config_apply"]["last_failure"]["code"],
        CODE_SWAP_REJECTED
    );
    assert_eq!(
        rejected["config_apply"]["last_failure"]["message"],
        "bind 127.0.0.1:8080 failed"
    );
    assert_eq!(rejected["config_apply"]["totals"]["rejected"], 1);
    assert_apply_series(&metrics_text(addr).await, 0, 1, 1, 1);

    // A later successful apply serves the new generation, keeps the failure
    // as history, and never resets any counter.
    tracker.record_ok();
    let recovered = status(addr).await;
    assert_eq!(recovered["config_apply"]["serving_previous"], false);
    assert_eq!(recovered["config_apply"]["last_result"], "ok");
    assert_eq!(
        recovered["config_apply"]["last_failure"]["code"],
        "swap_rejected"
    );
    assert_eq!(
        recovered["config_apply"]["last_failure"]["message"],
        "bind 127.0.0.1:8080 failed"
    );
    assert_eq!(
        recovered["config_apply"]["totals"],
        serde_json::json!({"ok": 1, "invalid": 1, "rejected": 1, "precondition": 1})
    );
    assert_eq!(recovered["counters"]["config_apply_ok"], 1);
    assert_eq!(recovered["counters"]["config_apply_invalid"], 1);
    assert_eq!(recovered["counters"]["config_apply_rejected"], 1);
    assert_eq!(recovered["counters"]["config_apply_precondition"], 1);
    assert_eq!(recovered["counters"]["config_reloads"], 0);
    assert_eq!(recovered["counters"]["config_reload_failures"], 0);
    let text = metrics_text(addr).await;
    assert_apply_series(&text, 1, 1, 1, 1);

    handle.shutdown().await;
}

#[test]
fn snapshot_json_has_the_exact_contract_keys() {
    let tracker = ApplyTracker::new(Arc::new(Metrics::default()));
    let fresh = serde_json::to_value(tracker.snapshot()).expect("snapshot serializes");
    let mut keys: Vec<&str> = fresh
        .as_object()
        .expect("snapshot object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["last_failure", "last_result", "serving_previous", "totals"]
    );
    assert_eq!(fresh["serving_previous"], false);
    assert_eq!(fresh["last_result"], serde_json::Value::Null);
    assert_eq!(fresh["last_failure"], serde_json::Value::Null);
    let mut total_keys: Vec<&str> = fresh["totals"]
        .as_object()
        .expect("totals object")
        .keys()
        .map(String::as_str)
        .collect();
    total_keys.sort_unstable();
    assert_eq!(total_keys, ["invalid", "ok", "precondition", "rejected"]);

    tracker.record_invalid(CODE_INVALID_CONFIG, "bad");
    let failed = serde_json::to_value(tracker.snapshot()).expect("snapshot serializes");
    assert_eq!(failed["serving_previous"], true);
    assert_eq!(failed["last_result"], "invalid");
    let mut failure_keys: Vec<&str> = failed["last_failure"]
        .as_object()
        .expect("failure object")
        .keys()
        .map(String::as_str)
        .collect();
    failure_keys.sort_unstable();
    assert_eq!(failure_keys, ["code", "message", "seconds_ago"]);
    assert_eq!(failed["last_failure"]["code"], "invalid_config");
    assert_eq!(failed["last_failure"]["message"], "bad");
    assert_eq!(failed["last_failure"]["seconds_ago"], 0);
    assert_eq!(
        failed["totals"],
        serde_json::json!({"ok": 0, "invalid": 1, "rejected": 0, "precondition": 0})
    );
}

#[test]
fn tracker_transitions_through_the_public_api() {
    let metrics = Arc::new(Metrics::default());
    let tracker = ApplyTracker::new(Arc::clone(&metrics));
    tracker.record_ok();
    let first = tracker.snapshot();
    assert!(!first.serving_previous);
    assert_eq!(
        first.last_result,
        Some(eqproxy_core::metrics::ApplyResult::Ok)
    );
    assert_eq!(first.last_failure, None);

    tracker.record_invalid(CODE_INVALID_CONFIG, "line 7: unknown backend");
    let failed = tracker.snapshot();
    assert!(failed.serving_previous);
    assert_eq!(
        failed.last_failure.as_ref().map(|f| f.code.as_str()),
        Some("invalid_config")
    );

    tracker.record_ok();
    let recovered = tracker.snapshot();
    assert!(!recovered.serving_previous);
    assert_eq!(
        recovered.last_failure.as_ref().map(|f| f.message.as_str()),
        Some("line 7: unknown backend"),
        "the failure stays as history after a later success"
    );
    assert_eq!(
        (recovered.totals.ok, recovered.totals.invalid),
        (2, 1),
        "the success never resets the invalid counter"
    );
    // The tracker's totals are the shared counters, read by `/metrics`.
    let counters = metrics.snapshot();
    assert_eq!(counters.config_apply_ok, recovered.totals.ok);
    assert_eq!(counters.config_apply_invalid, recovered.totals.invalid);

    // A rejected swap sets serving_previous and its own code; a precondition
    // does not touch either the flag or the failure history.
    tracker.record_rejected("swap refused");
    tracker.record_precondition("v3");
    let pre = tracker.snapshot();
    assert!(pre.serving_previous);
    assert_eq!(
        pre.last_failure.as_ref().map(|f| f.code.as_str()),
        Some("swap_rejected")
    );
    assert_eq!((pre.totals.rejected, pre.totals.precondition), (1, 1));
}

#[test]
fn concurrent_attempts_are_counted_once_and_match_the_prometheus_export() {
    let metrics = Arc::new(Metrics::default());
    let tracker = ApplyTracker::new(Arc::clone(&metrics));
    let mut handles = Vec::new();
    for worker in 0..8u64 {
        let tracker = tracker.clone();
        handles.push(std::thread::spawn(move || {
            for i in 0..250u64 {
                match (worker + i) % 4 {
                    0 => tracker.record_ok(),
                    1 => tracker.record_invalid(CODE_INVALID_CONFIG, "invalid"),
                    2 => tracker.record_rejected("rejected"),
                    _ => tracker.record_precondition("v1"),
                }
            }
        }));
    }
    for handle in handles {
        handle.join().expect("worker joined");
    }
    let snap = tracker.snapshot();
    let counters = metrics.snapshot();
    assert_eq!(
        snap.totals,
        eqproxy_net::ApplyTotals {
            ok: counters.config_apply_ok,
            invalid: counters.config_apply_invalid,
            rejected: counters.config_apply_rejected,
            precondition: counters.config_apply_precondition,
        }
    );
    assert_eq!(
        snap.totals.ok, 500,
        "250 iterations x 8 workers / 4 results"
    );
    assert_eq!(snap.totals.invalid, 500);
    assert_eq!(snap.totals.rejected, 500);
    assert_eq!(snap.totals.precondition, 500);
    assert_eq!(
        snap.totals.ok + snap.totals.invalid + snap.totals.rejected + snap.totals.precondition,
        2000,
        "no record was lost"
    );
    // What `/metrics` exports is exactly what the status totals report.
    let text = metrics.snapshot().prometheus();
    assert_apply_series(&text, 500, 500, 500, 500);
}

#[tokio::test]
async fn admin_reads_of_totals_and_metrics_agree_after_concurrent_attempts() {
    let metrics = Arc::new(Metrics::default());
    let tracker = Arc::new(ApplyTracker::new(Arc::clone(&metrics)));
    let (addr, handle) = start_admin(Arc::clone(&metrics), Some(Arc::clone(&tracker))).await;
    let mut workers = Vec::new();
    for worker in 0..4u64 {
        let tracker = Arc::clone(&tracker);
        workers.push(std::thread::spawn(move || {
            for i in 0..100u64 {
                match (worker + i) % 3 {
                    0 => tracker.record_ok(),
                    1 => tracker.record_invalid(CODE_INVALID_CONFIG, "bad"),
                    _ => tracker.record_rejected("refused"),
                }
            }
        }));
    }
    for worker in workers {
        worker.join().expect("worker joined");
    }
    let status = status(addr).await;
    let text = metrics_text(addr).await;
    for (key, label) in [
        ("ok", "ok"),
        ("invalid", "invalid"),
        ("rejected", "rejected"),
        ("precondition", "precondition"),
    ] {
        assert_eq!(
            status["config_apply"]["totals"][key],
            metric_value(&text, label).expect("series exported"),
            "status totals and Prometheus disagree for {key}"
        );
    }
    let total = status["config_apply"]["totals"]["ok"].as_u64().expect("ok")
        + status["config_apply"]["totals"]["invalid"]
            .as_u64()
            .expect("invalid")
        + status["config_apply"]["totals"]["rejected"]
            .as_u64()
            .expect("rejected")
        + status["config_apply"]["totals"]["precondition"]
            .as_u64()
            .expect("precondition");
    assert_eq!(total, 400, "4 workers x 100 attempts");
    let last = status["config_apply"]["last_result"]
        .as_str()
        .expect("last result");
    match last {
        "ok" => assert_eq!(status["config_apply"]["serving_previous"], false),
        "invalid" | "rejected" => {
            assert_eq!(status["config_apply"]["serving_previous"], true);
        }
        "precondition" => {}
        other => panic!("unexpected last_result {other}"),
    }
    handle.shutdown().await;
}
