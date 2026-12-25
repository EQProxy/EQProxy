//! Observable outcome of configuration applies (D-05, v0.10.4).
//!
//! A failed `PUT` or SIGHUP used to leave only a log line. [`ApplyTracker`]
//! keeps the trail the admin API exposes as `config_apply`: whether the
//! previous configuration is still the one serving, which result came last,
//! and the most recent failure with its code and message. Every record also
//! increments the `eqproxy_config_apply_total{result=...}` counter **while
//! holding the same lock** as the state update, so the tracker's totals and
//! the Prometheus export cannot disagree: both read the same atomic counters,
//! and a series never moves without the matching state transition.
//!
//! `serving_previous` is `true` only while the last outcome is a failure that
//! left the previous generation in service (`invalid` or `rejected`). A later
//! success clears it; a stale-revision precondition neither sets it nor
//! clears it, because it proves nothing about what is being served. The
//! latest failure is retained as history after a later success: an operator
//! can see that the last apply worked **and** what failed before it. Nothing
//! here resets the counters; they are monotonic for the life of the process.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use eqproxy_core::Metrics;
use eqproxy_core::metrics::ApplyResult;
use serde::Serialize;

/// Failure code for a candidate that did not parse, validate or resolve.
pub const CODE_INVALID_CONFIG: &str = "invalid_config";
/// Failure code for a candidate the dataplane refused to swap in.
pub const CODE_SWAP_REJECTED: &str = "swap_rejected";
/// Maximum retained apply audit records (O-08, v0.10.5): a bounded ring, so
/// an admin plane left open for weeks cannot grow memory without limit.
pub const APPLY_AUDIT_CAPACITY: usize = 256;

/// Where an apply attempt came from (O-08, v0.10.5). `startup` is the load
/// that opened the first generation; `sighup` and `api` are the two reload
/// paths, recorded distinctly so parity can be compared without guessing
/// from the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApplyOrigin {
    /// The process started and loaded the initial configuration.
    Startup,
    /// The Unix `SIGHUP` reload path.
    Sighup,
    /// The admin HTTP API (certificate reload, backend/listener write).
    Api,
}

impl ApplyOrigin {
    /// Stable JSON spelling (`startup`, `sighup`, `api`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Sighup => "sighup",
            Self::Api => "api",
        }
    }
}

/// One retained apply audit record (O-08): origin, operation, input hash,
/// result, serving revision and wall-clock duration. Never contains the
/// configuration text or a secret: only the SHA-256 digest of the input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplyAuditRecord {
    /// Monotonic sequence within this process (starts at 0).
    pub sequence: u64,
    /// Unix seconds when the attempt finished.
    pub at_unix: u64,
    /// `startup`, `sighup` or `api`.
    pub origin: &'static str,
    /// `startup`, `reload`, `backend` or `listener`.
    pub operation: &'static str,
    /// SHA-256 (lowercase hex) of the applied input: the TOML document for
    /// startup/reloads, or the table body for a runtime backend/listener
    /// write; `null` when the document could not be read.
    pub config_hash: Option<String>,
    /// `ok`, `invalid`, `rejected` or `precondition`.
    pub result: ApplyResult,
    /// Revision in service after the attempt (`v1`, `v2`, …).
    pub revision: String,
    /// Wall-clock duration of the attempt, in milliseconds.
    pub duration_ms: u64,
}

/// Shared apply observer. Cheap to clone (an `Arc` and the shared `Metrics`);
/// safe to call from the applier, the admin plane and the signal path.
#[derive(Debug, Clone)]
pub struct ApplyTracker {
    inner: Arc<Mutex<ApplyState>>,
    metrics: Arc<Metrics>,
}

#[derive(Debug)]
struct ApplyState {
    serving_previous: bool,
    last_result: Option<ApplyResult>,
    last_failure: Option<ApplyFailure>,
    last_precondition_revision: Option<String>,
    /// Bounded audit trail of apply attempts (O-08), oldest first.
    audit: VecDeque<ApplyAuditRecord>,
    next_sequence: u64,
}

#[derive(Debug)]
struct ApplyFailure {
    code: &'static str,
    message: String,
    at: Instant,
}

/// JSON body of `config_apply` in `GET /api/v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplySnapshot {
    /// `true` while the configuration applied before the last failure is
    /// still the one serving.
    pub serving_previous: bool,
    /// Outcome of the most recent apply attempt (`null` before the first).
    pub last_result: Option<ApplyResult>,
    /// Most recent failure, retained as history after a later success.
    pub last_failure: Option<ApplyFailureSnapshot>,
    /// Monotonic attempt counts by result; the same counters `/metrics`
    /// exports.
    pub totals: ApplyTotals,
}

/// The last failure an operator needs to act on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplyFailureSnapshot {
    /// Stable code: `invalid_config`, `swap_rejected`, or the code the
    /// caller gave [`ApplyTracker::record_invalid`].
    pub code: String,
    /// Human-readable cause, verbatim from the failed apply.
    pub message: String,
    /// Whole seconds elapsed since the failure was recorded.
    pub seconds_ago: u64,
}

/// Monotonic apply attempt totals, split by result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct ApplyTotals {
    pub ok: u64,
    pub invalid: u64,
    pub rejected: u64,
    pub precondition: u64,
}

impl ApplyTracker {
    /// Creates a tracker over the shared counters. The tracker itself starts
    /// with no attempt recorded: `serving_previous` is `false`, `last_result`
    /// and `last_failure` are `null`, and the totals are whatever the shared
    /// [`Metrics`] already holds (zero on a fresh process).
    #[must_use]
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ApplyState {
                serving_previous: false,
                last_result: None,
                last_failure: None,
                last_precondition_revision: None,
                audit: VecDeque::with_capacity(APPLY_AUDIT_CAPACITY),
                next_sequence: 0,
            })),
            metrics,
        }
    }

    /// The shared metrics this tracker counts into.
    #[must_use]
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// Records a committed apply: the new configuration is serving
    /// (`serving_previous = false`). The last failure is kept as history.
    pub fn record_ok(&self) {
        let mut state = self.lock();
        self.metrics.record_config_apply(ApplyResult::Ok);
        state.serving_previous = false;
        state.last_result = Some(ApplyResult::Ok);
    }

    /// Records an apply refused as invalid: the previous configuration keeps
    /// serving, so `serving_previous = true` and `last_failure` carries
    /// `code` and `message`.
    pub fn record_invalid(&self, code: &'static str, message: &str) {
        let mut state = self.lock();
        self.metrics.record_config_apply(ApplyResult::Invalid);
        state.serving_previous = true;
        state.last_result = Some(ApplyResult::Invalid);
        state.last_failure = Some(ApplyFailure {
            code,
            message: message.to_owned(),
            at: Instant::now(),
        });
    }

    /// Records a swap the dataplane refused (`swap_rejected`): the previous
    /// configuration keeps serving, so `serving_previous = true` and
    /// `last_failure` carries the dataplane's message.
    pub fn record_rejected(&self, message: &str) {
        let mut state = self.lock();
        self.metrics.record_config_apply(ApplyResult::Rejected);
        state.serving_previous = true;
        state.last_result = Some(ApplyResult::Rejected);
        state.last_failure = Some(ApplyFailure {
            code: CODE_SWAP_REJECTED,
            message: message.to_owned(),
            at: Instant::now(),
        });
    }

    /// Records a write refused because its base revision was stale
    /// (`If-Match`). Nothing was attempted: this is neither a success nor a
    /// failed apply, so `serving_previous` and `last_failure` are left as
    /// they were. The rejected revision is retained for diagnostics.
    pub fn record_precondition(&self, revision: &str) {
        let mut state = self.lock();
        self.metrics.record_config_apply(ApplyResult::Precondition);
        state.last_result = Some(ApplyResult::Precondition);
        state.last_precondition_revision = Some(revision.to_owned());
    }

    /// Appends one audit record (O-08), keeping at most
    /// [`APPLY_AUDIT_CAPACITY`] entries (oldest evicted first). The sequence
    /// is assigned under the same lock, so records are ordered even when two
    /// callers race. Never stores configuration text or a secret.
    #[allow(clippy::too_many_arguments)]
    pub fn record_audit(
        &self,
        origin: ApplyOrigin,
        operation: &'static str,
        config_hash: Option<&str>,
        result: ApplyResult,
        revision: &str,
        duration_ms: u64,
    ) {
        let mut state = self.lock();
        let sequence = state.next_sequence;
        state.next_sequence = sequence.saturating_add(1);
        if state.audit.len() >= APPLY_AUDIT_CAPACITY {
            state.audit.pop_front();
        }
        state.audit.push_back(ApplyAuditRecord {
            sequence,
            at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
            origin: origin.as_str(),
            operation,
            config_hash: config_hash.map(str::to_owned),
            result,
            revision: revision.to_owned(),
            duration_ms,
        });
    }

    /// Audit trail snapshot, oldest first (O-08): bounded by
    /// [`APPLY_AUDIT_CAPACITY`] and taken under the tracker lock so a read
    /// never observes a partially appended record.
    #[must_use]
    pub fn audit(&self) -> Vec<ApplyAuditRecord> {
        self.lock().audit.iter().cloned().collect()
    }

    /// Revision named by the most recent failed `If-Match` precondition, or
    /// `None` if none was recorded. Kept out of [`ApplySnapshot`] so the
    /// status schema stays fixed.
    #[must_use]
    pub fn last_precondition_revision(&self) -> Option<String> {
        self.lock().last_precondition_revision.clone()
    }

    /// Coherent view of the state at one instant. The totals are read from
    /// the shared counters under the same lock every record takes, so they
    /// equal the Prometheus series at that instant.
    #[must_use]
    pub fn snapshot(&self) -> ApplySnapshot {
        let state = self.lock();
        let now = Instant::now();
        ApplySnapshot {
            serving_previous: state.serving_previous,
            last_result: state.last_result,
            last_failure: state
                .last_failure
                .as_ref()
                .map(|failure| ApplyFailureSnapshot {
                    code: failure.code.to_owned(),
                    message: failure.message.clone(),
                    seconds_ago: now.saturating_duration_since(failure.at).as_secs(),
                }),
            totals: ApplyTotals {
                ok: self.metrics.config_apply_ok.load(Ordering::Relaxed),
                invalid: self.metrics.config_apply_invalid.load(Ordering::Relaxed),
                rejected: self.metrics.config_apply_rejected.load(Ordering::Relaxed),
                precondition: self
                    .metrics
                    .config_apply_precondition
                    .load(Ordering::Relaxed),
            },
        }
    }

    /// Locks the state. A poisoned lock still holds consistent data: every
    /// mutation is a handful of infallible assignments, and the counter is
    /// incremented before them, so recovering the guard cannot expose a
    /// half-recorded outcome.
    fn lock(&self) -> std::sync::MutexGuard<'_, ApplyState> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_state_is_empty() {
        let tracker = ApplyTracker::new(Arc::new(Metrics::default()));
        let snap = tracker.snapshot();
        assert!(!snap.serving_previous);
        assert_eq!(snap.last_result, None);
        assert_eq!(snap.last_failure, None);
        assert_eq!(snap.totals, ApplyTotals::default());
    }

    #[test]
    fn invalid_then_ok_keeps_the_failure_as_history() {
        let metrics = Arc::new(Metrics::default());
        let tracker = ApplyTracker::new(Arc::clone(&metrics));
        tracker.record_invalid(CODE_INVALID_CONFIG, "line 3: unknown backend");
        let failed = tracker.snapshot();
        assert!(failed.serving_previous);
        assert_eq!(failed.last_result, Some(ApplyResult::Invalid));
        let failure = failed.last_failure.clone().expect("failure recorded");
        assert_eq!(failure.code, "invalid_config");
        assert_eq!(failure.message, "line 3: unknown backend");
        assert_eq!(failure.seconds_ago, 0);
        assert_eq!((failed.totals.ok, failed.totals.invalid), (0, 1));
        tracker.record_ok();
        let recovered = tracker.snapshot();
        assert!(!recovered.serving_previous, "the new config serves");
        assert_eq!(recovered.last_result, Some(ApplyResult::Ok));
        let history = recovered.last_failure.expect("failure kept as history");
        assert_eq!(history.code, "invalid_config");
        assert_eq!(history.message, "line 3: unknown backend");
        assert_eq!(
            (recovered.totals.ok, recovered.totals.invalid),
            (1, 1),
            "the success adds to ok and never resets the failure counter"
        );
        // The tracker's totals are the Prometheus counters, not a copy.
        let counters = metrics.snapshot();
        assert_eq!(counters.config_apply_ok, recovered.totals.ok);
        assert_eq!(counters.config_apply_invalid, recovered.totals.invalid);
    }

    #[test]
    fn rejected_sets_swap_code_and_precondition_does_not_claim_failure() {
        let tracker = ApplyTracker::new(Arc::new(Metrics::default()));
        tracker.record_rejected("bind 127.0.0.1:8080 failed");
        let rejected = tracker.snapshot();
        assert!(rejected.serving_previous);
        assert_eq!(rejected.last_result, Some(ApplyResult::Rejected));
        assert_eq!(
            rejected
                .last_failure
                .as_ref()
                .map(|f| (f.code.as_str(), f.message.as_str())),
            Some(("swap_rejected", "bind 127.0.0.1:8080 failed"))
        );
        // A stale-revision write is refused before any attempt: it reports
        // its own result but does not change what is serving or the failure
        // history.
        tracker.record_precondition("v4");
        let pre = tracker.snapshot();
        assert!(pre.serving_previous, "unchanged by the precondition");
        assert_eq!(pre.last_result, Some(ApplyResult::Precondition));
        assert_eq!(
            pre.last_failure.as_ref().map(|f| f.code.as_str()),
            Some("swap_rejected")
        );
        assert_eq!(tracker.last_precondition_revision().as_deref(), Some("v4"));
        assert_eq!((pre.totals.rejected, pre.totals.precondition), (1, 1));
    }

    #[test]
    fn precondition_on_a_clean_tracker_stays_not_serving_previous() {
        let tracker = ApplyTracker::new(Arc::new(Metrics::default()));
        tracker.record_precondition("v2");
        let snap = tracker.snapshot();
        assert!(!snap.serving_previous);
        assert_eq!(snap.last_result, Some(ApplyResult::Precondition));
        assert_eq!(snap.last_failure, None);
        assert_eq!(
            snap.totals,
            ApplyTotals {
                ok: 0,
                invalid: 0,
                rejected: 0,
                precondition: 1
            }
        );
    }

    #[test]
    fn snapshot_serializes_the_exact_status_keys() {
        let tracker = ApplyTracker::new(Arc::new(Metrics::default()));
        tracker.record_invalid(CODE_INVALID_CONFIG, "bad");
        let value = serde_json::to_value(tracker.snapshot()).expect("snapshot serializes");
        let object = value.as_object().expect("object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["last_failure", "last_result", "serving_previous", "totals"]
        );
        assert_eq!(value["serving_previous"], true);
        assert_eq!(value["last_result"], "invalid");
        assert_eq!(value["last_failure"]["code"], "invalid_config");
        assert_eq!(value["last_failure"]["message"], "bad");
        assert_eq!(value["last_failure"]["seconds_ago"], 0);
        let mut total_keys: Vec<&str> = value["totals"]
            .as_object()
            .expect("totals object")
            .keys()
            .map(String::as_str)
            .collect();
        total_keys.sort_unstable();
        assert_eq!(total_keys, ["invalid", "ok", "precondition", "rejected"]);
        let fresh =
            serde_json::to_value(ApplyTracker::new(Arc::new(Metrics::default())).snapshot())
                .expect("fresh snapshot serializes");
        assert_eq!(fresh["last_result"], serde_json::Value::Null);
        assert_eq!(fresh["last_failure"], serde_json::Value::Null);
    }

    #[test]
    fn elapsed_seconds_are_reported() {
        let tracker = ApplyTracker::new(Arc::new(Metrics::default()));
        tracker.record_invalid(CODE_INVALID_CONFIG, "bad");
        // Backdate the recorded instant so the elapsed whole seconds are
        // observable without sleeping for real seconds.
        let backdated = Instant::now()
            .checked_sub(std::time::Duration::from_secs(7))
            .expect("the monotonic clock supports a seven-second backdate");
        tracker.lock().last_failure.as_mut().expect("failure").at = backdated;
        assert_eq!(
            tracker
                .snapshot()
                .last_failure
                .expect("failure")
                .seconds_ago,
            7
        );
    }

    #[test]
    fn concurrent_records_lose_no_counts_and_agree_with_metrics() {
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
            ApplyTotals {
                ok: counters.config_apply_ok,
                invalid: counters.config_apply_invalid,
                rejected: counters.config_apply_rejected,
                precondition: counters.config_apply_precondition,
            },
            "tracker totals and Prometheus counters are the same atomics"
        );
        let total =
            snap.totals.ok + snap.totals.invalid + snap.totals.rejected + snap.totals.precondition;
        assert_eq!(total, 8 * 250, "every record is counted exactly once");
        // The four results were interleaved evenly: no counter lost a count.
        for count in [
            snap.totals.ok,
            snap.totals.invalid,
            snap.totals.rejected,
            snap.totals.precondition,
        ] {
            assert_eq!(count, 500, "250 iterations x 8 workers / 4 results");
        }
        // Whatever outcome came last, a success never leaves the previous
        // configuration flagged as serving, and a failure always does. A
        // precondition leaves the flag as it was (the threads may have
        // recorded one after a failure or after a success).
        let last = snap.last_result.expect("some outcome recorded");
        match last {
            ApplyResult::Ok => assert!(!snap.serving_previous, "ok cleared the flag"),
            ApplyResult::Invalid | ApplyResult::Rejected => {
                assert!(snap.serving_previous, "{last:?} kept the previous config");
            }
            ApplyResult::Precondition => {}
        }
    }
}
