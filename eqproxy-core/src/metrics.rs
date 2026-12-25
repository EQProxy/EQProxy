//! Dataplane counters.
//!
//! Bounded cardinality by design: no per-client, URL or token labels
//! (SPEC §7.3). The per-server and per-route breakdown (CE4) is **opt-in**
//! and lives in [`DetailMetrics`], under an explicit series budget: a label
//! combination that does not fit is refused and counted, never admitted
//! silently.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::Serialize;

/// Series budget used when `[metrics] max_series` is absent (CE4).
/// The operator can raise or lower it, and the export reports the live one.
pub const DEFAULT_DETAIL_BUDGET: usize = 128;

/// Global counters of the traffic process.
#[derive(Debug, Default)]
pub struct Metrics {
    /// Accepted connections (including ones that later fail to reach the backend).
    pub connections_accepted: AtomicU64,
    /// Connections refused for reaching `maxconn`.
    pub connections_rejected: AtomicU64,
    /// Proxied connections alive right now.
    pub connections_active: AtomicU64,
    /// Finished connections (any reason).
    pub connections_completed: AtomicU64,
    /// Backend connection failures (including connection timeout).
    pub connect_failures: AtomicU64,
    /// Directions closed by inactivity timeout.
    pub idle_timeouts: AtomicU64,
    /// Bytes transferred client → backend.
    pub bytes_client_to_backend: AtomicU64,
    /// Bytes transferred backend → client.
    pub bytes_backend_to_client: AtomicU64,
    /// Completed HTTP/1.1 exchanges (finished request + response).
    pub http_requests_proxied: AtomicU64,
    /// HTTP requests rejected by framing/validation (400/417/431/501/505).
    pub http_requests_rejected: AtomicU64,
    /// Access-log lines dropped because the bounded sink was full
    /// (ADR-0020): loss is counted, never hidden.
    pub access_log_dropped: AtomicU64,
    /// Requests rejected by a rule's rate limiter (B-N8/B-I7/B-E16).
    pub rate_limited: AtomicU64,
    /// Requests rejected by rule authentication (B-N9/B-I9): wrong or
    /// missing Basic credentials, or a 401/403 from the auth subrequest.
    pub auth_denied: AtomicU64,
    /// Auth subrequests that could not decide (service down, timeout,
    /// bad response): the request fails closed and this counts.
    pub auth_service_errors: AtomicU64,
    /// Message heads not received within their phase timeout.
    pub header_timeouts: AtomicU64,
    /// Failed TLS handshakes (client to listener, or proxy to backend).
    pub tls_handshake_failures: AtomicU64,
    /// Connections with no server available (all backends down/drained).
    pub no_available_server: AtomicU64,
    /// Backend connections reused from the keep-alive pool (A16).
    pub backend_connections_reused: AtomicU64,
    /// Freshly dialed backend connections (not reused).
    pub backend_connections_opened: AtomicU64,
    /// Backend connections dropped instead of pooled: bytes past the
    /// message end broke the A16 boundary contract. Operators can alert
    /// on this counter (no labels: bounded cardinality).
    pub backend_connections_discarded: AtomicU64,
    /// Successful hot config swaps (S-CFG-01).
    pub config_reloads: AtomicU64,
    /// Hot reloads rejected (gate failure or bind conflict); the running
    /// config keeps serving.
    pub config_reload_failures: AtomicU64,
    /// Duration of the last hot config swap in microseconds (PP-04/05:
    /// the swap latency is measured, never assumed).
    pub config_reload_duration_us: AtomicU64,
    /// Configuration apply attempts that committed (D-05). Independent of
    /// `config_reloads`/`config_reload_failures`; never reset.
    pub config_apply_ok: AtomicU64,
    /// Apply attempts refused as invalid (parse, validation or resolution):
    /// the previous configuration keeps serving (D-05).
    pub config_apply_invalid: AtomicU64,
    /// Apply attempts the dataplane refused (bind conflict, swap error): the
    /// previous configuration keeps serving (D-05).
    pub config_apply_rejected: AtomicU64,
    /// Apply attempts refused on a stale revision (`If-Match`); nothing was
    /// attempted and the serving state is unchanged (D-05).
    pub config_apply_precondition: AtomicU64,
    /// Operational state (health, drain/maintenance, affinity mapping) that
    /// a committed apply could not preserve because the new configuration
    /// contradicted it (O-03, v0.10.5). Monotonic; the log names the reason.
    pub config_apply_state_contradictions: AtomicU64,
    /// Explicit rejections because the bounded backend queue was full (B-H7).
    pub queue_full: AtomicU64,
    /// Requests that expired in the bounded queue (B-H7).
    pub queue_timeout: AtomicU64,
    /// Connect-phase redials on dial failure (B-H7).
    pub retry_attempts: AtomicU64,
    /// Connections rejected: peer is not in the PROXY v1 allowlist (B-H9).
    pub proxy_protocol_denied: AtomicU64,
    /// Malformed or timed-out PROXY v1 headers (B-H9).
    pub proxy_protocol_invalid: AtomicU64,
    /// Custom local responses served (C9).
    pub local_responses_served: AtomicU64,
    /// Custom error pages served (B-H15/B-E18/B-N14): local failures and
    /// intercepted upstream responses alike.
    pub error_pages_served: AtomicU64,
    /// Rule `redirect` responses served (v0.6 slice 2).
    pub redirects_served: AtomicU64,
    /// Rule `direct_response` responses served (v0.6 slice 2).
    pub direct_responses_served: AtomicU64,
    /// Successful DNS resolution rounds (B-H13/B-N18/B-E15).
    pub dns_resolutions_ok: AtomicU64,
    /// DNS rounds that failed, timed out or returned no address
    /// (the last-known address keeps serving).
    pub dns_resolution_failures: AtomicU64,
    /// Server address swaps applied by a re-resolution round (B-H13).
    pub dns_address_updates: AtomicU64,
    /// Hot data map swaps applied by the file watcher (C10/PP-02).
    pub map_reloads: AtomicU64,
    /// Map reloads that failed (unreadable or invalid file): the last
    /// good data keeps serving and this counts (C10).
    pub map_reload_failures: AtomicU64,
    /// Mirrored copies written to the mirror backend (B-H3).
    pub requests_mirrored: AtomicU64,
    /// Mirror attempts that failed (connect, write or timeout): the
    /// client response is unaffected (B-H3).
    pub mirror_failures: AtomicU64,
    /// Requests not mirrored because the body exceeded the mirror
    /// budget (B-H3): never a silent truncation.
    pub mirror_skipped: AtomicU64,
    /// Backend HTTP/2 sessions closed for being idle (no exchange for the
    /// listener's `idle_timeout`): the next exchange dials a fresh one.
    pub h2_sessions_idle_closed: AtomicU64,
    /// Backend HTTP/2 sessions the peer started closing with a `GOAWAY`:
    /// in-flight streams finish, new exchanges dial a fresh session.
    pub h2_goaway_received: AtomicU64,
    /// Streams the peer refused with `GOAWAY` (never processed) that were
    /// replayed on a fresh session: safe because the server said so.
    pub h2_refused_retried: AtomicU64,
    /// gRPC streams relayed end to end over HTTP/2 (B-I12/Q5).
    pub grpc_streams: AtomicU64,
    /// gRPC streams cut before a clean status (backend reset, deadline,
    /// failed request direction).
    pub grpc_stream_errors: AtomicU64,
    /// Responses served with `Content-Encoding: gzip` (B-N6/H6).
    pub compression_gzip_responses: AtomicU64,
    /// WebSocket tunnels opened through an HTTP/2 extended CONNECT
    /// (RFC 8441, B-I18).
    pub ws_tunnels: AtomicU64,
    /// Extended CONNECT streams whose handshake or tunnel failed (backend
    /// refused or reset, deadline, client gone).
    pub ws_failures: AtomicU64,
    /// Responses served with `Content-Encoding: br` (B-N6/H6).
    pub compression_brotli_responses: AtomicU64,
    /// Body bytes fed into the compressor (plaintext).
    pub compression_bytes_in: AtomicU64,
    /// Compressed bytes written to the client (gzip payload, no framing).
    pub compression_bytes_out: AtomicU64,
    /// HTTP/3 connections that ended with a normal close (`H3_NO_ERROR` or
    /// QUIC application code 0): not an error, not logged.
    pub h3_clean_closes: AtomicU64,
    /// HTTP/3 connections that ended with a real error (protocol error code,
    /// transport error, reset or timeout): counted and logged as `WARN`.
    pub h3_connection_errors: AtomicU64,
    /// WASM plugin invocations (B-I5/B-E4): every request that reached a
    /// configured filter, counted before the verdict.
    pub plugin_requests: AtomicU64,
    /// Requests a WASM plugin rejected explicitly (4xx/5xx from the guest).
    pub plugin_denied: AtomicU64,
    /// Plugin invocations that failed at runtime (trap, fuel, deadline,
    /// memory, host validation); `on_error` decided what the client saw.
    pub plugin_errors: AtomicU64,
    /// Cacheable requests served from a stored entry (B-N7/H1).
    pub cache_hits: AtomicU64,
    /// Origin fetches for cacheable requests (miss or expired entry).
    pub cache_misses: AtomicU64,
    /// Requests that bypassed the cache (session material, affinity,
    /// unstorable method or framing).
    pub cache_bypasses: AtomicU64,
    /// Stale entries refreshed by a `304` revalidation (B-N7/H1).
    pub cache_revalidations: AtomicU64,
    /// Entries written to the store (memory, plus disk when configured).
    pub cache_stores: AtomicU64,
    /// Stored entries evicted (expiry or memory pressure).
    pub cache_evictions: AtomicU64,
    /// Entries restored from disk at startup (B-N7/H1 persistence).
    pub cache_disk_loads: AtomicU64,
    /// Disk files skipped at startup (expired, corrupt or oversized).
    pub cache_disk_skipped: AtomicU64,
    /// Opt-in per-server/per-route series (CE4): disabled and empty until the
    /// configuration asks for it.
    pub detail: DetailMetrics,
    /// TLS facts actually negotiated by completed handshakes (bounded label
    /// sets; see [`TlsNegotiations`]).
    pub tls: TlsNegotiations,
    /// Active connections **per listener**, keyed by listener name (EXT-H-06):
    /// `maxconn` is scoped to the listener that accepted the connection, not
    /// to the process. The public `connections_active` gauge stays the sum of
    /// these slots, so the exported series keeps its meaning.
    listener_connections: std::sync::Mutex<Vec<(String, std::sync::Arc<AtomicU64>)>>,
}

/// Kind of an opt-in detail series (CE4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DetailKind {
    /// One backend server (the address that served the exchange).
    Server,
    /// One routing rule that matched.
    Route,
}

/// One live labelled series, as reported by `GET /api/v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetailRow {
    pub kind: DetailKind,
    /// `backend` for a server series, `listener` for a route series.
    pub scope: String,
    /// Dialed server address, or the name of the matched rule.
    pub key: String,
    /// Proxied exchanges attributed to this series.
    pub requests: u64,
    /// How many of them carried a 5xx answer from the server.
    pub errors: u64,
}

/// Coherent view of the detail registry: the budget, how many series it is
/// using, how many observations it refused, and the series themselves.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct DetailSnapshot {
    pub enabled: bool,
    pub budget: usize,
    pub series: usize,
    /// Observations refused because the series budget was full.
    pub dropped: u64,
    pub rows: Vec<DetailRow>,
    /// Series retired by the last committed apply because their route or
    /// server left the configuration (O-02, v0.10.5): their last counts are
    /// kept here marked as removed. A series with the same labels created
    /// later starts from zero and never merges into these counts.
    pub removed: Vec<DetailRow>,
    /// Monotonic total of series retired across applies.
    pub retired_total: u64,
}

impl DetailSnapshot {
    /// Prometheus exposition of the detail registry (CE4).
    ///
    /// Four label-free series always describe the budget itself, so a scrape
    /// can tell "no traffic" apart from "detail off" and from "the budget
    /// refused the series". The labelled families exist only while detail is
    /// on and only for the series that fit: the budget is the invariant, and
    /// the four accounting series are what makes it observable.
    #[must_use]
    pub fn prometheus(&self) -> String {
        let enabled = u8::from(self.enabled);
        let mut out = String::with_capacity(512 + self.rows.len() * 96);
        // Appending to a `String` cannot fail, so no `Result` is discarded
        // here (R10): the lines are pushed explicitly.
        out.push_str("# TYPE eqproxy_metrics_detail_enabled gauge\n");
        push_line(
            &mut out,
            format_args!("eqproxy_metrics_detail_enabled {enabled}\n"),
        );
        out.push_str("# TYPE eqproxy_metrics_detail_series gauge\n");
        push_line(
            &mut out,
            format_args!("eqproxy_metrics_detail_series {}\n", self.series),
        );
        out.push_str("# TYPE eqproxy_metrics_detail_budget gauge\n");
        push_line(
            &mut out,
            format_args!("eqproxy_metrics_detail_budget {}\n", self.budget),
        );
        out.push_str("# TYPE eqproxy_metrics_detail_dropped_total counter\n");
        push_line(
            &mut out,
            format_args!("eqproxy_metrics_detail_dropped_total {}\n", self.dropped),
        );
        out.push_str("# TYPE eqproxy_metrics_detail_retired_total counter\n");
        push_line(
            &mut out,
            format_args!(
                "eqproxy_metrics_detail_retired_total {}\n",
                self.retired_total
            ),
        );
        // Server family: requests and 5xx, split by backend and dialed server.
        let servers: Vec<&DetailRow> = self
            .rows
            .iter()
            .filter(|row| row.kind == DetailKind::Server)
            .collect();
        if !servers.is_empty() {
            out.push_str("# TYPE eqproxy_server_requests_total counter\n");
            for row in &servers {
                push_line(
                    &mut out,
                    format_args!(
                        "eqproxy_server_requests_total{{backend=\"{}\",server=\"{}\"}} {}\n",
                        label_value(&row.scope),
                        label_value(&row.key),
                        row.requests
                    ),
                );
            }
            out.push_str("# TYPE eqproxy_server_errors_total counter\n");
            for row in &servers {
                push_line(
                    &mut out,
                    format_args!(
                        "eqproxy_server_errors_total{{backend=\"{}\",server=\"{}\"}} {}\n",
                        label_value(&row.scope),
                        label_value(&row.key),
                        row.errors
                    ),
                );
            }
        }
        // Route family: requests by listener and matched rule. An error split
        // by rule would duplicate the server one without an action to take.
        let routes: Vec<&DetailRow> = self
            .rows
            .iter()
            .filter(|row| row.kind == DetailKind::Route)
            .collect();
        if !routes.is_empty() {
            out.push_str("# TYPE eqproxy_route_requests_total counter\n");
            for row in &routes {
                push_line(
                    &mut out,
                    format_args!(
                        "eqproxy_route_requests_total{{listener=\"{}\",route=\"{}\"}} {}\n",
                        label_value(&row.scope),
                        label_value(&row.key),
                        row.requests
                    ),
                );
            }
        }
        out
    }
}

/// Escapes a Prometheus label value (the exposition format allows `\\`, `\"`
/// and a literal newline in the **escaped** form only).
/// Appends one exposition line to `out`. Writing into a `String` cannot
/// fail, so the `Result` is turned into a documented panic instead of being
/// discarded (R10).
fn push_line(out: &mut String, args: std::fmt::Arguments<'_>) {
    use std::fmt::Write as _;
    out.write_fmt(args)
        .expect("writing into a String cannot fail");
}

fn label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// One live series: atomics so recording takes the read lock and nothing
/// else, and two exchanges on the same series never serialize on the map.
#[derive(Debug, Default)]
struct Series {
    requests: AtomicU64,
    errors: AtomicU64,
}

#[derive(Debug, Default)]
struct DetailMaps {
    /// `backend` → dialed address → series.
    servers: BTreeMap<String, BTreeMap<String, Series>>,
    /// `listener` → rule name → series.
    routes: BTreeMap<String, BTreeMap<String, Series>>,
    /// Series retired by the last apply (O-02), marked as removed.
    retired: Vec<DetailRow>,
}

impl DetailMaps {
    fn get(&self, kind: DetailKind, scope: &str, key: &str) -> Option<&Series> {
        match kind {
            DetailKind::Server => self.servers.get(scope)?.get(key),
            DetailKind::Route => self.routes.get(scope)?.get(key),
        }
    }

    fn len(&self) -> usize {
        let servers: usize = self.servers.values().map(BTreeMap::len).sum();
        let routes: usize = self.routes.values().map(BTreeMap::len).sum();
        servers.saturating_add(routes)
    }

    fn insert(&mut self, kind: DetailKind, scope: &str, key: &str) -> &mut Series {
        let map = match kind {
            DetailKind::Server => self.servers.entry(scope.to_owned()).or_default(),
            DetailKind::Route => self.routes.entry(scope.to_owned()).or_default(),
        };
        map.entry(key.to_owned()).or_default()
    }

    fn clear(&mut self) {
        self.servers.clear();
        self.routes.clear();
        self.retired.clear();
    }

    /// Removes every series whose `(scope, key)` is not in `live` for its
    /// family, returning the retired rows (their last counts) under
    /// `retired` (O-02). A backend with unresolved name slots keeps its
    /// existing server series until the resolver yields an address.
    fn reconcile(
        &mut self,
        live_servers: &std::collections::BTreeSet<(String, String)>,
        live_routes: &std::collections::BTreeSet<(String, String)>,
        keep_server_scopes: &std::collections::BTreeSet<String>,
    ) -> Vec<DetailRow> {
        let mut retired = Vec::new();
        let keep_server = |scope: &str, key: &str| {
            keep_server_scopes.contains(scope)
                || live_servers.contains(&(scope.to_owned(), key.to_owned()))
        };
        let servers = std::mem::take(&mut self.servers);
        for (scope, entries) in servers {
            let mut kept = BTreeMap::new();
            for (key, series) in entries {
                if keep_server(&scope, &key) {
                    kept.insert(key, series);
                } else {
                    retired.push(DetailRow {
                        kind: DetailKind::Server,
                        scope: scope.clone(),
                        key,
                        requests: series.requests.load(Ordering::Relaxed),
                        errors: series.errors.load(Ordering::Relaxed),
                    });
                }
            }
            if !kept.is_empty() {
                self.servers.insert(scope, kept);
            }
        }
        let routes = std::mem::take(&mut self.routes);
        for (scope, entries) in routes {
            let mut kept = BTreeMap::new();
            for (key, series) in entries {
                if live_routes.contains(&(scope.clone(), key.clone())) {
                    kept.insert(key, series);
                } else {
                    retired.push(DetailRow {
                        kind: DetailKind::Route,
                        scope: scope.clone(),
                        key,
                        requests: series.requests.load(Ordering::Relaxed),
                        errors: series.errors.load(Ordering::Relaxed),
                    });
                }
            }
            if !kept.is_empty() {
                self.routes.insert(scope, kept);
            }
        }
        retired.sort_by(|a, b| {
            (a.kind as u8, &a.scope, &a.key).cmp(&(b.kind as u8, &b.scope, &b.key))
        });
        self.retired.clone_from(&retired);
        retired
    }

    fn snapshot(&self) -> Vec<DetailRow> {
        let mut rows = Vec::with_capacity(self.len());
        for (scope, servers) in &self.servers {
            for (key, series) in servers {
                rows.push(DetailRow {
                    kind: DetailKind::Server,
                    scope: scope.clone(),
                    key: key.clone(),
                    requests: series.requests.load(Ordering::Relaxed),
                    errors: series.errors.load(Ordering::Relaxed),
                });
            }
        }
        for (scope, routes) in &self.routes {
            for (key, series) in routes {
                rows.push(DetailRow {
                    kind: DetailKind::Route,
                    scope: scope.clone(),
                    key: key.clone(),
                    requests: series.requests.load(Ordering::Relaxed),
                    errors: series.errors.load(Ordering::Relaxed),
                });
            }
        }
        rows
    }
}

/// Opt-in detail registry (CE4): per-server and per-route series under an
/// **explicit budget**. Disabled by default; while disabled, recording is a
/// single relaxed load. A series that would exceed the budget is refused and
/// counted — the registry never grows past the number the operator set.
#[derive(Debug)]
pub struct DetailMetrics {
    enabled: AtomicBool,
    /// Fixed at startup: shrinking it under live series would need an eviction
    /// policy nobody asked for, so a reload reports it and asks for a restart.
    budget: usize,
    maps: RwLock<DetailMaps>,
    /// Observations refused for lack of budget (monotonic).
    dropped: AtomicU64,
    /// Series retired because their route/server left the configuration
    /// (O-02, v0.10.5); monotonic like every counter.
    retired_total: AtomicU64,
    /// Chunked trailer sections refused for crossing the byte/field budget
    /// (AUD-03). This lives in the opaque detail substructure so `Metrics`
    /// keeps its original public, constructible field set.
    trailer_limit_exceeded: AtomicU64,
}

impl Default for DetailMetrics {
    fn default() -> Self {
        Self::new(false, DEFAULT_DETAIL_BUDGET)
    }
}

impl DetailMetrics {
    #[must_use]
    pub fn new(enabled: bool, budget: usize) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
            budget,
            maps: RwLock::new(DetailMaps::default()),
            dropped: AtomicU64::new(0),
            retired_total: AtomicU64::new(0),
            trailer_limit_exceeded: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn budget(&self) -> usize {
        self.budget
    }

    /// Enables or disables the registry in hot. Disabling **drops the series**:
    /// a disabled export must not show counts collected while it was on, or a
    /// later re-enable would publish a window that no longer means anything.
    /// The refusal counter is monotonic and survives, like every counter.
    pub fn set_enabled(&self, enabled: bool) {
        let was = self.enabled.swap(enabled, Ordering::AcqRel);
        if was && !enabled {
            self.maps
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
    }

    fn note_trailer_limit_exceeded(&self) {
        self.trailer_limit_exceeded.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    fn trailer_limit_exceeded(&self) -> u64 {
        self.trailer_limit_exceeded.load(Ordering::Relaxed)
    }

    /// Attributes one completed exchange to a backend server. `failed` marks
    /// a 5xx answer from that server.
    pub fn record_server(&self, backend: &str, server: &str, failed: bool) {
        self.record(DetailKind::Server, backend, server, failed);
    }

    /// Attributes one completed exchange to the routing rule that matched it.
    /// Traffic that fell through to the default backend has no rule and is
    /// therefore visible only in the server series (never under an invented
    /// label).
    pub fn record_route(&self, listener: &str, route: &str, failed: bool) {
        self.record(DetailKind::Route, listener, route, failed);
    }

    fn record(&self, kind: DetailKind, scope: &str, key: &str, failed: bool) {
        if !self.enabled() {
            return;
        }
        {
            let maps = self
                .maps
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(series) = maps.get(kind, scope, key) {
                series.requests.fetch_add(1, Ordering::Relaxed);
                if failed {
                    series.errors.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
        }
        let mut maps = self
            .maps
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Re-check under the write lock: another exchange may have registered
        // it between the read and this write.
        if let Some(series) = maps.get(kind, scope, key) {
            series.requests.fetch_add(1, Ordering::Relaxed);
            if failed {
                series.errors.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        if maps.len() >= self.budget {
            drop(maps);
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let series = maps.insert(kind, scope, key);
        series.requests.fetch_add(1, Ordering::Relaxed);
        if failed {
            series.errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Reconciles the live detail series with the committed configuration
    /// (O-02, v0.10.5): a series whose route or server no longer exists is
    /// removed from the active families and marked in `removed` with its
    /// last counts; its key is freed, so a later series reusing the same
    /// labels starts at zero. Returns how many series were retired.
    pub fn reconcile(
        &self,
        live_servers: &std::collections::BTreeSet<(String, String)>,
        live_routes: &std::collections::BTreeSet<(String, String)>,
        keep_server_scopes: &std::collections::BTreeSet<String>,
    ) -> usize {
        let mut maps = self
            .maps
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let retired = maps.reconcile(live_servers, live_routes, keep_server_scopes);
        if !retired.is_empty() {
            self.retired_total
                .fetch_add(retired.len() as u64, Ordering::Relaxed);
        }
        retired.len()
    }

    #[must_use]
    pub fn snapshot(&self) -> DetailSnapshot {
        let maps = self
            .maps
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rows = maps.snapshot();
        DetailSnapshot {
            enabled: self.enabled(),
            budget: self.budget,
            series: rows.len(),
            dropped: self.dropped.load(Ordering::Relaxed),
            removed: maps.retired.clone(),
            retired_total: self.retired_total.load(Ordering::Relaxed),
            rows,
        }
    }
}

/// Direction of a completed TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsDirection {
    /// A client connected to a TLS listener (TLS termination).
    Ingress,
    /// The proxy opened a TLS connection to a backend.
    Egress,
}

impl TlsDirection {
    /// Every direction, in label order.
    pub const ALL: [Self; 2] = [Self::Ingress, Self::Egress];

    /// Wire name used as the `direction` label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Ingress => 0,
            Self::Egress => 1,
        }
    }
}

/// Transport that carried a completed TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsTransport {
    /// TLS over TCP (HTTP/1.1, HTTP/2 or raw TCP relay).
    Tcp,
    /// QUIC (TLS 1.3 is mandatory there); HTTP/3.
    Quic,
}

impl TlsTransport {
    /// Every transport, in label order.
    pub const ALL: [Self; 2] = [Self::Tcp, Self::Quic];

    /// Wire name used as the `transport` label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Quic => "quic",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Tcp => 0,
            Self::Quic => 1,
        }
    }
}

/// TLS version actually negotiated (never inferred from the configuration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersionSeen {
    /// TLS 1.2.
    Tls12,
    /// TLS 1.3.
    Tls13,
    /// The stack did not expose it; never guessed.
    Unknown,
}

impl TlsVersionSeen {
    /// Every version label, in label order.
    pub const ALL: [Self; 3] = [Self::Tls12, Self::Tls13, Self::Unknown];

    /// Wire name used as the `tls_version` label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tls12 => "1.2",
            Self::Tls13 => "1.3",
            Self::Unknown => "unknown",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Tls12 => 0,
            Self::Tls13 => 1,
            Self::Unknown => 2,
        }
    }
}

/// Key-exchange group actually negotiated (never inferred from the policy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsKxGroupSeen {
    /// `X25519MLKEM768`: hybrid X25519 + ML-KEM-768 (TLS 1.3 only).
    X25519MlKem768,
    /// `X25519`.
    X25519,
    /// `secp256r1` (NIST P-256).
    Secp256r1,
    /// `secp384r1` (NIST P-384).
    Secp384r1,
    /// Not available from the completed handshake: the group is not settled
    /// yet, or the session resumed without a new exchange (TLS 1.2). Never
    /// guessed.
    Unknown,
}

impl TlsKxGroupSeen {
    /// Every group label, in label order.
    pub const ALL: [Self; 5] = [
        Self::X25519MlKem768,
        Self::X25519,
        Self::Secp256r1,
        Self::Secp384r1,
        Self::Unknown,
    ];

    /// Wire name used as the `kx_group` label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::X25519 => "X25519",
            Self::Secp256r1 => "secp256r1",
            Self::Secp384r1 => "secp384r1",
            Self::Unknown => "unknown",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::X25519MlKem768 => 0,
            Self::X25519 => 1,
            Self::Secp256r1 => 2,
            Self::Secp384r1 => 3,
            Self::Unknown => 4,
        }
    }
}

/// Number of cells in the TLS negotiation registry: direction (2) × transport
/// (2) × TLS version (3) × key-exchange group (5).
pub const TLS_NEGOTIATION_CELLS: usize = 2 * 2 * 3 * 5;

/// Bounded registry of the TLS facts **actually negotiated** by completed
/// handshakes (SPEC §7.3): fixed label sets, no per-client, per-name or
/// per-address labels, so a scrape cannot grow the index.
///
/// A handshake that fails before the version or the group is settled is not
/// recorded here; [`Metrics::tls_handshake_failures`] counts those.
#[derive(Debug)]
pub struct TlsNegotiations {
    cells: [AtomicU64; TLS_NEGOTIATION_CELLS],
}

impl Default for TlsNegotiations {
    fn default() -> Self {
        Self {
            cells: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl TlsNegotiations {
    const fn index(
        direction: TlsDirection,
        transport: TlsTransport,
        version: TlsVersionSeen,
        group: TlsKxGroupSeen,
    ) -> usize {
        ((direction.index() * 2 + transport.index()) * 3 + version.index()) * 5 + group.index()
    }

    /// Counts one completed handshake with the facts the stack reported.
    pub fn record(
        &self,
        direction: TlsDirection,
        transport: TlsTransport,
        version: TlsVersionSeen,
        group: TlsKxGroupSeen,
    ) {
        self.cells[Self::index(direction, transport, version, group)]
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Coherent copy for one export or status response.
    #[must_use]
    pub fn snapshot(&self) -> TlsNegotiationSnapshot {
        TlsNegotiationSnapshot {
            cells: std::array::from_fn(|index| self.cells[index].load(Ordering::Relaxed)),
        }
    }
}

/// One non-zero combination of negotiated TLS facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TlsNegotiationRow {
    /// `ingress` or `egress`.
    pub direction: &'static str,
    /// `tcp` or `quic`.
    pub transport: &'static str,
    /// `1.2`, `1.3` or `unknown`.
    pub tls_version: &'static str,
    /// Canonical IANA group name, or `unknown`.
    pub kx_group: &'static str,
    /// Completed handshakes in this cell.
    pub handshakes: u64,
}

/// Immutable snapshot of [`TlsNegotiations`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsNegotiationSnapshot {
    cells: [u64; TLS_NEGOTIATION_CELLS],
}

impl TlsNegotiationSnapshot {
    /// Non-zero cells, in label order. Zero cells are omitted so a scrape
    /// only reports combinations that really happened.
    pub fn rows(&self) -> impl Iterator<Item = TlsNegotiationRow> + '_ {
        let mut rows = Vec::with_capacity(TLS_NEGOTIATION_CELLS);
        for direction in TlsDirection::ALL {
            for transport in TlsTransport::ALL {
                for version in TlsVersionSeen::ALL {
                    for group in TlsKxGroupSeen::ALL {
                        let handshakes = self.cells
                            [TlsNegotiations::index(direction, transport, version, group)];
                        if handshakes > 0 {
                            rows.push(TlsNegotiationRow {
                                direction: direction.as_str(),
                                transport: transport.as_str(),
                                tls_version: version.as_str(),
                                kx_group: group.as_str(),
                                handshakes,
                            });
                        }
                    }
                }
            }
        }
        rows.into_iter()
    }

    /// Prometheus exposition of the negotiated TLS facts.
    ///
    /// One labelled family with the bounded label sets above; it exists even
    /// when no handshake completed (type line only) so a scrape can tell
    /// "no TLS traffic" apart from a missing exporter.
    #[must_use]
    pub fn prometheus(&self) -> String {
        let mut out = String::with_capacity(256 + 64 * TLS_NEGOTIATION_CELLS);
        out.push_str("# TYPE eqproxy_tls_handshakes_total counter\n");
        for row in self.rows() {
            push_line(
                &mut out,
                format_args!(
                    "eqproxy_tls_handshakes_total{{direction=\"{}\",transport=\"{}\",tls_version=\"{}\",kx_group=\"{}\"}} {}\n",
                    row.direction, row.transport, row.tls_version, row.kx_group, row.handshakes
                ),
            );
        }
        out
    }
}

impl Serialize for TlsNegotiationSnapshot {
    /// The status API reports the non-zero rows, never the internal cell
    /// array: the public shape is the labelled fact set.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq as _;
        let rows: Vec<TlsNegotiationRow> = self.rows().collect();
        let mut sequence = serializer.serialize_seq(Some(rows.len()))?;
        for row in rows {
            sequence.serialize_element(&row)?;
        }
        sequence.end()
    }
}

/// Outcome of one configuration apply attempt (D-05). It is both the
/// `result` label of `eqproxy_config_apply_total` and the value the admin
/// API reports as the last outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ApplyResult {
    /// The candidate was committed and is serving.
    Ok,
    /// The candidate did not parse, validate or resolve; the previous
    /// configuration keeps serving.
    Invalid,
    /// The dataplane refused the swap; the previous configuration keeps
    /// serving.
    Rejected,
    /// The write was refused on a stale revision (`If-Match`); nothing was
    /// attempted and the serving state is unchanged.
    Precondition,
}

impl ApplyResult {
    /// Every result, in the order the labelled series are exported and the
    /// totals are reported. Bounded by construction: four values, no labels
    /// from input.
    pub const ALL: [Self; 4] = [Self::Ok, Self::Invalid, Self::Rejected, Self::Precondition];

    /// Stable label value (`ok`, `invalid`, `rejected`, `precondition`), also
    /// the JSON spelling of the last result.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Invalid => "invalid",
            Self::Rejected => "rejected",
            Self::Precondition => "precondition",
        }
    }
}

/// Immutable snapshot of the counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MetricsSnapshot {
    pub connections_accepted: u64,
    pub connections_rejected: u64,
    pub connections_active: u64,
    pub connections_completed: u64,
    pub connect_failures: u64,
    pub idle_timeouts: u64,
    pub bytes_client_to_backend: u64,
    pub bytes_backend_to_client: u64,
    pub http_requests_proxied: u64,
    pub http_requests_rejected: u64,
    /// Access-log lines dropped under backpressure (ADR-0020).
    pub access_log_dropped: u64,
    pub rate_limited: u64,
    pub auth_denied: u64,
    pub auth_service_errors: u64,
    pub header_timeouts: u64,
    pub tls_handshake_failures: u64,
    pub no_available_server: u64,
    pub backend_connections_reused: u64,
    pub backend_connections_opened: u64,
    pub backend_connections_discarded: u64,
    pub config_reloads: u64,
    pub config_reload_failures: u64,
    pub config_reload_duration_us: u64,
    /// Configuration apply attempts by result (D-05). Independent of
    /// `config_reloads`/`config_reload_failures`; monotonic.
    pub config_apply_ok: u64,
    pub config_apply_invalid: u64,
    pub config_apply_rejected: u64,
    pub config_apply_precondition: u64,
    /// Operational state elements a committed apply had to reset because the
    /// new configuration contradicted them (O-03, v0.10.5). Monotonic.
    pub config_apply_state_contradictions: u64,
    pub queue_full: u64,
    pub queue_timeout: u64,
    pub retry_attempts: u64,
    pub proxy_protocol_denied: u64,
    pub proxy_protocol_invalid: u64,
    pub local_responses_served: u64,
    pub error_pages_served: u64,
    pub redirects_served: u64,
    pub direct_responses_served: u64,
    pub dns_resolutions_ok: u64,
    pub dns_resolution_failures: u64,
    pub dns_address_updates: u64,
    pub map_reloads: u64,
    pub map_reload_failures: u64,
    pub requests_mirrored: u64,
    pub mirror_failures: u64,
    pub mirror_skipped: u64,
    pub h2_sessions_idle_closed: u64,
    pub h2_goaway_received: u64,
    pub h2_refused_retried: u64,
    pub grpc_streams: u64,
    pub grpc_stream_errors: u64,
    pub ws_tunnels: u64,
    pub ws_failures: u64,
    pub compression_gzip_responses: u64,
    pub compression_brotli_responses: u64,
    pub compression_bytes_in: u64,
    pub compression_bytes_out: u64,
    pub h3_clean_closes: u64,
    pub h3_connection_errors: u64,
    pub plugin_requests: u64,
    pub plugin_denied: u64,
    pub plugin_errors: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_bypasses: u64,
    pub cache_revalidations: u64,
    pub cache_stores: u64,
    pub cache_evictions: u64,
    pub cache_disk_loads: u64,
    pub cache_disk_skipped: u64,
}

impl MetricsSnapshot {
    /// Prometheus text exposition (v0.8, D6): bounded cardinality — every
    /// series is a fixed name with no labels, so a scrape cannot grow the
    /// index (CE4). Counters carry the `_total` suffix Prometheus expects;
    /// `connections_active` and the last swap duration are gauges.
    // One `push_line` per series: splitting the fixed series list would hide
    // the exposition format from a reviewer for no gain.
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn prometheus(&self) -> String {
        let counters: &[(&str, u64)] = &[
            ("connections_accepted", self.connections_accepted),
            ("connections_rejected", self.connections_rejected),
            ("connections_completed", self.connections_completed),
            ("connect_failures", self.connect_failures),
            ("idle_timeouts", self.idle_timeouts),
            ("bytes_client_to_backend", self.bytes_client_to_backend),
            ("bytes_backend_to_client", self.bytes_backend_to_client),
            ("http_requests_proxied", self.http_requests_proxied),
            ("http_requests_rejected", self.http_requests_rejected),
            ("access_log_dropped", self.access_log_dropped),
            ("rate_limited", self.rate_limited),
            ("auth_denied", self.auth_denied),
            ("auth_service_errors", self.auth_service_errors),
            ("header_timeouts", self.header_timeouts),
            ("tls_handshake_failures", self.tls_handshake_failures),
            ("no_available_server", self.no_available_server),
            (
                "backend_connections_reused",
                self.backend_connections_reused,
            ),
            (
                "backend_connections_opened",
                self.backend_connections_opened,
            ),
            (
                "backend_connections_discarded",
                self.backend_connections_discarded,
            ),
            ("config_reloads", self.config_reloads),
            ("config_reload_failures", self.config_reload_failures),
            (
                "config_apply_state_contradictions",
                self.config_apply_state_contradictions,
            ),
            ("queue_full", self.queue_full),
            ("queue_timeout", self.queue_timeout),
            ("retry_attempts", self.retry_attempts),
            ("proxy_protocol_denied", self.proxy_protocol_denied),
            ("proxy_protocol_invalid", self.proxy_protocol_invalid),
            ("local_responses_served", self.local_responses_served),
            ("error_pages_served", self.error_pages_served),
            ("redirects_served", self.redirects_served),
            ("direct_responses_served", self.direct_responses_served),
            ("dns_resolutions", self.dns_resolutions_ok),
            ("dns_resolution_failures", self.dns_resolution_failures),
            ("dns_address_updates", self.dns_address_updates),
            ("map_reloads", self.map_reloads),
            ("map_reload_failures", self.map_reload_failures),
            ("requests_mirrored", self.requests_mirrored),
            ("mirror_failures", self.mirror_failures),
            ("mirror_skipped", self.mirror_skipped),
            ("h2_sessions_idle_closed", self.h2_sessions_idle_closed),
            ("h2_goaway_received", self.h2_goaway_received),
            ("h2_refused_retried", self.h2_refused_retried),
            ("grpc_streams", self.grpc_streams),
            ("grpc_stream_errors", self.grpc_stream_errors),
            ("ws_tunnels", self.ws_tunnels),
            ("ws_failures", self.ws_failures),
            (
                "compression_gzip_responses",
                self.compression_gzip_responses,
            ),
            (
                "compression_brotli_responses",
                self.compression_brotli_responses,
            ),
            ("compression_bytes_in", self.compression_bytes_in),
            ("compression_bytes_out", self.compression_bytes_out),
            ("h3_clean_closes", self.h3_clean_closes),
            ("h3_connection_errors", self.h3_connection_errors),
            ("plugin_requests", self.plugin_requests),
            ("plugin_denied", self.plugin_denied),
            ("plugin_errors", self.plugin_errors),
            ("cache_hits", self.cache_hits),
            ("cache_misses", self.cache_misses),
            ("cache_bypasses", self.cache_bypasses),
            ("cache_revalidations", self.cache_revalidations),
            ("cache_stores", self.cache_stores),
            ("cache_evictions", self.cache_evictions),
            ("cache_disk_loads", self.cache_disk_loads),
            ("cache_disk_skipped", self.cache_disk_skipped),
        ];
        let mut out = String::with_capacity(4096);
        for (name, value) in counters {
            push_line(
                &mut out,
                format_args!("# TYPE eqproxy_{name}_total counter\n"),
            );
            push_line(&mut out, format_args!("eqproxy_{name}_total {value}\n"));
        }
        out.push_str("# TYPE eqproxy_connections_active gauge\n");
        push_line(
            &mut out,
            format_args!("eqproxy_connections_active {}\n", self.connections_active),
        );
        out.push_str("# TYPE eqproxy_config_reload_last_swap_seconds gauge\n");
        push_line(
            &mut out,
            format_args!(
                "eqproxy_config_reload_last_swap_seconds {:.6}\n",
                std::time::Duration::from_micros(self.config_reload_duration_us).as_secs_f64()
            ),
        );
        // Configuration apply attempts (D-05): one labelled family, always
        // exported for all four results so a scrape can tell "no apply yet"
        // from "an apply failed" and from "the series vanished".
        out.push_str(
            "# HELP eqproxy_config_apply_total Configuration apply attempts by result (D-05).\n",
        );
        out.push_str("# TYPE eqproxy_config_apply_total counter\n");
        for (result, value) in [
            (ApplyResult::Ok, self.config_apply_ok),
            (ApplyResult::Invalid, self.config_apply_invalid),
            (ApplyResult::Rejected, self.config_apply_rejected),
            (ApplyResult::Precondition, self.config_apply_precondition),
        ] {
            push_line(
                &mut out,
                format_args!(
                    "eqproxy_config_apply_total{{result=\"{}\"}} {value}\n",
                    result.as_str()
                ),
            );
        }
        out.push_str("# TYPE eqproxy_build_info gauge\n");
        push_line(
            &mut out,
            format_args!(
                "eqproxy_build_info{{version=\"{}\"}} 1\n",
                env!("CARGO_PKG_VERSION")
            ),
        );
        out
    }
}

impl Metrics {
    /// Metrics with the CE4 detail registry in the state the configuration
    /// asked for at startup.
    #[must_use]
    pub fn with_detail(enabled: bool, budget: usize) -> Self {
        Self {
            detail: DetailMetrics::new(enabled, budget),
            ..Self::default()
        }
    }

    /// Coherent snapshot (per counter) for logging or tests.
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            connections_accepted: self.connections_accepted.load(Ordering::Relaxed),
            connections_rejected: self.connections_rejected.load(Ordering::Relaxed),
            connections_active: self.connections_active.load(Ordering::Relaxed),
            connections_completed: self.connections_completed.load(Ordering::Relaxed),
            connect_failures: self.connect_failures.load(Ordering::Relaxed),
            idle_timeouts: self.idle_timeouts.load(Ordering::Relaxed),
            bytes_client_to_backend: self.bytes_client_to_backend.load(Ordering::Relaxed),
            bytes_backend_to_client: self.bytes_backend_to_client.load(Ordering::Relaxed),
            http_requests_proxied: self.http_requests_proxied.load(Ordering::Relaxed),
            http_requests_rejected: self.http_requests_rejected.load(Ordering::Relaxed),
            access_log_dropped: self.access_log_dropped.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            auth_denied: self.auth_denied.load(Ordering::Relaxed),
            auth_service_errors: self.auth_service_errors.load(Ordering::Relaxed),
            header_timeouts: self.header_timeouts.load(Ordering::Relaxed),
            tls_handshake_failures: self.tls_handshake_failures.load(Ordering::Relaxed),
            no_available_server: self.no_available_server.load(Ordering::Relaxed),
            backend_connections_reused: self.backend_connections_reused.load(Ordering::Relaxed),
            backend_connections_opened: self.backend_connections_opened.load(Ordering::Relaxed),
            backend_connections_discarded: self
                .backend_connections_discarded
                .load(Ordering::Relaxed),
            config_reloads: self.config_reloads.load(Ordering::Relaxed),
            config_reload_failures: self.config_reload_failures.load(Ordering::Relaxed),
            config_reload_duration_us: self.config_reload_duration_us.load(Ordering::Relaxed),
            config_apply_ok: self.config_apply_ok.load(Ordering::Relaxed),
            config_apply_invalid: self.config_apply_invalid.load(Ordering::Relaxed),
            config_apply_rejected: self.config_apply_rejected.load(Ordering::Relaxed),
            config_apply_precondition: self.config_apply_precondition.load(Ordering::Relaxed),
            config_apply_state_contradictions: self
                .config_apply_state_contradictions
                .load(Ordering::Relaxed),
            queue_full: self.queue_full.load(Ordering::Relaxed),
            queue_timeout: self.queue_timeout.load(Ordering::Relaxed),
            retry_attempts: self.retry_attempts.load(Ordering::Relaxed),
            proxy_protocol_denied: self.proxy_protocol_denied.load(Ordering::Relaxed),
            proxy_protocol_invalid: self.proxy_protocol_invalid.load(Ordering::Relaxed),
            local_responses_served: self.local_responses_served.load(Ordering::Relaxed),
            error_pages_served: self.error_pages_served.load(Ordering::Relaxed),
            redirects_served: self.redirects_served.load(Ordering::Relaxed),
            direct_responses_served: self.direct_responses_served.load(Ordering::Relaxed),
            dns_resolutions_ok: self.dns_resolutions_ok.load(Ordering::Relaxed),
            dns_resolution_failures: self.dns_resolution_failures.load(Ordering::Relaxed),
            dns_address_updates: self.dns_address_updates.load(Ordering::Relaxed),
            map_reloads: self.map_reloads.load(Ordering::Relaxed),
            map_reload_failures: self.map_reload_failures.load(Ordering::Relaxed),
            requests_mirrored: self.requests_mirrored.load(Ordering::Relaxed),
            mirror_failures: self.mirror_failures.load(Ordering::Relaxed),
            mirror_skipped: self.mirror_skipped.load(Ordering::Relaxed),
            h2_sessions_idle_closed: self.h2_sessions_idle_closed.load(Ordering::Relaxed),
            h2_goaway_received: self.h2_goaway_received.load(Ordering::Relaxed),
            h2_refused_retried: self.h2_refused_retried.load(Ordering::Relaxed),
            grpc_streams: self.grpc_streams.load(Ordering::Relaxed),
            grpc_stream_errors: self.grpc_stream_errors.load(Ordering::Relaxed),
            ws_tunnels: self.ws_tunnels.load(Ordering::Relaxed),
            ws_failures: self.ws_failures.load(Ordering::Relaxed),
            compression_gzip_responses: self.compression_gzip_responses.load(Ordering::Relaxed),
            compression_brotli_responses: self.compression_brotli_responses.load(Ordering::Relaxed),
            compression_bytes_in: self.compression_bytes_in.load(Ordering::Relaxed),
            compression_bytes_out: self.compression_bytes_out.load(Ordering::Relaxed),
            h3_clean_closes: self.h3_clean_closes.load(Ordering::Relaxed),
            h3_connection_errors: self.h3_connection_errors.load(Ordering::Relaxed),
            plugin_requests: self.plugin_requests.load(Ordering::Relaxed),
            plugin_denied: self.plugin_denied.load(Ordering::Relaxed),
            plugin_errors: self.plugin_errors.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            cache_bypasses: self.cache_bypasses.load(Ordering::Relaxed),
            cache_revalidations: self.cache_revalidations.load(Ordering::Relaxed),
            cache_stores: self.cache_stores.load(Ordering::Relaxed),
            cache_evictions: self.cache_evictions.load(Ordering::Relaxed),
            cache_disk_loads: self.cache_disk_loads.load(Ordering::Relaxed),
            cache_disk_skipped: self.cache_disk_skipped.load(Ordering::Relaxed),
        }
    }

    /// Reserves a connection slot. Returns `false` when `maxconn` is reached
    /// (the caller must refuse explicitly, never queue without a bound).
    pub fn try_acquire_connection(&self, maxconn: u32) -> bool {
        self.connections_active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                if active < u64::from(maxconn) {
                    Some(active + 1)
                } else {
                    None
                }
            })
            .is_ok()
    }

    /// Releases the connection slot and counts the connection as completed.
    pub fn release_connection(&self) {
        let _ = self
            .connections_active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(1))
            });
        self.connections_completed.fetch_add(1, Ordering::Relaxed);
    }

    /// Slot counter of one listener, created on first use. Reloading a
    /// configuration keeps the name, so a swap does not reset the count of a
    /// listener that stayed in the configuration.
    fn listener_counter(&self, listener: &str) -> std::sync::Arc<AtomicU64> {
        let mut slots = self
            .listener_connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, counter)) = slots.iter().find(|(name, _)| name == listener) {
            return std::sync::Arc::clone(counter);
        }
        let counter = std::sync::Arc::new(AtomicU64::new(0));
        slots.push((listener.to_owned(), std::sync::Arc::clone(&counter)));
        counter
    }

    /// Reserves a connection slot **for one listener** (EXT-H-06): the bound
    /// compared is `maxconn` of the listener that accepted the connection,
    /// never the count of every listener in the process. Returns `false` when
    /// that listener is full.
    pub fn try_acquire_listener_connection(&self, listener: &str, maxconn: u32) -> bool {
        let slot = self.listener_counter(listener);
        if slot
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < u64::from(maxconn)).then_some(active + 1)
            })
            .is_err()
        {
            return false;
        }
        self.connections_active.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Releases a slot taken by [`Self::try_acquire_listener_connection`] and
    /// keeps the global gauge in step.
    pub fn release_listener_connection(&self, listener: &str) {
        let slot = self.listener_counter(listener);
        let _ = slot.try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
            Some(active.saturating_sub(1))
        });
        let _ = self
            .connections_active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(1))
            });
        self.connections_completed.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a chunked trailer section refused for exceeding the shared
    /// byte/field budget (AUD-03). The storage lives in the opaque detail
    /// substructure so the public `Metrics` field set stays constructible.
    pub fn note_trailer_limit_exceeded(&self) {
        self.detail.note_trailer_limit_exceeded();
    }

    /// Records one completed TLS handshake with the facts the stack reported
    /// (never the configured policy): `direction` and `transport` place it,
    /// `version` and `group` are what the handshake agreed.
    pub fn note_tls_negotiation(
        &self,
        direction: TlsDirection,
        transport: TlsTransport,
        version: TlsVersionSeen,
        group: TlsKxGroupSeen,
    ) {
        self.tls.record(direction, transport, version, group);
    }

    /// Snapshot of the negotiated TLS facts, for `/metrics` and `/status`.
    #[must_use]
    pub fn tls_negotiations(&self) -> TlsNegotiationSnapshot {
        self.tls.snapshot()
    }

    /// Counts one configuration apply attempt by its result (D-05). Called
    /// exactly once per attempt by the apply observer; independent of
    /// `config_reloads`/`config_reload_failures` and never reset.
    pub fn record_config_apply(&self, result: ApplyResult) {
        let counter = match result {
            ApplyResult::Ok => &self.config_apply_ok,
            ApplyResult::Invalid => &self.config_apply_invalid,
            ApplyResult::Rejected => &self.config_apply_rejected,
            ApplyResult::Precondition => &self.config_apply_precondition,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Number of chunked trailer sections refused by the budget (AUD-03).
    #[must_use]
    pub fn trailer_limit_exceeded(&self) -> u64 {
        self.detail.trailer_limit_exceeded()
    }
}

impl fmt::Display for MetricsSnapshot {
    /// Rendered by failure origin (Q4/H5/CE5: no black box): `client`,
    /// `proxy`, `network` and `backend` groups plus phases and bytes.
    /// Every group is a fixed set of counters (CE4: bounded cardinality).
    // One `write!` per group: splitting it would scatter a single line
    // format across helpers without making it easier to follow.
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "client[accepted={} active={} completed={} rejected_maxconn={} protocol_errors={} log_dropped={}]",
            self.connections_accepted,
            self.connections_active,
            self.connections_completed,
            self.connections_rejected,
            self.http_requests_rejected,
            self.access_log_dropped
        )?;
        write!(
            f,
            " proxy[no_server={} queue_full={} queue_timeout={} retries={} local_responses={} error_pages={} redirects={} direct={}]",
            self.no_available_server,
            self.queue_full,
            self.queue_timeout,
            self.retry_attempts,
            self.local_responses_served,
            self.error_pages_served,
            self.redirects_served,
            self.direct_responses_served
        )?;
        write!(
            f,
            " network[idle_timeouts={} bytes_c2b={} bytes_b2c={}]",
            self.idle_timeouts, self.bytes_client_to_backend, self.bytes_backend_to_client
        )?;
        write!(
            f,
            " backend[connect_failures={} tls_failures={} discarded={} reused={} opened={} proxied={}]",
            self.connect_failures,
            self.tls_handshake_failures,
            self.backend_connections_discarded,
            self.backend_connections_reused,
            self.backend_connections_opened,
            self.http_requests_proxied
        )?;
        write!(
            f,
            " phases[header_timeouts={}] proxy_proto[denied={} invalid={}] cfg[reloads={} reload_failures={} last_swap_us={} apply_ok={} apply_invalid={} apply_rejected={} apply_precondition={} state_contradictions={}]",
            self.header_timeouts,
            self.proxy_protocol_denied,
            self.proxy_protocol_invalid,
            self.config_reloads,
            self.config_reload_failures,
            self.config_reload_duration_us,
            self.config_apply_ok,
            self.config_apply_invalid,
            self.config_apply_rejected,
            self.config_apply_precondition,
            self.config_apply_state_contradictions
        )?;
        write!(
            f,
            " auth[denied={} service_errors={}]",
            self.auth_denied, self.auth_service_errors
        )?;
        write!(
            f,
            " dns[ok={} failures={} updates={}]",
            self.dns_resolutions_ok, self.dns_resolution_failures, self.dns_address_updates
        )?;
        write!(
            f,
            " maps[reloads={} failures={}] mirror[sent={} failures={} skipped={}]",
            self.map_reloads,
            self.map_reload_failures,
            self.requests_mirrored,
            self.mirror_failures,
            self.mirror_skipped
        )?;
        write!(
            f,
            " h2[sessions_idle_closed={} goaway={} refused_retried={}]",
            self.h2_sessions_idle_closed, self.h2_goaway_received, self.h2_refused_retried
        )?;
        write!(
            f,
            " grpc[streams={} errors={}]",
            self.grpc_streams, self.grpc_stream_errors
        )?;
        write!(
            f,
            " h3[clean_closes={} connection_errors={}]",
            self.h3_clean_closes, self.h3_connection_errors
        )?;
        write!(
            f,
            " ws[tunnels={} failures={}]",
            self.ws_tunnels, self.ws_failures
        )?;
        write!(
            f,
            " compression[gzip={} brotli={} bytes_in={} bytes_out={}]",
            self.compression_gzip_responses,
            self.compression_brotli_responses,
            self.compression_bytes_in,
            self.compression_bytes_out
        )?;
        write!(
            f,
            " cache[hits={} misses={} bypasses={} revalidations={} stores={} evictions={} disk_loads={} disk_skipped={}]",
            self.cache_hits,
            self.cache_misses,
            self.cache_bypasses,
            self.cache_revalidations,
            self.cache_stores,
            self.cache_evictions,
            self.cache_disk_loads,
            self.cache_disk_skipped
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_negotiations_are_bounded_and_reported_per_completed_handshake() {
        let metrics = Metrics::default();
        metrics.note_tls_negotiation(
            TlsDirection::Ingress,
            TlsTransport::Tcp,
            TlsVersionSeen::Tls13,
            TlsKxGroupSeen::X25519MlKem768,
        );
        metrics.note_tls_negotiation(
            TlsDirection::Ingress,
            TlsTransport::Tcp,
            TlsVersionSeen::Tls13,
            TlsKxGroupSeen::X25519MlKem768,
        );
        metrics.note_tls_negotiation(
            TlsDirection::Egress,
            TlsTransport::Tcp,
            TlsVersionSeen::Tls12,
            TlsKxGroupSeen::Unknown,
        );
        metrics.note_tls_negotiation(
            TlsDirection::Ingress,
            TlsTransport::Quic,
            TlsVersionSeen::Tls13,
            TlsKxGroupSeen::Unknown,
        );
        let snapshot = metrics.tls_negotiations();
        let rows: Vec<_> = snapshot.rows().collect();
        assert_eq!(rows.len(), 3, "three non-zero combinations");
        assert_eq!(rows.iter().map(|row| row.handshakes).sum::<u64>(), 4);

        let prometheus = snapshot.prometheus();
        assert!(
            prometheus.contains("# TYPE eqproxy_tls_handshakes_total counter"),
            "{prometheus}"
        );
        assert!(
            prometheus.contains(
                "direction=\"ingress\",transport=\"tcp\",tls_version=\"1.3\",kx_group=\"X25519MLKEM768\"} 2"
            ),
            "{prometheus}"
        );
        assert!(
            prometheus.contains(
                "direction=\"egress\",transport=\"tcp\",tls_version=\"1.2\",kx_group=\"unknown\"} 1"
            ),
            "{prometheus}"
        );
        assert!(
            prometheus.contains(
                "direction=\"ingress\",transport=\"quic\",tls_version=\"1.3\",kx_group=\"unknown\"} 1"
            ),
            "{prometheus}"
        );
        // Zero cells are not exported, so the exposition is bounded by the
        // combinations that really happened.
        assert!(
            !prometheus.contains("direction=\"egress\",transport=\"quic\""),
            "{prometheus}"
        );
    }

    #[test]
    fn acquire_respects_maxconn() {
        let metrics = Metrics::default();
        assert!(metrics.try_acquire_connection(2));
        assert!(metrics.try_acquire_connection(2));
        assert!(
            !metrics.try_acquire_connection(2),
            "maxconn=2 admits no third one"
        );
        metrics.release_connection();
        assert!(
            metrics.try_acquire_connection(2),
            "releasing the slot allows accepting again"
        );
    }

    /// EXT-H-06: one listener's `maxconn` cannot spend another's slots, and
    /// the public gauge keeps being the sum of every listener.
    #[test]
    fn maxconn_is_scoped_to_each_listener() {
        let metrics = Metrics::default();
        assert!(metrics.try_acquire_listener_connection("a", 1));
        assert!(
            !metrics.try_acquire_listener_connection("a", 1),
            "listener a is full"
        );
        assert!(
            metrics.try_acquire_listener_connection("b", 1),
            "listener b has its own slot"
        );
        assert_eq!(
            metrics.connections_active.load(Ordering::Relaxed),
            2,
            "the exported gauge is the sum of the listeners"
        );
        metrics.release_listener_connection("a");
        assert_eq!(
            metrics.connections_active.load(Ordering::Relaxed),
            1,
            "a release lowers the gauge exactly once"
        );
        assert!(
            metrics.try_acquire_listener_connection("a", 1),
            "the released slot is reusable"
        );
        assert!(
            !metrics.try_acquire_listener_connection("b", 1),
            "listener b stayed full while a released"
        );
    }

    #[test]
    fn snapshot_and_display_reflect_counters() {
        let metrics = Metrics::default();
        assert!(metrics.try_acquire_connection(1));
        metrics
            .bytes_client_to_backend
            .fetch_add(42, Ordering::Relaxed);
        metrics
            .backend_connections_discarded
            .fetch_add(1, Ordering::Relaxed);
        metrics.config_reloads.fetch_add(2, Ordering::Relaxed);
        metrics
            .config_reload_failures
            .fetch_add(1, Ordering::Relaxed);
        let snap = metrics.snapshot();
        assert_eq!(snap.connections_active, 1);
        assert_eq!(snap.bytes_client_to_backend, 42);
        assert_eq!(snap.backend_connections_discarded, 1);
        assert_eq!(snap.config_reloads, 2);
        assert_eq!(snap.config_reload_failures, 1);
        let shown = snap.to_string();
        assert!(shown.contains("active=1"), "display: {shown}");
        assert!(shown.contains("c2b=42"), "display: {shown}");
        assert!(shown.contains("discarded=1"), "display: {shown}");
        assert!(shown.contains("reloads=2"), "display: {shown}");
        assert!(shown.contains("reload_failures=1"), "display: {shown}");
    }

    #[test]
    fn prometheus_exports_gauges_and_build_info() {
        let metrics = Metrics::default();
        metrics.connections_active.store(2, Ordering::Relaxed);
        metrics
            .config_reload_duration_us
            .store(1_500_000, Ordering::Relaxed);
        let text = metrics.snapshot().prometheus();
        assert!(text.contains("eqproxy_connections_active 2"), "{text}");
        assert!(
            text.contains("eqproxy_config_reload_last_swap_seconds 1.500000"),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "eqproxy_build_info{{version=\"{}\"}} 1",
                env!("CARGO_PKG_VERSION")
            )),
            "{text}"
        );
        assert!(text.ends_with('\n'), "a scrape must end at a line boundary");
    }

    #[test]
    fn release_never_underflows() {
        let metrics = Metrics::default();
        metrics.release_connection();
        assert_eq!(metrics.snapshot().connections_active, 0);
    }

    #[test]
    fn trailer_counter_works_with_detail_disabled_and_is_per_instance() {
        let metrics = Metrics::with_detail(false, 0);
        let other = Metrics::with_detail(true, 1);
        assert_eq!(metrics.trailer_limit_exceeded(), 0);
        metrics.note_trailer_limit_exceeded();
        assert_eq!(metrics.trailer_limit_exceeded(), 1);
        assert_eq!(
            other.trailer_limit_exceeded(),
            0,
            "the counter belongs to its Metrics instance"
        );
    }

    #[test]
    fn detail_is_opt_in_and_counts_nothing_while_disabled() {
        let detail = DetailMetrics::default();
        assert!(!detail.enabled());
        detail.record_server("api", "127.0.0.1:9000", false);
        detail.record_route("web", "alpha", false);
        let snap = detail.snapshot();
        assert!(snap.rows.is_empty(), "disabled registry records nothing");
        assert_eq!(snap.dropped, 0);
        let text = snap.prometheus();
        assert!(text.contains("eqproxy_metrics_detail_enabled 0"), "{text}");
        assert!(!text.contains("eqproxy_server_requests_total{"), "{text}");
    }

    #[test]
    fn detail_series_carry_their_counts() {
        let detail = DetailMetrics::new(true, 8);
        detail.record_server("api", "127.0.0.1:9000", false);
        detail.record_server("api", "127.0.0.1:9000", true);
        detail.record_server("api", "127.0.0.1:9001", false);
        detail.record_route("web", "alpha", false);
        let snap = detail.snapshot();
        assert_eq!(snap.series, 3);
        assert_eq!(snap.budget, 8);
        let server = snap
            .rows
            .iter()
            .find(|row| row.kind == DetailKind::Server && row.key == "127.0.0.1:9000")
            .expect("9000 series");
        assert_eq!(server.scope, "api");
        assert_eq!(server.requests, 2);
        assert_eq!(server.errors, 1);
        let route = snap
            .rows
            .iter()
            .find(|row| row.kind == DetailKind::Route)
            .expect("route series");
        assert_eq!((route.scope.as_str(), route.key.as_str()), ("web", "alpha"));
        let text = snap.prometheus();
        assert!(
            text.contains(
                "eqproxy_server_requests_total{backend=\"api\",server=\"127.0.0.1:9000\"} 2"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "eqproxy_server_errors_total{backend=\"api\",server=\"127.0.0.1:9000\"} 1"
            ),
            "{text}"
        );
        assert!(
            text.contains("eqproxy_route_requests_total{listener=\"web\",route=\"alpha\"} 1"),
            "{text}"
        );
        assert!(text.contains("eqproxy_metrics_detail_series 3"), "{text}");
    }

    #[test]
    fn detail_budget_refuses_and_counts_new_series() {
        let detail = DetailMetrics::new(true, 2);
        detail.record_server("api", "s1", false);
        detail.record_route("web", "r1", false);
        // At the budget: a third series is refused, and every observation it
        // would have carried is counted instead of admitted.
        detail.record_server("api", "s2", false);
        detail.record_server("api", "s2", false);
        detail.record_route("web", "r2", false);
        let snap = detail.snapshot();
        assert_eq!(snap.series, 2, "the registry never grows past the budget");
        assert_eq!(snap.dropped, 3);
        // A series that already exists keeps counting: the budget bounds the
        // index, not the traffic it can attribute.
        detail.record_server("api", "s1", true);
        let snap = detail.snapshot();
        assert_eq!(snap.series, 2);
        assert_eq!(snap.dropped, 3);
        assert_eq!(
            snap.rows
                .iter()
                .find(|row| row.key == "s1")
                .map(|row| (row.requests, row.errors)),
            Some((2, 1))
        );
        assert!(
            snap.prometheus()
                .contains("eqproxy_metrics_detail_dropped_total 3")
        );
    }

    #[test]
    fn detail_disable_drops_the_window() {
        let detail = DetailMetrics::new(true, 4);
        detail.record_server("api", "s1", false);
        assert_eq!(detail.snapshot().series, 1);
        detail.set_enabled(false);
        let snap = detail.snapshot();
        assert!(!snap.enabled);
        assert_eq!(snap.series, 0, "a disabled export shows no stale window");
        detail.record_server("api", "s1", false);
        assert_eq!(detail.snapshot().series, 0, "and records nothing");
        detail.set_enabled(true);
        assert_eq!(detail.snapshot().series, 0, "re-enabling starts empty");
        detail.record_server("api", "s1", false);
        assert_eq!(detail.snapshot().series, 1);
    }

    #[test]
    fn detail_labels_are_escaped() {
        let detail = DetailMetrics::new(true, 4);
        detail.record_route("web", "quo\"te\\back", false);
        let text = detail.snapshot().prometheus();
        assert!(
            text.contains("route=\"quo\\\"te\\\\back\""),
            "label value not escaped: {text}"
        );
        // Every sample line must keep a single closing quote before the space.
        for line in text
            .lines()
            .filter(|line| line.starts_with("eqproxy_route"))
        {
            assert!(line.contains("\"} "), "unparseable sample: {line}");
        }
    }

    #[test]
    fn config_apply_counters_are_monotonic_and_independent() {
        let metrics = Metrics::default();
        let initial = metrics.snapshot();
        assert_eq!(
            (
                initial.config_apply_ok,
                initial.config_apply_invalid,
                initial.config_apply_rejected,
                initial.config_apply_precondition,
            ),
            (0, 0, 0, 0),
            "no apply attempt has happened yet"
        );
        metrics.record_config_apply(ApplyResult::Ok);
        metrics.record_config_apply(ApplyResult::Invalid);
        metrics.record_config_apply(ApplyResult::Invalid);
        metrics.record_config_apply(ApplyResult::Rejected);
        metrics.record_config_apply(ApplyResult::Precondition);
        let snap = metrics.snapshot();
        assert_eq!(snap.config_apply_ok, 1);
        assert_eq!(snap.config_apply_invalid, 2);
        assert_eq!(snap.config_apply_rejected, 1);
        assert_eq!(snap.config_apply_precondition, 1);
        // The apply series are their own family: the reload counters do not
        // move when an attempt is recorded.
        assert_eq!(snap.config_reloads, 0);
        assert_eq!(snap.config_reload_failures, 0);
        // A later success adds to its own counter and never resets the
        // failures: an operator can still see that an apply failed earlier.
        metrics.record_config_apply(ApplyResult::Ok);
        let snap = metrics.snapshot();
        assert_eq!(snap.config_apply_ok, 2);
        assert_eq!(snap.config_apply_invalid, 2);
        assert_eq!(snap.config_apply_rejected, 1);
        assert_eq!(snap.config_apply_precondition, 1);
        let shown = snap.to_string();
        assert!(
            shown.contains("apply_ok=2 apply_invalid=2 apply_rejected=1 apply_precondition=1"),
            "display: {shown}"
        );
    }

    #[test]
    fn prometheus_exports_all_four_config_apply_results() {
        let metrics = Metrics::default();
        // A fresh process already exports the four labelled series at zero,
        // so a scrape can tell "no apply yet" from a missing family.
        let fresh = metrics.snapshot().prometheus();
        assert!(
            fresh.contains("# HELP eqproxy_config_apply_total"),
            "{fresh}"
        );
        assert!(
            fresh.contains("# TYPE eqproxy_config_apply_total counter"),
            "{fresh}"
        );
        for result in ApplyResult::ALL {
            let line = format!(
                "eqproxy_config_apply_total{{result=\"{}\"}} 0",
                result.as_str()
            );
            assert!(fresh.contains(&line), "missing {line}: {fresh}");
        }
        assert_eq!(
            fresh
                .matches("# TYPE eqproxy_config_apply_total counter")
                .count(),
            1,
            "the family is declared once"
        );
        metrics.record_config_apply(ApplyResult::Ok);
        metrics.record_config_apply(ApplyResult::Ok);
        metrics.record_config_apply(ApplyResult::Invalid);
        metrics.record_config_apply(ApplyResult::Rejected);
        metrics.record_config_apply(ApplyResult::Precondition);
        let text = metrics.snapshot().prometheus();
        for (label, value) in [
            ("ok", 2),
            ("invalid", 1),
            ("rejected", 1),
            ("precondition", 1),
        ] {
            let line = format!("eqproxy_config_apply_total{{result=\"{label}\"}} {value}");
            assert!(text.contains(&line), "missing {line}: {text}");
        }
        // The reload family keeps its own series and its own count.
        assert!(text.contains("eqproxy_config_reloads_total 0"), "{text}");
        assert!(
            text.contains("eqproxy_config_reload_failures_total 0"),
            "{text}"
        );
    }
}
