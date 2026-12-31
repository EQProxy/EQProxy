//! TCP proxy: accept, connect to the backend and pump bytes with timeouts.
//!
//! Semantics (documented and tested):
//! - `maxconn` per listener: when full, the connection is **refused** (close
//!   immediately + counter); there are never unbounded queues (SPEC §7.3).
//! - `connect_timeout`: maximum to establish the backend connection
//!   (includes the TLS handshake to it).
//! - `idle_timeout`: per direction; with no bytes in that direction during
//!   the window, it closes with EOF towards its peer and `idle_timeouts`
//!   counts it.
//! - Graceful shutdown: stops accepting, live connections finish within
//!   `grace`; on expiry the process exits and the rest are closed.
//! - Hot reload (S-CFG-01): `serve_with_reloads` swaps the listeners of a
//!   validated config while serving. Fail-closed (bind before mutate),
//!   established connections drain with the config they were accepted
//!   with and the counters never reset (PP-03).
//! - `bind` is "all or nothing": when a listener cannot open, the
//!   others close and an error returns (resource preparation before
//!   activation, SPEC §7.2).
//!
//! Phase 2b: TLS termination (A11, handshake in the client phase), TLS to
//! backends (A12), weighted RR balancing (B1/B7) with TCP health checks
//! (B11) and PROXY protocol v1 send (A9). With no servers available:
//! HTTP → 503, TCP → close (counted in `no_available_server`).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UnixStream};
use tokio::task::{JoinHandle, JoinSet};

use eqproxy_core::{Metrics, Shutdown, ShutdownHandle};

use crate::backend_h2;
use crate::balancer::{ActiveGuard, Balance, Balancer, Endpoint, ResolvedServer};
use crate::dns::{self, DnsSettings, Resolving, SystemResolver};
use crate::health::{self, HealthCheck};
use crate::http1;
use crate::http1::HeadLimits;
use crate::http2;
use crate::pool::Pool;
use crate::proxy_proto::{self, ProxyProtocolMode};
use crate::tls::{self, ClientTls};

/// Per-direction buffer (SPEC §7.3: 16 KiB).
pub const READ_BUF: usize = 16 * 1024;

/// Reader of an already-split stream half (TCP or TLS).
pub type BoxRead = Box<dyn AsyncRead + Unpin + Send>;
/// Writer of an already-split stream half (TCP or TLS).
pub type BoxWrite = Box<dyn AsyncWrite + Unpin + Send>;

/// Whole client stream before it is split (TCP or TLS): HTTP/2 needs one
/// object that both reads and writes, HTTP/1.1 works on split halves.
pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}

/// Proxy mode of a listener (A1 `Tcp`, A2 `Http`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProxyMode {
    /// TCP tunnel without interpretation.
    #[default]
    Tcp,
    /// HTTP/1.1 proxy with strict framing.
    Http,
}

/// Resolved backend: servers, balancing, TLS and PROXY protocol.
///
/// Shared across listeners referencing the same backend (a single
/// [`Balancer`] and a single health machine per backend).
#[derive(Debug)]
pub struct ResolvedBackend {
    pub name: String,
    pub servers: Vec<ResolvedServer>,
    pub proxy_protocol: ProxyProtocolMode,
    pub tls: Option<ClientTls>,
    pub health_check: Option<HealthCheck>,
    pub balancer: Arc<Balancer>,
    /// Per-backend keep-alive pool (A16), shared across listeners.
    pub pool: Pool,
    /// Bounded wait queue when no server is up (B-H7). `None` = reject now.
    pub queue: Option<WaitQueue>,
    /// Connect-phase retry policy (B-H7).
    pub retries: RetryPolicy,
    /// Session affinity (B-H8/B-N13/B-I8).
    pub affinity: Option<ResolvedAffinity>,
    /// DNS re-resolution settings (B-H13/B-N18/B-E15) for
    /// `HOSTNAME:PORT` servers.
    pub dns: DnsSettings,
    /// HTTP/2 sessions to the servers (B-H1). `Some` only when the backend
    /// TLS offers `h2`; the session is created on the first exchange that
    /// negotiates it and shared by every later one, which is what makes
    /// backend multiplexing real.
    pub h2: Option<Arc<backend_h2::Hub>>,
}

impl ResolvedBackend {
    /// Single-server backend with default settings (compat 0.1.0).
    #[must_use]
    pub fn single(name: impl Into<String>, server: impl Into<crate::ServerAddr>) -> Self {
        Self::new(
            name,
            vec![ResolvedServer {
                addr: server.into(),
                source: None,
                weight: 1,
                backup: false,
                priority: 0,
                maxconn: 0,
            }],
            3,
            2,
        )
    }

    /// Backend with weighted servers and `fall`/`rise` thresholds (B11).
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        servers: Vec<ResolvedServer>,
        fall: u32,
        rise: u32,
    ) -> Self {
        Self {
            name: name.into(),
            balancer: Arc::new(Balancer::new(servers.clone(), fall, rise)),
            servers,
            proxy_protocol: ProxyProtocolMode::None,
            tls: None,
            health_check: None,
            pool: Pool::with_defaults(),
            queue: None,
            retries: RetryPolicy::default(),
            affinity: None,
            dns: DnsSettings::default(),
            h2: None,
        }
    }

    /// Balancing algorithm and slow start (B-H5/B-N12/B-E6 + B14):
    /// `leastconn` picks by `active / effective weight`, and after every
    /// transition to operational the effective weight ramps linearly from
    /// ~0 to `weight` over `slow_start` (dynamic weighting).
    #[must_use]
    pub fn with_balance(mut self, algorithm: Balance, slow_start: Duration) -> Self {
        let (fall, rise) = self.balancer.thresholds();
        self.balancer = Arc::new(
            Balancer::with_options(self.servers.clone(), fall, rise, algorithm, slow_start)
                .with_all_backups(self.balancer.all_backups()),
        );
        self
    }

    /// Balances across every eligible backup (`option allbackups`, B8)
    /// instead of one rung at a time. Call after
    /// [`with_balance`](Self::with_balance), which rebuilds the balancer;
    /// [`with_server_modes`](Self::with_server_modes) preserves it.
    #[must_use]
    pub fn with_all_backups(mut self, all_backups: bool) -> Self {
        let (fall, rise) = self.balancer.thresholds();
        self.balancer = Arc::new(
            Balancer::with_options(
                self.servers.clone(),
                fall,
                rise,
                self.balancer.algorithm(),
                self.balancer.slow_start(),
            )
            .with_all_backups(all_backups),
        );
        self
    }

    /// Binds this backend's balancer to the shared administration state
    /// (ADR-0018). Built after [`with_balance`](Self::with_balance) so the
    /// algorithm and the slow-start window survive the rebuild; called before
    /// the backend serves traffic, so no live slot is lost.
    #[must_use]
    pub fn with_server_modes(mut self, modes: Arc<crate::balancer::ServerModes>) -> Self {
        let (fall, rise) = self.balancer.thresholds();
        self.balancer = Arc::new(
            crate::Balancer::with_options(
                self.servers.clone(),
                fall,
                rise,
                self.balancer.algorithm(),
                self.balancer.slow_start(),
            )
            .with_all_backups(self.balancer.all_backups())
            .with_modes(self.name.clone(), modes),
        );
        self
    }

    /// Session affinity (B-H8/B-N13/B-I8).
    #[must_use]
    pub fn with_affinity(mut self, affinity: ResolvedAffinity) -> Self {
        self.affinity = Some(affinity);
        self
    }

    /// PROXY protocol v1 send to the servers (A9).
    #[must_use]
    pub fn with_proxy_protocol(mut self, mode: ProxyProtocolMode) -> Self {
        self.proxy_protocol = mode;
        self
    }

    /// TLS to the servers (A12).
    #[must_use]
    pub fn with_tls(mut self, tls: ClientTls) -> Self {
        // Offering `h2` is the opt-in: the dataplane then keeps one HTTP/2
        // session per server and multiplexes exchanges onto it.
        self.h2 = tls
            .alpn
            .iter()
            .any(|proto| proto == b"h2")
            .then(|| Arc::new(backend_h2::Hub::new()));
        self.tls = Some(tls);
        self
    }

    /// Active TCP health check (B11).
    #[must_use]
    pub fn with_health_check(mut self, check: HealthCheck) -> Self {
        self.health_check = Some(check);
        self
    }

    /// DNS re-resolution rate (B-H13/B-N18/B-E15): `Duration::ZERO`
    /// resolves `HOSTNAME:PORT` servers once at startup; anything higher
    /// re-resolves them periodically in the background.
    #[must_use]
    pub fn with_resolve_interval(mut self, interval: Duration) -> Self {
        self.dns.interval = interval;
        self
    }

    /// Bounded attempt per resolution (a hung DNS cannot stall the
    /// cycle; default [`crate::dns::RESOLVE_TIMEOUT`]).
    #[must_use]
    pub fn with_resolve_timeout(mut self, timeout: Duration) -> Self {
        self.dns.timeout = timeout;
        self
    }

    /// Bounded wait queue when no server is up (B-H7).
    #[must_use]
    pub fn with_queue(mut self, settings: QueueSettings) -> Self {
        self.queue = Some(WaitQueue::new(settings));
        self
    }

    /// Connect-phase retry policy (B-H7).
    #[must_use]
    pub fn with_retries(mut self, retries: RetryPolicy) -> Self {
        self.retries = retries;
        self
    }
}

/// Rewrite applied to the forwarded request (v0.6 slice 2).
#[derive(Debug, Clone)]
pub struct ResolvedRewrite {
    /// The rule's matched `path_prefix`: what `path_prefix_rewrite` replaces.
    pub matched_prefix: String,
    /// Literal replacement for the matched prefix (`""` strips it).
    pub path_prefix_rewrite: Option<String>,
    /// Whole-path replacement (query preserved); wins over the prefix form.
    pub path_replace: Option<String>,
    /// Regex rewrite with capture expansion (`$1`, `$2`, …).
    pub path_regex_replace: Option<eqproxy_core::expectation::RegexReplacement>,
    /// Exact upstream `Host` value.
    pub host_rewrite: Option<String>,
}

/// CORS policy of a matched rule (B-I10): preflight `OPTIONS` answered
/// locally, CORS headers on every response of the rule.
#[derive(Debug, Clone)]
pub struct ResolvedCors {
    /// Exact allowed origin.
    pub allow_origin: String,
    /// `Access-Control-Allow-Methods`.
    pub allow_methods: String,
    /// `Access-Control-Allow-Headers` (omitted when `None`).
    pub allow_headers: Option<String>,
    /// `Access-Control-Expose-Headers` (omitted when `None`).
    pub expose_headers: Option<String>,
    /// Preflight cache time (omitted when zero).
    pub max_age: Duration,
    /// `Access-Control-Allow-Credentials: true`.
    pub allow_credentials: bool,
}

/// Authentication of a matched rule (B-N9/B-I9): HTTP Basic against
/// htpasswd users checked locally first, then the external subrequest
/// (`auth-url`; nginx `auth_request`). Fail closed everywhere.
#[derive(Debug, Clone)]
pub struct ResolvedAuth {
    /// External auth subrequest target (`http://HOST[:PORT][/PATH]`).
    pub url: Option<eqproxy_core::auth::AuthUrl>,
    /// htpasswd-format users (`type = "basic"`).
    pub basic: Option<Arc<eqproxy_core::auth::BasicUsers>>,
    /// `WWW-Authenticate` realm (default `"EQProxy"`).
    pub realm: String,
}

/// Session affinity of a backend (B-H8/B-N13/B-I8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AffinityMode {
    /// Sticky cookie inserted by the proxy (`HAProxy` `cookie insert`).
    Cookie,
    /// Hash of the client IP (nginx `ip_hash`).
    Source,
}

/// Resolved session affinity: how a client is pinned to its server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAffinity {
    pub mode: AffinityMode,
    /// Cookie name (Cookie mode only).
    pub cookie: String,
}

/// Token-bucket rate limiter (B-N8/B-I7/B-E16), shared by the requests
/// of one rule: `burst` tokens of capacity, refilled `rate` per `per`
/// window. Buckets are per client IP and in-memory only — no network in
/// the hot path (Q6); over the limit the caller rejects explicitly.
///
/// EXT-M-11: the bucket map has a **hard** ceiling of [`MAX_TRACKED_BUCKETS`]
/// entries. At the ceiling an idle bucket (no request for
/// [`BUCKET_IDLE_PRUNE`]) is reclaimed and counted as an eviction; if every
/// bucket is active, a *new* IP is refused (429) instead of growing the map.
/// Evicting an active bucket would reset its window and let a client bypass
/// the limit, so refusal is the only bounded answer. Known IPs keep being
/// served at the ceiling. `evicted()` and `over_capacity()` expose both
/// counters so a test or an operator can observe the bound.
#[derive(Debug)]
pub struct RateLimiter {
    rate: u32,
    per: Duration,
    burst: u32,
    per_second: f64,
    capacity: f64,
    buckets: std::sync::Mutex<Buckets>,
    evicted: AtomicU64,
    over_capacity: AtomicU64,
}

#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    last: tokio::time::Instant,
}

/// Bucket map plus the instant of the last idle sweep. Tracking the sweep
/// keeps a full map from paying an O(tracked) scan on every refused IP: at
/// the ceiling a flood of new addresses costs one sweep per idle window.
#[derive(Debug)]
struct Buckets {
    map: HashMap<IpAddr, TokenBucket>,
    last_prune: tokio::time::Instant,
}

const MAX_TRACKED_BUCKETS: usize = 65_536;
const BUCKET_IDLE_PRUNE: Duration = Duration::from_secs(60);

impl RateLimiter {
    /// `rate` tokens per `per` window, `burst` capacity.
    #[must_use]
    pub fn new(rate: u32, per: Duration, burst: u32) -> Self {
        Self {
            rate,
            per,
            burst,
            per_second: f64::from(rate) / per.as_secs_f64(),
            capacity: f64::from(burst),
            buckets: std::sync::Mutex::new(Buckets {
                map: HashMap::new(),
                last_prune: tokio::time::Instant::now(),
            }),
            evicted: AtomicU64::new(0),
            over_capacity: AtomicU64::new(0),
        }
    }

    /// Consumes one token for `ip`; `false` = over the limit (429).
    pub fn try_acquire(&self, ip: IpAddr) -> bool {
        self.try_acquire_at(ip, tokio::time::Instant::now())
    }

    /// [`Self::try_acquire`] at an explicit instant, so the ceiling and the
    /// idle-reclaim path are testable without a paused clock.
    fn try_acquire_at(&self, ip: IpAddr, now: tokio::time::Instant) -> bool {
        // A panic while the bucket map was held is logged by the panic hook;
        // the map is still consistent (every mutation is a single splice), so
        // recover it instead of turning a poisoned lock into a proxy panic.
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !buckets.map.contains_key(&ip) && buckets.map.len() >= MAX_TRACKED_BUCKETS {
            if now.duration_since(buckets.last_prune) >= BUCKET_IDLE_PRUNE {
                let before = buckets.map.len();
                buckets
                    .map
                    .retain(|_, bucket| now.duration_since(bucket.last) < BUCKET_IDLE_PRUNE);
                buckets.last_prune = now;
                let evicted = before - buckets.map.len();
                if evicted > 0 {
                    self.evicted.fetch_add(evicted as u64, Ordering::Relaxed);
                }
            }
            if buckets.map.len() >= MAX_TRACKED_BUCKETS {
                // No idle bucket to reclaim: refuse the new IP. Evicting an
                // active bucket would reset its token window and turn the
                // limit into a bypass under flood.
                self.over_capacity.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        let bucket = buckets.map.entry(ip).or_insert(TokenBucket {
            tokens: self.capacity,
            last: now,
        });
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.per_second).min(self.capacity);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Buckets reclaimed at the ceiling because they were idle (EXT-M-11).
    #[must_use]
    pub fn evicted(&self) -> u64 {
        self.evicted.load(Ordering::Relaxed)
    }

    /// New client IPs refused because the map was full of active buckets
    /// (EXT-M-11). Each refusal is an explicit 429, never a silent growth.
    #[must_use]
    pub fn over_capacity(&self) -> u64 {
        self.over_capacity.load(Ordering::Relaxed)
    }

    /// Current number of tracked buckets, for tests and operator views.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map
            .len()
    }

    /// One-line summary for `config explain`.
    pub fn describe(&self) -> String {
        format!(
            "rate limit {}/{}s burst {}",
            self.rate,
            self.per.as_secs(),
            self.burst
        )
    }
}

/// Mirror policy of a matched rule (B-H3; Envoy
/// `request_mirror_policies`): a copy of the request goes to another
/// backend, fire-and-forget — its response never reaches the client and
/// a mirror failure never changes the client's answer.
#[derive(Debug)]
pub struct MirrorPolicy {
    /// Backend that receives the copy.
    pub backend: Arc<ResolvedBackend>,
    /// Percentage of the matching requests (1..=100).
    pub percentage: u32,
    /// Sampling position. Deterministic: every block of 100 requests
    /// mirrors exactly `percentage` of them (tests and operations are
    /// reproducible; Envoy samples randomly — documented difference).
    counter: AtomicU64,
}

impl MirrorPolicy {
    /// Builds the policy for a backend and a percentage (1..=100).
    #[must_use]
    pub fn new(backend: Arc<ResolvedBackend>, percentage: u32) -> Self {
        Self {
            backend,
            percentage,
            counter: AtomicU64::new(0),
        }
    }

    /// `true` when this request must be mirrored.
    #[must_use]
    pub fn sample(&self) -> bool {
        let position = self.counter.fetch_add(1, Ordering::Relaxed);
        (position % 100) < u64::from(self.percentage)
    }

    /// One-line summary for `config explain`.
    #[must_use]
    pub fn describe(&self) -> String {
        format!("mirror {}% -> {}", self.percentage, self.backend.name)
    }
}

/// Header actions of a matched rule (B-N4/B-I4/B-E17): request-side
/// `set`/`add`/`del` plus `response` additions. Values are templates
/// (`$remote_addr`, `$host`, `$scheme`), rendered per request.
#[derive(Debug, Clone, Default)]
pub struct ResolvedHeaders {
    /// Replace (or insert) these request headers.
    pub set: Vec<(String, String)>,
    /// Append these request headers, keeping the client's values.
    pub add: Vec<(String, String)>,
    /// Remove these request headers before forwarding.
    pub del: Vec<String>,
    /// Append these headers to the response the client sees.
    pub response: Vec<(String, String)>,
    /// CORS policy of the rule (B-I10).
    pub cors: Option<ResolvedCors>,
    /// Rate limit of the rule (B-N8/B-I7/B-E16), whatever the action.
    pub rate_limit: Option<Arc<RateLimiter>>,
    /// Authentication of the rule (B-N9/B-I9), whatever the action.
    pub auth: Option<ResolvedAuth>,
    /// Mirror policy of the rule (B-H3), forwarding actions only.
    pub mirror: Option<Arc<MirrorPolicy>>,
}

impl RouteDecision<'_> {
    /// The matched rule's rate limiter (B-N8), whatever the action.
    #[must_use]
    pub fn rate_limiter(&self) -> Option<&Arc<RateLimiter>> {
        match self {
            RouteDecision::Proxy { headers, .. }
            | RouteDecision::Redirect { headers, .. }
            | RouteDecision::Direct { headers, .. } => headers
                .as_ref()
                .and_then(|actions| actions.rate_limit.as_ref()),
        }
    }

    /// The matched rule's mirror policy (B-H3), when it has one.
    #[must_use]
    pub fn mirror(&self) -> Option<&Arc<MirrorPolicy>> {
        match self {
            RouteDecision::Proxy { headers, .. }
            | RouteDecision::Redirect { headers, .. }
            | RouteDecision::Direct { headers, .. } => {
                headers.and_then(|actions| actions.mirror.as_ref())
            }
        }
    }

    /// The matched rule's authentication gate (B-N9), whatever the action.
    #[must_use]
    pub fn auth(&self) -> Option<&ResolvedAuth> {
        match self {
            RouteDecision::Proxy { headers, .. }
            | RouteDecision::Redirect { headers, .. }
            | RouteDecision::Direct { headers, .. } => {
                headers.as_ref().and_then(|actions| actions.auth.as_ref())
            }
        }
    }

    /// The matched rule's header actions, whatever its action.
    #[must_use]
    pub fn headers(&self) -> Option<&ResolvedHeaders> {
        match self {
            RouteDecision::Proxy { headers, .. }
            | RouteDecision::Redirect { headers, .. }
            | RouteDecision::Direct { headers, .. } => headers.as_ref().copied(),
        }
    }
}

/// Request key of a hash policy (B-H3; Envoy `hash_policy` keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashKey {
    /// Client IP (`connection_properties.source_ip`).
    Source,
    /// Request path, query excluded.
    Path,
    /// Host header, lowercased and port-free.
    Host,
    /// Cookie value by name (RFC 6265 parsing).
    Cookie(String),
    /// First value of a request header by name.
    Header(String),
}

/// Hash policy of a split (B-H3; Envoy `hash_policy` + `RING_HASH`): the
/// target is chosen by a hash of the request key instead of the weighted
/// rotation, so the same key keeps its target while targets come and go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashPolicy {
    /// Key extracted from the request.
    pub key: HashKey,
}

impl HashPolicy {
    /// Parses a `hash_policy.key` string (B-H3): `source`, `path`, `host`,
    /// `cookie:NAME` or `header:NAME`. The config gate validates the
    /// same grammar (`eqproxy-config`), so a failure here means the two
    /// halves disagree — an error, never a silent fallback.
    ///
    ///# Errors
    ///
    ///Returns `Err` naming the field and the accepted forms when the address is
    ///invalid.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let key = raw.trim();
        let kind = match key {
            "source" => HashKey::Source,
            "path" => HashKey::Path,
            "host" => HashKey::Host,
            _ => match key.split_once(':') {
                Some((kind, name)) if kind == "cookie" || kind == "header" => {
                    let name = name.trim();
                    if name.is_empty() {
                        return Err(format!("{kind}: needs a name after the colon"));
                    }
                    if kind == "cookie" {
                        HashKey::Cookie(name.to_owned())
                    } else {
                        HashKey::Header(name.to_owned())
                    }
                }
                _ => {
                    return Err(format!(
                        "unknown key {key:?}: expected source, path, host, cookie:NAME or header:NAME"
                    ));
                }
            },
        };
        Ok(Self { key: kind })
    }

    /// The key of this request; `None` when the request does not carry it
    /// (absent cookie/header) — the caller falls back to the rotation.
    #[must_use]
    pub fn key_for(&self, facts: &eqproxy_core::rules::RequestFacts<'_>) -> Option<String> {
        match &self.key {
            HashKey::Source => Some(facts.peer.to_string()),
            HashKey::Path => Some(facts.path.to_owned()),
            HashKey::Host => Some(eqproxy_core::rules::host_key(facts.host)),
            HashKey::Cookie(name) => {
                eqproxy_core::rules::cookie_value(facts.headers, name).map(str::to_owned)
            }
            HashKey::Header(name) => facts
                .headers
                .iter()
                .find(|(header, _)| header.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.clone()),
        }
    }

    /// One-line summary for `config explain`.
    #[must_use]
    pub fn describe(&self) -> String {
        match &self.key {
            HashKey::Source => "hash source".to_owned(),
            HashKey::Path => "hash path".to_owned(),
            HashKey::Host => "hash host".to_owned(),
            HashKey::Cookie(name) => format!("hash cookie:{name}"),
            HashKey::Header(name) => format!("hash header:{name}"),
        }
    }
}

/// One weighted target of a [`SplitTargets`] (B-I11).
#[derive(Debug, Clone)]
pub struct SplitTarget {
    /// Backend receiving this share of the requests.
    pub backend: Arc<ResolvedBackend>,
    /// Share weight (0 = disabled; the config gate requires one > 0).
    pub weight: u32,
}

/// Weighted traffic split across backends (B-I11; Envoy
/// `weighted_clusters`, ingress-nginx `canary-weight`).
///
/// Selection is **smooth weighted round-robin** over the targets
/// (nginx's algorithm): deterministic per request order, weights
/// describe exact shares in rotation (3:1 = 3 of every 4 requests),
/// and a `weight = 0` target is never picked (canary rollback without
/// touching the rest). Invariant: at least one target has weight > 0
/// (the config gate rejects an all-zero split; `pick` then serves the
/// first target by construction, never a panic).
#[derive(Debug)]
pub struct SplitTargets {
    targets: Vec<SplitTarget>,
    /// Per-target current weight (SWRR state; same shape as the
    /// balancer's, one lock per pick — no state in the request itself).
    current: std::sync::Mutex<Vec<i64>>,
}

impl SplitTargets {
    /// Builds the split (target order preserved = tie-break order).
    #[must_use]
    pub fn new(targets: Vec<SplitTarget>) -> Self {
        let current = std::sync::Mutex::new(vec![0_i64; targets.len()]);
        Self { targets, current }
    }

    /// Picks the backend for one request (smooth WRR).
    #[must_use]
    pub fn pick(&self) -> &Arc<ResolvedBackend> {
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        debug_assert_eq!(current.len(), self.targets.len());
        let mut total: i64 = 0;
        for (i, target) in self.targets.iter().enumerate() {
            current[i] += i64::from(target.weight);
            total += i64::from(target.weight);
        }
        let chosen = current
            .iter()
            .enumerate()
            .max_by_key(|(i, weight)| (*weight, std::cmp::Reverse(*i)))
            .map_or(0, |(i, _)| i);
        current[chosen] -= total;
        &self.targets[chosen].backend
    }

    /// Picks the backend for one request **by key** (B-H3, Envoy
    /// `hash_policy`): weighted rendezvous hashing (HRW) over the active
    /// targets.
    ///
    /// Properties (documented, pinned by tests): deterministic (the same
    /// key always lands on the same target while the set is unchanged),
    /// weighted (`weight` sets the share of keys), and consistent
    /// (removing or disabling one target only remaps the keys it owned —
    /// the other keys keep their target). No state: nothing to reset.
    ///
    /// `None` when no target is active; the caller falls back to the plain
    /// rotation (the config gate rejects an all-zero split anyway, so this
    /// is the panic-free shape of an impossible state, never an index).
    #[must_use]
    pub fn pick_hashed(&self, key: &str) -> Option<&Arc<ResolvedBackend>> {
        let mut best: Option<(f64, &Arc<ResolvedBackend>)> = None;
        for target in &self.targets {
            if target.weight == 0 {
                continue;
            }
            // FNV-1a alone leaves too much of the top 53 bits untouched by
            // short keys that differ only in their last characters, so the
            // 64-bit result is passed through the splitmix64 finalizer
            // before taking bits: without it every key of a run landed on
            // the same target (caught by the distribution test).
            let hash = mix64(fnv1a(&target.backend.name, key));
            // 53 random-ish bits → (0, 1); weighted rendezvous score
            // `weight / -ln(u)` keeps the share proportional to weight.
            // `hash >> 11` has 53 bits, exactly the `f64` mantissa: the cast
            // is lossless, so the precision lint does not apply here.
            #[allow(clippy::cast_precision_loss)]
            let bits = (hash >> 11) as f64;
            let u = (bits + 0.5) / 9_007_199_254_740_992.0;
            // `u` is at least 2^-53, so `-ln(u)` is at least ~36 and the
            // division can never be zero: the guard is the explicit proof
            // of that, not a behavioural change.
            let spread = -u.ln();
            // `u` is finite and positive, so the spread is finite and
            // positive too; anything else (NaN) skips the target instead of
            // poisoning the comparison.
            if spread.is_nan() || spread <= 0.0 {
                continue;
            }
            let score = f64::from(target.weight) / spread;
            if best.as_ref().is_none_or(|(best, _)| score > *best) {
                best = Some((score, &target.backend));
            }
        }
        best.map(|(_, backend)| backend)
    }

    /// The configured targets (explain and `all_backends`).
    #[must_use]
    pub fn targets(&self) -> &[SplitTarget] {
        &self.targets
    }
}

/// splitmix64 finalizer: full avalanche of a 64-bit value (the cheap
/// mixing step of the same-named PRNG).
const fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// FNV-1a over `(target, key)`: stable across processes and runs (a
/// sticky key must survive restarts), cheap, and independent of the
/// Rust std hasher's per-process seed. Not cryptographic: keys are never
/// adversarial input for a hash-flooding attack here (one target list of
/// bounded size) — a hostile client could still aim a key at a target,
/// exactly like Envoy's ring hash; the gate is the key being the client's
/// own data.
fn fnv1a(target: &str, key: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in target
        .as_bytes()
        .iter()
        .copied()
        .chain(std::iter::once(0))
        .chain(key.as_bytes().iter().copied())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Action of a matched routing rule (v0.6 slice 2): route to a backend
/// (optionally rewriting the request), split across backends (B-I11),
/// or answer locally.
#[derive(Debug, Clone)]
pub enum RouteAction {
    /// Proxy the request to this backend.
    Backend {
        backend: Arc<ResolvedBackend>,
        rewrite: Option<ResolvedRewrite>,
    },
    /// Proxy to the weighted target the split picks this request (B-I11);
    /// with a hash policy the pick is keyed instead of rotated (B-H3).
    Split {
        targets: Arc<SplitTargets>,
        rewrite: Option<ResolvedRewrite>,
        hash: Option<HashPolicy>,
    },
    /// Answer locally: 3xx + `Location` (template rendered per request).
    Redirect {
        status: u16,
        location: String,
        body: String,
        content_type: String,
    },
    /// Answer locally: the configured response, no backend contacted.
    Direct {
        status: u16,
        content_type: String,
        body: String,
    },
}

/// Borrowed view of one routing decision (v0.6 slice 2).
#[derive(Debug)]
pub enum RouteDecision<'a> {
    /// Proxy to this backend, optionally rewriting the forwarded head.
    Proxy {
        backend: &'a Arc<ResolvedBackend>,
        rewrite: Option<&'a ResolvedRewrite>,
        headers: Option<&'a ResolvedHeaders>,
        overrides: RouteOverrides,
    },
    /// Serve a local 3xx with a `Location` template.
    Redirect {
        status: u16,
        location: &'a str,
        body: &'a str,
        content_type: &'a str,
        headers: Option<&'a ResolvedHeaders>,
    },
    /// Serve a local response.
    Direct {
        status: u16,
        content_type: &'a str,
        body: &'a str,
        headers: Option<&'a ResolvedHeaders>,
    },
}

/// One compiled routing rule with its action (v0.6, B-H4).
#[derive(Debug, Clone)]
pub struct ResolvedRoute {
    /// Compiled match conditions (ordered evaluation, first match wins).
    pub rule: eqproxy_core::rules::Rule,
    /// What a matching request triggers.
    pub action: RouteAction,
    /// Header actions of the matched rule (B-N4/B-I4/B-E17).
    pub headers: Option<ResolvedHeaders>,
    /// Per-route overrides of listener-level dataplane settings.
    pub overrides: RouteOverrides,
}

/// Per-request/stream settings that a rule may override without mutating the
/// listener (I-04 route precedence). `None` inherits the listener value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteOverrides {
    pub connect_timeout: Option<std::time::Duration>,
    pub read_timeout: Option<std::time::Duration>,
    pub send_timeout: Option<std::time::Duration>,
    pub response_head_bytes: Option<usize>,
}

/// Message limits and per-stream buffer sizing resolved for one listener
/// (B-N19/B-I17/B-E19).
///
/// `Default` is exactly the behaviour before the `[listener.<name>.limits]`
/// section existed: a 16 KiB head, 100 header fields, no request-body cap and
/// the protocol's own pipe size. Keeping the defaults identical is what makes
/// the section additive instead of a breaking change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedLimits {
    /// Maximum request head, bytes; upstream responses use `response_head_bytes`.
    pub max_head_bytes: usize,
    /// Maximum header fields per message.
    pub max_headers: usize,
    /// Maximum request body, bytes; `None` = unlimited.
    pub max_body_bytes: Option<std::num::NonZeroU64>,
    /// Maximum response head from the upstream, bytes (`proxy_buffer_size`).
    pub response_head_bytes: usize,
    /// Internal stream pipe, bytes; `None` = protocol default.
    pub stream_buffer_bytes: Option<usize>,
}

impl Default for ResolvedLimits {
    fn default() -> Self {
        Self {
            max_head_bytes: crate::http1::MAX_HEAD_BYTES,
            max_headers: crate::http1::MAX_HEADERS,
            max_body_bytes: None,
            stream_buffer_bytes: None,
            response_head_bytes: crate::http1::MAX_HEAD_BYTES,
        }
    }
}

/// Trusted real-client-IP policy (nginx `real_ip_recursive` /
/// `proxy-real-ip-cidr`). Only a peer inside `trusted` may contribute
/// identity headers; a direct, untrusted client can never spoof one.
#[derive(Debug, Clone)]
pub struct RealIpPolicy {
    pub header: String,
    pub trusted: eqproxy_core::expectation::IpAllowlist,
    pub recursive: bool,
}

impl RealIpPolicy {
    /// Resolves the effective client address from the configured chain.
    /// Malformed entries are ignored; an all-trusted chain falls back to the
    /// peer, never to an attacker-controlled leftmost value.
    #[must_use]
    pub fn client_ip(
        &self,
        peer: std::net::IpAddr,
        headers: &[(String, String)],
    ) -> std::net::IpAddr {
        if !self.trusted.contains(peer) {
            return peer;
        }
        let Some((_, value)) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(&self.header))
        else {
            return peer;
        };
        let chain: Vec<std::net::IpAddr> = value
            .split(',')
            .filter_map(|part| part.trim().parse::<std::net::IpAddr>().ok())
            .collect();
        if chain.is_empty() {
            return peer;
        }
        if self.recursive {
            for candidate in chain.iter().rev() {
                if !self.trusted.contains(*candidate) {
                    return *candidate;
                }
            }
            // Every hop is a trusted proxy: the leftmost one is the only
            // remaining observation; use it rather than the socket peer.
            chain[0]
        } else {
            chain.last().copied().unwrap_or(peer)
        }
    }
}

/// Default redirect of a listener that has no backend (nginx
/// `server { return 301 …; }`): rendered per request like a rule redirect.
#[derive(Debug, Clone)]
pub struct ListenerRedirect {
    pub status: u16,
    pub location: String,
}

/// Resolved listener (already-validated config: parsed addresses, sound refs).
///
/// `#[non_exhaustive]`: adding fields is not a breaking change for
/// consumers (ADR-0004 semver policy). Built with [`Self::new`] or
/// [`Self::redirect`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ResolvedListener {
    pub name: String,
    pub listen: SocketAddr,
    /// Backend name, or `redirect` when the fallback is a local 3xx.
    pub backend_name: String,
    /// Default backend (servers + balancing + TLS + PROXY): the fallback
    /// when no rule matches (and the only backend in `tcp` mode). `None`
    /// only when [`redirect`](Self::redirect) is set.
    pub backend: Option<Arc<ResolvedBackend>>,
    /// Default local redirect, used when no rule matches and there is no
    /// backend. The two fallbacks are mutually exclusive.
    pub redirect: Option<ListenerRedirect>,
    /// Local response for requests that match no rule, instead of the
    /// fallback backend (safe public demo: a `404`). Takes precedence over
    /// `redirect` and `backend` when present.
    pub default_response: Option<LocalResponse>,
    /// Ordered routing rules (`http` only, B-H3/B-H4): first match wins.
    pub routes: Vec<ResolvedRoute>,
    pub mode: ProxyMode,
    pub maxconn: u32,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    /// Pause between successive upstream reads (nginx `proxy_read_timeout`).
    /// `ZERO` = disabled, falls back to `idle_timeout`.
    pub backend_read_timeout: Duration,
    /// Pause between successive upstream writes (nginx `proxy_send_timeout`).
    /// `ZERO` = disabled, falls back to `idle_timeout`.
    pub backend_send_timeout: Duration,
    /// Client phase (`http` only): request head. Also covers the
    /// client TLS handshake (A11).
    pub client_header_timeout: Duration,
    /// Server phase (`http` only): response head.
    pub server_header_timeout: Duration,
    /// Total duration cap for one forwarded exchange (`http` only;
    /// `ZERO` disables): `max_stream_duration` (B-H11/B-E12).
    pub max_stream_duration: Duration,
    /// TLS termination at this listener (A11). `None` = plain TCP.
    pub server_tls: Option<tls::ServerTls>,
    /// HTTP-01 token board of the integrated ACME manager. It answers only
    /// `/.well-known/acme-challenge/<token>`; all other requests route as
    /// usual.
    pub acme_http01: Option<Arc<weirdnet_tls::Http01Board>>,
    /// HTTP/3 over QUIC on the same address (UDP), when `quic = true`
    /// (B-H2). Needs [`server_tls`](Self::server_tls): QUIC is TLS 1.3.
    pub quic: bool,
    /// PROXY v1 reception with origin allowlist (B-H9/B-E10): strict
    /// front door — every connection must come from an allowlisted
    /// origin and carry a valid PROXY v1 line.
    pub proxy_receive: Option<eqproxy_core::expectation::IpAllowlist>,
    /// `X-Forwarded-For`/`X-Real-IP` handling (B-N4).
    pub forwarded_headers: ForwardedMode,
    /// Trusted real-IP chain resolution (nginx `real_ip_*`). `None` = peer only.
    pub real_ip: Option<RealIpPolicy>,
    /// Custom response for the "no server available" class (C9).
    pub local_response: Option<LocalResponse>,
    /// Custom error pages (B-H15/B-E18/B-N14, ADR-0045). Empty = built-in
    /// minimal errors, the previous behaviour.
    pub error_pages: crate::error_pages::ErrorPages,
    /// Force a current proxy `Date` on proxied/cached HTTP responses instead
    /// of relaying the origin's value (ADR-0062). Cache age/TTL are unchanged.
    pub force_proxy_date: bool,
    /// Configured fields for the proxy-generated HTTP/1.1 `100 Continue`
    /// interim (S-05). Empty = the previous bare interim.
    pub continue_headers: Vec<(String, String)>,
    /// Response compression (B-N6/H6). `None` = identity only.
    pub compression: Option<crate::compression::ResolvedCompression>,
    /// Message limits and per-stream buffer sizing (B-N19/B-I17/B-E19).
    pub limits: ResolvedLimits,
    /// Compiled WASM request filter (B-I5/B-E4, ADR-0031). `None` = no
    /// plugin, and the request path is exactly the pre-plugin one.
    pub plugin: Option<Arc<crate::plugin::PluginHost>>,
    /// HTTP response cache (B-N7/H1, ADR-0034). `None` = disabled; every
    /// request goes to the backend.
    pub cache: Option<Arc<crate::cache::Cache>>,
    /// Data maps in force (C10/PP-02): what `map` rule conditions
    /// consult; the file watchers swap their data in hot.
    pub maps: Arc<eqproxy_core::maps::MapRegistry>,
    /// Structured access log (v0.8, ADR-0020). `None` = no sink, which is
    /// the default and the only state a test builds on purpose.
    pub access: Option<Arc<crate::access::AccessLog>>,
}

impl ResolvedListener {
    /// Effective timeout for one upstream read operation.
    #[must_use]
    pub fn upstream_read_timeout(&self) -> Duration {
        if self.backend_read_timeout.is_zero() {
            self.idle_timeout
        } else {
            self.backend_read_timeout
        }
    }

    /// Effective timeout for one upstream write operation.
    #[must_use]
    pub fn upstream_send_timeout(&self) -> Duration {
        if self.backend_send_timeout.is_zero() {
            self.idle_timeout
        } else {
            self.backend_send_timeout
        }
    }

    /// Effective timeout for reading the upstream response head.
    #[must_use]
    pub fn upstream_response_head_timeout(&self) -> Duration {
        if self.backend_read_timeout.is_zero() {
            self.server_header_timeout
        } else {
            self.backend_read_timeout
        }
    }

    /// Sets the separate upstream read/send timeouts.
    #[must_use]
    pub fn with_backend_timeouts(mut self, read: Duration, send: Duration) -> Self {
        self.backend_read_timeout = read;
        self.backend_send_timeout = send;
        self
    }

    /// Builds a listener with a single-server backend (compat 0.1.0).
    /// Use [`Self::with_backend`] for balancing/TLS/PROXY and
    /// Attaches the ACME HTTP-01 board to this listener.
    #[must_use]
    pub fn with_acme_http01(mut self, board: Arc<weirdnet_tls::Http01Board>) -> Self {
        self.acme_http01 = Some(board);
        self
    }

    /// [`Self::with_server_tls`] for TLS termination.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        listen: SocketAddr,
        backend_name: impl Into<String>,
        server: impl Into<crate::ServerAddr>,
        mode: ProxyMode,
        maxconn: u32,
        connect_timeout: Duration,
        idle_timeout: Duration,
        client_header_timeout: Duration,
        server_header_timeout: Duration,
    ) -> Self {
        let backend_name = backend_name.into();
        let mut listener = Self::bare(
            name,
            listen,
            mode,
            maxconn,
            connect_timeout,
            idle_timeout,
            client_header_timeout,
            server_header_timeout,
        );
        listener.backend_name.clone_from(&backend_name);
        listener.backend = Some(Arc::new(ResolvedBackend::single(
            backend_name,
            server.into(),
        )));
        listener
    }

    /// Builds a listener whose default action is a local 3xx, with no
    /// backend at all. Immutable configuration is attached with the same
    /// `with_*` builders as any other listener.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn redirect(
        name: impl Into<String>,
        listen: SocketAddr,
        status: u16,
        location: impl Into<String>,
        mode: ProxyMode,
        maxconn: u32,
        connect_timeout: Duration,
        idle_timeout: Duration,
        client_header_timeout: Duration,
        server_header_timeout: Duration,
    ) -> Self {
        let mut listener = Self::bare(
            name,
            listen,
            mode,
            maxconn,
            connect_timeout,
            idle_timeout,
            client_header_timeout,
            server_header_timeout,
        );
        "redirect".clone_into(&mut listener.backend_name);
        listener.redirect = Some(ListenerRedirect {
            status,
            location: location.into(),
        });
        listener
    }

    /// Builds a listener whose default action is a local response, with no
    /// backend at all (public demo: `404` for every unmatched path).
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn respond(
        name: impl Into<String>,
        listen: SocketAddr,
        mode: ProxyMode,
        maxconn: u32,
        connect_timeout: Duration,
        idle_timeout: Duration,
        client_header_timeout: Duration,
        server_header_timeout: Duration,
    ) -> Self {
        let mut listener = Self::bare(
            name,
            listen,
            mode,
            maxconn,
            connect_timeout,
            idle_timeout,
            client_header_timeout,
            server_header_timeout,
        );
        "default_response".clone_into(&mut listener.backend_name);
        listener
    }

    /// Shared field initialisation for [`Self::new`] and [`Self::redirect`].
    #[allow(clippy::too_many_arguments)]
    fn bare(
        name: impl Into<String>,
        listen: SocketAddr,
        mode: ProxyMode,
        maxconn: u32,
        connect_timeout: Duration,
        idle_timeout: Duration,
        client_header_timeout: Duration,
        server_header_timeout: Duration,
    ) -> Self {
        Self {
            name: name.into(),
            listen,
            backend_name: String::new(),
            backend: None,
            redirect: None,
            default_response: None,
            routes: Vec::new(),
            mode,
            maxconn,
            connect_timeout,
            idle_timeout,
            backend_read_timeout: Duration::ZERO,
            backend_send_timeout: Duration::ZERO,
            client_header_timeout,
            server_header_timeout,
            max_stream_duration: Duration::ZERO,
            server_tls: None,
            acme_http01: None,
            quic: false,
            proxy_receive: None,
            forwarded_headers: ForwardedMode::Off,
            real_ip: None,
            local_response: None,
            error_pages: crate::error_pages::ErrorPages::default(),
            force_proxy_date: false,
            continue_headers: Vec::new(),
            compression: None,
            limits: ResolvedLimits::default(),
            plugin: None,
            cache: None,
            maps: Arc::new(eqproxy_core::maps::MapRegistry::new()),
            access: None,
        }
    }

    /// Attaches a trusted real-client-IP policy.
    #[must_use]
    pub fn with_real_ip(mut self, policy: RealIpPolicy) -> Self {
        self.real_ip = Some(policy);
        self
    }

    /// Attaches the process-wide access-log sink (ADR-0020).
    #[must_use]
    pub fn with_access(mut self, access: Arc<crate::access::AccessLog>) -> Self {
        self.access = Some(access);
        self
    }

    /// Response compression (B-N6/H6): gzip negotiated per request.
    #[must_use]
    pub fn with_compression(
        mut self,
        compression: crate::compression::ResolvedCompression,
    ) -> Self {
        self.compression = Some(compression);
        self
    }

    /// Message limits and per-stream buffer sizing (B-N19/B-I17/B-E19).
    #[must_use]
    pub fn with_limits(mut self, limits: ResolvedLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Attaches a compiled WASM request filter (B-I5/B-E4, ADR-0031).
    #[must_use]
    pub fn with_plugin(mut self, plugin: Arc<crate::plugin::PluginHost>) -> Self {
        self.plugin = Some(plugin);
        self
    }

    /// Attaches the HTTP response cache (B-N7/H1, ADR-0034).
    #[must_use]
    pub fn with_cache(mut self, cache: Arc<crate::cache::Cache>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Forces one current proxy `Date` on proxied/cached HTTP responses
    /// (ADR-0062); the cache entry and its age/TTL are never rewritten.
    #[must_use]
    pub fn with_force_proxy_date(mut self, force: bool) -> Self {
        self.force_proxy_date = force;
        self
    }

    /// Configures fields for the proxy-generated HTTP/1.1 `100 Continue`
    /// interim (S-05). Empty keeps the previous bare interim.
    #[must_use]
    pub fn with_continue_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.continue_headers = headers;
        self
    }

    /// Replaces the backend with a full one (multi-server, TLS, PROXY, …).
    #[must_use]
    pub fn with_backend(mut self, backend: Arc<ResolvedBackend>) -> Self {
        self.backend_name.clone_from(&backend.name);
        self.backend = Some(backend);
        self.redirect = None;
        self
    }

    /// Installs the ordered routing rules (`http` only, B-H3/B-H4).
    #[must_use]
    pub fn with_routes(mut self, routes: Vec<ResolvedRoute>) -> Self {
        self.routes = routes;
        self
    }

    /// True when a routing rule constrains the `Host` (H-01): an HTTP/1.0
    /// request without one cannot match that rule, so the request is
    /// refused instead of falling through to the default backend.
    #[must_use]
    pub fn requires_host(&self) -> bool {
        self.routes
            .iter()
            .any(|route| route.rule.has_host_condition())
    }

    /// The map condition of route `route_index`, when it has one. The request
    /// engine uses this to evaluate a `$map` response-header placeholder after
    /// the route was selected by the same map condition.
    #[must_use]
    pub fn route_map_condition(
        &self,
        route_index: usize,
    ) -> Option<(&str, &eqproxy_core::maps::MapKey)> {
        self.routes.get(route_index)?.rule.map_condition()
    }

    /// Index of the first route whose rule matches (`first match wins`).
    ///
    /// This is the single first-match decision: the dataplane's
    /// [`decide_routed`](Self::decide_routed) and the offline diagnostics
    /// (`config explain`, `config diff --journey`) call it, so neither can
    /// disagree about which rule won. The rule conditions themselves are
    /// evaluated by `eqproxy_core::rules::Rule`'s shared evaluator.
    #[must_use]
    pub fn first_matching_route(
        &self,
        facts: &eqproxy_core::rules::RequestFacts<'_>,
    ) -> Option<usize> {
        let mut cache = eqproxy_core::maps::MapCache::new();
        self.first_matching_route_with_cache(facts, &mut cache)
    }

    /// [`Self::first_matching_route`] using a caller-owned per-request map
    /// cache, so every rule in the decision shares the first map result for
    /// non-volatile maps.
    #[must_use]
    pub fn first_matching_route_with_cache(
        &self,
        facts: &eqproxy_core::rules::RequestFacts<'_>,
        cache: &mut eqproxy_core::maps::MapCache,
    ) -> Option<usize> {
        self.routes
            .iter()
            .position(|route| route.rule.matches_with_cache(facts, cache))
    }

    /// Decision for one request: first matching rule wins; the listener's
    /// default backend or redirect is the fallback (per-request: keep-alive
    /// connections may route each exchange differently).
    #[must_use]
    pub fn decide(&self, facts: &eqproxy_core::rules::RequestFacts<'_>) -> RouteDecision<'_> {
        self.decide_routed(facts).0
    }

    /// [`decide`](Self::decide) plus the **name** of the rule that produced
    /// the decision (CE4): `None` when no rule matched and the listener's
    /// default backend or redirect took the request. The name is borrowed
    /// from the listener, so attributing an exchange allocates nothing.
    #[must_use]
    pub fn decide_routed(
        &self,
        facts: &eqproxy_core::rules::RequestFacts<'_>,
    ) -> (RouteDecision<'_>, Option<&str>) {
        let mut cache = eqproxy_core::maps::MapCache::new();
        let (decision, name, _) = self.decide_routed_with_cache(facts, &mut cache);
        (decision, name)
    }

    /// [`Self::decide_routed`] using a caller-owned per-request map cache and
    /// also returning the selected route index (for a later `$map` response
    /// header). The index is `None` when the listener fallback answered.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn decide_routed_with_cache(
        &self,
        facts: &eqproxy_core::rules::RequestFacts<'_>,
        cache: &mut eqproxy_core::maps::MapCache,
    ) -> (RouteDecision<'_>, Option<&str>, Option<usize>) {
        let Some(route_index) = self.first_matching_route_with_cache(facts, cache) else {
            if let Some(default) = &self.default_response {
                return (
                    RouteDecision::Direct {
                        status: default.status,
                        content_type: &default.content_type,
                        body: &default.body,
                        headers: None,
                    },
                    None,
                    None,
                );
            }
            if let Some(redirect) = &self.redirect {
                return (
                    RouteDecision::Redirect {
                        status: redirect.status,
                        location: &redirect.location,
                        body: "",
                        content_type: "text/plain",
                        headers: None,
                    },
                    None,
                    None,
                );
            }
            let Some(backend) = &self.backend else {
                // The configuration gate requires exactly one fallback. This
                // is unreachable for validated input; fail closed instead of
                // panicking if a caller builds a listener by hand.
                return (
                    RouteDecision::Direct {
                        status: 500,
                        content_type: "text/plain",
                        body: "listener has no fallback",
                        headers: None,
                    },
                    None,
                    None,
                );
            };
            return (
                RouteDecision::Proxy {
                    backend,
                    rewrite: None,
                    headers: None,
                    overrides: RouteOverrides::default(),
                },
                None,
                None,
            );
        };
        let route = &self.routes[route_index];
        let decision = {
            let headers = route.headers.as_ref();
            match &route.action {
                RouteAction::Backend { backend, rewrite } => RouteDecision::Proxy {
                    backend,
                    rewrite: rewrite.as_ref(),
                    headers,
                    overrides: route.overrides,
                },
                RouteAction::Split {
                    targets,
                    rewrite,
                    hash,
                } => {
                    // B-H3: with a hash policy the target follows
                    // the request key; a request without the key
                    // falls back to the weighted rotation.
                    let backend = hash
                        .as_ref()
                        .and_then(|policy| policy.key_for(facts))
                        .and_then(|key| targets.pick_hashed(&key))
                        .unwrap_or_else(|| targets.pick());
                    RouteDecision::Proxy {
                        backend,
                        rewrite: rewrite.as_ref(),
                        headers,
                        overrides: route.overrides,
                    }
                }
                RouteAction::Redirect {
                    status,
                    location,
                    body,
                    content_type,
                } => RouteDecision::Redirect {
                    status: *status,
                    location,
                    body,
                    content_type,
                    headers,
                },
                RouteAction::Direct {
                    status,
                    content_type,
                    body,
                } => RouteDecision::Direct {
                    status: *status,
                    content_type,
                    body,
                    headers,
                },
            }
        };
        (decision, Some(route.rule.name.as_str()), Some(route_index))
    }

    /// Every distinct backend this listener can route to (default +
    /// rule actions of the forwarding kind: `use_backend` and `split`).
    pub fn all_backends(&self) -> impl Iterator<Item = &Arc<ResolvedBackend>> {
        self.backend
            .iter()
            .chain(self.routes.iter().flat_map(|route| {
                let mut backends: Vec<&Arc<ResolvedBackend>> = Vec::new();
                match &route.action {
                    RouteAction::Backend { backend, .. } => backends.push(backend),
                    RouteAction::Split { targets, .. } => {
                        backends.extend(targets.targets().iter().map(|t| &t.backend));
                    }
                    RouteAction::Redirect { .. } | RouteAction::Direct { .. } => {}
                }
                backends
            }))
    }

    /// Enables TLS termination on the listener (A11).
    #[must_use]
    pub fn with_server_tls(mut self, server_tls: tls::ServerTls) -> Self {
        self.server_tls = Some(server_tls);
        self
    }

    /// Serves HTTP/3 over QUIC on the same address over UDP (B-H2).
    /// Requires TLS and `http` mode (enforced by config validation).
    #[must_use]
    pub fn with_quic(mut self, quic: bool) -> Self {
        self.quic = quic;
        self
    }

    /// PROXY v1 reception with origin allowlist (B-H9/B-E10).
    #[must_use]
    pub fn with_proxy_receive(mut self, allowlist: eqproxy_core::expectation::IpAllowlist) -> Self {
        self.proxy_receive = Some(allowlist);
        self
    }

    /// `X-Forwarded-For`/`X-Real-IP` handling (B-N4).
    #[must_use]
    pub fn with_forwarded_headers(mut self, mode: ForwardedMode) -> Self {
        self.forwarded_headers = mode;
        self
    }

    /// Total duration cap for one forwarded exchange (`ZERO` disables).
    #[must_use]
    pub fn with_max_stream_duration(mut self, max_stream_duration: Duration) -> Self {
        self.max_stream_duration = max_stream_duration;
        self
    }

    /// Custom "no server available" response (C9).
    #[must_use]
    pub fn with_local_response(mut self, local: LocalResponse) -> Self {
        self.local_response = Some(local);
        self
    }

    /// Local response for requests that match no rule, instead of the
    /// fallback backend (public-demo `404`).
    #[must_use]
    pub fn with_default_response(mut self, response: LocalResponse) -> Self {
        self.default_response = Some(response);
        self
    }

    /// Installs resolved custom error pages (ADR-0045).
    #[must_use]
    pub fn with_error_pages(mut self, pages: crate::error_pages::ErrorPages) -> Self {
        self.error_pages = pages;
        self
    }

    /// Data maps consulted by `map` rule conditions (C10/PP-02).
    #[must_use]
    pub fn with_maps(mut self, maps: Arc<eqproxy_core::maps::MapRegistry>) -> Self {
        self.maps = maps;
        self
    }
}

/// Dataplane activation error (startup or hot swap).
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("could not listen on {addr} (listener \"{name}\"): {source}")]
    Bind {
        name: String,
        addr: SocketAddr,
        source: io::Error,
    },
    #[error("listener \"{name}\" uses {addr}, already used by another listener")]
    DuplicateListener { name: String, addr: SocketAddr },
    #[error("listener \"{name}\": could not open the QUIC endpoint on {addr} (UDP): {source}")]
    QuicBind {
        name: String,
        addr: SocketAddr,
        source: io::Error,
    },
    #[error("listener \"{name}\": invalid QUIC configuration: {reason}")]
    QuicConfig { name: String, reason: String },
    /// Historical refusal for a frozen QUIC TLS change. Kept for API
    /// compatibility; the dataplane no longer returns it: a live QUIC
    /// endpoint replaces its server configuration (new connections only) and
    /// keeps serving the established ones.
    #[error(
        "listener \"{name}\": changing ALPN, the client CA, the TLS version range or the key-exchange policy of a live QUIC endpoint needs a process restart"
    )]
    QuicTlsReload { name: String },
}

/// What a hot swap does with a kept listener's QUIC endpoint.
enum KeptQuic {
    /// Leave the UDP side exactly as it is.
    None,
    /// `quic = false → true`: open the endpoint on the address this listener
    /// already owns.
    Start(quinn::Endpoint),
    /// New certificate material on a live endpoint: the endpoint is kept and
    /// its certificate resolver is swapped at commit (D7). A QUIC endpoint
    /// freezes its ALPN, mTLS verifier and TLS version, but not the resolver
    /// it consults per handshake — so renewal needs no rebind, no dropped
    /// connection and no window where handshakes are refused.
    Adopt,
    /// The frozen TLS material changed (ALPN, mTLS CA, version range or
    /// key-exchange policy): the endpoint is kept and its **server
    /// configuration is replaced for new incoming connections**
    /// (`quinn::Endpoint::set_server_config`). Established connections keep
    /// the handshake they completed; no rebind, no dropped session.
    Replace(Box<quinn::ServerConfig>),
}

/// What a hot swap prepared for one listener: a kept TCP socket (whose QUIC
/// endpoint may start) or a fresh socket with its already-bound UDP side.
/// Everything fallible happens in phase 1 (fail-closed).
enum PreparedSocket {
    Kept {
        /// Position in `entries` when phase 1 matched it (stable: phase 2
        /// only appends before the removal pass).
        index: usize,
        quic: KeptQuic,
    },
    Fresh {
        listener: TcpListener,
        quic: Option<quinn::Endpoint>,
    },
}

/// Why the stream to the backend could not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundError {
    /// All servers are down or drained (HTTP → 503, TCP → close).
    NoServer,
    /// The chosen server refused the connection/handshake (HTTP → 502).
    Connect,
    /// The bounded backend queue is full (B-H7): explicit rejection
    /// (HTTP → 503, TCP → close; counted in `queue_full`).
    QueueFull,
    /// The bounded backend queue wait expired (B-H7; HTTP → 503).
    QueueTimeout,
}

/// Bounded wait queue settings (B-H7): wait for a server when none is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueSettings {
    /// Maximum waiters (`MAX_QUEUE` budget); admission is capped.
    pub maxqueue: u32,
    /// Maximum wait in the queue.
    pub timeout: Duration,
}

/// Bounded wait queue (B-H7): never more than `maxqueue` waiters, never
/// unbounded waits (SPEC §7.3). Full queue = explicit rejection.
#[derive(Debug)]
pub struct WaitQueue {
    /// Settings (rendered in `config plan`).
    pub settings: QueueSettings,
    slots: Arc<tokio::sync::Semaphore>,
}

impl WaitQueue {
    #[must_use]
    pub fn new(settings: QueueSettings) -> Self {
        Self {
            settings,
            slots: Arc::new(tokio::sync::Semaphore::new(settings.maxqueue as usize)),
        }
    }

    /// Admission for one waiter; `None` when the queue is full.
    fn enter(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.slots.clone().try_acquire_owned().ok()
    }
}

/// Connect-phase retry policy (B-H7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RetryPolicy {
    /// Extra dials after the first failure (0 = disabled; max 5).
    pub max: u32,
    /// Non-idempotent exchanges may retry (explicit opt-in).
    pub non_idempotent: bool,
}

impl RetryPolicy {
    /// Is a redial allowed for this exchange?
    ///
    /// Documented rule (B-H7): only idempotent exchanges unless
    /// `non_idempotent` opts in. v0.5 retries cover connect-phase
    /// failures only (nothing was sent to any backend yet).
    #[must_use]
    pub fn allows(self, idempotent: bool) -> bool {
        self.max > 0 && (idempotent || self.non_idempotent)
    }
}

/// What the caller knows about the exchange for retry safety (B-H7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RetryContext {
    /// The exchange is safe to replay (idempotent request).
    pub idempotent: bool,
}

impl RetryContext {
    /// Idempotent exchange (RFC 9110 method).
    #[must_use]
    pub const fn idempotent() -> Self {
        Self { idempotent: true }
    }

    /// Non-idempotent exchange (or protocol without replay safety).
    #[must_use]
    pub const fn non_idempotent() -> Self {
        Self { idempotent: false }
    }
}

/// `X-Forwarded-For`/`X-Real-IP` handling (B-N4 first step).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ForwardedMode {
    /// No forwarded headers (default; explicit opt-in).
    #[default]
    Off,
    /// Append the client address to `X-Forwarded-For` (creating it when
    /// absent); `X-Real-IP` only when absent.
    Append,
    /// Replace `X-Forwarded-For` and `X-Real-IP` with the client address.
    Replace,
}

/// Custom response for the "no server available" class (C9 minimal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalResponse {
    /// Status code (400-599).
    pub status: u16,
    /// Content-Type of the body.
    pub content_type: String,
    /// Response body (bounded by config validation).
    pub body: String,
}

/// Current configuration of one listener, shared between its accept loop
/// (read per accept) and the hot swap (write). Established connections
/// keep the `ResolvedListener` they were accepted with (drain).
pub(crate) type SharedCfg = Arc<RwLock<Arc<ResolvedListener>>>;

/// The config in force right now (poison-recovered lock).
pub(crate) fn current_cfg(shared: &SharedCfg) -> Arc<ResolvedListener> {
    Arc::clone(
        &shared
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// One live listener: socket + accept loop + the config that new
/// connections see. Dropping it stops the accept loop (RAII).
struct Entry {
    /// Config address (swap key together with the name; `:0` keeps its
    /// resolved ephemeral socket across reloads).
    listen: SocketAddr,
    /// Real bound address (after `:0` resolution).
    local: SocketAddr,
    cfg: SharedCfg,
    stop: ShutdownHandle,
    task: JoinHandle<()>,
    /// HTTP/3 endpoint (B-H2), when the listener serves QUIC.
    quic: Option<QuicEntry>,
}

/// One live QUIC endpoint: QUIC endpoint + h3 accept task. Dropping it stops
/// the task and sends `CONNECTION_CLOSE` to every live connection.
struct QuicEntry {
    /// A second handle so a stop closes the endpoint immediately instead of
    /// waiting for the accept loop to drop its own clone.
    endpoint: quinn::Endpoint,
    /// The acceptor whose certificate resolver this endpoint captured when it
    /// was built. A live QUIC endpoint freezes its rustls config, so a renewal
    /// must update **this** resolver; the acceptor of the current config
    /// generation is a different object after the first swap.
    server_tls: Option<tls::ServerTls>,
    stop: ShutdownHandle,
    task: JoinHandle<()>,
}

impl Drop for QuicEntry {
    fn drop(&mut self) {
        self.stop.trigger();
        self.endpoint.close(0u32.into(), b"listener stopped");
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.stop.trigger();
    }
}

/// One candidate configuration handed to the serving dataplane.
///
/// `reply` is how a caller (the admin config API) learns whether the swap was
/// committed: the answer is sent **after** the commit phase, with the real
/// summary, the bound addresses and the measured latency. The SIGHUP path
/// sends `reply: None` and keeps the existing fire-and-log behaviour.
pub struct SwapRequest {
    pub listeners: Vec<ResolvedListener>,
    pub reply: Option<tokio::sync::oneshot::Sender<Result<SwapOutcome, String>>>,
}

impl SwapRequest {
    /// A swap whose outcome is only logged (SIGHUP, tests).
    #[must_use]
    pub fn plain(listeners: Vec<ResolvedListener>) -> Self {
        Self {
            listeners,
            reply: None,
        }
    }
}

/// The certificate one live listener is serving (D7). Read from the acceptor
/// that actually answers handshakes, never from the file the config points
/// at: a renewal that was not applied must not look applied.
#[derive(Debug, Clone)]
pub struct CertificateFact {
    pub listener: String,
    pub listen: SocketAddr,
    /// `sha256:<hex>` of the leaf certificate served to a client without SNI.
    pub fingerprint: String,
    /// `true` when this listener also serves HTTP/3 on the same address.
    pub quic: bool,
}

/// Outcome of a committed swap.
#[derive(Debug)]
pub struct SwapOutcome {
    pub summary: SwapSummary,
    /// Real bound addresses after the swap (`(listener name, address)`), so a
    /// configured port 0 can be reported by its assigned port.
    pub listeners: Vec<(String, SocketAddr)>,
    /// Certificate identity of every TLS listener, after the commit (D7).
    pub certificates: Vec<CertificateFact>,
    /// Commit latency measured by the dataplane, not assumed.
    pub elapsed: Duration,
}

/// What a hot swap changed (logged; rendering unit-tested).
/// A rebind (same name, new address) counts as removed + added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapSummary {
    /// Kept socket (same name and address): only the config changed.
    pub kept: usize,
    /// Listeners started.
    pub added: usize,
    /// Listeners stopped.
    pub removed: usize,
}

impl std::fmt::Display for SwapSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "listeners kept={} added={} removed={}",
            self.kept, self.added, self.removed
        )
    }
}

/// Dataplane with all sockets open and their accept loops running.
pub struct BoundProxy {
    entries: Vec<Entry>,
    metrics: Arc<Metrics>,
    /// Background tasks: active health checks (B11) and the DNS
    /// resolver (B-H13/B-N18/B-E15), restarted together on reload.
    bg_tasks: JoinSet<()>,
    bg_stop: ShutdownHandle,
    /// DNS resolver seam: [`SystemResolver`] in production, injectable
    /// in tests (never the request path: resolution is always async).
    resolver: Arc<dyn Resolving>,
}

impl std::fmt::Debug for BoundProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundProxy")
            .field("listeners", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Retries an ephemeral QUIC listener when the kernel hands out a TCP port
/// that is already bound on UDP; 8 attempts make the race vanishingly small
/// without masking a real clash on an explicit port.
const QUIC_BIND_ATTEMPTS: u32 = 8;

/// Opens all listeners and starts their accept loops. Fails whole when
/// any one cannot open (SPEC §7.2): the already-opened ones close and an
/// error returns — never partially started.
///
///# Errors
///
///Returns `ProxyError` when a listener cannot be bound or a target cannot
///be resolved.
pub async fn bind(
    listeners: Vec<ResolvedListener>,
    metrics: Arc<Metrics>,
) -> Result<BoundProxy, ProxyError> {
    let mut entries = Vec::with_capacity(listeners.len());
    for cfg in listeners {
        let name = cfg.name.clone();
        let addr = cfg.listen;
        // On error `entries` drops: its Drop impls stop the loops opened
        // so far (all-or-nothing).
        //
        // A port-0 listener asks the kernel for the pair TCP+UDP. The two
        // port spaces are independent, so the TCP ephemeral port can already
        // be taken on UDP by a listener that is still dropping its endpoint;
        // retry the pair instead of failing startup. An explicit port still
        // fails closed: there the clash is a configuration error.
        let mut attempts = 0;
        let (listener, quic) = loop {
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|source| ProxyError::Bind {
                    name: name.clone(),
                    addr,
                    source,
                })?;
            if !cfg.quic {
                break (listener, None);
            }
            let local = listener.local_addr().unwrap_or(addr);
            match open_quic(&cfg, local) {
                Ok(endpoint) => break (listener, Some(endpoint)),
                Err(ProxyError::QuicBind { source, .. })
                    if addr.port() == 0
                        && source.kind() == std::io::ErrorKind::AddrInUse
                        && attempts < QUIC_BIND_ATTEMPTS =>
                {
                    attempts += 1;
                    drop(listener);
                }
                Err(err) => return Err(err),
            }
        };
        entries.push(make_entry(cfg, listener, quic, Arc::clone(&metrics)));
    }
    let (bg_stop, _bg_shutdown) = eqproxy_core::shutdown::channel();
    let mut proxy = BoundProxy {
        entries,
        metrics,
        bg_tasks: JoinSet::new(),
        bg_stop,
        resolver: Arc::new(SystemResolver),
    };
    proxy.spawn_background();
    Ok(proxy)
}

impl BoundProxy {
    /// Replaces the DNS resolver (B-H13 test seam): call before
    /// [`serve`](Self::serve). Production keeps [`SystemResolver`].
    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolving>) -> Self {
        self.resolver = resolver;
        self.spawn_background();
        self
    }
}

/// One entry: socket + shared config + its accept loop task.
fn make_entry(
    cfg: ResolvedListener,
    listener: TcpListener,
    endpoint: Option<quinn::Endpoint>,
    metrics: Arc<Metrics>,
) -> Entry {
    let listen = cfg.listen;
    let local = listener.local_addr().unwrap_or(listen);
    let name = cfg.name.clone();
    let listener = Arc::new(listener);
    let shared: SharedCfg = Arc::new(RwLock::new(Arc::new(cfg)));
    let (stop, shutdown) = eqproxy_core::shutdown::channel();
    let task = tokio::spawn(accept_loop(
        Arc::clone(&listener),
        Arc::clone(&shared),
        name.clone(),
        Arc::clone(&metrics),
        shutdown,
    ));
    let quic = endpoint.map(|endpoint| spawn_quic(Arc::clone(&shared), endpoint, name, metrics));
    Entry {
        listen,
        local,
        cfg: shared,
        stop,
        task,
        quic,
    }
}

/// Opens the QUIC endpoint on the listener's real address: HTTP/3 is UDP on
/// the same IP and port as the TCP socket (never a second, implicit port).
/// Building the QUIC server config from the listener TLS is where a TLS 1.3
/// problem surfaces, before anything accepts a datagram.
fn open_quic(cfg: &ResolvedListener, local: SocketAddr) -> Result<quinn::Endpoint, ProxyError> {
    let name = cfg.name.clone();
    let server_tls = cfg
        .server_tls
        .as_ref()
        .ok_or_else(|| ProxyError::QuicConfig {
            name: name.clone(),
            reason: "quic = true needs [listener.<name>.tls]".to_owned(),
        })?;
    let server = server_tls
        .quic_server_config(cfg.idle_timeout)
        .map_err(|err| ProxyError::QuicConfig {
            name: name.clone(),
            reason: err.to_string(),
        })?;
    quinn::Endpoint::server(server, local).map_err(|source| ProxyError::QuicBind {
        name,
        addr: local,
        source,
    })
}

/// Starts the h3 accept loop for one endpoint.
fn spawn_quic(
    shared: SharedCfg,
    endpoint: quinn::Endpoint,
    name: String,
    metrics: Arc<Metrics>,
) -> QuicEntry {
    // Capture the acceptor whose resolver the endpoint was built from. It is
    // the only one a live endpoint consults, regardless of later generations.
    let server_tls = current_cfg(&shared).server_tls.clone();
    let (stop, shutdown) = eqproxy_core::shutdown::channel();
    let task = tokio::spawn(crate::http3::serve_endpoint(
        endpoint.clone(),
        shared,
        name,
        metrics,
        shutdown,
    ));
    QuicEntry {
        endpoint,
        server_tls,
        stop,
        task,
    }
}

impl BoundProxy {
    /// Real addresses after bind (port 0 resolves an ephemeral one).
    #[must_use]
    pub fn local_addrs(&self) -> Vec<(String, SocketAddr)> {
        self.entries
            .iter()
            .map(|e| (current_cfg(&e.cfg).name.clone(), e.local))
            .collect()
    }

    /// The certificate every TLS listener is serving **now** (D7), read from
    /// the live acceptors; a plain-TCP listener is absent from the list.
    #[must_use]
    pub fn certificates(&self) -> Vec<CertificateFact> {
        self.entries
            .iter()
            .filter_map(|entry| {
                let cfg = current_cfg(&entry.cfg);
                let server_tls = cfg.server_tls.as_ref()?;
                Some(CertificateFact {
                    listener: cfg.name.clone(),
                    listen: entry.local,
                    fingerprint: server_tls.leaf_fingerprint(),
                    quic: cfg.quic,
                })
            })
            .collect()
    }

    /// Hot swap (S-CFG-01): applies a new listener set while serving.
    ///
    /// Matching is by listener name (unique in the config):
    /// - same name + same address → the socket is **kept** (no rejection
    ///   window): only the config of new connections changes;
    /// - same name + different address → stop + rebind;
    /// - new name → start; missing name → stop.
    ///
    /// Fail-closed (SPEC §7.2): every needed address is bound **before**
    /// anything mutates, so a rejected swap leaves the running config
    /// untouched. Established connections drain with the config they
    /// were accepted with. Known edge: renaming a listener while keeping
    /// its exact address is rejected (the socket is still held); keep the
    /// name to keep the socket.
    #[allow(clippy::too_many_lines)]
    ///
    ///# Errors
    ///
    ///Returns `ProxyError` when the new snapshot does not bind or resolve; the
    ///running configuration keeps serving untouched.
    pub async fn apply(
        &mut self,
        listeners: Vec<ResolvedListener>,
    ) -> Result<SwapSummary, ProxyError> {
        if let Some((name, addr)) = find_duplicate_addr(&listeners) {
            return Err(ProxyError::DuplicateListener { name, addr });
        }

        // Phase 1 — prepare resources: bind what we do not hold yet.
        // `Kept` = the TCP socket stays; its QUIC endpoint may still start or
        // stop. On failure nothing has mutated.
        let mut prepared: Vec<(ResolvedListener, PreparedSocket)> = Vec::new();
        for cfg in listeners {
            let kept = self
                .entries
                .iter()
                .position(|e| e.listen == cfg.listen && current_cfg(&e.cfg).name == cfg.name);
            let Some(index) = kept else {
                let name = cfg.name.clone();
                let addr = cfg.listen;
                let listener = match TcpListener::bind(addr).await {
                    Ok(listener) => listener,
                    Err(source) => return Err(ProxyError::Bind { name, addr, source }),
                };
                let local = listener.local_addr().unwrap_or(addr);
                let quic = if cfg.quic {
                    Some(open_quic(&cfg, local)?)
                } else {
                    None
                };
                prepared.push((cfg, PreparedSocket::Fresh { listener, quic }));
                continue;
            };
            // A live QUIC endpoint consults its certificate resolver on every
            // handshake, so a renewal (chains, keys, SNI names) is adopted in
            // place at commit. Anything else that its TLS configuration
            // freezes (ALPN, mTLS CA, version range, key-exchange policy) is
            // replaced for **new** connections via
            // `Endpoint::set_server_config`; established connections keep
            // their handshake. Every fallible step happens before commit.
            let entry = &self.entries[index];
            let running = current_cfg(&entry.cfg);
            let quic = if !cfg.quic {
                KeptQuic::None
            } else if running.quic {
                // Always install the candidate in the endpoint's resolver,
                // even when its material fingerprint matches the acceptor's:
                // that fingerprint belongs to the generation the acceptor was
                // built from, not necessarily to the material it serves now
                // after a renewal. Adopting is an idempotent lock write.
                if running
                    .server_tls
                    .as_ref()
                    .zip(cfg.server_tls.as_ref())
                    .is_some_and(|(old, new)| old.can_adopt_certificates(new))
                {
                    KeptQuic::Adopt
                } else {
                    let name = cfg.name.clone();
                    let server_tls =
                        cfg.server_tls
                            .as_ref()
                            .ok_or_else(|| ProxyError::QuicConfig {
                                name: name.clone(),
                                reason: "quic = true needs [listener.<name>.tls]".to_owned(),
                            })?;
                    let server =
                        server_tls
                            .quic_server_config(cfg.idle_timeout)
                            .map_err(|err| ProxyError::QuicConfig {
                                name,
                                reason: err.to_string(),
                            })?;
                    KeptQuic::Replace(Box::new(server))
                }
            } else {
                KeptQuic::Start(open_quic(&cfg, entry.local)?)
            };
            prepared.push((cfg, PreparedSocket::Kept { index, quic }));
        }

        // Phase 2 — commit: only infallible steps from here on. The
        // positions phase 1 recorded stay valid because new entries are only
        // appended; the old ones are dropped after the loop, which is also
        // when the Drop impl stops their accept loop and QUIC endpoint.
        let mut summary = SwapSummary {
            kept: 0,
            added: 0,
            removed: 0,
        };
        let mut keep = vec![false; self.entries.len()];
        for (mut cfg, prepared) in prepared {
            let name = cfg.name.clone();
            match prepared {
                PreparedSocket::Kept { index, quic } => {
                    // Kept socket: swap the config new connections see.
                    keep[index] = true;
                    let entry = &mut self.entries[index];
                    let stop_quic = current_cfg(&entry.cfg).quic && !cfg.quic;
                    if matches!(quic, KeptQuic::Adopt) {
                        // Install the new chains/keys in the resolver the live
                        // endpoint captured when it was opened. Updating the
                        // current generation's acceptor would leave QUIC on
                        // the first generation's resolver forever: after a
                        // prior swap those are different objects. The new
                        // config then reuses the endpoint's acceptor, so TCP
                        // and QUIC keep one resolver and one atomic swap.
                        let running = current_cfg(&entry.cfg);
                        let new = cfg.server_tls.as_ref();
                        if let Some(new) = new {
                            if let Some(live) = entry
                                .quic
                                .as_ref()
                                .and_then(|quic| quic.server_tls.as_ref())
                            {
                                live.adopt_certificates(new);
                                cfg.server_tls = Some(live.clone());
                            } else if let Some(old) = running.server_tls.as_ref() {
                                old.adopt_certificates(new);
                            }
                        }
                    }
                    // The acceptor a replacement configuration captures, kept
                    // before `cfg` moves into the shared slot.
                    let served_tls = cfg.server_tls.clone();
                    // The endpoint reads the new config from the shared slot
                    // for every connection it accepts.
                    *entry
                        .cfg
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(cfg);
                    match quic {
                        KeptQuic::None => {
                            if stop_quic {
                                // Dropping the QUIC entry stops its loop, sends
                                // CONNECTION_CLOSE and releases the UDP port.
                                entry.quic = None;
                            }
                        }
                        KeptQuic::Start(endpoint) => {
                            entry.quic = Some(spawn_quic(
                                Arc::clone(&entry.cfg),
                                endpoint,
                                name,
                                Arc::clone(&self.metrics),
                            ));
                        }
                        // The resolver now answers with the new material; the
                        // endpoint, its socket and its live connections stay.
                        KeptQuic::Adopt => {}
                        KeptQuic::Replace(server) => {
                            if let Some(live) = entry.quic.as_mut() {
                                // New incoming connections use the new TLS
                                // configuration; established connections keep
                                // the handshake and keys they already have.
                                live.endpoint.set_server_config(Some(*server));
                                // Later certificate-only renewals must adopt
                                // into the acceptor whose resolver this config
                                // captured.
                                live.server_tls = served_tls;
                            }
                        }
                    }
                    summary.kept += 1;
                }
                PreparedSocket::Fresh { listener, quic } => {
                    self.entries
                        .push(make_entry(cfg, listener, quic, Arc::clone(&self.metrics)));
                    summary.added += 1;
                }
            }
        }
        // Old positions are marked in `keep`; entries appended above are past
        // its end and belong to the new generation, so they stay.
        let mut position = 0;
        self.entries.retain(|_| {
            let kept = keep.get(position).copied().unwrap_or(true);
            position += 1;
            if !kept {
                summary.removed += 1;
            }
            kept
        });
        self.spawn_background();
        Ok(summary)
    }

    /// (Re)starts the background tasks for the current config, one per
    /// unique backend (same [`Balancer`] Arc across listeners): the
    /// active health checks (B11) and the non-blocking DNS resolver
    /// (B-H13/B-N18/B-E15, only for `HOSTNAME:PORT` servers). Both run
    /// after `bind`: no listener ever waits for health or DNS.
    fn spawn_background(&mut self) {
        self.bg_stop.trigger();
        self.bg_tasks.abort_all();
        let (stop, shutdown) = eqproxy_core::shutdown::channel();
        self.bg_stop = stop;
        let mut seen: Vec<Arc<Balancer>> = Vec::new();
        for entry in &self.entries {
            let cfg = current_cfg(&entry.cfg);
            // Every backend the listener can route to (default + rule
            // targets): a rule-referenced backend keeps its checks.
            for backend in cfg.all_backends() {
                let balancer = Arc::clone(&backend.balancer);
                if seen.iter().any(|s| Arc::ptr_eq(s, &balancer)) {
                    continue;
                }
                seen.push(Arc::clone(&balancer));
                if let Some(check) = backend.health_check.clone() {
                    self.bg_tasks.spawn(health::run(
                        Arc::clone(&balancer),
                        check,
                        shutdown.clone(),
                    ));
                }
                if !balancer.name_targets().is_empty() {
                    self.bg_tasks.spawn(dns::run(
                        balancer,
                        backend.dns,
                        Arc::clone(&self.metrics),
                        Arc::clone(&self.resolver),
                        shutdown.clone(),
                    ));
                }
            }
        }
        // Hot map file watchers (C10/PP-02): one per unique map with a
        // file source and a reload window. Restarted with the config
        // generation, like health checks and DNS (a swap rebuilds the
        // registry, so the new maps get their own watchers).
        let mut seen_maps: Vec<Arc<eqproxy_core::maps::HotMap>> = Vec::new();
        for entry in &self.entries {
            let cfg = current_cfg(&entry.cfg);
            for map in cfg.maps.iter() {
                if map.file().is_none() || map.reload_interval().is_zero() {
                    continue;
                }
                if seen_maps.iter().any(|seen| Arc::ptr_eq(seen, map)) {
                    continue;
                }
                seen_maps.push(Arc::clone(map));
                self.bg_tasks.spawn(crate::maps::run(
                    Arc::clone(map),
                    Arc::clone(&self.metrics),
                    shutdown.clone(),
                ));
            }
        }
    }

    /// Serves until the shutdown signal; then drains until `grace`.
    ///
    ///# Errors
    ///
    ///Returns `ProxyError` when a listener fails to serve or a reload is
    ///rejected.
    pub async fn serve(self, shutdown: Shutdown, grace: Duration) -> Result<(), ProxyError> {
        // No reload source: the channel stays silent for the whole life
        // of the dataplane.
        let (_reload_tx, reload_rx) = tokio::sync::mpsc::channel(1);
        self.serve_with_reloads(shutdown, grace, reload_rx).await
    }

    /// Serves until the shutdown signal, applying the validated config
    /// swaps that arrive through `reloads` (S-CFG-01). A rejected swap
    /// keeps serving the running config; a closed channel only disables
    /// the reloads.
    ///
    ///# Errors
    ///
    ///Returns `ProxyError` when a listener fails to serve or a reload is
    ///rejected.
    pub async fn serve_with_reloads(
        mut self,
        mut shutdown: Shutdown,
        grace: Duration,
        mut reloads: tokio::sync::mpsc::Receiver<SwapRequest>,
    ) -> Result<(), ProxyError> {
        loop {
            tokio::select! {
                _ = shutdown.wait() => break,
                // `Some(..)`: when the channel closes, this branch is
                // disabled and only shutdown is left.
                Some(request) = reloads.recv() => {
                    // The swap latency is measured (PP-04/05), not assumed.
                    let started = std::time::Instant::now();
                    match self.apply(request.listeners).await {
                        Ok(summary) => {
                            let elapsed = started.elapsed();
                            self.metrics.config_reloads.fetch_add(1, Ordering::Relaxed);
                            self.metrics.config_reload_duration_us.store(
                                u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
                                Ordering::Relaxed,
                            );
                            eprintln!("INFO config reload applied: {summary} in {elapsed:?}");
                            if let Some(reply) = request.reply {
                                // Sent only after the commit phase: a 200 from
                                // the API means the dataplane is already
                                // serving the candidate.
                                let _ = reply.send(Ok(SwapOutcome {
                                    summary,
                                    listeners: self.local_addrs(),
                                    certificates: self.certificates(),
                                    elapsed,
                                }));
                            }
                        }
                        Err(err) => {
                            self.metrics.config_reload_failures.fetch_add(1, Ordering::Relaxed);
                            eprintln!("ERROR config reload rejected: {err}");
                            if let Some(reply) = request.reply {
                                let _ = reply.send(Err(err.to_string()));
                            }
                        }
                    }
                }
            }
        }

        // Accept loops return instantly on the triggered signal; QUIC
        // connections receive an explicit CONNECTION_CLOSE.
        for entry in &self.entries {
            entry.stop.trigger();
            if let Some(quic) = &entry.quic {
                quic.stop.trigger();
                quic.endpoint.close(0u32.into(), b"shutdown");
            }
        }
        self.bg_stop.trigger();
        let _ = tokio::time::timeout(grace, async {
            for entry in &mut self.entries {
                let _ = (&mut entry.task).await;
                if let Some(quic) = &mut entry.quic {
                    let _ = (&mut quic.task).await;
                }
            }
        })
        .await;
        for entry in &mut self.entries {
            entry.task.abort();
            if let Some(quic) = &entry.quic {
                quic.task.abort();
            }
        }
        self.bg_tasks.abort_all();

        // Draining: live connections may finish within the window.
        let deadline = tokio::time::Instant::now() + grace;
        while self.metrics.connections_active.load(Ordering::Acquire) > 0 {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    }
}

/// First duplicate explicit listen address (two listeners sharing one
/// address can never both bind; startup fails the same way). Port 0 is
/// exempt: each resolves its own ephemeral port. Pure (unit-tested).
fn find_duplicate_addr(listeners: &[ResolvedListener]) -> Option<(String, SocketAddr)> {
    let mut seen: Vec<SocketAddr> = Vec::new();
    for cfg in listeners {
        if cfg.listen.port() == 0 {
            continue;
        }
        if seen.contains(&cfg.listen) {
            return Some((cfg.name.clone(), cfg.listen));
        }
        seen.push(cfg.listen);
    }
    None
}

async fn accept_loop(
    listener: Arc<TcpListener>,
    shared: SharedCfg,
    name: String,
    metrics: Arc<Metrics>,
    mut shutdown: Shutdown,
) {
    loop {
        tokio::select! {
            _ = shutdown.wait() => break,
            accepted = listener.accept() => {
                let (socket, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        // Transient error (EMFILE, etc.): log and continue,
                        // with a small breather to avoid saturating the CPU.
                        eprintln!("ERROR [{name}] accept failed: {err}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                // Config in force at accept time (S-CFG-01): established
                // connections keep it until they drain.
                let cfg = Arc::clone(&current_cfg(&shared));
                // EXT-H-06: the bound is the listener's, not the process's.
                if !metrics.try_acquire_listener_connection(&cfg.name, cfg.maxconn) {
                    metrics.connections_rejected.fetch_add(1, Ordering::Relaxed);
                    // Explicit refusal: immediate close, no queue.
                    drop(socket);
                    continue;
                }
                metrics.connections_accepted.fetch_add(1, Ordering::Relaxed);
                let task_metrics = Arc::clone(&metrics);
                tokio::spawn(async move {
                    handle_connection(socket, peer, cfg, task_metrics).await;
                });
            }
        }
    }
}

/// RAII guard: releases the connection slot no matter what.
pub(crate) struct ConnectionGuard {
    metrics: Arc<Metrics>,
    /// Listener whose slot this connection holds (EXT-H-06).
    listener: String,
}

impl ConnectionGuard {
    /// Takes ownership of an already-acquired slot (TCP and QUIC both use it).
    pub(crate) fn new(metrics: Arc<Metrics>, listener: &str) -> Self {
        Self {
            metrics,
            listener: listener.to_owned(),
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.metrics.release_listener_connection(&self.listener);
    }
}

/// Process-wide ceiling on concurrently active HTTP/2 + HTTP/3 request
/// streams (EXT-M-10).
///
/// The per-connection limits ([`crate::http2::MAX_CONCURRENT_STREAMS`] and
/// [`crate::http3::MAX_CONCURRENT_STREAMS`]) bound one session; nothing
/// bounded the number of sessions, so a peer opening N connections could
/// multiply 128 by N and the process (one task and one bounded pipe per
/// stream) grew without a ceiling. This is that ceiling: 1024 streams are at
/// most eight fully-multiplexed 128-stream sessions, which leaves room for
/// normal traffic while keeping the worst case finite.
///
/// It is a fixed constant instead of a configuration field on purpose: 0.10.1
/// is a patch over v0.10.0 and adding a field would change the public
/// configuration schema. A stream beyond the budget is refused **explicitly**
/// (503, see `http2::serve_h2` and `http3::serve_connection`), never dropped
/// silently; the connection and the process keep serving.
pub(crate) const MAX_PROCESS_STREAMS: usize = 1024;

/// Internal test hook: lowers [`MAX_PROCESS_STREAMS`] for one process so a
/// test can reach the ceiling with a handful of streams. Not configuration:
/// it is read once, at the first stream, and an absent or invalid value keeps
/// the constant above. The budget is process-wide by design, which is why the
/// test that uses it runs the proxy in its own process.
const MAX_PROCESS_STREAMS_ENV: &str = "EQPROXY_MAX_PROCESS_STREAMS";

/// The resolved limit, read once so every stream compares against the same
/// value (an environment change after startup never moves the ceiling).
static PROCESS_STREAM_LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// Streams holding a budget slot right now (atomic: the request path never
/// takes a lock, and no lock is held across an `.await`).
static PROCESS_STREAMS_ACTIVE: AtomicUsize = AtomicUsize::new(0);

fn process_stream_limit() -> usize {
    *PROCESS_STREAM_LIMIT.get_or_init(|| match std::env::var(MAX_PROCESS_STREAMS_ENV) {
        Err(_) => MAX_PROCESS_STREAMS,
        Ok(value) => match value.trim().parse::<usize>() {
            Ok(limit) if limit > 0 => limit,
            _ => {
                eprintln!(
                    "WARN {MAX_PROCESS_STREAMS_ENV}={value:?} is not a positive integer; \
                     keeping the {MAX_PROCESS_STREAMS}-stream process budget"
                );
                MAX_PROCESS_STREAMS
            }
        },
    })
}

/// One reserved slot of the process stream budget; the slot returns to the
/// pool when the stream's exchange ends, whatever ended it (RAII).
pub(crate) struct ProcessStreamGuard;

/// Reserves one process stream slot, or `None` when the ceiling is reached.
///
/// Lock-free: one `try_update` on an atomic, so it is safe to call from the
/// async accept loops without a blocking critical section.
pub(crate) fn try_acquire_process_stream() -> Option<ProcessStreamGuard> {
    let limit = process_stream_limit();
    PROCESS_STREAMS_ACTIVE
        .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
            (active < limit).then_some(active + 1)
        })
        .ok()?;
    Some(ProcessStreamGuard)
}

impl Drop for ProcessStreamGuard {
    fn drop(&mut self) {
        let _ = PROCESS_STREAMS_ACTIVE.try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
            Some(active.saturating_sub(1))
        });
    }
}

/// Picks a server honoring active health state (B11) and excluding servers
/// that already failed this exchange (B-H7: `pick_except`).
///
/// Pure selection: `NoServer` when everything is down/drained or already
/// tried. Counting `no_available_server` is the caller's job (once per
/// rejected exchange, never per queue poll).
fn select_server<'a>(
    backend: &'a ResolvedBackend,
    exclude: &[Endpoint],
    preferred: Option<&Endpoint>,
) -> Result<(Endpoint, ActiveGuard<'a>), OutboundError> {
    // `preferred = None` is the plain pick (roundrobin / leastconn); with
    // affinity the pin wins and falls forward past down/excluded servers
    // (B-H8). The pick holds one in-flight slot (B-H5 leastconn), taken
    // atomically with the selection and released with the guard.
    backend
        .balancer
        .pick_pinned_tracked(preferred, exclude)
        .ok_or(OutboundError::NoServer)
}

/// Selects a server, waiting in the backend's bounded queue when nothing is
/// up (`tried` carries the exclusion list). One implementation for every
/// outbound path: the HTTP exchange and the gRPC pass-through must queue,
/// count and reject the same way.
async fn pick_server<'a>(
    backend: &'a ResolvedBackend,
    tried: &[Endpoint],
    preferred: Option<Endpoint>,
    metrics: &Arc<Metrics>,
) -> Result<(Endpoint, ActiveGuard<'a>), OutboundError> {
    match select_server(backend, tried, preferred.as_ref()) {
        Ok(picked) => Ok(picked),
        Err(OutboundError::NoServer) if !tried.is_empty() => {
            // Every candidate already failed this exchange: the class is
            // "the chosen server failed" (HTTP → 502), not "nothing up".
            Err(OutboundError::Connect)
        }
        Err(OutboundError::NoServer) => {
            // Nothing up/drained now: bounded queue (B-H7) or reject.
            let Some(queue) = &backend.queue else {
                metrics.no_available_server.fetch_add(1, Ordering::Relaxed);
                return Err(OutboundError::NoServer);
            };
            let Some(_permit) = queue.enter() else {
                metrics.queue_full.fetch_add(1, Ordering::Relaxed);
                return Err(OutboundError::QueueFull);
            };
            let deadline = tokio::time::Instant::now() + queue.settings.timeout;
            let result = tokio::time::timeout_at(deadline, async {
                loop {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    if let Ok(picked) = select_server(backend, &[], preferred.as_ref()) {
                        return picked;
                    }
                }
            })
            .await;
            if let Ok(picked) = result {
                Ok(picked)
            } else {
                metrics.queue_timeout.fetch_add(1, Ordering::Relaxed);
                Err(OutboundError::QueueTimeout)
            }
        }
        Err(err) => Err(err),
    }
}

/// Stable-enough hash of the client IP for source affinity (B-N13).
fn affinity_hash(ip: IpAddr) -> usize {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    ip.hash(&mut hasher);
    usize::try_from(hasher.finish()).expect("the value fits in the destination type")
}

/// Passive health (B12/B-N10): a connect-phase failure feeds the balancer's
/// fall counter (same threshold as the active checker), so a dead server is
/// not hammered in a loop. **Opt-in + safe-restart rule:** only when the
/// backend sets `passive = true` AND an active checker exists that can bring
/// the server back (its `rise` transition clears the mark) — without a
/// checker a passive DOWN would be permanent.
fn report_passive(backend: &ResolvedBackend, addr: &Endpoint) {
    if backend
        .health_check
        .as_ref()
        .is_some_and(|check| check.passive)
    {
        backend.balancer.report_fail(addr);
    }
}

/// Connects to the balancer-chosen backend: TCP + optional TLS (A12) +
/// optional PROXY v1 header (A9), with B-H7 retry/queue semantics.
///
/// Retry rule: connect-phase failures only (nothing was sent to any backend
/// yet), idempotent exchanges unless the explicit opt-in; the failed server
/// is excluded from redials. With no server up: bounded wait in the backend
/// queue (or explicit rejection when configured/off).
///
/// `use_pool` enables A16 reuse (HTTP keep-alive); the pool checkout runs
/// on the very pick that would be dialed — a separate pick would steal the
/// round-robin turn of another server and silently starve it.
///
/// Retry safety (B-H7), the affinity pin (B-H8) and pool reuse (A16) are
/// per-exchange and travel together in [`DialOpts`].
struct DialOpts<'a> {
    ctx: RetryContext,
    affinity_cookie: Option<&'a str>,
    connect_timeout: Duration,
    use_pool: bool,
    /// `true` for `mode = "http"`: only an HTTP listener may speak HTTP/2 to
    /// the backend (a TCP tunnel relays bytes untouched).
    http: bool,
}

#[allow(clippy::too_many_lines)]
async fn dial_with_retries<'a>(
    cfg: &ResolvedListener,
    backend: &'a ResolvedBackend,
    peer: SocketAddr,
    local: SocketAddr,
    metrics: &Arc<Metrics>,
    opts: DialOpts<'_>,
) -> Result<(BackendConn, ActiveGuard<'a>), OutboundError> {
    // Affinity (B-H8/B-N13/B-I8): the preferred server of this exchange,
    // from the request's affinity cookie (cookie mode) or the client IP
    // hash (source mode). Both fall forward past down servers.
    let preferred = match backend.affinity.as_ref().map(|affinity| affinity.mode) {
        // The token/hash maps to a **stable slot index** (B-H13: a DNS
        // re-resolution must not reshuffle affinity); an unresolved slot
        // simply has no preferred address and falls forward.
        Some(AffinityMode::Cookie) => opts
            .affinity_cookie
            .and_then(|token| token.parse::<usize>().ok())
            .and_then(|idx| backend.balancer.addr_of_slot(idx)),
        Some(AffinityMode::Source) => {
            let count = backend.balancer.slot_count();
            (count > 0)
                .then(|| {
                    backend
                        .balancer
                        .addr_of_slot(affinity_hash(peer.ip()) % count)
                })
                .flatten()
        }
        None => None,
    };
    let max_attempts = if backend.retries.allows(opts.ctx.idempotent) {
        backend.retries.max
    } else {
        0
    };
    let mut tried: Vec<Endpoint> = Vec::new();
    loop {
        // --- Server selection (B11 active state; B-H7 exclusion) ---
        // The pick holds one in-flight slot (B-H5); it is released with
        // the guard when the attempt fails and travels with the
        // connection on success.
        let (addr, active) = pick_server(backend, &tried, preferred.clone(), metrics).await?;

        // --- Pool reuse first (A16), first attempt only ---
        // HTTP/2 has no byte-stream connection to pool: its exchanges take a
        // stream on the shared session (`connect_backend_to`), so the pool is
        // skipped and a pipe is never checked back in.
        let h2 = opts.http && backend.h2.is_some();
        if !h2
            && opts.use_pool
            && tried.is_empty()
            && let Some((mut read, write)) = backend.pool.checkout(&addr, Instant::now())
        {
            // A pooled connection can be closed by the origin after the
            // check-in liveness poll but before the next exchange. Do not
            // hand a dead socket to the request writer: drop it and dial a
            // fresh connection instead. This is the h2c → h1 boundary that
            // used to surface as one spurious 502 on the next request.
            if crate::http1::peer_gone(&mut read).await {
                drop((read, write));
            } else {
                // The pool sizes its idle cap from the concurrency it sees
                // while a connection is borrowed (never at check-in, which
                // would race a burst that is still starting up).
                backend
                    .pool
                    .note_in_flight(&addr, active.in_flight() as usize);
                metrics
                    .backend_connections_reused
                    .fetch_add(1, Ordering::Relaxed);
                return Ok((
                    BackendConn {
                        addr,
                        read,
                        write,
                        reused: true,
                        poolable: true,
                    },
                    active,
                ));
            }
        }

        // --- Dial the chosen server (or take an h2 stream on a live session) ---
        match connect_backend_to(
            DialTimeouts {
                name: &cfg.name,
                connect: opts.connect_timeout,
                idle: cfg.idle_timeout,
                http: opts.http,
                limits: HeadLimits {
                    max_head_bytes: cfg.limits.max_head_bytes,
                    max_headers: cfg.limits.max_headers,
                },
                pipe_buffer: cfg.limits.stream_buffer_bytes,
            },
            backend,
            addr.clone(),
            peer,
            local,
            metrics,
        )
        .await
        {
            Ok((read, write, opened)) => {
                if !h2 {
                    backend
                        .pool
                        .note_in_flight(&addr, active.in_flight() as usize);
                }
                if opened {
                    metrics
                        .backend_connections_opened
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    // An h2 stream on a session that was already open.
                    metrics
                        .backend_connections_reused
                        .fetch_add(1, Ordering::Relaxed);
                }
                return Ok((
                    BackendConn {
                        addr,
                        read: BufReader::new(read),
                        write,
                        reused: !opened,
                        poolable: !h2,
                    },
                    active,
                ));
            }
            Err(OutboundError::Connect) => {
                tried.push(addr.clone());
                // Passive mark (when safe to restart) + exclusion.
                report_passive(backend, &addr);
                if u32::try_from(tried.len()).expect("value fits in the destination type")
                    > max_attempts
                {
                    // Retry budget spent: final error.
                    return Err(OutboundError::Connect);
                }
                metrics.retry_attempts.fetch_add(1, Ordering::Relaxed);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Connects to the balancer-chosen backend (TCP/TLS + PROXY send).
///
///# Errors
///
///Returns `OutboundError` when no server is available or the dial fails.
pub async fn connect_backend<'a>(
    cfg: &'a ResolvedListener,
    peer: SocketAddr,
    local: SocketAddr,
    metrics: &Arc<Metrics>,
) -> Result<(BoxRead, BoxWrite, ActiveGuard<'a>), OutboundError> {
    // TCP has no replay-safety knowledge: conservative non-idempotent,
    // and no pooling (streams have no message boundaries). TCP has no
    // routing rules: always the default backend.
    let backend = cfg.backend.as_ref().ok_or(OutboundError::NoServer)?;
    let (conn, active) = dial_with_retries(
        cfg,
        backend,
        peer,
        local,
        metrics,
        DialOpts {
            ctx: RetryContext::non_idempotent(),
            affinity_cookie: None,
            connect_timeout: cfg.connect_timeout,
            use_pool: false,
            http: false,
        },
    )
    .await?;
    Ok((Box::new(conn.read), conn.write, active))
}

/// Stream to the backend with its origin: reused from the pool (A16) or
/// freshly dialed. `reused` feeds `backend_connections_reused`.
pub struct BackendConn {
    /// Balancer-chosen server (pool key).
    pub addr: Endpoint,
    /// Read half (ready for `read_head`: message-aligned).
    pub read: BufReader<BoxRead>,
    /// Write half.
    pub write: BoxWrite,
    /// `true` when from the pool (no dial, handshake or PROXY again).
    pub reused: bool,
    /// `false` for an HTTP/2 exchange: its pipe belongs to one stream and
    /// must never be checked back in for another one.
    pub poolable: bool,
}

/// Reuses an idle pool connection or dials a new one to the
/// balancer-chosen server, with B-H7 retry/queue semantics.
///
/// `ctx` decides retry safety (idempotent unless explicit opt-in).
///
///# Errors
///
///Returns `OutboundError` when both the pool checkout and the dial fail.
#[allow(clippy::too_many_arguments)] // one call site; the fields map 1:1 to DialOpts
pub async fn checkout_or_connect<'a>(
    cfg: &ResolvedListener,
    backend: &'a ResolvedBackend,
    peer: SocketAddr,
    local: SocketAddr,
    metrics: &Arc<Metrics>,
    ctx: RetryContext,
    affinity_cookie: Option<&str>,
    connect_timeout: Duration,
) -> Result<(BackendConn, ActiveGuard<'a>), OutboundError> {
    // Pool checkout runs on the very pick that would be dialed (inside
    // `dial_with_retries`): one request, one pick, one connection (B-H7).
    // The in-flight slot (B-H5) travels with the connection and is
    // released when the caller's guard drops at exchange end.
    dial_with_retries(
        cfg,
        backend,
        peer,
        local,
        metrics,
        DialOpts {
            ctx,
            affinity_cookie,
            connect_timeout,
            use_pool: true,
            http: true,
        },
    )
    .await
}

/// Name and timeouts of one dial attempt, kept together so the signature of
/// [`connect_backend_to`] stays readable.
#[derive(Clone, Copy)]
pub(crate) struct DialTimeouts<'a> {
    /// Listener (or mirror) name used in the log lines.
    pub name: &'a str,
    /// Maximum for TCP connect, TLS handshake and h2 handshake alike.
    pub connect: Duration,
    /// Per-operation inactivity bound of the h2 backend exchange.
    pub idle: Duration,
    /// `true` for `mode = "http"`: only then can the backend be spoken to in
    /// HTTP/2. A `tcp` listener relays bytes and never interprets ALPN.
    pub http: bool,
    /// Head bounds of the h1 message the engine hands to an h2 backend
    /// exchange (B-N19): the same bound the frontend parsed with.
    pub limits: HeadLimits,
    /// Internal pipe of an h2 backend exchange, resolved from
    /// `limits.stream_buffer_bytes` (`None` = protocol default).
    pub pipe_buffer: Option<usize>,
}

/// A dialed backend stream after TCP, the optional TLS handshake and the
/// optional PROXY header — before splitting into message halves. HTTP/2 needs
/// the whole object (it owns the connection), h1 works on split halves.
enum Transport {
    Plain(TcpStream),
    /// Unix-domain backend (ADR-0043): plain bytes, no TLS, no PROXY.
    Unix(UnixStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl Transport {
    /// Did the TLS handshake agree on `h2`?
    fn alpn_h2(&self) -> bool {
        match self {
            Transport::Plain(_) | Transport::Unix(_) => false,
            Transport::Tls(stream) => stream.get_ref().1.alpn_protocol() == Some(b"h2"),
        }
    }

    fn split(self) -> (BoxRead, BoxWrite) {
        match self {
            Transport::Plain(socket) => {
                let (read, write) = socket.into_split();
                (Box::new(read), Box::new(write))
            }
            Transport::Unix(socket) => {
                let (read, write) = socket.into_split();
                (Box::new(read), Box::new(write))
            }
            Transport::Tls(stream) => {
                let (read, write) = tokio::io::split(*stream);
                (Box::new(read), Box::new(write))
            }
        }
    }
}

/// Variant of [`connect_backend`] against an already-chosen server (the pool
/// needs the address before deciding between reuse and dial).
///
/// The third value is `true` when this call established a new backend
/// connection or h2 session (and `false` when it took a stream on a live h2
/// session), so the caller's counters describe what actually happened.
///
/// The PROXY v1 header (A9) is written once per connection: pool-reused
/// connections already carry it from their first use, and an h2 session
/// carries it from its handshake.
pub(crate) async fn connect_backend_to(
    timeouts: DialTimeouts<'_>,
    backend: &ResolvedBackend,
    addr: Endpoint,
    peer: SocketAddr,
    local: SocketAddr,
    metrics: &Arc<Metrics>,
) -> Result<(BoxRead, BoxWrite, bool), OutboundError> {
    let DialTimeouts {
        name,
        connect: connect_timeout,
        idle,
        http,
        limits,
        pipe_buffer,
    } = timeouts;

    // HTTP/2 (B-H1): a live session serves this exchange with its own stream,
    // so no dial, handshake or PROXY header is needed. This is the path that
    // multiplexes: concurrent exchanges each land here.
    if http && let Some(hub) = &backend.h2 {
        // An HTTP/2 backend is TLS-only, so it is always a TCP target; a Unix
        // backend never builds a hub (ADR-0043: no TLS/SNI on a local socket).
        let Some(tcp) = addr.tcp_addr() else {
            return Err(OutboundError::Connect);
        };
        return open_h2_exchange(
            hub,
            DialTimeouts {
                name,
                connect: connect_timeout,
                idle,
                http,
                limits,
                pipe_buffer,
            },
            backend,
            tcp,
            peer,
            local,
            metrics,
        )
        .await;
    }

    let spec = DialSpec {
        name,
        connect: connect_timeout,
        tls: backend.tls.as_ref(),
        proxy_protocol: backend.proxy_protocol,
        source: backend.balancer.source_of(&addr),
        metrics,
    };
    let (read, write) = dial_transport(spec, &addr, peer, local).await?.split();
    Ok((read, write, true))
}

/// One exchange over HTTP/2: a stream on the live session of `addr`, or — when
/// the server is cold — the single handshake that installs it.
///
/// The per-address gate is what makes multiplexing hold under concurrency:
/// exchanges that arrive while the first handshake is in flight wait for it
/// and then share the session, instead of each dialing a connection of their
/// own. A failed handshake releases the gate, so the waiters retry in turn
/// (each bounded by `connect_timeout`) instead of all failing at once.
async fn open_h2_exchange(
    hub: &Arc<backend_h2::Hub>,
    timeouts: DialTimeouts<'_>,
    backend: &ResolvedBackend,
    addr: SocketAddr,
    peer: SocketAddr,
    local: SocketAddr,
    metrics: &Arc<Metrics>,
) -> Result<(BoxRead, BoxWrite, bool), OutboundError> {
    let DialTimeouts {
        name,
        connect: connect_timeout,
        idle,
        limits,
        pipe_buffer,
        ..
    } = timeouts;
    // Everything a fresh session needs. The exchange keeps it so a stream the
    // peer refuses with GOAWAY can be replayed on a new session **without**
    // re-running balancing: the server is already chosen and its retry budget
    // already spent.
    let dialer = Arc::new(H2Dialer {
        hub: Arc::clone(hub),
        name: name.to_owned(),
        addr,
        peer,
        local,
        connect: connect_timeout,
        idle,
        tls: backend.tls.clone(),
        proxy_protocol: backend.proxy_protocol,
        source: backend.balancer.source_of(&Endpoint::Tcp(addr)),
        metrics: Arc::clone(metrics),
    });
    let (session, mut opened) = session_for(hub, &dialer, addr).await?;
    let mut stream = stream_on_session(
        &session,
        Arc::clone(&dialer),
        name,
        idle,
        limits,
        pipe_buffer,
    );
    if stream.is_err() && hub.lookup(addr).is_none() {
        // The peer's GOAWAY arrived between the lookup and the admission, so
        // the session was retired before a stream was opened: nothing reached
        // the origin and the exchange belongs on a fresh session.
        let (fresh, new_session) = session_for(hub, &dialer, addr).await?;
        opened |= new_session;
        stream = stream_on_session(&fresh, dialer, name, idle, limits, pipe_buffer);
    }
    let (read, write) = stream.map_err(|err| {
        metrics.connect_failures.fetch_add(1, Ordering::Relaxed);
        eprintln!("ERROR [{name}] could not open an HTTP/2 stream to {addr} (peer {peer}): {err}");
        OutboundError::Connect
    })?;
    Ok((read, write, opened))
}

/// The live session of `addr`, or the single handshake that installs it.
///
/// The per-address gate is what makes multiplexing hold under concurrency:
/// exchanges that arrive while the first handshake is in flight wait for it
/// and then share the session, instead of each dialing a connection of their
/// own. A failed handshake releases the gate, so the waiters retry in turn
/// (each bounded by `connect_timeout`) instead of all failing at once.
async fn session_for(
    hub: &Arc<backend_h2::Hub>,
    dialer: &H2Dialer,
    addr: SocketAddr,
) -> Result<(Arc<backend_h2::Session>, bool), OutboundError> {
    if let Some(session) = hub.lookup(addr) {
        return Ok((session, false));
    }
    let gate = hub.connect_gate(addr);
    let _handshake = gate.lock().await;
    // The exchange that held the gate may have installed the session while
    // this one waited.
    if let Some(session) = hub.lookup(addr) {
        return Ok((session, false));
    }
    let session = dialer.open_session().await?;
    Ok((session, true))
}

/// One admitted gRPC exchange on a backend HTTP/2 session.
///
/// Both halves of the stream stay open at once: `send` accepts the client's
/// DATA/trailers while `response` waits for the backend's HEADERS, so a
/// bidirectional stream never waits for its own other direction.
pub(crate) struct GrpcStream<'a> {
    /// Request direction of the stream.
    pub send: h2::SendStream<bytes::Bytes>,
    /// Response HEADERS of the same stream.
    pub response: h2::client::ResponseFuture,
    /// Server that carries the stream (CE4: per-server attribution).
    pub addr: SocketAddr,
    /// Keeps the session from closing while the stream runs.
    _slot: backend_h2::ExchangeSlot,
    /// Holds the leastconn in-flight slot until the exchange ends.
    _active: ActiveGuard<'a>,
}

/// Opens one gRPC stream on the backend's HTTP/2 session: server selection,
/// the single-flight handshake, and the request HEADERS. The caller keeps the
/// request body and relays both directions; nothing here buffers the stream.
///
/// Retry rule is the HTTP one (B-H7): only connect-phase failures before the
/// stream exists are retried, and only when the backend's policy allows it. A
/// stream the peer refused after opening it is never replayed, because a gRPC
/// exchange is not idempotent.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_grpc_stream<'a>(
    cfg: &ResolvedListener,
    backend: &'a ResolvedBackend,
    peer: SocketAddr,
    local: SocketAddr,
    metrics: &Arc<Metrics>,
    request: http::Request<()>,
    end_of_stream: bool,
    affinity_cookie: Option<&str>,
) -> Result<GrpcStream<'a>, OutboundError> {
    let Some(hub) = &backend.h2 else {
        // Callers only take this path for an h2 backend; a config that lost
        // the hub is a connect-phase failure, never an h1 fallback here.
        return Err(OutboundError::Connect);
    };
    let preferred = match backend.affinity.as_ref().map(|affinity| affinity.mode) {
        Some(AffinityMode::Cookie) => affinity_cookie
            .and_then(|token| token.parse::<usize>().ok())
            .and_then(|idx| backend.balancer.addr_of_slot(idx)),
        Some(AffinityMode::Source) => {
            let count = backend.balancer.slot_count();
            (count > 0)
                .then(|| {
                    backend
                        .balancer
                        .addr_of_slot(affinity_hash(peer.ip()) % count)
                })
                .flatten()
        }
        None => None,
    };
    let max_attempts = if backend.retries.allows(false) {
        backend.retries.max
    } else {
        0
    };
    let mut tried: Vec<Endpoint> = Vec::new();
    loop {
        let (picked, active) = pick_server(backend, &tried, preferred.clone(), metrics).await?;
        let Some(addr) = picked.tcp_addr() else {
            // gRPC runs on an HTTP/2 session, which a Unix target never has
            // (ADR-0043: no TLS/SNI on a local socket).
            return Err(OutboundError::Connect);
        };
        let dialer = Arc::new(H2Dialer {
            hub: Arc::clone(hub),
            name: cfg.name.clone(),
            addr,
            peer,
            local,
            connect: cfg.connect_timeout,
            idle: cfg.idle_timeout,
            tls: backend.tls.clone(),
            proxy_protocol: backend.proxy_protocol,
            source: backend.balancer.source_of(&Endpoint::Tcp(addr)),
            metrics: Arc::clone(metrics),
        });
        let reached = session_for(hub, &dialer, addr).await;
        let (session, opened) = match reached {
            Ok(pair) => pair,
            Err(OutboundError::Connect) => {
                tried.push(picked.clone());
                report_passive(backend, &picked);
                if u32::try_from(tried.len()).expect("value fits in the destination type")
                    > max_attempts
                {
                    return Err(OutboundError::Connect);
                }
                metrics.retry_attempts.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Err(err) => return Err(err),
        };
        let Some((slot, mut send_request)) = session.enter() else {
            // The session closed between the lookup and the admission.
            tried.push(picked.clone());
            report_passive(backend, &picked);
            if u32::try_from(tried.len()).expect("value fits in the destination type")
                > max_attempts
            {
                return Err(OutboundError::Connect);
            }
            metrics.retry_attempts.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        match send_request.send_request(request.clone(), end_of_stream) {
            Ok((response, send)) => {
                if opened {
                    metrics
                        .backend_connections_opened
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    metrics
                        .backend_connections_reused
                        .fetch_add(1, Ordering::Relaxed);
                }
                return Ok(GrpcStream {
                    send,
                    response,
                    addr,
                    _slot: slot,
                    _active: active,
                });
            }
            Err(err) => {
                // The stream never existed: nothing reached the server, so
                // this is a connect-phase failure, reported explicitly.
                eprintln!(
                    "WARN [{}] could not open a gRPC stream to {} (peer {peer}): {err}",
                    cfg.name, addr
                );
                return Err(OutboundError::Connect);
            }
        }
    }
}

/// Opens the exchange pipe on a live session; a failure here means the
/// backend could not serve this request, so it counts as a connect failure.
fn stream_on_session(
    session: &Arc<backend_h2::Session>,
    dialer: Arc<H2Dialer>,
    name: &str,
    idle: Duration,
    limits: HeadLimits,
    pipe_buffer: Option<usize>,
) -> Result<(BoxRead, BoxWrite), std::io::Error> {
    backend_h2::open(session, dialer, name, idle, limits, pipe_buffer)
}

/// Everything one fresh h2 session needs, owned so an exchange can dial a
/// replacement after the peer refused a stream (the relay runs detached from
/// the exchange that created it).
struct H2Dialer {
    hub: Arc<backend_h2::Hub>,
    name: String,
    addr: SocketAddr,
    peer: SocketAddr,
    local: SocketAddr,
    connect: Duration,
    idle: Duration,
    tls: Option<ClientTls>,
    proxy_protocol: ProxyProtocolMode,
    /// Source address to bind (ADR-0043); a TCP backend only.
    source: Option<IpAddr>,
    metrics: Arc<Metrics>,
}

impl H2Dialer {
    /// Dials one session. The caller holds the address's connect gate when a
    /// handshake has to be singular (the cold path) and lets [`Self::dial`]
    /// take it otherwise.
    async fn open_session(&self) -> Result<Arc<backend_h2::Session>, OutboundError> {
        let spec = DialSpec {
            name: &self.name,
            connect: self.connect,
            tls: self.tls.as_ref(),
            proxy_protocol: self.proxy_protocol,
            source: self.source,
            metrics: &self.metrics,
        };
        let transport =
            dial_transport(spec, &Endpoint::Tcp(self.addr), self.peer, self.local).await?;
        // The backend is configured for HTTP/2 only: a handshake that did not
        // select `h2` cannot be served by writing h1 bytes into it.
        if !transport.alpn_h2() {
            self.metrics
                .connect_failures
                .fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "ERROR [{}] backend {} did not negotiate ALPN h2 (peer {}): it is configured for HTTP/2 only",
                self.name, self.addr, self.peer
            );
            return Err(OutboundError::Connect);
        }
        let Transport::Tls(stream) = transport else {
            self.metrics
                .connect_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(OutboundError::Connect);
        };
        backend_h2::connect(
            Arc::clone(&self.hub),
            *stream,
            &self.name,
            self.addr,
            self.connect,
            self.idle,
            Arc::clone(&self.metrics),
        )
        .await
        .map_err(|err| {
            self.metrics
                .connect_failures
                .fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "ERROR [{}] failed HTTP/2 session to {} (peer {}): {err}",
                self.name, self.addr, self.peer
            );
            OutboundError::Connect
        })
    }
}

impl backend_h2::SessionDialer for H2Dialer {
    fn dial(&self) -> backend_h2::DialFuture<'_> {
        Box::pin(async move {
            // The same single-flight rule as the first exchange: one handshake
            // per server even when several streams are refused at once.
            let gate = self.hub.connect_gate(self.addr);
            let _handshake = gate.lock().await;
            if let Some(session) = self.hub.lookup(self.addr) {
                return Some((session, false));
            }
            self.open_session()
                .await
                .ok()
                .map(|session| (session, true))
        })
    }
}

/// Destination of one transport dial: the pieces of a backend a dial needs,
/// without borrowing the whole [`ResolvedBackend`] (the h2 dialer owns them).
struct DialSpec<'a> {
    name: &'a str,
    connect: Duration,
    tls: Option<&'a ClientTls>,
    proxy_protocol: ProxyProtocolMode,
    /// Local address to bind before connecting (ADR-0043).
    source: Option<IpAddr>,
    metrics: &'a Metrics,
}

/// TCP connect, optional TLS handshake and optional PROXY header, or a plain
/// connect to a Unix-domain socket (ADR-0043).
async fn dial_transport(
    spec: DialSpec<'_>,
    addr: &Endpoint,
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<Transport, OutboundError> {
    let DialSpec {
        name,
        connect: connect_timeout,
        tls: backend_tls,
        proxy_protocol,
        source,
        metrics,
    } = spec;

    // A Unix target is local (ADR-0043): no TLS, no PROXY header. Validation
    // rejects those combinations, so reaching this branch means a config that
    // bypassed it: refuse explicitly instead of silently dropping them.
    if let Some(path) = addr.unix_path() {
        if backend_tls.is_some() || proxy_protocol != ProxyProtocolMode::None {
            metrics.connect_failures.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "ERROR [{name}] Unix backend {addr} cannot use TLS or PROXY protocol (peer {peer})"
            );
            return Err(OutboundError::Connect);
        }
        return match tokio::time::timeout(connect_timeout, UnixStream::connect(path)).await {
            Ok(Ok(stream)) => Ok(Transport::Unix(stream)),
            Ok(Err(err)) => {
                metrics.connect_failures.fetch_add(1, Ordering::Relaxed);
                eprintln!("ERROR [{name}] could not connect to {addr} (peer {peer}): {err}");
                Err(OutboundError::Connect)
            }
            Err(_elapsed) => {
                metrics.connect_failures.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "ERROR [{name}] connect timeout to {addr} (peer {peer}) after {connect_timeout:?}"
                );
                Err(OutboundError::Connect)
            }
        };
    }
    let Some(target) = addr.tcp_addr() else {
        return Err(OutboundError::Connect);
    };
    let mut socket = tcp_connect(target, source, connect_timeout, name, peer, metrics).await?;

    // EXT-H-03 (P0-12): the PROXY header is the **first** thing on the wire,
    // before any TLS handshake. Writing it into the negotiated stream (the
    // historical defect) encrypts it, so a backend that requires PROXY over
    // TLS never sees a header at all and rejects the connection later, with
    // the proxy reporting the failure as a generic connect error.
    let proxy_header = match proxy_protocol {
        ProxyProtocolMode::None => Ok(()),
        ProxyProtocolMode::V1 => proxy_proto::write_v1(&mut socket, peer, local).await,
        ProxyProtocolMode::V2 => proxy_proto::write_v2(&mut socket, peer, local).await,
    };
    if proxy_header.is_err() {
        metrics.connect_failures.fetch_add(1, Ordering::Relaxed);
        return Err(OutboundError::Connect);
    }

    if let Some(client_tls) = backend_tls {
        let server_name = tls::server_name_for(client_tls, target);
        let handshake = tokio::time::timeout(
            connect_timeout,
            client_tls.connector.connect(server_name, socket),
        );
        let stream = match handshake.await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                metrics
                    .tls_handshake_failures
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!("ERROR [{name}] failed TLS handshake to {target} (peer {peer}): {err}");

                return Err(OutboundError::Connect);
            }
            Err(_elapsed) => {
                metrics
                    .tls_handshake_failures
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "ERROR [{name}] TLS handshake timeout to {target} (peer {peer}) after {connect_timeout:?}"
                );
                return Err(OutboundError::Connect);
            }
        };
        // The group this proxy-to-backend handshake really negotiated; the
        // backend made the final choice, so this is evidence, not policy.
        tls::note_client_handshake(metrics, stream.get_ref().1);
        Ok(Transport::Tls(Box::new(stream)))
    } else {
        Ok(Transport::Plain(socket))
    }
}

/// TCP connect with the optional per-server source bind (ADR-0043). A bind
/// failure is an explicit connect failure with its own log line and counter:
/// never a silent fallback to the kernel-chosen address.
async fn tcp_connect(
    target: SocketAddr,
    source: Option<IpAddr>,
    connect_timeout: Duration,
    name: &str,
    peer: SocketAddr,
    metrics: &Metrics,
) -> Result<TcpStream, OutboundError> {
    let Some(source) = source else {
        return match tokio::time::timeout(connect_timeout, TcpStream::connect(target)).await {
            Ok(Ok(socket)) => {
                let _ = socket.set_nodelay(true);
                Ok(socket)
            }
            Ok(Err(err)) => {
                metrics.connect_failures.fetch_add(1, Ordering::Relaxed);
                eprintln!("ERROR [{name}] could not connect to {target} (peer {peer}): {err}");
                Err(OutboundError::Connect)
            }
            Err(_elapsed) => {
                metrics.connect_failures.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "ERROR [{name}] connect timeout to {target} (peer {peer}) after {connect_timeout:?}"
                );
                Err(OutboundError::Connect)
            }
        };
    };
    // The socket family follows the configured source: binding an IPv4
    // address on a v6 socket (or the reverse) is a config error, reported
    // here as an explicit connect failure.
    let socket = match source {
        IpAddr::V4(_) => TcpSocket::new_v4(),
        IpAddr::V6(_) => TcpSocket::new_v6(),
    };
    let socket = match socket {
        Ok(socket) => socket,
        Err(err) => {
            metrics.connect_failures.fetch_add(1, Ordering::Relaxed);
            eprintln!("ERROR [{name}] could not create a socket for source {source}: {err}");
            return Err(OutboundError::Connect);
        }
    };
    if let Err(err) = socket.bind(SocketAddr::new(source, 0)) {
        metrics.connect_failures.fetch_add(1, Ordering::Relaxed);
        eprintln!(
            "ERROR [{name}] could not bind source {source} for {target} (peer {peer}): {err}"
        );
        return Err(OutboundError::Connect);
    }
    match tokio::time::timeout(connect_timeout, socket.connect(target)).await {
        Ok(Ok(socket)) => {
            let _ = socket.set_nodelay(true);
            Ok(socket)
        }
        Ok(Err(err)) => {
            metrics.connect_failures.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "ERROR [{name}] could not connect to {target} from source {source} (peer {peer}): {err}"
            );
            Err(OutboundError::Connect)
        }
        Err(_elapsed) => {
            metrics.connect_failures.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "ERROR [{name}] connect timeout to {target} from source {source} (peer {peer}) after {connect_timeout:?}"
            );
            Err(OutboundError::Connect)
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_connection(
    mut client: TcpStream,
    peer: SocketAddr,
    cfg: Arc<ResolvedListener>,
    metrics: Arc<Metrics>,
) {
    let _guard = ConnectionGuard::new(Arc::clone(&metrics), &cfg.name);
    let _ = client.set_nodelay(true);
    let local = client.local_addr().unwrap_or(cfg.listen);

    // PROXY v1 reception (B-H9/B-E10): strict front door — only
    // allowlisted origins, only valid lines, always bounded. The claimed
    // address becomes the peer for XFF, logs and PROXY send.
    let peer = if let Some(allowlist) = &cfg.proxy_receive {
        match proxy_proto::read_proxy_header(
            &mut client,
            peer,
            allowlist,
            cfg.client_header_timeout,
        )
        .await
        {
            Ok(claimed) => claimed,
            Err(err) => {
                match err {
                    proxy_proto::ProxyReceiveError::Denied => {
                        metrics
                            .proxy_protocol_denied
                            .fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "WARN [{}] PROXY header from non-allowlisted origin {peer}: connection rejected",
                            cfg.name
                        );
                    }
                    proxy_proto::ProxyReceiveError::Invalid => {
                        metrics
                            .proxy_protocol_invalid
                            .fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "WARN [{}] invalid PROXY header from {peer}: connection rejected",
                            cfg.name
                        );
                    }
                    proxy_proto::ProxyReceiveError::Timeout => {
                        metrics
                            .proxy_protocol_invalid
                            .fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "WARN [{}] PROXY header from {peer} timed out after {:?}: connection rejected",
                            cfg.name, cfg.client_header_timeout
                        );
                    }
                }
                return;
            }
        }
    } else {
        peer
    };

    // TLS termination (A11): the handshake lives in the client phase. What
    // the listener speaks afterwards is the negotiated ALPN; a plaintext
    // listener cannot negotiate anything, so it looks for the h2c
    // connection preface instead (RFC 9113 §3.4).
    let mut client_sni: Option<String> = None;
    let (io, negotiated_h2): (Box<dyn IoStream>, bool) = if let Some(server_tls) = &cfg.server_tls {
        let handshake = tokio::time::timeout(
            cfg.client_header_timeout,
            server_tls.acceptor.accept(client),
        );
        let stream = match handshake.await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                metrics
                    .tls_handshake_failures
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "ERROR [{}] failed client TLS handshake (peer {peer}): {err}",
                    cfg.name
                );
                return;
            }
            Err(_elapsed) => {
                metrics
                    .tls_handshake_failures
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "ERROR [{}] client TLS handshake timeout (peer {peer}) after {:?}",
                    cfg.name, cfg.client_header_timeout
                );
                return;
            }
        };
        // What the handshake really agreed: recorded from the live rustls
        // connection (never inferred from the policy), so the metric says
        // `X25519MLKEM768` only when that group was negotiated.
        tls::note_server_handshake(
            &metrics,
            eqproxy_core::TlsTransport::Tcp,
            stream.get_ref().1,
        );
        // A TCP tunnel relays bytes: an `h2` ALPN hint there is the
        // client's choice for what the *backend* speaks, never a reason to
        // parse the stream here.
        let negotiated_h2 =
            cfg.mode == ProxyMode::Http && stream.get_ref().1.alpn_protocol() == Some(b"h2");
        // EXT-M-03: the name the client validated in the certificate. It is
        // compared with the request `Host` before routing; `None` (a client
        // without SNI) keeps the previous behaviour.
        client_sni = stream
            .get_ref()
            .1
            .server_name()
            .map(std::borrow::ToOwned::to_owned);
        (Box::new(stream), negotiated_h2)
    } else if cfg.mode == ProxyMode::Http {
        let negotiated_h2 = http2::is_h2c(&client, cfg.client_header_timeout).await;
        (Box::new(client), negotiated_h2)
    } else {
        // TCP mode dials the backend immediately: no sniffing, no delay.
        (Box::new(client), false)
    };

    if cfg.mode == ProxyMode::Http {
        if negotiated_h2 {
            http2::serve_h2_with_sni(
                io,
                peer,
                local,
                Arc::clone(&cfg),
                Arc::clone(&metrics),
                client_sni,
            )
            .await;
            return;
        }
        let (client_read, client_write) = tokio::io::split(io);
        http1::serve_http_with_sni(
            client_read,
            client_write,
            peer,
            local,
            &cfg,
            metrics,
            crate::access::ClientProtocol::Http1,
            client_sni.as_deref(),
        )
        .await;
        return;
    }
    let (client_read, client_write) = tokio::io::split(io);
    let client_read: BoxRead = Box::new(client_read);
    let client_write: BoxWrite = Box::new(client_write);

    match connect_backend(&cfg, peer, local, &metrics).await {
        Ok((server_read, server_write, _active)) => {
            // `_active` (B-H5) holds the in-flight slot across the whole
            // relay: a TCP stream counts as one load unit until EOF.
            pump(
                (client_read, client_write),
                (server_read, server_write),
                cfg.idle_timeout,
                &metrics,
            )
            .await;
        }
        Err(OutboundError::NoServer | OutboundError::QueueFull | OutboundError::QueueTimeout) => {
            // TCP mode has no response channel: explicit close (logged).
            eprintln!(
                "ERROR [{}] no servers available (peer {peer}): connection closed",
                cfg.name
            );
        }
        Err(OutboundError::Connect) => {}
    }
}

/// Independent bidirectional pump per direction.
async fn pump(
    client: (BoxRead, BoxWrite),
    server: (BoxRead, BoxWrite),
    idle: Duration,
    metrics: &Metrics,
) {
    let (client_read, client_write) = client;
    let (server_read, server_write) = server;

    let c2b = copy_dir(
        client_read,
        server_write,
        idle,
        &metrics.bytes_client_to_backend,
        &metrics.idle_timeouts,
    );
    let b2c = copy_dir(
        server_read,
        client_write,
        idle,
        &metrics.bytes_backend_to_client,
        &metrics.idle_timeouts,
    );
    // join!: each direction has its own timeout, so the set finishes in
    // bounded time even when a peer is silent.
    let (c2b_result, b2c_result) = tokio::join!(c2b, b2c);
    for result in [c2b_result, b2c_result] {
        // The inactivity timeout is already counted and closed in copy_dir;
        // real I/O errors are logged for diagnosis.
        if let Err(err) = result
            && err.kind() != io::ErrorKind::TimedOut
        {
            eprintln!("ERROR in the TCP tunnel: {err}");
        }
    }
}

/// Copies `reader → writer` with a per-read inactivity timeout.
///
/// On EOF (or timeout) the writer gets `shutdown()` to propagate the
/// half-close towards the peer. Returns `TimedOut` when the timeout expired.
async fn copy_dir<R, W>(
    mut reader: R,
    mut writer: W,
    idle: Duration,
    counter: &AtomicU64,
    idle_counter: &AtomicU64,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; READ_BUF];
    let mut total = 0u64;
    loop {
        let read = match tokio::time::timeout(idle, reader.read(&mut buf)).await {
            Err(_elapsed) => {
                idle_counter.fetch_add(1, Ordering::Relaxed);
                let _ = writer.shutdown().await;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "inactivity timeout in one tunnel direction",
                ));
            }
            Ok(result) => result,
        };
        match read {
            Ok(0) => {
                let _ = writer.shutdown().await;
                return Ok(total);
            }
            Ok(n) => {
                writer.write_all(&buf[..n]).await?;
                total += n as u64;
                counter.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(err) => {
                let _ = writer.shutdown().await;
                return Err(err);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use tokio::io::AsyncWriteExt;

    /// Runs a future on a single-thread runtime **without IO driver**
    /// (mio/kqueue): tests only use timers and in-memory duplex, so they
    /// also run under miri, which does not emulate that OS FFI.
    fn sin_driver_io<F: Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime tokio")
            .block_on(fut)
    }

    /// Test CA, generated by `build-support/gen-test-certs.sh`.
    const CERT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/cert.pem"));

    /// EXT-H-03 (P0-12): the PROXY v1 line is the first thing the backend
    /// reads; the TLS `ClientHello` follows it. Before the fix the header was
    /// written **after** the handshake, i.e. encrypted, where a backend that
    /// requires PROXY over TLS can never see it.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "needs real TCP sockets: miri does not emulate that OS FFI"
    )]
    fn proxy_header_precedes_the_tls_handshake() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime tokio")
            .block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind recording backend");
                let addr = listener.local_addr().expect("recording backend address");
                let recorder = tokio::spawn(async move {
                    let (mut socket, _) = listener.accept().await.expect("accept");
                    let mut seen = Vec::new();
                    let mut buf = [0u8; 512];
                    while seen.len() < 64 {
                        let read = tokio::time::timeout(
                            Duration::from_secs(2),
                            tokio::io::AsyncReadExt::read(&mut socket, &mut buf),
                        )
                        .await;
                        match read {
                            Ok(Ok(0) | Err(_)) | Err(_) => break,
                            Ok(Ok(n)) => seen.extend_from_slice(&buf[..n]),
                        }
                    }
                    seen
                });
                let client_tls = tls::client_config(
                    Some(CERT),
                    true,
                    Some("localhost"),
                    &[],
                    crate::tls::TlsVersion::V1_2,
                )
                .expect("backend client tls");
                let metrics = Metrics::default();
                let spec = DialSpec {
                    name: "order",
                    connect: Duration::from_millis(500),
                    tls: Some(&client_tls),
                    proxy_protocol: ProxyProtocolMode::V1,
                    source: None,
                    metrics: &metrics,
                };
                let peer: SocketAddr = "127.0.0.1:1111".parse().expect("peer");
                let local: SocketAddr = "127.0.0.1:2222".parse().expect("local");
                // The recorder never answers the handshake: the dial fails, and
                // that failure is irrelevant to what it already saw on the wire.
                let dialed = dial_transport(spec, &Endpoint::Tcp(addr), peer, local).await;
                assert!(
                    dialed.is_err(),
                    "a silent backend cannot complete a handshake"
                );
                let seen = recorder.await.expect("join recorder");
                let header = b"PROXY TCP4 127.0.0.1 127.0.0.1 1111 2222\r\n";
                assert!(
                    seen.starts_with(header),
                    "the PROXY v1 line must open the connection, saw: {:?}",
                    String::from_utf8_lossy(&seen)
                );
                let after = &seen[header.len()..];
                assert!(
                    after.len() >= 3 && after[0] == 0x16 && after[1] == 0x03,
                    "the TLS ClientHello must follow the header, saw: {:?}",
                    String::from_utf8_lossy(&seen)
                );
            });
    }

    #[test]
    fn copy_dir_moves_bytes_and_propagates_eof() {
        sin_driver_io(async {
            let (mut client, server) = tokio::io::duplex(64);
            let bytes = Arc::new(AtomicU64::new(0));
            let idles = Arc::new(AtomicU64::new(0));
            let task_bytes = Arc::clone(&bytes);
            let task_idles = Arc::clone(&idles);

            let copier = tokio::spawn(async move {
                copy_dir(
                    server,
                    tokio::io::sink(),
                    Duration::from_secs(5),
                    &task_bytes,
                    &task_idles,
                )
                .await
            });
            client.write_all(b"hello").await.expect("write");
            drop(client); // EOF
            let finished = tokio::time::timeout(Duration::from_secs(2), copier)
                .await
                .expect("the copier must finish")
                .expect("join")
                .expect("no error on EOF");
            assert_eq!(finished, 5);
            assert_eq!(bytes.load(Ordering::Relaxed), 5);
            assert_eq!(idles.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn copy_dir_times_out_when_reader_is_silent() {
        sin_driver_io(async {
            let (_client, server) = tokio::io::duplex(64);
            let bytes = AtomicU64::new(0);
            let idles = AtomicU64::new(0);
            let result = copy_dir(
                server,
                tokio::io::sink(),
                Duration::from_millis(50),
                &bytes,
                &idles,
            )
            .await;
            let err = result.expect_err("must expire on inactivity");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(idles.load(Ordering::Relaxed), 1);
        });
    }

    // --- B-I11: weighted traffic split (smooth WRR across targets) ---

    fn split_backend(name: &str) -> Arc<ResolvedBackend> {
        Arc::new(ResolvedBackend::single(
            name,
            "127.0.0.1:9000"
                .parse::<std::net::SocketAddr>()
                .expect("server addr"),
        ))
    }

    fn split(weights: &[(&str, u32)]) -> SplitTargets {
        SplitTargets::new(
            weights
                .iter()
                .map(|(name, weight)| SplitTarget {
                    backend: split_backend(name),
                    weight: *weight,
                })
                .collect(),
        )
    }

    #[test]
    fn split_shares_requests_by_exact_weight() {
        let targets = split(&[("stable", 3), ("canary", 1)]);
        let mut counts = std::collections::BTreeMap::new();
        for _ in 0..8 {
            let picked = targets.pick().name.clone();
            *counts.entry(picked).or_insert(0usize) += 1;
        }
        assert_eq!(
            counts.get("stable"),
            Some(&6),
            "3:1 over 8 = 6:2: {counts:?}"
        );
        assert_eq!(counts.get("canary"), Some(&2), "{counts:?}");
    }

    #[test]
    fn split_zero_weight_targets_are_never_picked() {
        let targets = split(&[("off", 0), ("live", 2), ("also-off", 0)]);
        for _ in 0..20 {
            assert_eq!(targets.pick().name, "live");
        }
    }

    #[test]
    fn split_smoothly_interleaves_instead_of_bursting() {
        let targets = split(&[("a", 3), ("b", 1)]);
        let order: Vec<String> = (0..4).map(|_| targets.pick().name.clone()).collect();
        // Smooth WRR: the minority target lands inside the window, not
        // in a burst at the end of it (nginx's algorithm).
        assert_eq!(order, ["a", "a", "b", "a"], "order: {order:?}");
    }

    // --- B-H3: hash policy keys and weighted rendezvous selection ---

    #[test]
    fn hash_policy_parses_the_documented_keys_and_rejects_the_rest() {
        for (raw, expected) in [
            ("source", HashKey::Source),
            ("path", HashKey::Path),
            ("  host  ", HashKey::Host),
            ("cookie:session", HashKey::Cookie("session".to_owned())),
            ("header:X-User", HashKey::Header("X-User".to_owned())),
        ] {
            assert_eq!(
                HashPolicy::parse(raw).expect("parses").key,
                expected,
                "{raw:?}"
            );
        }
        for raw in ["iphash", "cookie:", "header:", "cookie", ""] {
            assert!(
                HashPolicy::parse(raw).is_err(),
                "{raw:?} must be rejected, not silently ignored"
            );
        }
    }

    #[test]
    fn hashed_pick_is_sticky_weighted_and_consistent_under_removal() {
        let three = split(&[("a", 1), ("b", 1), ("c", 1)]);
        let mut mapping = std::collections::BTreeMap::new();
        for i in 0..300 {
            let key = format!("key-{i}");
            let first = three
                .pick_hashed(&key)
                .expect("an active target")
                .name
                .clone();
            // Deterministic: the same key always lands on the same target.
            for _ in 0..3 {
                assert_eq!(
                    three.pick_hashed(&key).expect("an active target").name,
                    first,
                    "key {key}"
                );
            }
            mapping.insert(key, first);
        }
        let mut counts = std::collections::BTreeMap::new();
        for name in mapping.values() {
            *counts.entry(name.clone()).or_insert(0usize) += 1;
        }
        for name in ["a", "b", "c"] {
            let share = counts.get(name).copied().unwrap_or(0);
            assert!(
                (60..140).contains(&share),
                "equal weights must give each target ~100 of 300 keys: {counts:?}"
            );
        }

        // Consistent removal: dropping one target only moves its keys.
        let two = split(&[("a", 1), ("b", 1)]);
        for (key, was) in &mapping {
            let now = two.pick_hashed(key).expect("an active target").name.clone();
            if was != "c" {
                assert_eq!(&now, was, "key {key} moved although its target stayed");
            }
        }

        // Weights set the share of keys, not the identity of a key.
        let weighted = split(&[("a", 9), ("b", 1)]);
        let a_share = (0..300)
            .filter(|i| {
                weighted
                    .pick_hashed(&format!("key-{i}"))
                    .expect("an active target")
                    .name
                    == "a"
            })
            .count();
        assert!(
            (200..300).contains(&a_share),
            "9:1 must send most keys to `a` but not all, got {a_share} of 300"
        );
    }

    #[test]
    fn swap_summary_renders_the_three_counts() {
        let summary = SwapSummary {
            kept: 1,
            added: 2,
            removed: 3,
        };
        assert_eq!(summary.to_string(), "listeners kept=1 added=2 removed=3");
    }

    /// Builds a listener without sockets (pure: miri-safe).
    fn listener(name: &str, listen: &str) -> ResolvedListener {
        ResolvedListener::new(
            name,
            listen.parse().expect("listen"),
            "backend",
            "127.0.0.1:9000".parse::<SocketAddr>().expect("server"),
            ProxyMode::Tcp,
            1,
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
    }

    #[test]
    fn default_response_answers_unmatched_requests_before_the_backend() {
        let addr: SocketAddr = "127.0.0.1:8080".parse().expect("addr");
        let listener = ResolvedListener::respond(
            "web",
            addr,
            ProxyMode::Http,
            1,
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .with_default_response(LocalResponse {
            status: 404,
            content_type: "text/plain".to_owned(),
            body: "not found\n".to_owned(),
        });
        let facts = eqproxy_core::rules::RequestFacts {
            method: "GET",
            host: "demo.example",
            path: "/supershell/login/",
            headers: &[],
            peer: "127.0.0.1".parse().expect("peer"),
            maps: eqproxy_core::MapRegistry::empty(),
        };
        match listener.decide(&facts) {
            RouteDecision::Direct {
                status,
                content_type,
                body,
                ..
            } => {
                assert_eq!(status, 404);
                assert_eq!(content_type, "text/plain");
                assert_eq!(body, "not found\n");
            }
            other => panic!("expected the default response, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_explicit_addresses_are_detected_and_port_zero_is_exempt() {
        let a = listener("a", "127.0.0.1:8080");
        let b = listener("b", "127.0.0.1:8080");
        let z1 = listener("z1", "127.0.0.1:0");
        let z2 = listener("z2", "127.0.0.1:0");
        let addr: SocketAddr = "127.0.0.1:8080".parse().expect("addr");

        assert_eq!(
            find_duplicate_addr(&[a.clone(), b.clone()]),
            Some(("b".to_owned(), addr))
        );
        // Two ephemeral listeners are legal: each gets its own port.
        assert_eq!(find_duplicate_addr(&[z1, z2]), None);
        assert_eq!(find_duplicate_addr(&[a]), None);
        assert_eq!(find_duplicate_addr(&[]), None);
    }

    fn client_ip(index: u32) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::from(0x0A00_0000 + index))
    }

    /// EXT-M-11: a flood of client IPs cannot grow the bucket map past the
    /// ceiling. Red before the fix: 70 000 tracked buckets.
    #[test]
    fn rate_limiter_stops_at_the_tracked_bucket_ceiling() {
        let limiter = RateLimiter::new(1_000_000, Duration::from_secs(1), 1_000_000);
        let mut accepted = 0u32;
        let mut refused = 0u32;
        for i in 0..70_000u32 {
            if limiter.try_acquire(client_ip(i)) {
                accepted += 1;
            } else {
                refused += 1;
            }
        }
        assert_eq!(limiter.tracked(), MAX_TRACKED_BUCKETS);
        assert_eq!(accepted as usize, MAX_TRACKED_BUCKETS);
        assert_eq!(refused as usize, 70_000 - MAX_TRACKED_BUCKETS);
        assert_eq!(limiter.over_capacity(), u64::from(refused));
        // A known IP keeps being served at the ceiling: only new ones are
        // refused, and the refusal is explicit, never a silent growth.
        assert!(limiter.try_acquire(client_ip(0)));
    }

    /// EXT-M-11: at the ceiling, idle buckets are reclaimed before a new IP
    /// can be refused. The explicit instant ages the fill deterministically.
    #[test]
    fn rate_limiter_reclaims_idle_buckets_at_the_ceiling() {
        let cap = u32::try_from(MAX_TRACKED_BUCKETS).expect("ceiling fits in u32");
        let limiter = RateLimiter::new(1_000_000, Duration::from_secs(1), 1_000_000);
        for i in 0..cap {
            assert!(limiter.try_acquire(client_ip(i)));
        }
        let later = tokio::time::Instant::now() + BUCKET_IDLE_PRUNE * 2;
        assert!(limiter.try_acquire_at(client_ip(0x0B00_0000), later));
        assert_eq!(limiter.evicted(), MAX_TRACKED_BUCKETS as u64);
        assert_eq!(limiter.tracked(), 1);
        assert_eq!(limiter.over_capacity(), 0);
    }

    /// EXT-M-11 resource evidence: once the map is full, another 200 000
    /// client IPs add no resident memory because they are refused, not
    /// stored. Run alone (`--ignored --test-threads=1`) so the RSS reading
    /// belongs to this test; the suite asserts the map bound above.
    #[test]
    #[cfg(unix)]
    #[ignore = "resource evidence: measures the process RSS, run it alone"]
    fn rate_limiter_bounds_rss_above_the_ceiling() {
        fn rss_kib() -> u64 {
            let out = std::process::Command::new("ps")
                .args(["-o", "rss=", "-p", &std::process::id().to_string()])
                .output()
                .expect("ps");
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse()
                .expect("rss in KiB")
        }
        let cap = u32::try_from(MAX_TRACKED_BUCKETS).expect("ceiling fits in u32");
        let limiter = RateLimiter::new(1_000_000, Duration::from_secs(1), 1_000_000);
        for i in 0..cap {
            assert!(limiter.try_acquire(client_ip(i)));
        }
        let before = rss_kib();
        for i in cap..cap + 200_000 {
            assert!(
                !limiter.try_acquire(client_ip(i)),
                "new IP refused at the ceiling"
            );
        }
        let after = rss_kib();
        eprintln!(
            "rate limiter: {} buckets, 200 000 refused IPs, RSS {before} -> {after} KiB (delta {} KiB)",
            limiter.tracked(),
            after.saturating_sub(before)
        );
        assert_eq!(limiter.tracked(), MAX_TRACKED_BUCKETS);
        assert_eq!(limiter.over_capacity(), 200_000);
        assert!(
            after.saturating_sub(before) < 8 * 1024,
            "200 000 refused IPs grew RSS by {} KiB",
            after.saturating_sub(before)
        );
    }

    /// EXT-M-10: the process ceiling must leave room for normal traffic, so it
    /// covers at least two fully-multiplexed sessions of either protocol (the
    /// per-connection bound is 128; a ceiling equal to it would throttle the
    /// second connection even with both sessions healthy).
    #[test]
    fn process_stream_budget_covers_several_full_connections() {
        let h2 = usize::try_from(crate::http2::MAX_CONCURRENT_STREAMS).expect("fits");
        let h3 = usize::try_from(crate::http3::MAX_CONCURRENT_STREAMS).expect("fits");
        assert!(MAX_PROCESS_STREAMS >= 2 * h2);
        assert!(MAX_PROCESS_STREAMS >= 2 * h3);
    }
}

#[cfg(test)]
mod real_ip_tests {
    use super::RealIpPolicy;

    fn policy(trusted: &[&str], recursive: bool) -> RealIpPolicy {
        RealIpPolicy {
            header: "X-Forwarded-For".to_owned(),
            trusted: eqproxy_core::expectation::IpAllowlist::parse(
                &trusted
                    .iter()
                    .map(|entry| (*entry).to_owned())
                    .collect::<Vec<_>>(),
            )
            .expect("trusted CIDRs"),
            recursive,
        }
    }

    fn headers(value: &str) -> Vec<(String, String)> {
        vec![("x-forwarded-for".to_owned(), value.to_owned())]
    }

    #[test]
    fn untrusted_peer_cannot_spoof_the_identity() {
        let policy = policy(&["10.0.0.0/8"], true);
        assert_eq!(
            policy.client_ip("203.0.113.9".parse().expect("ip"), &headers("198.51.100.1")),
            "203.0.113.9".parse::<std::net::IpAddr>().expect("ip")
        );
    }

    #[test]
    fn trusted_peer_uses_the_first_untrusted_hop_from_the_right() {
        let policy = policy(&["10.0.0.0/8"], true);
        let headers = headers("203.0.113.9, 10.1.2.3");
        assert_eq!(
            policy.client_ip("10.0.0.5".parse().expect("ip"), &headers),
            "203.0.113.9".parse::<std::net::IpAddr>().expect("ip")
        );
    }

    #[test]
    fn non_recursive_uses_the_rightmost_hop() {
        let policy = policy(&["10.0.0.0/8"], false);
        let headers = headers("203.0.113.9, 10.1.2.3");
        assert_eq!(
            policy.client_ip("10.0.0.5".parse().expect("ip"), &headers),
            "10.1.2.3".parse::<std::net::IpAddr>().expect("ip")
        );
    }

    #[test]
    fn malformed_chain_falls_back_to_the_peer() {
        let policy = policy(&["10.0.0.0/8"], true);
        assert_eq!(
            policy.client_ip("10.0.0.5".parse().expect("ip"), &headers("not-an-ip")),
            "10.0.0.5".parse::<std::net::IpAddr>().expect("ip")
        );
    }
}
