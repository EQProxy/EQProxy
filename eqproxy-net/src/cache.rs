//! HTTP response cache (B-N7/H1) — ADR-0034.
//!
//! The honest-cache lesson from the `HAProxy` critique (H1): a cache that
//! stores session responses, keys on cookies or hides its content blocks
//! migrations instead of enabling them. Every guarantee below is a test:
//!
//! - only `GET` is stored (`HEAD` is served from a `GET` entry, headers
//!   only); anything else bypasses;
//! - a request carrying `Cookie`, `Authorization` or `Range`, or
//!   `Cache-Control: no-store`, never looks up nor stores;
//! - a response with `Set-Cookie` is never stored;
//! - the key never contains session material: method, scheme, host, target
//!   plus the values of the `Vary`-listed request headers. `Vary: *` or a
//!   `Vary` over `Cookie`/`Authorization` makes the response unstorable;
//! - backends with cookie affinity bypass the cache at runtime (a cached
//!   answer would steal the pinning cookie);
//! - stale entries revalidate with `If-None-Match`/`If-Modified-Since`; a
//!   clean `304` refreshes representation metadata without touching the body,
//!   while one that revokes shared storability removes the entry and forces
//!   a full fetch (AUD-01);
//! - request `Cache-Control: max-age`, `min-fresh` and `max-stale` are
//!   evaluated per lookup and never stored in the shared entry (P0-2);
//! - one origin fetch per key at a time (cache-lock): concurrent requests
//!   for the same key wait on the in-flight fetch instead of stampeding;
//! - optional write-through disk persistence; expired or corrupt files are
//!   skipped and counted, never trusted;
//! - the content is visible: `GET /api/v1/cache` lists entries with age,
//!   TTL, hits and size, and every served response carries `X-Cache`.
//!
//! Deliberately out of v1 (documented, not silent): `stale-while-revalidate`
//! (a stale entry never serves while another task revalidates; waiters block
//! on the lock), `stale-if-error`, `only-if-cached`, `Pragma`, `Vary` value
//! folding beyond exact trimmed match, and client `If-Modified-Since`
//! evaluation (only `If-None-Match` earns a client-side `304`). Origin
//! `Date`/`Age` correction is also out of scope: request age is measured
//! since the entry was stored.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::Notify;

use eqproxy_core::Metrics;

use crate::http2::is_hop_by_hop;

/// Statuses a cache entry may hold. Anything else (notably `206` partial
/// replies and `302` session redirects) streams through uncached.
const STORABLE_STATUSES: [u16; 5] = [200, 301, 308, 404, 410];

/// Request headers that force a bypass: session identity (`cookie`,
/// `authorization`) can never be a cache key, and a byte range is never
/// coalesced with the full body.
const BYPASS_REQUEST_HEADERS: [&str; 3] = ["cookie", "authorization", "range"];

/// `Vary` names that make a response unstorable: the variant key would be
/// session identity.
const UNKEYABLE_VARY: [&str; 2] = ["cookie", "authorization"];

/// Response header that forbids storage outright (H1: nobody sees a session
/// that is not theirs).
const SET_COOKIE: &str = "set-cookie";

/// Headers that carry session or authentication material and must never be
/// served from a shared entry. `Set-Cookie` is already rejected by
/// `storable_vary`; the two authentication challenges are refused for the
/// same reason: an anonymous client may be a different principal than the
/// one the origin answered. `Proxy-Authenticate` is hop-by-hop at the HTTP
/// layer, but rejecting it here keeps the cache contract independent of the
/// translator that happened to produce the head.
const SHARED_FORBIDDEN_HEADERS: [&str; 3] = [SET_COOKIE, "www-authenticate", "proxy-authenticate"];

/// Headers the cache manages itself on serve and never stores: framing is
/// recomputed from the stored body, and `x-cache`/`age` describe the serve,
/// not the stored response (a stored `MISS` marker must never leak into a
/// later `HIT`).
const MANAGED_HEADERS: [&str; 4] = ["content-length", "transfer-encoding", "x-cache", "age"];

/// Headers a clean `304` may update in a stored entry. Representation
/// metadata only: session, negotiation, caching-policy and arbitrary
/// extension heads are not merged (AUD-01: a `304` is not a license to
/// rewrite the shared representation's policy).
const REFRESH_UPDATABLE_HEADERS: [&str; 7] = [
    "etag",
    "last-modified",
    "date",
    "content-type",
    "content-language",
    "content-location",
    "expires",
];

/// Maximum objects the admin snapshot lists per listener (bounded output).
const MAX_SNAPSHOT_OBJECTS: usize = 128;

/// Fixed per-entry memory overhead added to the accounting (struct fields
/// and allocator slack beyond the counted bytes).
const ENTRY_OVERHEAD_BYTES: usize = 256;

/// Disk format magic (`EQC1`).
const DISK_MAGIC: [u8; 4] = *b"EQC1";

/// Upper bound the loader reads from one file: the largest storable body
/// plus headroom for heads. Anything bigger is skipped, never trusted.
const DISK_READ_CAP: usize = 67_108_864 + 1_048_576;

/// `None` marker for optional strings in the disk format.
const DISK_NONE: u32 = u32::MAX;

/// Settings a listener cache is built from (validated bounds live in
/// `eqproxy-config`; this struct carries the already-gated values).
#[derive(Debug, Clone)]
pub struct CacheSettings {
    /// Listener name (admin reports and log lines).
    pub listener: String,
    /// Fresh lifetime when the origin gives no tighter bound.
    pub default_ttl: Duration,
    /// RAM budget for stored entries.
    pub max_memory_bytes: usize,
    /// Largest single response body kept.
    pub max_entry_bytes: usize,
    /// Persistence directory (`None` = memory only).
    pub disk_dir: Option<PathBuf>,
    /// How long a cache-lock waiter blocks before fetching on its own.
    pub lock_wait: Duration,
}

impl CacheSettings {
    /// Defaults for tests and callers that only override one knob.
    #[must_use]
    pub fn test_defaults() -> Self {
        Self {
            listener: "test".to_owned(),
            default_ttl: Duration::from_secs(60),
            max_memory_bytes: 64 * 1024 * 1024,
            max_entry_bytes: 1024 * 1024,
            disk_dir: None,
            lock_wait: Duration::from_secs(60),
        }
    }
}

/// Base cache key: everything that is not content negotiation. Variants of
/// one base key differ in their `Vary` values.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Always `GET`: a `HEAD` is served from the `GET` entry, headers only.
    pub method: &'static str,
    pub scheme: String,
    pub host: String,
    pub target: String,
}

/// One stored response (the origin bytes, before per-request processing).
/// Public so the proxy engine can serve it; constructed only by [`Cache`].
pub struct StoredEntry {
    pub(crate) status: u16,
    /// Sanitized reason phrase (visible ASCII, capped).
    pub(crate) reason: String,
    /// End-to-end headers, lowercased names, hop-by-hop and framing headers
    /// already removed.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
    pub(crate) etag: Option<String>,
    pub(crate) last_modified: Option<String>,
    pub(crate) vary: Vec<String>,
    pub(crate) vary_values: Vec<String>,
    /// The origin response had no body framing (`BodyFraming::None`):
    /// compression eligibility must match the origin path exactly.
    pub(crate) framing_none: bool,
    /// The origin declared `Content-Length`: the assembled serve passes a
    /// known length to the compressor, like the origin path did.
    pub(crate) has_declared_len: bool,
    pub(crate) stored_at: Instant,
    pub(crate) stored_at_unix: u64,
    pub(crate) ttl: Duration,
    /// Times this entry was served to a client (incremented by the proxy,
    /// not by lookups, so the admin view counts serves).
    pub(crate) hits: AtomicU64,
    pub(crate) last_used: Mutex<Instant>,
}

impl StoredEntry {
    fn age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.stored_at)
    }

    fn fresh(&self, now: Instant) -> bool {
        self.age(now) < self.ttl
    }

    /// Seconds since the entry was (re)stored, for the served `Age`.
    pub(crate) fn age_secs(&self) -> u64 {
        self.age(Instant::now()).as_secs()
    }

    /// Compression eligibility must match the origin path exactly.
    pub(crate) fn framing_none(&self) -> bool {
        self.framing_none
    }

    /// Known length for the compressor when the origin declared one.
    pub(crate) fn declared_len(&self) -> Option<u64> {
        self.has_declared_len.then_some(self.body.len() as u64)
    }

    pub(crate) fn body_len(&self) -> usize {
        self.body.len()
    }

    fn note_use(&self, now: Instant) {
        if let Ok(mut used) = self.last_used.lock() {
            *used = now;
        }
    }

    fn weight(&self) -> usize {
        self.body.len()
            + self
                .headers
                .iter()
                .map(|(name, value)| name.len() + value.len())
                .sum::<usize>()
            + self.vary.iter().map(String::len).sum::<usize>()
            + self.vary_values.iter().map(String::len).sum::<usize>()
            + ENTRY_OVERHEAD_BYTES
    }
}

/// What a lookup finds.
pub enum Lookup {
    /// Fresh entry: serve it without dialing.
    Hit(Arc<StoredEntry>),
    /// Nothing stored (or nothing matching): this caller owns the origin
    /// fetch and the key is now marked in-flight.
    Fetch,
    /// Stale entry with validators: this caller owns the conditional
    /// revalidation and the key is now marked in-flight.
    Revalidate(Arc<StoredEntry>),
    /// Another task owns the fetch: wait on the shared slot.
    Wait(Arc<SharedFetch>),
}

/// Shared slot of one in-flight origin fetch (cache-lock).
pub struct SharedFetch {
    notify: Notify,
    result: Mutex<Option<FetchResult>>,
}

/// Reads the published outcome. Kept out of [`Cache::wait`] so the lock is
/// acquired and released in a synchronous helper, never around an `.await`.
fn published_result(shared: &SharedFetch) -> Option<FetchResult> {
    *shared
        .result
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the fetch owner publishes to the waiters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchResult {
    /// The store holds a fresh entry again: look it up (the waiter's own
    /// variant may differ from the owner's).
    Ready,
    /// The fetch failed or its response was unstorable: fetch directly.
    Gone,
}

/// Outcome the fetch owner reports back to the cache.
pub enum FetchOutcome {
    /// A storable response: insert, persist and publish `Ready`.
    Stored(StoredParts),
    /// Failure or unstorable response: drop the stale entry (if any) and
    /// publish `Gone`, so waiters fetch directly instead of revalidating a
    /// corpse in a loop.
    Gone,
}

/// Fields of a response the proxy hands to the store.
pub struct StoredParts {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub vary: Vec<String>,
    pub vary_values: Vec<String>,
    pub framing_none: bool,
    pub has_declared_len: bool,
    pub ttl: Duration,
    pub stored_at_unix: u64,
}

/// Why a request bypassed the cache (counted, never logged per request).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bypass {
    Method,
    Body,
    SessionHeader,
    NoStore,
    CookieAffinity,
    UnparseableHead,
}

struct Store {
    /// Base key → variants (one per `Vary` combination).
    map: HashMap<CacheKey, Vec<Arc<StoredEntry>>>,
    inflight: HashMap<CacheKey, Arc<SharedFetch>>,
    bytes: usize,
}

/// The per-listener response cache.
pub struct Cache {
    settings: CacheSettings,
    metrics: Arc<Metrics>,
    inner: Mutex<Store>,
    invalidations_304: AtomicU64,
}

impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cache")
            .field("listener", &self.settings.listener)
            .finish_non_exhaustive()
    }
}

/// Result of a conditional revalidation.
pub enum RefreshOutcome {
    /// The `304` refreshed the shared entry; serve it to this client.
    Refreshed(Arc<StoredEntry>),
    /// The `304` revoked shared storability. The entry was removed from
    /// memory and disk; the caller must re-fetch in full.
    Invalidated,
}

impl Cache {
    /// Builds the cache and reloads the disk synchronously (like
    /// [`crate::plugin::PluginHost::load`]: a bad directory rejects the
    /// snapshot instead of failing per request). Expired or corrupt files
    /// are skipped and counted.
    ///
    ///# Errors
    ///
    ///Returns the I/O error when the directory cannot be listed; a corrupt
    ///entry is skipped and counted, never fatal.
    pub fn load(settings: CacheSettings, metrics: Arc<Metrics>) -> std::io::Result<Arc<Self>> {
        if let Some(dir) = &settings.disk_dir {
            std::fs::create_dir_all(dir)?;
        }
        let cache = Arc::new(Self {
            settings,
            metrics,
            invalidations_304: AtomicU64::new(0),
            inner: Mutex::new(Store {
                map: HashMap::new(),
                inflight: HashMap::new(),
                bytes: 0,
            }),
        });
        cache.reload_disk();
        Ok(cache)
    }

    /// `304` revalidations that revoked shared storability (AUD-01).
    /// Per-listener and additive: adding a field to `Metrics` would break
    /// exhaustive construction of that public struct in a 0.9.x patch.
    #[must_use]
    pub fn cache_304_invalidations(&self) -> u64 {
        self.invalidations_304.load(Ordering::Relaxed)
    }

    /// RAM budget for one stored body; larger bodies stream uncached.
    /// The listener's cache configuration, for [`store_representation`].
    pub(crate) fn settings(&self) -> &CacheSettings {
        &self.settings
    }

    /// Fresh lifetime when the origin gives no tighter bound.
    pub(crate) fn default_ttl(&self) -> Duration {
        self.settings.default_ttl
    }

    /// Looks a key up: fresh entries hit, stale entries with validators
    /// revalidate under the lock, everything else fetches under the lock.
    /// `force_revalidate` (a client `no-cache`) turns a fresh hit into a
    /// revalidation when validators exist, or a fetch when they do not.
    /// The request headers select the `Vary` variant, so the caller never
    /// needs to know the stored variant names. Client `Cache-Control`
    /// directives are parsed per call and never written to the entry.
    pub fn lookup(
        &self,
        key: &CacheKey,
        req_headers: &[(String, String)],
        force_revalidate: bool,
    ) -> Lookup {
        let (mut policy, _) = request_cache_policy(req_headers);
        policy.force_revalidate |= force_revalidate;
        self.lookup_with_policy(key, req_headers, &policy)
    }

    /// Policy-aware lookup used by the h1 path: the same entry can be a
    /// `HIT` for one client and a revalidation for another, because the
    /// client directives live in this call, never in the shared entry.
    pub(crate) fn lookup_with_policy(
        &self,
        key: &CacheKey,
        req_headers: &[(String, String)],
        policy: &RequestCachePolicy,
    ) -> Lookup {
        let now = Instant::now();
        let mut inner = self.lock();
        let matched: Option<Arc<StoredEntry>> = inner.map.get(key).and_then(|variants| {
            variants
                .iter()
                .find(|entry| vary_values(req_headers, &entry.vary) == entry.vary_values)
                .cloned()
        });
        if let Some(entry) = matched {
            entry.note_use(now);
            let age = entry.age(now);
            let fresh = entry.fresh(now);
            // `max-age=0` always revalidates: the client accepts no age at
            // all, including the otherwise-fresh entry just stored.
            let max_age_exceeded = policy
                .max_age
                .is_some_and(|max_age| max_age == 0 || age > Duration::from_secs(max_age));
            // `min-fresh` needs at least that much server freshness left;
            // a stale entry has none, so it cannot satisfy a positive value.
            let min_fresh_missing = policy.min_fresh.is_some_and(|min_fresh| {
                min_fresh > 0
                    && (!fresh || entry.ttl.saturating_sub(age) < Duration::from_secs(min_fresh))
            });
            let must_revalidate = policy.force_revalidate || max_age_exceeded || min_fresh_missing;
            // `max-stale` accepts a stale entry only within its margin; it
            // never overrides `no-cache`, `max-age` or `min-fresh`, whose
            // constraints are explicit requests for a fresh answer.
            let acceptable_stale = !fresh
                && !must_revalidate
                && policy.max_stale.is_some_and(|max_stale| match max_stale {
                    MaxStale::Any => true,
                    MaxStale::Seconds(seconds) => {
                        age.saturating_sub(entry.ttl) <= Duration::from_secs(seconds)
                    }
                });
            if (fresh && !must_revalidate) || acceptable_stale {
                return Lookup::Hit(entry);
            }
            if entry.etag.is_some() || entry.last_modified.is_some() {
                if let Some(shared) = inner.inflight.get(key) {
                    return Lookup::Wait(Arc::clone(shared));
                }
                let shared = Arc::new(SharedFetch {
                    notify: Notify::new(),
                    result: Mutex::new(None),
                });
                inner.inflight.insert(key.clone(), Arc::clone(&shared));
                return Lookup::Revalidate(entry);
            }
        }
        if let Some(shared) = inner.inflight.get(key) {
            return Lookup::Wait(Arc::clone(shared));
        }
        let shared = Arc::new(SharedFetch {
            notify: Notify::new(),
            result: Mutex::new(None),
        });
        inner.inflight.insert(key.clone(), Arc::clone(&shared));
        Lookup::Fetch
    }

    /// Waits for the owner's fetch (cache-lock). `None` is a lock timeout:
    /// the waiter fetches on its own rather than piling up behind a stuck
    /// fetch. `Some(Gone)` is a failed or unstorable fetch: same fallback.
    pub async fn wait(&self, shared: &SharedFetch) -> Option<FetchResult> {
        // Register interest before looking at `result`: `notify_waiters`
        // only wakes waiters that are already registered, and `complete`
        // may run between those two operations. `enable` makes this future
        // visible to the notifier; checking `result` afterwards closes the
        // remaining window (a completion that happened before `enable`).
        let notified = shared.notify.notified();
        tokio::pin!(notified);
        let _ = notified.as_mut().enable();
        if let Some(result) = published_result(shared) {
            return Some(result);
        }
        match tokio::time::timeout(self.settings.lock_wait, notified).await {
            Ok(()) => published_result(shared),
            Err(_) => None,
        }
    }

    /// Reports the fetch outcome: inserts (with eviction and write-through)
    /// or drops the stale entry, then wakes the waiters.
    pub async fn complete(&self, key: CacheKey, outcome: FetchOutcome) {
        let result = match &outcome {
            FetchOutcome::Stored(_) => FetchResult::Ready,
            FetchOutcome::Gone => FetchResult::Gone,
        };
        match outcome {
            FetchOutcome::Stored(parts) => self.insert(key.clone(), parts).await,
            FetchOutcome::Gone => self.remove(&key).await,
        }
        if let Some(shared) = self.take_inflight(&key) {
            *shared
                .result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
            shared.notify.notify_waiters();
        }
    }

    /// Stores without touching the in-flight table: the fallback of a waiter
    /// whose owner published `Gone` (it fetches directly, never re-locks).
    pub async fn store_direct(&self, key: CacheKey, parts: StoredParts) {
        self.insert(key, parts).await;
    }

    /// Refreshes an entry after a clean `304`: only representation metadata
    /// is merged, the body and the `Vary` key stay, and the clock restarts.
    /// Replacement, not mutation: a concurrent serve holds the old `Arc` and
    /// stays byte-identical.
    ///
    /// A `304` that revokes shared storability (`Set-Cookie`, `private`,
    /// `no-store`, a different `Vary`, `Vary: *` or a session-identity
    /// `Vary`) removes the entry from memory and disk and reports
    /// [`RefreshOutcome::Invalidated`]: the caller must fetch in full rather
    /// than serve the old body under a policy the origin just revoked.
    pub async fn refresh(
        &self,
        key: CacheKey,
        old: &StoredEntry,
        facts_304: &ResponseFacts,
        ttl: Duration,
    ) -> RefreshOutcome {
        if !Self::refresh_storable(facts_304, &old.vary) {
            self.invalidations_304.fetch_add(1, Ordering::Relaxed);
            self.complete(key, FetchOutcome::Gone).await;
            return RefreshOutcome::Invalidated;
        }
        let now = Instant::now();
        let updates: Vec<(String, String)> = end_to_end(&facts_304.headers)
            .into_iter()
            .filter(|(name, _)| REFRESH_UPDATABLE_HEADERS.contains(&name.as_str()))
            .collect();
        let update_names: Vec<String> = updates.iter().map(|(name, _)| name.clone()).collect();
        let mut headers = old.headers.clone();
        // A 304 replaces every stored instance of the headers it carries;
        // headers it omits keep their stored value.
        headers.retain(|(name, _)| !update_names.contains(name));
        for (name, value) in updates {
            headers.push((name, value));
        }
        let mut etag = None;
        let mut last_modified = None;
        for (name, value) in &headers {
            if name == "etag" {
                etag = Some(value.clone());
            } else if name == "last-modified" {
                last_modified = Some(value.clone());
            }
        }
        let entry = Arc::new(StoredEntry {
            status: old.status,
            reason: old.reason.clone(),
            headers,
            body: old.body.clone(),
            etag,
            last_modified,
            vary: old.vary.clone(),
            vary_values: old.vary_values.clone(),
            framing_none: old.framing_none,
            has_declared_len: old.has_declared_len,
            stored_at: now,
            stored_at_unix: unix_now(),
            ttl,
            hits: AtomicU64::new(old.hits.load(Ordering::Relaxed)),
            last_used: Mutex::new(now),
        });
        self.metrics
            .cache_revalidations
            .fetch_add(1, Ordering::Relaxed);
        let weight = entry.weight();
        let old_weight = old.weight();
        let path = self.disk_file(&key, &entry.vary_values);
        let (evicted_files, stored) = self.refresh_store(
            &key,
            Arc::clone(&entry),
            &old.vary_values,
            weight,
            old_weight,
        );
        if !evicted_files.is_empty() {
            tokio::task::spawn_blocking(move || {
                for stale in evicted_files {
                    let _ = std::fs::remove_file(stale);
                }
            })
            .await
            .ok();
        }
        let result = match &stored {
            Some(stored) => {
                self.persist_variant(&key, stored, &path).await;
                FetchResult::Ready
            }
            None => FetchResult::Gone,
        };
        // The owner revalidated: waiters get a fresh entry, like a store.
        if let Some(shared) = self.take_inflight(&key) {
            *shared
                .result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
            shared.notify.notify_waiters();
        }
        RefreshOutcome::Refreshed(stored.unwrap_or(entry))
    }

    /// Whether a `304` still permits keeping the entry in the shared store.
    ///
    /// A `304` that omits `Vary` keeps the stored key; one that carries a
    /// different `Vary`, `Vary: *` or a session-identity `Vary` cannot be
    /// re-keyed in place. `Set-Cookie`, `private` and `no-store` revoke the
    /// shared representation even though the body is byte-identical.
    fn refresh_storable(facts: &ResponseFacts, old_vary: &[String]) -> bool {
        if has_shared_forbidden_header(facts) {
            return false;
        }
        for value in &facts.cache_control {
            for directive in value.split(',') {
                let name = directive.split('=').next().unwrap_or(directive).trim();
                if name.eq_ignore_ascii_case("private") || name.eq_ignore_ascii_case("no-store") {
                    return false;
                }
            }
        }
        if !facts.vary.is_empty() {
            if facts
                .vary
                .iter()
                .any(|name| name == "*" || UNKEYABLE_VARY.contains(&name.as_str()))
            {
                return false;
            }
            if facts.vary.as_slice() != old_vary {
                return false;
            }
        }
        true
    }

    /// Live view for `GET /api/v1/cache` (H1 visibility).
    #[must_use]
    pub fn snapshot(&self) -> CacheSnapshot {
        let now = Instant::now();
        let inner = self.lock();
        let mut objects: Vec<CachedObjectView> = inner
            .map
            .iter()
            .flat_map(|(key, variants)| {
                variants.iter().map(|entry| CachedObjectView {
                    key: format!("GET {}://{}{}", key.scheme, key.host, key.target),
                    status: entry.status,
                    age_secs: entry.age(now).as_secs(),
                    ttl_secs: entry.ttl.as_secs(),
                    hits: entry.hits.load(Ordering::Relaxed),
                    bytes: entry.body.len(),
                    vary: entry.vary.clone(),
                    etag: entry.etag.is_some(),
                })
            })
            .collect();
        objects.sort_by(|a, b| a.key.cmp(&b.key));
        objects.truncate(MAX_SNAPSHOT_OBJECTS);
        let entries = inner.map.values().map(Vec::len).sum();
        CacheSnapshot {
            listener: self.settings.listener.clone(),
            entries,
            bytes: inner.bytes,
            objects,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Store> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn insert(&self, key: CacheKey, parts: StoredParts) {
        let now = Instant::now();
        let vary_values = parts.vary_values.clone();
        let entry = Arc::new(StoredEntry {
            status: parts.status,
            reason: parts.reason,
            headers: parts.headers,
            body: parts.body,
            etag: parts.etag,
            last_modified: parts.last_modified,
            vary: parts.vary,
            vary_values,
            framing_none: parts.framing_none,
            has_declared_len: parts.has_declared_len,
            stored_at: now,
            stored_at_unix: parts.stored_at_unix,
            ttl: parts.ttl,
            hits: AtomicU64::new(0),
            last_used: Mutex::new(now),
        });
        let weight = entry.weight();
        // One entry can never be larger than the whole cache: evicting every
        // other entry would still leave `max_memory_bytes` exceeded, so the
        // store is refused before it touches the map (EXT-M-13). The planner
        // already cuts this case before assembling; this guard keeps every
        // store path (a direct store, a future caller) inside the budget.
        if weight > self.settings.max_memory_bytes {
            return;
        }
        // Disk files are per variant (key + `Vary` values), so evicting one
        // variant never resurrects it from another variant's file.
        let variant_file = self.disk_file(&key, &entry.vary_values);
        let evicted_files = self.insert_store(&key, &entry, weight);
        if !evicted_files.is_empty() {
            tokio::task::spawn_blocking(move || {
                for stale in evicted_files {
                    let _ = std::fs::remove_file(stale);
                }
            })
            .await
            .ok();
        }
        self.metrics.cache_stores.fetch_add(1, Ordering::Relaxed);
        self.persist_variant(&key, &entry, &variant_file).await;
    }

    async fn remove(&self, key: &CacheKey) {
        let paths = self.remove_store(key);
        if !paths.is_empty() {
            tokio::task::spawn_blocking(move || {
                for path in paths {
                    let _ = std::fs::remove_file(path);
                }
            })
            .await
            .ok();
        }
    }

    /// Applies one revalidation to the map. Synchronous by construction: the
    /// guard is acquired and released here, so it can never cross an await.
    fn refresh_store(
        &self,
        key: &CacheKey,
        entry: Arc<StoredEntry>,
        old_vary_values: &[String],
        weight: usize,
        old_weight: usize,
    ) -> (Vec<PathBuf>, Option<Arc<StoredEntry>>) {
        let mut evicted_files = Vec::new();
        let mut inner = self.lock();
        inner.bytes = inner.bytes.saturating_sub(old_weight);
        evict_locked(
            &self.settings,
            &mut inner,
            weight,
            &self.metrics,
            &mut evicted_files,
        );
        inner.bytes += weight;
        if let Some(variants) = inner.map.get_mut(key) {
            variants.retain(|existing| existing.vary_values != entry.vary_values);
            variants.push(entry);
        }
        let stored = inner.map.get(key).and_then(|variants| {
            variants
                .iter()
                .find(|existing| existing.vary_values.as_slice() == old_vary_values)
                .cloned()
        });
        (evicted_files, stored)
    }

    /// Applies one store to the map; the caller performs persistence after
    /// this synchronous critical section returns.
    fn insert_store(
        &self,
        key: &CacheKey,
        entry: &Arc<StoredEntry>,
        weight: usize,
    ) -> Vec<PathBuf> {
        let mut evicted_files = Vec::new();
        let mut inner = self.lock();
        evict_locked(
            &self.settings,
            &mut inner,
            weight,
            &self.metrics,
            &mut evicted_files,
        );
        // Same variant stored twice (owner + direct fallback racing): keep
        // the newest.
        let replaced = inner.map.get(key).map_or(0, |variants| {
            variants
                .iter()
                .filter(|existing| existing.vary_values == entry.vary_values)
                .map(|existing| existing.weight())
                .sum()
        });
        inner.bytes = inner.bytes.saturating_sub(replaced) + weight;
        let variants = inner.map.entry(key.clone()).or_default();
        variants.retain(|existing| existing.vary_values != entry.vary_values);
        variants.push(Arc::clone(entry));
        evicted_files
    }

    /// Removes every variant of one key and returns the disk files to delete
    /// after the guard is gone.
    fn remove_store(&self, key: &CacheKey) -> Vec<PathBuf> {
        let mut inner = self.lock();
        match inner.map.remove(key) {
            Some(variants) => {
                let weight = variants.iter().map(|entry| entry.weight()).sum();
                inner.bytes = inner.bytes.saturating_sub(weight);
                self.metrics
                    .cache_evictions
                    .fetch_add(variants.len() as u64, Ordering::Relaxed);
                variants
                    .iter()
                    .map(|entry| self.disk_file(key, &entry.vary_values))
                    .collect()
            }
            None => Vec::new(),
        }
    }

    fn take_inflight(&self, key: &CacheKey) -> Option<Arc<SharedFetch>> {
        self.lock().inflight.remove(key)
    }

    fn disk_file(&self, key: &CacheKey, vary_values: &[String]) -> PathBuf {
        disk_file_for(&self.settings, key, vary_values)
    }

    async fn persist_variant(&self, key: &CacheKey, entry: &Arc<StoredEntry>, path: &Path) {
        if self.settings.disk_dir.is_none() {
            return;
        }
        let bytes = encode_entry(key, entry);
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let tmp = path.with_extension("tmp");
            if std::fs::write(&tmp, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        })
        .await
        .ok();
    }

    /// Best-effort reload at startup: expired, corrupt, oversized or
    /// hash-mismatched files are skipped and counted, never trusted.
    fn reload_disk(&self) {
        let Some(dir) = self.settings.disk_dir.clone() else {
            return;
        };
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                eprintln!(
                    "WARN [{}] cache directory {} is unreadable: {error}; starting empty",
                    self.settings.listener,
                    dir.display()
                );
                return;
            }
        };
        let now_unix = unix_now();
        let now = Instant::now();
        for file in entries.flatten() {
            let path = file.path();
            if path.extension().is_none_or(|ext| ext != "cache") {
                continue;
            }
            let skip = || {
                self.metrics
                    .cache_disk_skipped
                    .fetch_add(1, Ordering::Relaxed);
            };
            let bytes = match std::fs::read(&path) {
                Ok(bytes) if bytes.len() <= DISK_READ_CAP => bytes,
                _ => {
                    skip();
                    continue;
                }
            };
            let Some((key, entry)) = decode_entry(&bytes, self.settings.max_entry_bytes) else {
                skip();
                continue;
            };
            if variant_fingerprint(&key, &entry.vary_values) != file_stem_hash(&path) {
                skip();
                continue;
            }
            let age = now_unix.saturating_sub(entry.stored_at_unix);
            if Duration::from_secs(age) >= entry.ttl {
                skip();
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let entry = Arc::new(StoredEntry {
                status: entry.status,
                reason: entry.reason,
                headers: entry.headers,
                body: entry.body,
                etag: entry.etag,
                last_modified: entry.last_modified,
                vary: entry.vary,
                vary_values: entry.vary_values,
                framing_none: entry.framing_none,
                has_declared_len: entry.has_declared_len,
                stored_at: now,
                stored_at_unix: entry.stored_at_unix,
                ttl: entry.ttl,
                hits: AtomicU64::new(0),
                last_used: Mutex::new(now),
            });
            let weight = entry.weight();
            let mut inner = self.lock();
            if inner.bytes + weight > self.settings.max_memory_bytes {
                drop(inner);
                skip();
                continue;
            }
            inner.bytes += weight;
            inner.map.entry(key).or_default().push(entry);
            self.metrics
                .cache_disk_loads
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Disk file of one variant (base key + `Vary` values): evicting a variant
/// deletes exactly its file, so it can never come back on reload.
fn disk_file_for(settings: &CacheSettings, key: &CacheKey, vary_values: &[String]) -> PathBuf {
    let mut path = settings.disk_dir.clone().unwrap_or_default();
    path.push(format!(
        "{:016x}.cache",
        variant_fingerprint(key, vary_values)
    ));
    path
}

fn variant_fingerprint(key: &CacheKey, vary_values: &[String]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in key.encode() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash ^= 0xff;
    for value in vary_values {
        for byte in value.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0x1f;
    }
    hash
}

/// Makes room for `need` bytes: expired entries first, then
/// least-recently-used. Evicted disk files accumulate in `evicted_files`;
/// the caller deletes them after dropping the lock (no blocking I/O under
/// the mutex).
fn evict_locked(
    settings: &CacheSettings,
    inner: &mut Store,
    need: usize,
    metrics: &Metrics,
    evicted_files: &mut Vec<PathBuf>,
) {
    let now = Instant::now();
    let mut evict_one = |inner: &mut Store, key: &CacheKey, index: usize| {
        let entry = if inner.map.get(key).is_some_and(|v| v.len() == 1) {
            inner.map.remove(key).and_then(|mut v| v.pop())
        } else {
            inner.map.get_mut(key).map(|v| v.remove(index))
        };
        if let Some(entry) = entry {
            inner.bytes = inner.bytes.saturating_sub(entry.weight());
            if settings.disk_dir.is_some() {
                evicted_files.push(disk_file_for(settings, key, &entry.vary_values));
            }
            metrics.cache_evictions.fetch_add(1, Ordering::Relaxed);
        }
    };
    // Expired entries are dead weight: drop them before touching the LRU.
    loop {
        let expired = inner
            .map
            .iter()
            .find(|(_, variants)| variants.iter().all(|entry| !entry.fresh(now)))
            .map(|(key, _)| key.clone());
        let Some(key) = expired else {
            break;
        };
        let count = inner.map.get(&key).map_or(0, Vec::len);
        for _ in 0..count {
            evict_one(inner, &key, 0);
        }
    }
    // Then the least-recently-used entries until the newcomer fits.
    while inner.bytes + need > settings.max_memory_bytes {
        let mut oldest: Option<(CacheKey, usize, Instant)> = None;
        for (key, variants) in &inner.map {
            for (index, entry) in variants.iter().enumerate() {
                let used = entry
                    .last_used
                    .lock()
                    .map_or_else(|poisoned| *poisoned.into_inner(), |used| *used);
                let older = match oldest {
                    Some((_, _, at)) => used < at,
                    None => true,
                };
                if older {
                    oldest = Some((key.clone(), index, used));
                }
            }
        }
        let Some((key, index, _)) = oldest else {
            break;
        };
        evict_one(inner, &key, index);
    }
}

/// Client-controlled cache policy for one request. It is carried alongside
/// the lookup and dropped with it: no field of this type is persisted in a
/// shared [`StoredEntry`], so one client's `max-age=0` cannot shorten the
/// freshness of the entry another client receives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RequestCachePolicy {
    /// `no-cache`: skip a fresh hit and revalidate/fetch from the origin.
    pub(crate) force_revalidate: bool,
    /// `max-age`: maximum response age the client accepts, in seconds.
    pub(crate) max_age: Option<u64>,
    /// `min-fresh`: minimum remaining server freshness the client wants.
    pub(crate) min_fresh: Option<u64>,
    /// `max-stale`: how much staleness the client accepts.
    pub(crate) max_stale: Option<MaxStale>,
}

/// Value of the request `max-stale` directive. `Any` is the bare form
/// (`max-stale`), which accepts an entry stale by any amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MaxStale {
    Any,
    Seconds(u64),
}

/// Parses one `Cache-Control` value into a policy and reports `no-store`.
///
/// Parsing is deliberately tolerant and conservative (RFC 9111 §5.2.1):
/// unknown directives are ignored; a malformed, negative or overflowing
/// delta-seconds value is treated as zero (the strictest interpretation);
/// duplicate directives keep the most restrictive value (`min` for
/// `max-age`/`min-fresh`/`max-stale`, and a finite `max-stale` beats the
/// unlimited bare form). Directive names are ASCII case-insensitive.
fn apply_cache_control(value: &str, policy: &mut RequestCachePolicy) -> bool {
    let mut no_store = false;
    for directive in value.split(',') {
        let directive = directive.trim();
        if directive.is_empty() {
            continue;
        }
        let (name, argument) = match directive.split_once('=') {
            Some((name, argument)) => (name.trim(), Some(argument.trim())),
            None => (directive, None),
        };
        if name.eq_ignore_ascii_case("no-store") {
            no_store = true;
        } else if name.eq_ignore_ascii_case("no-cache") {
            policy.force_revalidate = true;
        } else if name.eq_ignore_ascii_case("max-age") {
            let seconds = delta_seconds(argument).unwrap_or(0);
            policy.max_age = Some(
                policy
                    .max_age
                    .map_or(seconds, |current| current.min(seconds)),
            );
        } else if name.eq_ignore_ascii_case("min-fresh") {
            let seconds = delta_seconds(argument).unwrap_or(0);
            policy.min_fresh = Some(
                policy
                    .min_fresh
                    .map_or(seconds, |current| current.min(seconds)),
            );
        } else if name.eq_ignore_ascii_case("max-stale") {
            let next = match argument {
                None => MaxStale::Any,
                Some(value) => MaxStale::Seconds(delta_seconds(Some(value)).unwrap_or(0)),
            };
            policy.max_stale = Some(match policy.max_stale {
                Some(MaxStale::Seconds(current)) => MaxStale::Seconds(match next {
                    MaxStale::Any => current,
                    MaxStale::Seconds(next) => current.min(next),
                }),
                None | Some(MaxStale::Any) => next,
            });
        }
    }
    no_store
}

/// RFC 9111 delta-seconds: one or more ASCII digits, no sign, no quotes.
/// `None` means malformed; callers turn it into the conservative zero.
fn delta_seconds(value: Option<&str>) -> Option<u64> {
    let value = value?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// Extracts the client policy from every `cache-control` header. The second
/// value is `no-store`, which is a bypass rather than a freshness policy.
fn request_cache_policy(headers: &[(String, String)]) -> (RequestCachePolicy, bool) {
    let mut policy = RequestCachePolicy::default();
    let mut no_store = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("cache-control") {
            no_store |= apply_cache_control(value, &mut policy);
        }
    }
    (policy, no_store)
}

/// Decides whether a parsed client request may touch the cache. Runs after
/// routing and the plugin, before any backend byte: the key uses the
/// forwarded head (rules, rewrites and plugin mutations applied), so two
/// requests that reach the backend differently never share an entry.
///
///# Errors
///
///Returns `Bypass` with the reason when the request must not use the cache.
pub fn decide(
    method: &str,
    framing_none: bool,
    headers: &[(String, String)],
    cookie_affinity: bool,
) -> Result<Decision, Bypass> {
    let policy = decide_policy(method, framing_none, headers, cookie_affinity)?;
    Ok(Decision {
        force_revalidate: policy.force_revalidate || policy.max_age == Some(0),
    })
}

/// Full per-request decision used by the h1 cache path. Kept crate-private
/// so the public [`Decision`] keeps its 0.9.x layout (adding a field to a
/// publicly constructible struct is a breaking change).
pub(crate) fn decide_policy(
    method: &str,
    framing_none: bool,
    headers: &[(String, String)],
    cookie_affinity: bool,
) -> Result<RequestCachePolicy, Bypass> {
    if method != "GET" && method != "HEAD" {
        return Err(Bypass::Method);
    }
    if !framing_none {
        return Err(Bypass::Body);
    }
    if cookie_affinity {
        return Err(Bypass::CookieAffinity);
    }
    for (name, _) in headers {
        if BYPASS_REQUEST_HEADERS
            .iter()
            .any(|bypass| name.eq_ignore_ascii_case(bypass))
        {
            return Err(Bypass::SessionHeader);
        }
    }
    let (policy, no_store) = request_cache_policy(headers);
    if no_store {
        return Err(Bypass::NoStore);
    }
    Ok(policy)
}

/// A cacheable request: how to look it up.
#[derive(Debug)]
pub struct Decision {
    /// The client sent `Cache-Control: no-cache` or `max-age=0`: skip fresh
    /// hits and revalidate (or fetch when the entry has no validators).
    pub force_revalidate: bool,
}

/// Builds the lookup key from the forwarded head. `HEAD` shares the `GET`
/// entry (served headers-only); the host lowercases, the scheme and target
/// are taken verbatim.
#[must_use]
pub fn base_key(method: &str, scheme: &str, host: &str, target: &str) -> CacheKey {
    let _ = method;
    CacheKey {
        method: "GET",
        scheme: scheme.to_owned(),
        host: host.to_lowercase(),
        target: target.to_owned(),
    }
}

/// Values of the `Vary`-listed request headers (lowercased names).
#[must_use]
pub fn vary_values(headers: &[(String, String)], vary: &[String]) -> Vec<String> {
    vary.iter()
        .map(|name| {
            headers
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| v.trim().to_owned())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .collect()
}

/// Facts the store needs from a raw origin response head.
pub struct ResponseFacts {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub cache_control: Vec<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub vary: Vec<String>,
    pub has_set_cookie: bool,
    pub storable_status: bool,
}

/// Parses the raw origin head (status line + headers, no terminator) into
/// storable facts. `None` is a malformed head: stream it, never store it.
#[must_use]
pub fn parse_origin_head(head: &[u8]) -> Option<ResponseFacts> {
    let mut lines = head.split(|b| *b == b'\n');
    let status_line = lines.next()?;
    let status_line = status_line.strip_suffix(b"\r").unwrap_or(status_line);
    let status_line = std::str::from_utf8(status_line).ok()?;
    let mut parts = status_line.splitn(3, ' ');
    parts.next()?;
    let status: u16 = parts.next()?.parse().ok()?;
    let reason = sanitize_reason(parts.next().unwrap_or("Unknown"));
    let mut headers = Vec::new();
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let colon = line.iter().position(|b| *b == b':')?;
        let name = std::str::from_utf8(&line[..colon])
            .ok()?
            .trim()
            .to_lowercase();
        let value = std::str::from_utf8(&line[colon + 1..])
            .ok()?
            .trim()
            .to_owned();
        if name.is_empty() {
            return None;
        }
        headers.push((name, value));
    }
    Some(response_facts(status, reason, headers))
}

fn response_facts(status: u16, reason: String, headers: Vec<(String, String)>) -> ResponseFacts {
    let has_set_cookie = headers.iter().any(|(n, _)| n == SET_COOKIE);
    let mut etag = None;
    let mut last_modified = None;
    let mut vary = Vec::new();
    let mut cache_control = Vec::new();
    for (name, value) in &headers {
        match name.as_str() {
            "etag" => etag = Some(value.clone()),
            "last-modified" => last_modified = Some(value.clone()),
            "vary" => vary.extend(
                value
                    .split(',')
                    .map(|v| v.trim().to_lowercase())
                    .filter(|v| !v.is_empty()),
            ),
            "cache-control" => cache_control.push(value.clone()),
            _ => {}
        }
    }
    ResponseFacts {
        storable_status: STORABLE_STATUSES.contains(&status),
        cache_control,
        etag,
        last_modified,
        vary,
        has_set_cookie,
        headers,
        reason,
        status,
    }
}

/// Effective TTL: the configured default shortened by the origin's
/// `s-maxage`/`max-age`, forced to zero by response `no-cache`.
#[must_use]
pub fn effective_ttl(default: Duration, cache_control: &[String]) -> Duration {
    let mut ttl = default;
    let mut no_cache = false;
    let mut has_s_maxage = false;
    for value in cache_control {
        for directive in value.split(',') {
            let directive = directive.trim();
            if directive.eq_ignore_ascii_case("no-cache") {
                no_cache = true;
            } else if directive.to_lowercase().starts_with("s-maxage=")
                && let Some(seconds) = directive
                    .split('=')
                    .nth(1)
                    .and_then(|v| v.trim().trim_matches('"').parse::<u64>().ok())
            {
                has_s_maxage = true;
                ttl = ttl.min(Duration::from_secs(seconds));
            }
        }
    }
    if !has_s_maxage {
        for value in cache_control {
            for directive in value.split(',') {
                let directive = directive.trim();
                if directive.to_lowercase().starts_with("max-age=")
                    && let Some(seconds) = directive
                        .split('=')
                        .nth(1)
                        .and_then(|v| v.trim().trim_matches('"').parse::<u64>().ok())
                {
                    ttl = ttl.min(Duration::from_secs(seconds));
                }
            }
        }
    }
    if no_cache { Duration::ZERO } else { ttl }
}

/// Whether the parsed origin response may be stored. Every `None` names its
/// reason: unstorable responses stream through untouched. Returns the
/// `Vary` the entry is keyed on; the caller computes the TTL and drops
/// zero-TTL entries without validators (revalidating them would loop on
/// every request for no bandwidth saved).
#[must_use]
pub fn storable_vary(facts: &ResponseFacts) -> Option<Vec<String>> {
    // Only the configured statuses; partial and redirect-with-session
    // shapes stay out.
    if !facts.storable_status {
        return None;
    }
    // H1 core: session and authentication responses are never stored.
    if has_shared_forbidden_header(facts) {
        return None;
    }
    // Explicit origin opt-outs.
    for value in &facts.cache_control {
        for directive in value.split(',') {
            let directive = directive.trim();
            if directive.eq_ignore_ascii_case("no-store")
                || directive.eq_ignore_ascii_case("private")
            {
                return None;
            }
        }
    }
    // `Vary: *` means "a different response per client": unstorable.
    if facts.vary.iter().any(|v| v == "*") {
        return None;
    }
    // A variant key on session identity would leak sessions across clients.
    if facts
        .vary
        .iter()
        .any(|v| UNKEYABLE_VARY.contains(&v.as_str()))
    {
        return None;
    }
    Some(facts.vary.clone())
}

/// Whether the response carries a header that cannot be part of a shared
/// representation. Kept separate from `storable_vary` so a `304` refresh
/// applies the same gate as a `200` store.
fn has_shared_forbidden_header(facts: &ResponseFacts) -> bool {
    facts
        .headers
        .iter()
        .any(|(name, _)| SHARED_FORBIDDEN_HEADERS.contains(&name.as_str()))
}

/// End-to-end headers of a response: hop-by-hop, framing and cache-managed
/// headers removed (recomputed on serve).
#[must_use]
pub fn end_to_end(headers: &[(String, String)]) -> Vec<(String, String)> {
    let connection_listed: Vec<String> = headers
        .iter()
        .filter(|(n, _)| *n == "connection")
        .flat_map(|(_, v)| v.split(','))
        .map(|t| t.trim().to_lowercase())
        .collect();
    headers
        .iter()
        .filter(|(name, _)| {
            !is_hop_by_hop(name)
                && !MANAGED_HEADERS.contains(&name.as_str())
                && name != "content-length"
                && name != "connection"
                && !connection_listed.contains(name)
        })
        .cloned()
        .collect()
}

/// What one origin response stores, decided in a single place (P0-10 /
/// EXT-H-01).
///
/// The four things that can disagree and corrupt a `HIT` are fixed here and
/// nowhere else:
///
/// * **`Content-Encoding`** — the entry holds the bytes the origin sent. The
///   coding this proxy negotiated for one client is re-derived on every serve
///   and never reaches the store; only an origin that pre-coded its own body
///   keeps its `Content-Encoding`, because that *is* the representation.
/// * **`Content-Length`** — never stored: the served length is the stored
///   body's ([`render_head`]), so no head can claim another body's size.
/// * **`Vary`** — the origin's list and only that list. The `Vary:
///   Accept-Encoding` the proxy adds when it codes a reply would otherwise
///   enter the key and fetch one URL once per coding.
/// * **The key** — the base key plus the origin `Vary` values of *this*
///   request, so `Accept-Encoding` only splits the cache when the origin
///   itself varies on it.
#[derive(Debug)]
pub struct StoredRepresentation {
    /// Base key plus variant selection for this request.
    pub key: CacheKey,
    /// `Vary` of the stored entry (the origin's).
    pub vary: Vec<String>,
    /// This request's values for `vary`, in order.
    pub vary_values: Vec<String>,
    /// End-to-end headers of the origin response (no framing, no coding the
    /// proxy added, no cache markers).
    pub headers: Vec<(String, String)>,
    pub status: u16,
    pub reason: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub ttl: Duration,
    /// Body length the store will hold (the origin's, identity).
    pub len: u64,
}

/// Decides the representation an entry stores. `head` must be the **origin's**
/// response head, before any client-facing rewrite (rule headers, product
/// banner, compression, cache markers): storing from the rewritten head is
/// what glued one representation's head to another's body.
#[must_use]
pub fn store_representation(
    settings: &CacheSettings,
    key: &CacheKey,
    request_headers: &[(String, String)],
    method: &str,
    declared_len: Option<u64>,
    head: &[u8],
) -> Option<StoredRepresentation> {
    // `HEAD` populates nothing (served from `GET` entries); only a declared
    // length can be assembled and stored.
    if method != "GET" {
        return None;
    }
    let len = declared_len?;
    if len > settings.max_entry_bytes as u64 {
        return None;
    }
    let facts = parse_origin_head(head)?;
    let vary = storable_vary(&facts)?;
    let ttl = effective_ttl(settings.default_ttl, &facts.cache_control);
    if ttl.is_zero() && facts.etag.is_none() && facts.last_modified.is_none() {
        return None;
    }
    let headers = end_to_end(&facts.headers);
    let vary_values = vary_values(request_headers, &vary);
    // The entry's weight is its body plus the headers it stores plus the fixed
    // accounting overhead, and the cache may only keep what fits
    // `max_memory_bytes`. Cutting here, before the assembly allocates a single
    // byte, is what stops a body whose entry can never fit from being held in
    // RAM and then evicted or, worse, kept over budget (EXT-M-13): a body at
    // `max_entry_bytes` with headers is already heavier than the smallest
    // legal memory budget. `max_entry_bytes` alone is not the budget — it is
    // checked against the declared length, and one entry cannot spend more
    // than the whole cache.
    let weight = usize::try_from(len).ok()?
        + headers
            .iter()
            .map(|(name, value)| name.len() + value.len())
            .sum::<usize>()
        + vary.iter().map(String::len).sum::<usize>()
        + vary_values.iter().map(String::len).sum::<usize>()
        + ENTRY_OVERHEAD_BYTES;
    if weight > settings.max_memory_bytes {
        return None;
    }
    Some(StoredRepresentation {
        key: key.clone(),
        vary_values,
        vary,
        headers,
        status: facts.status,
        reason: facts.reason,
        etag: facts.etag,
        last_modified: facts.last_modified,
        ttl,
        len,
    })
}

/// Renders a stored entry as an origin-style head (status line + headers +
/// `Content-Length`), ready for the rule/compression tail. No trailing
/// terminator, like every head the engine writes: the caller appends
/// `HEAD_END`.
#[must_use]
pub fn render_head(entry: &StoredEntry) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {} {}", entry.status, entry.reason).into_bytes();
    for (name, value) in &entry.headers {
        head.extend_from_slice(b"\r\n");
        head.extend_from_slice(name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
    }
    head.extend_from_slice(format!("\r\ncontent-length: {}", entry.body.len()).as_bytes());
    head
}

/// Client `If-None-Match` against a stored `ETag` (strong comparison with
/// `W/` tolerated on either side, `*` matches any current representation).
#[must_use]
pub fn client_fresh(if_none_match: &str, etag: Option<&str>) -> bool {
    let etag = etag.unwrap_or("");
    for tag in if_none_match.split(',') {
        let tag = tag.trim().trim_start_matches("W/").trim_matches('"');
        if tag == "*"
            || (!etag.is_empty() && tag == etag.trim_start_matches("W/").trim_matches('"'))
        {
            return true;
        }
    }
    false
}

fn sanitize_reason(reason: &str) -> String {
    let clean: String = reason
        .bytes()
        .filter(|b| (0x20..0x7f).contains(b))
        .take(64)
        .map(char::from)
        .collect();
    if clean.trim().is_empty() {
        "Unknown".to_owned()
    } else {
        clean
    }
}

/// Current Unix time, for disk timestamps (kept beside the monotonic
/// clock the TTL runs on).
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl CacheKey {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(self.method.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(self.scheme.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(self.host.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(self.target.as_bytes());
        out
    }
}

fn file_stem_hash(path: &Path) -> u64 {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .and_then(|stem| u64::from_str_radix(stem, 16).ok())
        .unwrap_or(0)
}

fn encode_entry(key: &CacheKey, entry: &StoredEntry) -> Vec<u8> {
    let mut out = Vec::with_capacity(entry.body.len() + 512);
    out.extend_from_slice(&DISK_MAGIC);
    let key_bytes = key.encode();
    push_u32(
        &mut out,
        u32::try_from(key_bytes.len()).expect("the value fits in the destination type"),
    );
    out.extend_from_slice(&key_bytes);
    push_u16(&mut out, entry.status);
    push_str(&mut out, &entry.reason);
    push_u64(&mut out, entry.stored_at_unix);
    push_u64(&mut out, entry.ttl.as_secs());
    push_u32(
        &mut out,
        u32::try_from(entry.headers.len()).expect("the value fits in the destination type"),
    );
    for (name, value) in &entry.headers {
        push_str(&mut out, name);
        push_str(&mut out, value);
    }
    push_opt_str(&mut out, entry.etag.as_deref());
    push_opt_str(&mut out, entry.last_modified.as_deref());
    push_u32(
        &mut out,
        u32::try_from(entry.vary.len()).expect("the value fits in the destination type"),
    );
    for name in &entry.vary {
        push_str(&mut out, name);
    }
    push_u32(
        &mut out,
        u32::try_from(entry.vary_values.len()).expect("the value fits in the destination type"),
    );
    for value in &entry.vary_values {
        push_str(&mut out, value);
    }
    let mut flags = 0u8;
    if entry.framing_none {
        flags |= 1;
    }
    if entry.has_declared_len {
        flags |= 2;
    }
    out.push(flags);
    push_u64(&mut out, entry.body.len() as u64);
    out.extend_from_slice(&entry.body);
    out
}

#[allow(clippy::too_many_lines)]
fn decode_entry(bytes: &[u8], max_body: usize) -> Option<(CacheKey, StoredParts)> {
    if bytes.get(..4)? != DISK_MAGIC {
        return None;
    }
    let mut pos = 4usize;
    let key_len = read_u32(bytes, &mut pos)? as usize;
    if key_len > 8192 {
        return None;
    }
    let key_bytes = read_bytes(bytes, &mut pos, key_len)?;
    let mut parts = key_bytes.split(|b| *b == b'\n');
    if parts.next()? != b"GET" {
        return None;
    }
    let scheme = std::str::from_utf8(parts.next()?).ok()?.to_owned();
    let host = std::str::from_utf8(parts.next()?).ok()?.to_owned();
    let target = std::str::from_utf8(parts.next()?).ok()?.to_owned();
    if parts.next().is_some() || scheme.is_empty() || host.is_empty() || target.is_empty() {
        return None;
    }
    let status = read_u16(bytes, &mut pos)?;
    if !STORABLE_STATUSES.contains(&status) {
        return None;
    }
    let reason = sanitize_reason(&read_str(bytes, &mut pos)?);
    let stored_at_unix = read_u64(bytes, &mut pos)?;
    let ttl = Duration::from_secs(read_u64(bytes, &mut pos)?);
    if ttl.is_zero() || ttl > Duration::from_hours(24) {
        return None;
    }
    let header_count = read_u32(bytes, &mut pos)? as usize;
    if header_count > 1000 {
        return None;
    }
    let mut headers = Vec::with_capacity(header_count.min(64));
    for _ in 0..header_count {
        headers.push((read_str(bytes, &mut pos)?, read_str(bytes, &mut pos)?));
    }
    let etag = read_opt_str(bytes, &mut pos)?;
    let last_modified = read_opt_str(bytes, &mut pos)?;
    let vary_count = read_u32(bytes, &mut pos)? as usize;
    if vary_count > 32 {
        return None;
    }
    let mut vary = Vec::with_capacity(vary_count);
    for _ in 0..vary_count {
        vary.push(read_str(bytes, &mut pos)?);
    }
    let values_count = read_u32(bytes, &mut pos)? as usize;
    if values_count != vary_count || values_count > 32 {
        return None;
    }
    let mut vary_values = Vec::with_capacity(values_count);
    for _ in 0..values_count {
        vary_values.push(read_str(bytes, &mut pos)?);
    }
    let flags = *read_bytes(bytes, &mut pos, 1)?.first()?;
    let body_len = usize::try_from(read_u64(bytes, &mut pos)?)
        .expect("the value fits in the destination type");
    if body_len > max_body {
        return None;
    }
    let body = read_bytes(bytes, &mut pos, body_len)?.to_vec();
    if pos != bytes.len() {
        return None;
    }
    Some((
        CacheKey {
            method: "GET",
            scheme,
            host,
            target,
        },
        StoredParts {
            status,
            reason,
            headers,
            body,
            etag,
            last_modified,
            vary,
            vary_values,
            framing_none: flags & 1 != 0,
            has_declared_len: flags & 2 != 0,
            stored_at_unix,
            ttl,
        },
    ))
}

fn read_bytes<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = (*pos).checked_add(len)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

fn read_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    let slice = read_bytes(bytes, pos, 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let slice = read_bytes(bytes, pos, 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let slice = read_bytes(bytes, pos, 8)?;
    let mut array = [0u8; 8];
    array.copy_from_slice(slice);
    Some(u64::from_le_bytes(array))
}

fn read_str(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len = read_u32(bytes, pos)? as usize;
    if len > 1_048_576 {
        return None;
    }
    std::str::from_utf8(read_bytes(bytes, pos, len)?)
        .ok()?
        .to_owned()
        .into()
}

// `None` = field absent and `Some(None)` = stored null: the disk format keeps
// them apart.
#[allow(clippy::option_option)]
fn read_opt_str(bytes: &[u8], pos: &mut usize) -> Option<Option<String>> {
    let len = read_u32(bytes, pos)?;
    if len == DISK_NONE {
        return Some(None);
    }
    if len as usize > 1_048_576 {
        return None;
    }
    std::str::from_utf8(read_bytes(bytes, pos, len as usize)?)
        .ok()
        .map(|text| Some(text.to_owned()))
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_str(out: &mut Vec<u8>, value: &str) {
    push_u32(
        out,
        u32::try_from(value.len()).expect("the value fits in the destination type"),
    );
    out.extend_from_slice(value.as_bytes());
}

fn push_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(text) => push_str(out, text),
        None => push_u32(out, DISK_NONE),
    }
}

/// Live view of one listener's cache for `GET /api/v1/cache`.
#[derive(Debug, Clone, Serialize)]
pub struct CacheSnapshot {
    pub listener: String,
    pub entries: usize,
    pub bytes: usize,
    pub objects: Vec<CachedObjectView>,
}

/// One stored object, as the operator sees it (H1 visibility).
#[derive(Debug, Clone, Serialize)]
pub struct CachedObjectView {
    pub key: String,
    pub status: u16,
    pub age_secs: u64,
    pub ttl_secs: u64,
    pub hits: u64,
    pub bytes: usize,
    pub vary: Vec<String>,
    pub etag: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metrics() -> Arc<Metrics> {
        Arc::new(Metrics::default())
    }

    fn settings() -> CacheSettings {
        CacheSettings::test_defaults()
    }

    fn key() -> CacheKey {
        base_key("GET", "http", "example.com", "/static/app.js")
    }

    fn parts(status: u16) -> StoredParts {
        StoredParts {
            status,
            reason: "OK".to_owned(),
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: b"hello".to_vec(),
            etag: None,
            last_modified: None,
            vary: Vec::new(),
            vary_values: Vec::new(),
            framing_none: false,
            has_declared_len: true,
            ttl: Duration::from_secs(60),
            stored_at_unix: unix_now(),
        }
    }

    #[test]
    fn a_304_that_revokes_shared_storability_is_not_refreshable() {
        let clean = parse_origin_head(b"HTTP/1.1 304 Not Modified\r\netag: \"v1\"\r\n")
            .expect("clean 304 facts");
        assert!(Cache::refresh_storable(&clean, &[]));
        assert!(
            Cache::refresh_storable(&clean, &["accept-language".to_owned()]),
            "a 304 that omits Vary keeps the stored key"
        );

        let cookie =
            parse_origin_head(b"HTTP/1.1 304 Not Modified\r\nset-cookie: session=1; Path=/\r\n")
                .expect("cookie 304 facts");
        assert!(!Cache::refresh_storable(&cookie, &[]));

        let private = parse_origin_head(b"HTTP/1.1 304 Not Modified\r\ncache-control: private\r\n")
            .expect("private 304 facts");
        assert!(!Cache::refresh_storable(&private, &[]));

        let no_store =
            parse_origin_head(b"HTTP/1.1 304 Not Modified\r\ncache-control: no-store\r\n")
                .expect("no-store 304 facts");
        assert!(!Cache::refresh_storable(&no_store, &[]));

        let changed_vary =
            parse_origin_head(b"HTTP/1.1 304 Not Modified\r\nvary: accept-language\r\n")
                .expect("vary 304 facts");
        assert!(!Cache::refresh_storable(&changed_vary, &[]));
        assert!(Cache::refresh_storable(
            &changed_vary,
            &["accept-language".to_owned()]
        ));

        let session_vary = parse_origin_head(b"HTTP/1.1 304 Not Modified\r\nvary: cookie\r\n")
            .expect("session vary 304 facts");
        assert!(!Cache::refresh_storable(&session_vary, &[]));
    }

    #[tokio::test]
    async fn a_completion_before_wait_is_not_lost() {
        let cache = Cache::load(
            CacheSettings {
                lock_wait: Duration::from_millis(50),
                ..settings()
            },
            metrics(),
        )
        .expect("builds");
        let key = key();
        assert!(matches!(cache.lookup(&key, &[], false), Lookup::Fetch));
        let Lookup::Wait(shared) = cache.lookup(&key, &[], false) else {
            panic!("the second lookup must wait on the in-flight fetch")
        };
        cache.complete(key, FetchOutcome::Stored(parts(200))).await;
        assert_eq!(
            cache.wait(&shared).await,
            Some(FetchResult::Ready),
            "a completion published before wait() must not be lost"
        );
    }

    #[tokio::test]
    async fn a_wait_observes_a_later_completion() {
        let cache = Cache::load(
            CacheSettings {
                lock_wait: Duration::from_secs(1),
                ..settings()
            },
            metrics(),
        )
        .expect("builds");
        let key = key();
        assert!(matches!(cache.lookup(&key, &[], false), Lookup::Fetch));
        let Lookup::Wait(shared) = cache.lookup(&key, &[], false) else {
            panic!("the second lookup must wait on the in-flight fetch")
        };
        let wait = cache.wait(&shared);
        let complete = async {
            tokio::task::yield_now().await;
            cache.complete(key, FetchOutcome::Stored(parts(200))).await;
        };
        let (result, ()) = tokio::join!(wait, complete);
        assert_eq!(result, Some(FetchResult::Ready));
    }

    #[tokio::test]
    async fn a_wait_times_out_without_a_completion() {
        let cache = Cache::load(
            CacheSettings {
                lock_wait: Duration::from_millis(10),
                ..settings()
            },
            metrics(),
        )
        .expect("builds");
        let key = key();
        assert!(matches!(cache.lookup(&key, &[], false), Lookup::Fetch));
        let Lookup::Wait(shared) = cache.lookup(&key, &[], false) else {
            panic!("the second lookup must wait on the in-flight fetch")
        };
        assert_eq!(cache.wait(&shared).await, None);
    }

    #[tokio::test]
    async fn miss_then_hit() {
        let cache = Cache::load(settings(), metrics()).expect("builds");
        let key = key();
        assert!(matches!(cache.lookup(&key, &[], false), Lookup::Fetch));
        // A second lookup while in-flight waits instead of fetching twice.
        assert!(matches!(cache.lookup(&key, &[], false), Lookup::Wait(_)));
        cache
            .complete(key.clone(), FetchOutcome::Stored(parts(200)))
            .await;
        match cache.lookup(&key, &[], false) {
            Lookup::Hit(entry) => assert_eq!(entry.body, b"hello"),
            _ => panic!("stored entry must hit"),
        }
    }

    #[tokio::test]
    async fn failure_drops_the_stale_entry() {
        let cache = Cache::load(settings(), metrics()).expect("builds");
        let key = key();
        assert!(matches!(cache.lookup(&key, &[], false), Lookup::Fetch));
        cache
            .complete(
                key.clone(),
                FetchOutcome::Stored(StoredParts {
                    etag: Some("\"v1\"".to_owned()),
                    ..parts(200)
                }),
            )
            .await;
        assert!(matches!(
            cache.lookup(&key, &[], true),
            Lookup::Revalidate(_)
        ));
        cache.complete(key.clone(), FetchOutcome::Gone).await;
        assert!(matches!(cache.lookup(&key, &[], false), Lookup::Fetch));
    }

    #[test]
    fn session_headers_bypass() {
        let headers = vec![("cookie".to_owned(), "s=1".to_owned())];
        assert_eq!(
            decide("GET", true, &headers, false).unwrap_err(),
            Bypass::SessionHeader
        );
        assert_eq!(
            decide("POST", true, &[], false).unwrap_err(),
            Bypass::Method
        );
        assert_eq!(decide("GET", false, &[], false).unwrap_err(), Bypass::Body);
        assert_eq!(
            decide("GET", true, &[], true).unwrap_err(),
            Bypass::CookieAffinity
        );
        assert!(decide("GET", true, &[], false).is_ok());
        assert!(decide("HEAD", true, &[], false).is_ok());
    }

    fn request_policy(value: &str) -> RequestCachePolicy {
        let (policy, no_store) =
            request_cache_policy(&[("cache-control".to_owned(), value.to_owned())]);
        assert!(!no_store, "unexpected no-store in {value:?}");
        policy
    }

    #[test]
    fn request_cache_control_parses_supported_directives() {
        assert_eq!(request_policy(""), RequestCachePolicy::default());
        assert_eq!(
            request_policy("max-age=0"),
            RequestCachePolicy {
                max_age: Some(0),
                ..RequestCachePolicy::default()
            }
        );
        assert_eq!(
            request_policy("MAX-AGE=120, Min-Fresh=30, max-stale=600"),
            RequestCachePolicy {
                max_age: Some(120),
                min_fresh: Some(30),
                max_stale: Some(MaxStale::Seconds(600)),
                ..RequestCachePolicy::default()
            }
        );
        assert_eq!(
            request_policy("max-stale"),
            RequestCachePolicy {
                max_stale: Some(MaxStale::Any),
                ..RequestCachePolicy::default()
            }
        );
        // Unknown directives are ignored, including their arguments.
        assert_eq!(
            request_policy("only-if-cached, stale-if-error=60, max-age=7"),
            RequestCachePolicy {
                max_age: Some(7),
                ..RequestCachePolicy::default()
            }
        );
    }

    #[test]
    fn request_cache_control_invalid_values_are_strict_and_duplicates_use_the_minimum() {
        for invalid in [
            "max-age=",
            "max-age=abc",
            "max-age=-1",
            "max-age=+5",
            "max-age=18446744073709551616",
        ] {
            assert_eq!(
                request_policy(invalid).max_age,
                Some(0),
                "{invalid:?} must conservatively mean max-age=0"
            );
        }
        assert_eq!(request_policy("min-fresh=abc").min_fresh, Some(0));
        assert_eq!(
            request_policy("max-stale=abc").max_stale,
            Some(MaxStale::Seconds(0))
        );
        assert_eq!(request_policy("max-age=60, max-age=10").max_age, Some(10));
        assert_eq!(
            request_policy("max-age=10, max-age=invalid").max_age,
            Some(0),
            "an invalid duplicate cannot make the policy less strict"
        );
        assert_eq!(
            request_policy("min-fresh=20, min-fresh=5").min_fresh,
            Some(5)
        );
        assert_eq!(
            request_policy("max-stale=20, max-stale=10").max_stale,
            Some(MaxStale::Seconds(10))
        );
        assert_eq!(
            request_policy("max-stale, max-stale=10").max_stale,
            Some(MaxStale::Seconds(10)),
            "a finite duplicate is stricter than unlimited staleness"
        );
        assert_eq!(
            request_policy("max-stale=10, max-stale").max_stale,
            Some(MaxStale::Seconds(10))
        );
    }

    #[test]
    fn request_no_store_bypasses_even_with_freshness_directives() {
        let headers = vec![
            ("Cache-Control".to_owned(), "max-age=60".to_owned()),
            ("cache-control".to_owned(), "no-store".to_owned()),
        ];
        assert_eq!(
            decide_policy("GET", true, &headers, false).unwrap_err(),
            Bypass::NoStore
        );
    }

    #[tokio::test]
    async fn max_age_and_min_fresh_decide_each_lookup_without_storing_the_policy() {
        let cache = Cache::load(settings(), metrics()).expect("builds");
        let key = key();
        cache
            .complete(
                key.clone(),
                FetchOutcome::Stored(StoredParts {
                    etag: Some("\"v1\"".to_owned()),
                    ..parts(200)
                }),
            )
            .await;

        // A satisfiable min-fresh and a max-age above the stored age hit.
        assert!(matches!(
            cache.lookup_with_policy(
                &key,
                &[],
                &RequestCachePolicy {
                    min_fresh: Some(30),
                    ..RequestCachePolicy::default()
                }
            ),
            Lookup::Hit(_)
        ));
        assert!(matches!(
            cache.lookup_with_policy(
                &key,
                &[],
                &RequestCachePolicy {
                    max_age: Some(60),
                    ..RequestCachePolicy::default()
                }
            ),
            Lookup::Hit(_)
        ));

        // max-age=0 revalidates this caller, but the next plain lookup still
        // hits the same fresh entry: the directive never entered the store.
        assert!(matches!(
            cache.lookup_with_policy(
                &key,
                &[],
                &RequestCachePolicy {
                    max_age: Some(0),
                    ..RequestCachePolicy::default()
                }
            ),
            Lookup::Revalidate(_)
        ));
        assert!(matches!(
            cache.lookup_with_policy(&key, &[], &RequestCachePolicy::default()),
            Lookup::Hit(_)
        ));
    }

    #[tokio::test]
    async fn unsatisfiable_min_fresh_revalidates() {
        let cache = Cache::load(settings(), metrics()).expect("builds");
        let key = key();
        cache
            .complete(
                key.clone(),
                FetchOutcome::Stored(StoredParts {
                    etag: Some("\"v1\"".to_owned()),
                    ..parts(200)
                }),
            )
            .await;
        assert!(matches!(
            cache.lookup_with_policy(
                &key,
                &[],
                &RequestCachePolicy {
                    min_fresh: Some(120),
                    ..RequestCachePolicy::default()
                }
            ),
            Lookup::Revalidate(_)
        ));
    }

    #[tokio::test]
    async fn max_stale_serves_only_within_its_margin() {
        let cache = Cache::load(settings(), metrics()).expect("builds");
        let key = key();
        cache
            .complete(
                key.clone(),
                FetchOutcome::Stored(StoredParts {
                    etag: Some("\"v1\"".to_owned()),
                    ttl: Duration::ZERO,
                    ..parts(200)
                }),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(matches!(
            cache.lookup_with_policy(
                &key,
                &[],
                &RequestCachePolicy {
                    max_stale: Some(MaxStale::Seconds(60)),
                    ..RequestCachePolicy::default()
                }
            ),
            Lookup::Hit(_)
        ));
        assert!(matches!(
            cache.lookup_with_policy(
                &key,
                &[],
                &RequestCachePolicy {
                    max_stale: Some(MaxStale::Any),
                    ..RequestCachePolicy::default()
                }
            ),
            Lookup::Hit(_)
        ));
        assert!(matches!(
            cache.lookup_with_policy(
                &key,
                &[],
                &RequestCachePolicy {
                    max_stale: Some(MaxStale::Seconds(0)),
                    ..RequestCachePolicy::default()
                }
            ),
            Lookup::Revalidate(_)
        ));
    }

    #[test]
    fn set_cookie_is_never_storable() {
        let head = b"HTTP/1.1 200 OK\r\nset-cookie: s=1; Path=/\r\ncontent-length: 2\r\n";
        let facts = parse_origin_head(head).expect("parses");
        assert!(facts.has_set_cookie);
        assert!(storable_vary(&facts).is_none());
    }

    #[test]
    fn authentication_challenges_are_never_storable() {
        for name in ["www-authenticate", "proxy-authenticate"] {
            let head = format!(
                "HTTP/1.1 200 OK\r\n{name}: Basic realm=\"private\"\r\ncontent-length: 0\r\n"
            );
            let facts = parse_origin_head(head.as_bytes()).expect("parses");
            assert!(
                storable_vary(&facts).is_none(),
                "{name} must never enter a shared cache entry"
            );
            let not_modified = format!("HTTP/1.1 304 Not Modified\r\n{name}: Basic\r\n");
            let facts_304 = parse_origin_head(not_modified.as_bytes()).expect("parses");
            assert!(
                !Cache::refresh_storable(&facts_304, &[]),
                "a 304 carrying {name} must invalidate the entry"
            );
        }
    }

    #[test]
    fn vary_with_multiple_values_is_keyed_exactly() {
        let facts = parse_origin_head(
            b"HTTP/1.1 200 OK\r\nvary: Accept-Language, Accept-Encoding\r\ncontent-length: 0\r\n",
        )
        .expect("parses");
        assert_eq!(facts.vary, vec!["accept-language", "accept-encoding"]);
        assert_eq!(storable_vary(&facts), Some(facts.vary.clone()));

        let headers = vec![
            ("accept-language".to_owned(), "en".to_owned()),
            ("accept-language".to_owned(), "fr".to_owned()),
            ("accept-encoding".to_owned(), "gzip".to_owned()),
        ];
        assert_eq!(
            vary_values(&headers, &facts.vary),
            vec!["en, fr".to_owned(), "gzip".to_owned()]
        );
        assert_ne!(
            vary_values(&headers, &facts.vary),
            vary_values(
                &[("accept-language".to_owned(), "en, fr".to_owned())],
                &facts.vary
            ),
            "multiple fields are joined, not folded into one comma-separated value"
        );
    }

    #[test]
    fn ttl_honors_the_origin_bound() {
        let minute = Duration::from_secs(60);
        assert_eq!(
            effective_ttl(minute, &["max-age=10".to_owned()]),
            Duration::from_secs(10)
        );
        assert_eq!(effective_ttl(minute, &["max-age=600".to_owned()]), minute);
        assert_eq!(
            effective_ttl(minute, &["s-maxage=5, max-age=600".to_owned()]),
            Duration::from_secs(5)
        );
        assert_eq!(
            effective_ttl(minute, &["no-cache".to_owned()]),
            Duration::ZERO
        );
    }

    #[test]
    fn client_304_on_etag_match() {
        assert!(client_fresh("\"abc\"", Some("\"abc\"")));
        assert!(client_fresh("W/\"abc\"", Some("\"abc\"")));
        assert!(client_fresh("*", Some("\"abc\"")));
        assert!(!client_fresh("\"other\"", Some("\"abc\"")));
    }

    #[test]
    fn disk_round_trip_restores_unexpired_entries() {
        let dir = std::env::temp_dir().join(format!("eqproxy-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let cache = Cache::load(
                CacheSettings {
                    disk_dir: Some(dir.clone()),
                    ..settings()
                },
                metrics(),
            )
            .expect("builds");
            let key = key();
            assert!(matches!(cache.lookup(&key, &[], false), Lookup::Fetch));
            cache.complete(key, FetchOutcome::Stored(parts(200))).await;
        });
        let reloaded = Cache::load(
            CacheSettings {
                disk_dir: Some(dir.clone()),
                ..settings()
            },
            metrics(),
        )
        .expect("reloads");
        match reloaded.lookup(&key(), &[], false) {
            Lookup::Hit(entry) => assert_eq!(entry.body, b"hello"),
            _ => panic!("disk entry must hit after reload"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_representation_decides_coding_length_vary_and_key_together() {
        // P0-10 / EXT-H-01: the four things a `HIT` relies on are fixed in
        // one place, from the origin's own head.
        let origin_head = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2048\r\ncache-control: max-age=60\r\n";
        let gzip_client = vec![("accept-encoding".to_owned(), "gzip".to_owned())];
        let stored = store_representation(
            &settings(),
            &key(),
            &gzip_client,
            "GET",
            Some(2048),
            origin_head,
        )
        .expect("a cacheable origin response stores");
        assert_eq!(stored.len, 2048, "the stored body is the origin's");
        assert!(stored.vary.is_empty(), "the origin did not vary");
        assert_eq!(stored.vary_values, [] as [std::string::String; 0]);
        assert!(
            stored
                .headers
                .iter()
                .all(|(name, _)| name != "content-encoding"),
            "a coding this proxy might negotiate is never part of the entry"
        );
        assert!(
            stored
                .headers
                .iter()
                .all(|(name, _)| name != "content-length"),
            "the length is rendered from the stored body, never carried"
        );

        // An origin that pre-coded its own body keeps that coding: it is the
        // representation, not a per-client negotiation.
        let pre_coded = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 900\r\ncache-control: max-age=60\r\ncontent-encoding: gzip\r\nvary: accept-encoding\r\n";
        let stored = store_representation(
            &settings(),
            &key(),
            &gzip_client,
            "GET",
            Some(900),
            pre_coded,
        )
        .expect("a pre-coded origin response stores");
        assert_eq!(stored.vary, vec!["accept-encoding".to_owned()]);
        assert_eq!(stored.vary_values, vec!["gzip".to_owned()]);
        assert_eq!(
            stored
                .headers
                .iter()
                .find(|(name, _)| name == "content-encoding")
                .map(|(_, value)| value.as_str()),
            Some("gzip"),
            "the origin's own coding is part of the representation"
        );

        // Not storable: no declared length, a method that populates nothing,
        // and a body over the entry bound.
        assert!(store_representation(&settings(), &key(), &[], "GET", None, origin_head).is_none());
        assert!(
            store_representation(&settings(), &key(), &[], "HEAD", Some(2048), origin_head)
                .is_none()
        );
        let small = CacheSettings {
            max_entry_bytes: 1024,
            ..settings()
        };
        assert!(
            store_representation(&small, &key(), &[], "GET", Some(2048), origin_head).is_none()
        );
    }

    /// EXT-M-13: one entry's weight is its body plus the headers it stores plus
    /// the accounting overhead, and it can never spend more than the whole
    /// cache. A body that fits `max_entry_bytes` but leaves no room for its own
    /// headers is refused while planning — before the assembly allocates any
    /// memory — so the process never holds an entry it could only evict.
    #[test]
    fn a_body_whose_entry_cannot_fit_the_memory_budget_is_not_planned() {
        let budget = 64 * 1024;
        let bounded = CacheSettings {
            max_memory_bytes: budget,
            max_entry_bytes: budget,
            ..settings()
        };
        let head = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncache-control: max-age=60\r\n";
        // The body alone reaches the entry bound: headers + overhead push the
        // entry over the memory budget, so no assembly may start.
        assert!(
            store_representation(&bounded, &key(), &[], "GET", Some(budget as u64), head).is_none(),
            "a body at max_entry_bytes cannot fit max_memory_bytes once its headers count"
        );
        assert!(
            store_representation(&bounded, &key(), &[], "GET", Some(budget as u64 - 1), head)
                .is_none(),
            "one byte less still leaves no room for the stored headers"
        );
        // A body that leaves room for its own headers is planned as usual.
        assert!(
            store_representation(
                &bounded,
                &key(),
                &[],
                "GET",
                Some(budget as u64 - 4096),
                head
            )
            .is_some(),
            "the bound rejects entries that cannot fit, not normal ones"
        );
    }

    /// EXT-M-13: the planner is not the only store path (a lock waiter's
    /// direct fetch stores too), so the total budget is enforced again at
    /// insertion: an entry heavier than `max_memory_bytes` is never kept.
    #[tokio::test]
    async fn a_direct_store_heavier_than_the_budget_is_refused() {
        let budget = 64 * 1024;
        let cache = Cache::load(
            CacheSettings {
                max_memory_bytes: budget,
                max_entry_bytes: budget,
                ..settings()
            },
            metrics(),
        )
        .expect("builds");
        let mut stored = parts(200);
        stored.body = vec![b'x'; budget];
        cache.store_direct(key(), stored).await;
        let snapshot = cache.snapshot();
        assert_eq!(
            snapshot.entries, 0,
            "an entry heftier than the cache is not stored"
        );
        assert_eq!(
            snapshot.bytes, 0,
            "the stored bytes never exceed max_memory_bytes"
        );
        assert!(snapshot.bytes <= budget);
    }
}
