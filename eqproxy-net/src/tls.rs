//! TLS (A11/A12) with rustls: termination at the listener and client to backends.
//!
//! - **Server (A11)**: certificate chain + PEM private key, explicit ALPN
//!   (A14) and minimum TLS 1.2 (TLS 1.0/1.1 are never accepted).
//! - **Client (A12)**: certificate **and name** verification on
//!   by default (SNI derived from the address or `server_name`); `verify =
//!   false` is a conscious, dangerous opt-out (`THREAT_MODEL`), and `ca_file`
//!   adds private CAs to the Mozilla roots.
//! - **Renewal (D7)**: the certificates live behind a resolver the acceptor
//!   consults on every handshake, so a rotation swaps them in place — the
//!   listener, the QUIC endpoint and its live connections are untouched.
//! - `CryptoProvider`: aws-lc-rs (ADR-0004). 100 % safe Rust code.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use eqproxy_core::tls_policy::{KxGroupName, PqMode, effective_groups, validate_groups};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, IpAddr, PrivateKeyDer, ServerName};
use std::fmt::Write as _;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Minimum accepted TLS version (1.0/1.1 do not exist in modern rustls).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TlsVersion {
    /// TLS 1.2 at minimum (default).
    #[default]
    V1_2,
    /// TLS 1.3 only.
    V1_3,
}

/// Key-exchange policy of one TLS endpoint (listener or backend): the shared
/// mode/group rules from [`eqproxy_core::tls_policy`] plus the mapping to the
/// pinned rustls/aws-lc-rs provider.
///
/// `groups` wins over the mode default when present; the mode is still
/// enforced on top of the explicit list. The order is the **preference order**
/// `EQProxy` offers: rustls sends a key share for the first group(s) and, on the
/// server side, selects the first group in the list that the peer also
/// offered. On the client side the backend still makes the final choice, so
/// only `require` turns the offer into a guarantee.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KxPolicy {
    /// Post-quantum mode (`prefer` by default).
    pub mode: PqMode,
    /// Explicit group order; `None` uses the mode default.
    pub groups: Option<Vec<KxGroupName>>,
}

impl KxPolicy {
    /// Policy with an explicit group list.
    #[must_use]
    pub fn new(mode: PqMode, groups: Option<Vec<KxGroupName>>) -> Self {
        Self { mode, groups }
    }

    /// Groups this policy really offers, in order.
    #[must_use]
    pub fn effective_groups(&self) -> Vec<KxGroupName> {
        effective_groups(self.mode, self.groups.as_deref())
    }

    /// Whether this policy needs TLS 1.3 only (`require`): TLS 1.2 cannot
    /// negotiate a hybrid group and must not become a silent bypass.
    #[must_use]
    pub fn tls13_only(&self) -> bool {
        self.mode == PqMode::Require
    }

    /// Validates the mode/list coherence (shared with the configuration gate).
    ///
    ///# Errors
    ///
    ///Returns an actionable message when the list is empty, repeats a group or
    ///contradicts the mode.
    pub fn validate(&self) -> Result<(), String> {
        validate_groups(self.mode, self.groups.as_deref())
    }

    /// rustls crypto provider with the effective groups in order.
    ///
    /// A clone of the pinned aws-lc-rs provider, so cipher suites, signature
    /// schemes and the FIPS/non-FIPS build are exactly the ones rustls already
    /// uses; only `kx_groups` changes. Callers validate the policy first, so
    /// the list is never empty here.
    fn provider(&self) -> Arc<rustls::crypto::CryptoProvider> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = self
            .effective_groups()
            .iter()
            .map(|group| crypto_group(*group))
            .collect();
        Arc::new(provider)
    }
}

/// Provider object behind a supported group (the pinned aws-lc-rs build).
fn crypto_group(group: KxGroupName) -> &'static dyn rustls::crypto::SupportedKxGroup {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
    match group {
        KxGroupName::X25519MlKem768 => X25519MLKEM768,
        KxGroupName::X25519 => X25519,
        KxGroupName::Secp256r1 => SECP256R1,
        KxGroupName::Secp384r1 => SECP384R1,
    }
}

/// Maps a rustls `NamedGroup` to the group this build can report.
fn from_named(name: rustls::NamedGroup) -> Option<KxGroupName> {
    match name {
        rustls::NamedGroup::X25519MLKEM768 => Some(KxGroupName::X25519MlKem768),
        rustls::NamedGroup::X25519 => Some(KxGroupName::X25519),
        rustls::NamedGroup::secp256r1 => Some(KxGroupName::Secp256r1),
        rustls::NamedGroup::secp384r1 => Some(KxGroupName::Secp384r1),
        _ => None,
    }
}

/// Maps a negotiated rustls group to the metric label.
#[must_use]
pub fn kx_group_seen(
    group: Option<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> eqproxy_core::TlsKxGroupSeen {
    kx_group_seen_named(group.map(rustls::crypto::SupportedKxGroup::name))
}

/// Maps a group name (as exposed by a completed handshake, e.g. the QUIC
/// `HandshakeData`) to the metric label. `None` is `unknown`, never a guess.
#[must_use]
pub fn kx_group_seen_named(name: Option<rustls::NamedGroup>) -> eqproxy_core::TlsKxGroupSeen {
    name.and_then(from_named)
        .map_or(eqproxy_core::TlsKxGroupSeen::Unknown, |group| match group {
            KxGroupName::X25519MlKem768 => eqproxy_core::TlsKxGroupSeen::X25519MlKem768,
            KxGroupName::X25519 => eqproxy_core::TlsKxGroupSeen::X25519,
            KxGroupName::Secp256r1 => eqproxy_core::TlsKxGroupSeen::Secp256r1,
            KxGroupName::Secp384r1 => eqproxy_core::TlsKxGroupSeen::Secp384r1,
        })
}

/// Maps a negotiated rustls version to the metric label (`None` = unknown,
/// never inferred from the configuration).
#[must_use]
pub fn tls_version_seen(version: Option<rustls::ProtocolVersion>) -> eqproxy_core::TlsVersionSeen {
    match version {
        Some(rustls::ProtocolVersion::TLSv1_2) => eqproxy_core::TlsVersionSeen::Tls12,
        Some(rustls::ProtocolVersion::TLSv1_3) => eqproxy_core::TlsVersionSeen::Tls13,
        _ => eqproxy_core::TlsVersionSeen::Unknown,
    }
}

/// Records one completed **listener** handshake in the metrics: the version
/// and group the rustls connection actually agreed.
pub fn note_server_handshake(
    metrics: &eqproxy_core::Metrics,
    transport: eqproxy_core::TlsTransport,
    connection: &rustls::ServerConnection,
) {
    metrics.note_tls_negotiation(
        eqproxy_core::TlsDirection::Ingress,
        transport,
        tls_version_seen(connection.protocol_version()),
        kx_group_seen(connection.negotiated_key_exchange_group()),
    );
}

/// Records one completed **backend** handshake in the metrics.
pub fn note_client_handshake(
    metrics: &eqproxy_core::Metrics,
    connection: &rustls::ClientConnection,
) {
    metrics.note_tls_negotiation(
        eqproxy_core::TlsDirection::Egress,
        eqproxy_core::TlsTransport::Tcp,
        tls_version_seen(connection.protocol_version()),
        kx_group_seen(connection.negotiated_key_exchange_group()),
    );
}

/// Actionable TLS configuration error.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("invalid PEM certificate: {0}")]
    Cert(String),
    #[error("invalid PEM private key: {0}")]
    Key(String),
    #[error("invalid PEM CA: {0}")]
    Ca(String),
    #[error("server_name \"{0}\" is not a valid DNS name or IP")]
    ServerName(String),
    #[error("invalid TLS configuration: {0}")]
    Config(String),
}

/// TLS client to backends (A12), ready to connect.
#[derive(Clone)]
pub struct ClientTls {
    pub connector: TlsConnector,
    /// Config-pinned SNI/verification; when `None` it is derived from the
    /// chosen server address (literal IP, no DNS SNI).
    pub server_name: Option<ServerName<'static>>,
    /// ALPN protocols offered in the handshake, as configured. Listing `h2`
    /// is what opts a backend into HTTP/2 (B-H1).
    pub alpn: Vec<Vec<u8>>,
}

/// PEM client identity presented to a backend (mTLS egress).
#[derive(Debug, Clone, Copy)]
pub struct ClientIdentity<'a> {
    /// Client certificate chain, leaf first.
    pub cert_chain_pem: &'a [u8],
    /// Private key of the leaf certificate.
    pub key_pem: &'a [u8],
}

/// TLS acceptor of the listener (A11), with access to the negotiated (ALPN).
#[derive(Clone)]
pub struct ServerTls {
    pub acceptor: TlsAcceptor,
    config: Arc<rustls::ServerConfig>,
    /// SNI names of the additional certificates, in declaration order
    /// (empty when the listener serves a single certificate).
    sni_names: Vec<Vec<String>>,
    /// Digest of the material this acceptor was built from (certificates,
    /// keys, client CA, ALPN and minimum version). Retained as public
    /// metadata; adoption no longer keys off it, because a swapped generation
    /// can share the live acceptor without changing this value.
    fingerprint: u64,
    /// The certificates this acceptor serves **right now**. Shared with the
    /// QUIC endpoint built from this acceptor: a renewal swaps the resolver
    /// instead of rebuilding either (D7).
    hot: Option<Arc<HotCerts>>,
    external_fingerprint: Option<Arc<dyn Fn() -> String + Send + Sync>>,
    /// Digest of everything a live endpoint cannot change (client CA, ALPN
    /// and minimum version). Two acceptors with the same value differ only in
    /// certificate material, which a renewal can adopt in place.
    non_certificate_fingerprint: u64,
}

impl ServerTls {
    /// Digest of the TLS material this acceptor was built from (equality only;
    /// not a cryptographic hash).
    #[must_use]
    pub fn fingerprint(&self) -> u64 {
        self.fingerprint
    }

    /// `sha256:<hex>` of the leaf certificate a client is served when it
    /// sends no SNI (or a name no entry claims). Read from the live resolver,
    /// so it follows a hot renewal (D7).
    #[must_use]
    pub fn leaf_fingerprint(&self) -> String {
        match (&self.hot, &self.external_fingerprint) {
            (Some(hot), _) => hot.leaf_fingerprint(),
            (None, Some(fingerprint)) => fingerprint(),
            (None, None) => "sha256:unknown".to_owned(),
        }
    }

    /// Whether `other`'s certificate material can be installed in this live
    /// acceptor. A change to the ALPN, client-CA verifier, version range or
    /// key-exchange policy is installed by replacing the QUIC endpoint's
    /// server configuration for new connections (ADR-0058); every
    /// certificate, key and SNI-name change is adopted in place.
    #[must_use]
    pub fn can_adopt_certificates(&self, other: &Self) -> bool {
        self.non_certificate_fingerprint == other.non_certificate_fingerprint
    }

    /// Installs `other`'s chains, keys and SNI names in the resolver this
    /// acceptor (and the QUIC endpoint built from it) already consults. The
    /// swap is one `RwLock` write: a handshake either sees the old set or the
    /// new one, never a mix. Callers check
    /// [`can_adopt_certificates`](Self::can_adopt_certificates) first.
    pub fn adopt_certificates(&self, other: &Self) {
        if let (Some(live), Some(next)) = (&self.hot, &other.hot) {
            live.adopt(next);
        }
    }

    /// QUIC server configuration for HTTP/3 (B-H2), derived from this
    /// acceptor: same certificates, SNI entries, mTLS verifier and TLS 1.3,
    /// with ALPN forced to `h3` (RFC 9114 §3.1) and the listener's
    /// `idle_timeout` as the QUIC idle timeout. Returning `Err` refuses to
    /// start the UDP endpoint rather than serving HTTP/3 with wrong TLS.
    ///
    ///# Errors
    ///
    ///Returns `TlsError` when the certificate, key or policy cannot be applied
    ///to the QUIC endpoint.
    pub fn quic_server_config(&self, idle: Duration) -> Result<quinn::ServerConfig, TlsError> {
        let mut config = (*self.config).clone();
        config.alpn_protocols = vec![b"h3".to_vec()];
        // 0-RTT is not enabled on QUIC either: early data is protected by the
        // ticket's PSK, not by the new hybrid key exchange, so accepting it
        // would let a resumed session carry application bytes before the
        // `pqc = "require"` policy is enforced. rustls defaults to 0 and
        // quinn's `TryFrom<Arc<ServerConfig>>` preserves the value; setting it
        // explicitly keeps a future default change from silently enabling it.
        config.max_early_data_size = 0;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(config).map_err(|_| {
            TlsError::Config(
                "QUIC needs TLS 1.3 cipher suites (aws-lc-rs provides them; check min_version)"
                    .to_owned(),
            )
        })?;
        // `IdleTimeout` is a QUIC varint of milliseconds: a zero or huge
        // value is not representable, so the listener timeout is clamped to
        // the protocol's window instead of failing the whole bind.
        let mut transport = quinn::TransportConfig::default();
        let millis = idle.as_millis().clamp(1, (1_u128 << 62) - 1) as u64;
        if let Ok(timeout) = quinn::IdleTimeout::try_from(Duration::from_millis(millis)) {
            transport.max_idle_timeout(Some(timeout));
        }
        transport.max_concurrent_bidi_streams(crate::http3::MAX_CONCURRENT_STREAMS.into());
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server.transport_config(Arc::new(transport));
        Ok(server)
    }

    /// ALPN protocols configured on the listener (A14).
    #[must_use]
    pub fn alpn(&self) -> &[Vec<u8>] {
        &self.config.alpn_protocols
    }

    /// SNI names of the additional certificates (B-I2/B-H10/B-E9).
    #[must_use]
    pub fn sni_names(&self) -> &[Vec<String>] {
        &self.sni_names
    }
}

impl std::fmt::Debug for ServerTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerTls")
            .field("alpn", &self.config.alpn_protocols)
            .field("sni_names", &self.sni_names)
            .finish_non_exhaustive()
    }
}

/// One additional certificate selected by SNI (B-I2/B-H10/B-E9).
#[derive(Debug, Clone)]
pub struct SniCertPem {
    /// Names this certificate answers (exact or `*.domain`).
    pub names: Vec<String>,
    /// Full PEM chain, leaf first.
    pub cert_chain_pem: Vec<u8>,
    /// PEM private key of the leaf.
    pub key_pem: Vec<u8>,
}

/// Parsed SNI name pattern (`*.` prefix = wildcard for one extra label).
#[derive(Debug, Clone, PartialEq, Eq)]
enum NamePattern {
    Exact(String),
    Wildcard(String),
}

impl NamePattern {
    fn parse(raw: &str) -> Result<Self, TlsError> {
        let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = name.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') || suffix.starts_with('.') {
                return Err(TlsError::Config(format!(
                    "invalid SNI name \"{raw}\": the wildcard must be the leftmost label (*.example.com)"
                )));
            }
            return Ok(NamePattern::Wildcard(suffix.to_owned()));
        }
        if name.is_empty() || name.contains('*') {
            return Err(TlsError::Config(format!(
                "invalid SNI name \"{raw}\": a literal name or *.domain is required"
            )));
        }
        Ok(NamePattern::Exact(name))
    }

    fn matches(&self, name: &str) -> bool {
        match self {
            NamePattern::Exact(want) => want == name,
            // `*.example.com` needs exactly one extra label: `a.example.com`
            // matches, `example.com` and `a.b.example.com` do not.
            NamePattern::Wildcard(suffix) => name
                .strip_suffix(suffix.as_str())
                .and_then(|head| head.strip_suffix('.'))
                .is_some_and(|head| !head.is_empty() && !head.contains('.')),
        }
    }
}

/// Certificate resolver by SNI: exact name, then the longest matching
/// wildcard, then the listener's default certificate.
///
/// A name no entry claims (or a client without SNI) is **not** an error:
/// the default certificate answers, like nginx's default server. The
/// handshake only fails if no default exists, which the builder rejects.
#[derive(Debug)]
struct SniResolver {
    entries: Vec<(Vec<NamePattern>, Arc<rustls::sign::CertifiedKey>)>,
    default: Arc<rustls::sign::CertifiedKey>,
}

impl SniResolver {
    /// Picks the certificate for a (lowercased, port-free) SNI name.
    fn pick(&self, name: Option<&str>) -> Arc<rustls::sign::CertifiedKey> {
        let Some(name) = name.map(|n| n.trim_end_matches('.').to_ascii_lowercase()) else {
            return Arc::clone(&self.default);
        };
        let mut wildcard: Option<(usize, &Arc<rustls::sign::CertifiedKey>)> = None;
        for (patterns, key) in &self.entries {
            for pattern in patterns {
                if !pattern.matches(&name) {
                    continue;
                }
                match pattern {
                    NamePattern::Exact(_) => return Arc::clone(key),
                    NamePattern::Wildcard(suffix) => {
                        let len = suffix.len();
                        if wildcard.as_ref().is_none_or(|(best, _)| len > *best) {
                            wildcard = Some((len, key));
                        }
                    }
                }
            }
        }
        match wildcard {
            Some((_, key)) => Arc::clone(key),
            None => Arc::clone(&self.default),
        }
    }
}

/// The resolver a built acceptor consults. It owns the resolver behind a lock
/// because a rotation must take effect on an acceptor that already exists —
/// including a QUIC endpoint, whose resolver is consulted on every handshake
/// while its other TLS settings are replaced for new connections.
#[derive(Debug)]
struct HotCerts {
    current: RwLock<Arc<SniResolver>>,
}

impl HotCerts {
    fn new(resolver: SniResolver) -> Self {
        Self {
            current: RwLock::new(Arc::new(resolver)),
        }
    }

    fn load(&self) -> Arc<SniResolver> {
        Arc::clone(
            &self
                .current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Replaces the whole certificate set in one write: a concurrent handshake
    /// sees the previous set or the new one, never a partial mix.
    fn adopt(&self, other: &Self) {
        let next = other.load();
        *self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }

    fn leaf_fingerprint(&self) -> String {
        // `certified_key` builds the default through `parse_certs`, which
        // refuses a chain with no certificates, so a resolver always has a
        // leaf; the empty string is an unreachable fallback that keeps this
        // accessor total instead of panicking in `status`.
        self.load()
            .default
            .cert
            .first()
            .map_or_else(Default::default, leaf_fingerprint_of)
    }
}

impl rustls::server::ResolvesServerCert for HotCerts {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.load().pick(client_hello.server_name()))
    }
}

impl rustls::server::ResolvesServerCert for SniResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.pick(client_hello.server_name()))
    }
}

impl std::fmt::Debug for ClientTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientTls")
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

/// Protocol versions offered for a `[min, max]` range (B-N16/B-I16:
/// nginx `ssl_protocols`, `HAProxy` `ssl-min-ver`/`ssl-max-ver`).
///
/// `None` keeps the previous upper bound (TLS 1.3). Validation refuses a
/// `max` lower than `min`, so the match has no impossible arms to report at
/// runtime.
fn protocol_versions(
    min: TlsVersion,
    max: Option<TlsVersion>,
    policy: &KxPolicy,
) -> &'static [&'static rustls::SupportedProtocolVersion] {
    const V12: &[&rustls::SupportedProtocolVersion] =
        &[&rustls::version::TLS13, &rustls::version::TLS12];
    const V12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
    const V13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    // `pqc = "require"` pins TLS 1.3: TLS 1.2 has no hybrid key exchange and
    // must never become a silent bypass of the requirement.
    if policy.tls13_only() {
        return V13;
    }
    match (min, max) {
        (TlsVersion::V1_2, Some(TlsVersion::V1_2)) => V12_ONLY,
        (TlsVersion::V1_2, _) => V12,
        (TlsVersion::V1_3, _) => V13,
    }
}

/// Parses a PEM certificate chain (leaf first).
///
/// Uses the `rustls-pki-types` parser (`PemObject`); `rustls-pemfile` is
/// deprecated (RUSTSEC-2025-0134).
///
///# Errors
///
///Returns `TlsError` when the PEM holds no certificate or a malformed one.
pub fn parse_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(|e| TlsError::Cert(e.to_string()))?;
    if certs.is_empty() {
        return Err(TlsError::Cert("no certificates in the PEM".to_owned()));
    }
    Ok(certs)
}

/// Parses a PEM private key (PKCS#8, PKCS#1 or SEC1).
///
///# Errors
///
///Returns `TlsError` when the PEM holds no supported private key.
pub fn parse_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, TlsError> {
    PrivateKeyDer::pem_slice_iter(pem)
        .next()
        .transpose()
        .map_err(|e| TlsError::Key(e.to_string()))?
        .ok_or_else(|| TlsError::Key("no private key in the PEM".to_owned()))
}

/// Builds the listener TLS acceptor (A11).
///
/// `cert_chain_pem`: full chain (leaf first); `key_pem`: private key.
/// `alpn`: offered protocols (empty = no ALPN). Actionable error when the PEM
/// does not parse or the key does not match the leaf.
///
///# Errors
///
///Returns `TlsError` when the PEM does not parse, the key does not match
///the leaf or the policy is invalid.
pub fn server_config(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: Option<&[u8]>,
    alpn: &[String],
    min: TlsVersion,
) -> Result<ServerTls, TlsError> {
    server_config_with_sni_and_max(cert_chain_pem, key_pem, &[], client_ca_pem, alpn, min, None)
}

/// Builds the listener TLS acceptor with certificates selected by SNI
/// (B-I2/B-H10/B-E9; Envoy `filter_chains`, nginx multiple
/// `ssl_certificate`).
///
/// The `cert_chain_pem`/`key_pem` pair is the default certificate: it
/// answers clients without SNI and names no [`SniCertPem`] claims. Each
/// entry answers the names it declares (exact first, then the longest
/// wildcard), and the handshake never fails for an unknown name — it
/// gets the default certificate, like nginx's default server.
#[allow(clippy::too_many_arguments)]
///
///# Errors
///
///Returns `TlsError` when the PEM does not parse, the key does not match
///the leaf or the policy is invalid.
pub fn server_config_with_sni(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
    sni: &[SniCertPem],
    client_ca_pem: Option<&[u8]>,
    alpn: &[String],
    min: TlsVersion,
) -> Result<ServerTls, TlsError> {
    server_config_with_sni_and_max(cert_chain_pem, key_pem, sni, client_ca_pem, alpn, min, None)
}

/// [`server_config_with_sni`] with an explicit TLS upper bound
/// (`tls.max_version`). `None` leaves the previous behaviour (TLS 1.3).
#[allow(clippy::too_many_arguments)]
///
///# Errors
///
///Returns `TlsError` when the PEM does not parse, the key does not match
///the leaf or the policy is invalid.
pub fn server_config_with_sni_and_max(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
    sni: &[SniCertPem],
    client_ca_pem: Option<&[u8]>,
    alpn: &[String],
    min: TlsVersion,
    max: Option<TlsVersion>,
) -> Result<ServerTls, TlsError> {
    server_config_with_policy(
        cert_chain_pem,
        key_pem,
        sni,
        client_ca_pem,
        alpn,
        min,
        max,
        &KxPolicy::default(),
    )
}

/// [`server_config_with_sni_and_max`] with an explicit key-exchange policy
/// (`tls.pqc`/`tls.groups`).
///
/// The policy is validated here again — the configuration gate runs first, so
/// this is the runtime guard for a value that bypassed it — and it pins TLS
/// 1.3 when it is `pqc = "require"`.
#[allow(clippy::too_many_arguments)]
///
///# Errors
///
///Returns `TlsError` when the PEM does not parse, the key does not match
///the leaf or the key-exchange policy is invalid.
pub fn server_config_with_policy(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
    sni: &[SniCertPem],
    client_ca_pem: Option<&[u8]>,
    alpn: &[String],
    min: TlsVersion,
    max: Option<TlsVersion>,
    policy: &KxPolicy,
) -> Result<ServerTls, TlsError> {
    policy.validate().map_err(TlsError::Config)?;
    let provider = policy.provider();
    let versions = protocol_versions(min, max, policy);
    let default = certified_key(cert_chain_pem, key_pem)?;
    let mut entries = Vec::with_capacity(sni.len());
    let mut sni_names = Vec::with_capacity(sni.len());
    let mut claimed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for entry in sni {
        if entry.names.is_empty() {
            return Err(TlsError::Config(
                "an SNI certificate needs at least one name".to_owned(),
            ));
        }
        let mut patterns = Vec::with_capacity(entry.names.len());
        for raw in &entry.names {
            let pattern = NamePattern::parse(raw)?;
            let key = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            if !claimed.insert(key.clone()) {
                return Err(TlsError::Config(format!(
                    "SNI name \"{key}\" is claimed by more than one certificate"
                )));
            }
            patterns.push(pattern);
        }
        sni_names.push(entry.names.clone());
        entries.push((
            patterns,
            certified_key(&entry.cert_chain_pem, &entry.key_pem)?,
        ));
    }
    let hot = Arc::new(HotCerts::new(SniResolver {
        entries,
        default: Arc::clone(&default),
    }));
    let resolver = Arc::clone(&hot) as Arc<dyn rustls::server::ResolvesServerCert>;
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| TlsError::Config(format!("TLS versions for this key-exchange policy: {e}")))?;
    let mut config = if let Some(client_ca_pem) = client_ca_pem {
        // mTLS (A15): clients must present a certificate issued by this CA.
        let ca_certs = parse_certs(client_ca_pem)?;
        let mut roots = RootCertStore::empty();
        for cert in ca_certs {
            roots
                .add(cert)
                .map_err(|e| TlsError::Ca(format!("client CA certificate: {e}")))?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|e| TlsError::Ca(format!("client CA verifier: {e}")))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(Arc::clone(&resolver))
    } else {
        builder.with_no_client_auth().with_cert_resolver(resolver)
    };
    config.alpn_protocols = alpn.iter().map(|proto| proto.as_bytes().to_vec()).collect();
    // TLS 1.3 session resumption (A16). rustls is stateless by default: without
    // a ticketer every handshake is full, even when the client presents a
    // ticket. The aws-lc-rs ticketer is the provider already linked (no new
    // dependency) and rotates its keys every 6 h with a 12 h lifetime. It is
    // intentionally not operator-configurable in this slice: a shared key is
    // required across instances, and that is a deployment concern, not a
    // per-listener tuning knob.
    config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()
        .map_err(|e| TlsError::Config(format!("TLS session ticket keys: {e}")))?;
    let fingerprint = material_fingerprint(
        cert_chain_pem,
        key_pem,
        sni,
        client_ca_pem,
        alpn,
        min,
        max,
        policy,
    );
    let non_certificate_fingerprint =
        fixed_material_fingerprint(client_ca_pem, alpn, min, max, policy);
    let config = Arc::new(config);
    Ok(ServerTls {
        acceptor: TlsAcceptor::from(Arc::clone(&config)),
        config,
        sni_names,
        fingerprint,
        hot: Some(hot),
        external_fingerprint: None,
        non_certificate_fingerprint,
    })
}

/// Builds a TLS acceptor whose certificate selection belongs to an external
/// resolver (the integrated ACME manager). Client CA, ALPN, version range and
/// key-exchange policy use the same builder as file-backed listeners;
/// `leaf` reports the live leaf so the admin plane follows renewals.
///
///# Errors
///
///Returns `TlsError` when the client CA cannot be parsed or the policy/version
///combination is invalid.
#[allow(clippy::too_many_arguments)]
pub fn server_config_with_resolver(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    leaf: Arc<dyn Fn() -> String + Send + Sync>,
    client_ca_pem: Option<&[u8]>,
    alpn: &[String],
    min: TlsVersion,
    max: Option<TlsVersion>,
    policy: &KxPolicy,
    identity: &[u8],
) -> Result<ServerTls, TlsError> {
    policy.validate().map_err(TlsError::Config)?;
    let provider = policy.provider();
    let versions = protocol_versions(min, max, policy);
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| TlsError::Config(format!("TLS versions for this key-exchange policy: {e}")))?;
    let mut config = if let Some(client_ca_pem) = client_ca_pem {
        let ca_certs = parse_certs(client_ca_pem)?;
        let mut roots = RootCertStore::empty();
        for cert in ca_certs {
            roots
                .add(cert)
                .map_err(|e| TlsError::Ca(format!("client CA certificate: {e}")))?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|e| TlsError::Ca(format!("client CA verifier: {e}")))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver)
    } else {
        builder.with_no_client_auth().with_cert_resolver(resolver)
    };
    config.alpn_protocols = alpn.iter().map(|proto| proto.as_bytes().to_vec()).collect();
    config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()
        .map_err(|e| TlsError::Config(format!("TLS session ticket keys: {e}")))?;
    let non_certificate_fingerprint =
        fixed_material_fingerprint(client_ca_pem, alpn, min, max, policy);
    let mut hasher = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    hasher.update(identity);
    hasher.update(&non_certificate_fingerprint.to_le_bytes());
    let digest = hasher.finish();
    let fingerprint = u64::from_le_bytes(digest.as_ref()[..8].try_into().unwrap_or_default());
    let config = Arc::new(config);
    Ok(ServerTls {
        acceptor: TlsAcceptor::from(Arc::clone(&config)),
        config,
        sni_names: Vec::new(),
        fingerprint,
        hot: None,
        external_fingerprint: Some(leaf),
        non_certificate_fingerprint,
    })
}

/// `sha256:<hex>` of one DER certificate. Uses the crypto provider already in
/// the binary (aws-lc-rs through rustls), so identifying a certificate adds no
/// crate and no second implementation.
#[must_use]
pub fn leaf_fingerprint_of(leaf: &CertificateDer<'_>) -> String {
    leaf_fingerprint_der(leaf.as_ref())
}

/// Lowercase hex SHA-256 of arbitrary bytes, using the crypto provider
/// already in the binary (`aws-lc-rs`). Used for the apply audit's input
/// digest (O-08): no new crate and no second implementation.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// [`leaf_fingerprint_of`] for raw DER bytes (used by the ACME resolver).
#[must_use]
pub fn leaf_fingerprint_der(leaf_der: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, leaf_der);
    let mut out = String::with_capacity(7 + digest.as_ref().len() * 2);
    out.push_str("sha256:");
    for byte in digest.as_ref() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Digest of the material a live QUIC endpoint freezes: client CA, ALPN,
/// minimum version and the key-exchange policy. Equal values mean two
/// acceptors differ only in certificates, which a renewal can adopt without a
/// restart (D7); a changed policy cannot be adopted, so a QUIC listener
/// refuses that reload instead of serving the old policy.
fn fixed_material_fingerprint(
    client_ca_pem: Option<&[u8]>,
    alpn: &[String],
    min: TlsVersion,
    max: Option<TlsVersion>,
    policy: &KxPolicy,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    client_ca_pem.hash(&mut hasher);
    alpn.hash(&mut hasher);
    (min == TlsVersion::V1_3).hash(&mut hasher);
    max.hash(&mut hasher);
    hash_kx_policy(policy, &mut hasher);
    hasher.finish()
}

/// Hashes the policy identity into a fingerprint: the mode and the effective
/// group order. Two policies that differ only in an unreachable alias parse to
/// the same [`KxGroup`] and are intentionally the same policy.
fn hash_kx_policy(policy: &KxPolicy, hasher: &mut impl std::hash::Hasher) {
    use std::hash::Hash as _;
    policy.mode.hash(hasher);
    for group in policy.effective_groups() {
        group.hash(hasher);
    }
}

/// Digest of everything that changes what the endpoint asserts: the default
/// chain and key, every SNI chain/key/name set, the client CA, ALPN, the
/// version range and the key-exchange policy. Two acceptors with the same
/// digest were built from the same TLS material and policy.
#[allow(clippy::too_many_arguments)]
fn material_fingerprint(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
    sni: &[SniCertPem],
    client_ca_pem: Option<&[u8]>,
    alpn: &[String],
    min: TlsVersion,
    max: Option<TlsVersion>,
    policy: &KxPolicy,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    cert_chain_pem.hash(&mut hasher);
    key_pem.hash(&mut hasher);
    for entry in sni {
        entry.names.hash(&mut hasher);
        entry.cert_chain_pem.hash(&mut hasher);
        entry.key_pem.hash(&mut hasher);
    }
    client_ca_pem.hash(&mut hasher);
    alpn.hash(&mut hasher);
    (min == TlsVersion::V1_3).hash(&mut hasher);
    max.hash(&mut hasher);
    hash_kx_policy(policy, &mut hasher);
    hasher.finish()
}

/// Parses one certificate chain + key into the signer rustls needs.
fn certified_key(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<rustls::sign::CertifiedKey>, TlsError> {
    let certs = parse_certs(cert_chain_pem)?;
    let key = parse_key(key_pem)?;
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| TlsError::Key(format!("unsupported private key: {e}")))?;
    // A certificate and a key from different pairs used to load and answer
    // 200; the mismatch only surfaced as a failed handshake later. rustls
    // compares the key's SPKI with the leaf certificate's, so a renewal with
    // crossed files now fails closed at resolution time (ADR-0025).
    let certified = rustls::sign::CertifiedKey::new(certs, signing);
    match certified.keys_match() {
        Ok(()) => Ok(Arc::new(certified)),
        Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch)) => {
            Err(TlsError::Key(
                "the private key does not match the certificate's public key: \
                 the files belong to different pairs"
                    .to_owned(),
            ))
        }
        Err(err) => Err(TlsError::Key(format!(
            "the private key cannot be proven to match the certificate ({err}): \
             use an RSA, ECDSA or Ed25519 key the TLS provider can identify"
        ))),
    }
}

/// Builds the TLS client to backends (A12).
///
/// Verification on by default; Mozilla roots + optional `ca_pem`.
/// `verify = false` disables verification entirely (conscious opt-out).
///
///# Errors
///
///Returns `TlsError` when the CA bundle does not parse or the policy is
///invalid.
pub fn client_config(
    ca_pem: Option<&[u8]>,
    verify: bool,
    server_name: Option<&str>,
    alpn: &[String],
    min: TlsVersion,
) -> Result<ClientTls, TlsError> {
    client_config_with_policy(
        ca_pem,
        verify,
        server_name,
        alpn,
        min,
        None,
        &KxPolicy::default(),
    )
}

/// [`client_config`] with an explicit key-exchange policy
/// (`backend.*.tls.pqc`/`groups`).
///
/// `pqc = "prefer"` only controls what `EQProxy` **offers**: on the client side
/// the backend still chooses the group, so it can answer with a classical one
/// even when the hybrid is offered. `pqc = "require"` removes that ambiguity:
/// the only group offered is the hybrid one and TLS 1.3 is pinned, so a
/// backend that cannot negotiate it fails the handshake instead of silently
/// downgrading.
#[allow(clippy::too_many_arguments)]
///
/// `identity` presents a client certificate to the backend (mTLS egress),
/// independent of backend verification: both can be on at once, and
/// `verify = false` does not disable the client identity.
///
///# Errors
///
///Returns `TlsError` when the CA bundle or the client PEMs do not parse, the
///client key does not match its leaf, or the key-exchange policy is invalid.
pub fn client_config_with_policy(
    ca_pem: Option<&[u8]>,
    verify: bool,
    server_name: Option<&str>,
    alpn: &[String],
    min: TlsVersion,
    identity: Option<ClientIdentity<'_>>,
    policy: &KxPolicy,
) -> Result<ClientTls, TlsError> {
    policy.validate().map_err(TlsError::Config)?;
    let provider = policy.provider();
    let versions = protocol_versions(min, None, policy);
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| TlsError::Config(format!("TLS versions for this key-exchange policy: {e}")))?;
    // The client identity is parsed before the builder branch so a key that
    // does not match its leaf fails at load time (with the field context the
    // CLI adds), never at the first backend handshake.
    let client_auth = identity
        .map(|identity| {
            let certs = parse_certs(identity.cert_chain_pem)?;
            let key = parse_key(identity.key_pem)?;
            Ok::<_, TlsError>((certs, key))
        })
        .transpose()?;
    let mut config = if verify {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(ca) = ca_pem {
            for cert in parse_certs(ca).map_err(|e| TlsError::Ca(e.to_string()))? {
                roots
                    .add(cert)
                    .map_err(|e| TlsError::Ca(format!("invalid root: {e}")))?;
            }
        }
        let wants = builder.with_root_certificates(roots);
        match client_auth {
            Some((certs, key)) => wants.with_client_auth_cert(certs, key).map_err(|e| {
                TlsError::Key(format!(
                    "client certificate and key cannot be used together: {e}"
                ))
            })?,
            None => wants.with_no_client_auth(),
        }
    } else {
        let wants = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier(
                rustls::crypto::aws_lc_rs::default_provider(),
            )));
        match client_auth {
            Some((certs, key)) => wants.with_client_auth_cert(certs, key).map_err(|e| {
                TlsError::Key(format!(
                    "client certificate and key cannot be used together: {e}"
                ))
            })?,
            None => wants.with_no_client_auth(),
        }
    };
    config.alpn_protocols = alpn.iter().map(|proto| proto.as_bytes().to_vec()).collect();
    let server_name = server_name
        .map(|name| {
            ServerName::try_from(name.to_owned()).map_err(|_| TlsError::ServerName(name.to_owned()))
        })
        .transpose()?;
    Ok(ClientTls {
        connector: TlsConnector::from(Arc::new(config)),
        server_name,
        alpn: alpn.iter().map(|proto| proto.as_bytes().to_vec()).collect(),
    })
}

/// Name to verify/SNI for a given connection: the config `server_name`
/// when present; otherwise the server IP (literal SNI, no DNS).
///
/// The CLI fills `server_name` from the backend's declared host
/// (`BackendConfig::declared_host`) whenever the backend is named, so this
/// address fallback only applies to a literal IP, a Unix socket or a pool that
/// names different hosts — each of which needs a certificate with an IP SAN.
#[must_use]
pub fn server_name_for(client: &ClientTls, addr: SocketAddr) -> ServerName<'static> {
    client
        .server_name
        .clone()
        .unwrap_or_else(|| ServerName::IpAddress(IpAddr::from(addr.ip())))
}

/// Non-verifying verifier (`verify = false`): accepts any certificate
/// but still validates the handshake signatures.
#[derive(Debug)]
struct NoVerifier(rustls::crypto::CryptoProvider);

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/cert.pem"));
    const KEY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/key.pem"));
    const ALPHA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/alpha.pem"));
    const ALPHA_KEY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/alpha.key"));
    const BETA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/beta.pem"));
    const BETA_KEY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/beta.key"));
    const MTLS_CA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/mtls-ca.pem"));
    const MTLS_CLIENT: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/mtls-client.pem"));
    const MTLS_CLIENT_KEY: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/fixtures/mtls-client.key"));

    /// Leaf DER of a PEM chain (what the handshake serves).
    fn leaf(pem: &[u8]) -> Vec<u8> {
        parse_certs(pem).expect("fixture parses")[0]
            .as_ref()
            .to_vec()
    }

    #[test]
    fn sni_name_patterns_follow_rfc6125_single_label_wildcards() {
        let exact = NamePattern::parse("Shop.Example.TEST.").expect("exact");
        assert_eq!(exact, NamePattern::Exact("shop.example.test".to_owned()));
        assert!(exact.matches("shop.example.test"), "exact name matches");
        assert!(
            !exact.matches("api.example.test"),
            "an exact name is not a prefix"
        );

        let wildcard = NamePattern::parse("*.example.test").expect("wildcard");
        assert!(
            wildcard.matches("a.example.test"),
            "a wildcard matches one extra label"
        );
        assert!(!wildcard.matches("a.b.example.test"), "one label only");
        assert!(!wildcard.matches("example.test"), "no bare domain");
        assert!(
            NamePattern::parse("*.*.example.test").is_err(),
            "a wildcard is only the leftmost label"
        );
        assert!(
            NamePattern::parse("a*b.example.test").is_err(),
            "a wildcard inside a label is rejected"
        );
        assert!(NamePattern::parse("").is_err(), "an empty name is rejected");
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn sni_resolver_prefers_exact_then_longest_wildcard_then_default() {
        let resolver = SniResolver {
            entries: vec![
                (
                    vec![NamePattern::parse("alpha.example.test").expect("alpha")],
                    certified_key(ALPHA, ALPHA_KEY).expect("alpha key"),
                ),
                (
                    vec![NamePattern::parse("*.example.test").expect("wild")],
                    certified_key(BETA, BETA_KEY).expect("beta key"),
                ),
            ],
            default: certified_key(CERT, KEY).expect("default key"),
        };
        let alpha = leaf(ALPHA);
        let beta = leaf(BETA);
        let default = leaf(CERT);

        assert_eq!(
            resolver.pick(Some("alpha.example.test")).cert[0].as_ref(),
            alpha
        );
        assert_eq!(
            resolver.pick(Some("ALPHA.example.test.")).cert[0].as_ref(),
            alpha,
            "names are case-insensitive and tolerate a trailing dot"
        );
        assert_eq!(
            resolver.pick(Some("other.example.test")).cert[0].as_ref(),
            beta
        );
        assert_eq!(
            resolver.pick(Some("localhost")).cert[0].as_ref(),
            default,
            "an unclaimed name gets the default certificate"
        );
        assert_eq!(
            resolver.pick(None).cert[0].as_ref(),
            default,
            "a client without SNI gets the default certificate"
        );
        assert_eq!(
            resolver.pick(Some("deep.other.example.test")).cert[0].as_ref(),
            default,
            "a wildcard is one label only"
        );
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn sni_configuration_rejects_duplicate_names_and_empty_entries() {
        let dupes = vec![
            SniCertPem {
                names: vec!["a.example.test".to_owned()],
                cert_chain_pem: ALPHA.to_vec(),
                key_pem: ALPHA_KEY.to_vec(),
            },
            SniCertPem {
                names: vec!["A.example.test".to_owned()],
                cert_chain_pem: BETA.to_vec(),
                key_pem: BETA_KEY.to_vec(),
            },
        ];
        let err = server_config_with_sni(CERT, KEY, &dupes, None, &[], TlsVersion::V1_2)
            .expect_err("duplicate SNI names must be rejected");
        assert!(
            err.to_string().contains("more than one certificate"),
            "{err}"
        );

        let empty = vec![SniCertPem {
            names: Vec::new(),
            cert_chain_pem: ALPHA.to_vec(),
            key_pem: ALPHA_KEY.to_vec(),
        }];
        let err = server_config_with_sni(CERT, KEY, &empty, None, &[], TlsVersion::V1_2)
            .expect_err("an SNI entry without names must be rejected");
        assert!(err.to_string().contains("at least one name"), "{err}");
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn sni_configuration_keeps_the_default_when_no_entries() {
        let server = server_config_with_sni(CERT, KEY, &[], None, &[], TlsVersion::V1_2)
            .expect("default only");
        assert_eq!(server.sni_names(), Vec::<Vec<String>>::new());
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn server_config_accepts_valid_pem_and_alpn() {
        let server = server_config(CERT, KEY, None, &["http/1.1".to_owned()], TlsVersion::V1_2)
            .expect("valid test cert/key");
        assert_eq!(server.alpn(), vec![b"http/1.1".to_vec()]);
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn server_config_rejects_garbage_with_actionable_error() {
        let err = server_config(b"no es PEM", KEY, None, &[], TlsVersion::V1_2)
            .expect_err("must reject garbage");
        assert!(matches!(err, TlsError::Cert(_)), "error: {err}");

        let err = server_config(CERT, b"no es PEM", None, &[], TlsVersion::V1_2)
            .expect_err("must reject garbage key");
        assert!(matches!(err, TlsError::Key(_)), "error: {err}");

        // mTLS (A15): a garbage client CA must be rejected with an
        // actionable error, never silently ignored.
        let err = server_config(CERT, KEY, Some(b"no es PEM"), &[], TlsVersion::V1_2)
            .expect_err("must reject garbage client CA");
        assert!(matches!(err, TlsError::Cert(_)), "error: {err}");
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn server_config_rejects_a_key_from_another_pair() {
        // A renewal that writes the wrong key must fail at resolution time,
        // not answer 200 and break every later handshake (ADR-0025).
        let err = server_config(ALPHA, BETA_KEY, None, &[], TlsVersion::V1_2)
            .expect_err("a key from another pair must be rejected");
        assert!(matches!(err, TlsError::Key(_)), "error: {err}");
        assert!(
            err.to_string().contains("does not match the certificate"),
            "{err}"
        );

        // The matching pair still loads: this is a consistency check, not a
        // new restriction on the material.
        server_config(ALPHA, ALPHA_KEY, None, &[], TlsVersion::V1_2)
            .expect("the matching pair must still be accepted");
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn leaf_fingerprint_names_the_certificate_that_is_served() {
        let server =
            server_config(CERT, KEY, None, &[], TlsVersion::V1_2).expect("valid test cert/key");
        let fingerprint = server.leaf_fingerprint();
        assert!(fingerprint.starts_with("sha256:"), "{fingerprint}");
        assert_eq!(fingerprint.len(), 7 + 64, "a full SHA-256, not a prefix");
        // Deterministic for the same material...
        let same = server_config(CERT, KEY, None, &[], TlsVersion::V1_2).expect("same");
        assert_eq!(fingerprint, same.leaf_fingerprint());
        // ...and different for a different leaf (the whole point of D7).
        let other = server_config(BETA, BETA_KEY, None, &[], TlsVersion::V1_2).expect("other cert");
        assert_ne!(fingerprint, other.leaf_fingerprint());
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn a_live_acceptor_adopts_new_certificates_but_not_alpn_or_mtls() {
        let alpn = ["http/1.1".to_owned()];
        let live = server_config(CERT, KEY, None, &alpn, TlsVersion::V1_2).expect("live");
        let renewed =
            server_config(BETA, BETA_KEY, None, &alpn, TlsVersion::V1_2).expect("renewed");
        assert!(
            live.can_adopt_certificates(&renewed),
            "a renewal changes nothing a live endpoint froze"
        );
        let before = live.leaf_fingerprint();
        live.adopt_certificates(&renewed);
        assert_eq!(
            live.leaf_fingerprint(),
            renewed.leaf_fingerprint(),
            "the live acceptor serves the new leaf"
        );
        assert_ne!(before, live.leaf_fingerprint());

        // Everything the endpoint froze refuses an in-place adoption.
        let other_alpn = server_config(BETA, BETA_KEY, None, &["h2".to_owned()], TlsVersion::V1_2)
            .expect("other alpn");
        assert!(!live.can_adopt_certificates(&other_alpn));
        let tls13 = server_config(BETA, BETA_KEY, None, &alpn, TlsVersion::V1_3).expect("tls13");
        assert!(!live.can_adopt_certificates(&tls13));
        let mtls =
            server_config(BETA, BETA_KEY, Some(MTLS_CA), &alpn, TlsVersion::V1_2).expect("mtls");
        assert!(!live.can_adopt_certificates(&mtls));
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn protocol_range_caps_tls12_and_keeps_tls13_by_default() {
        let versions = |min, max| {
            protocol_versions(min, max, &KxPolicy::default())
                .iter()
                .map(|version| version.version)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            versions(TlsVersion::V1_2, Some(TlsVersion::V1_2)),
            vec![rustls::ProtocolVersion::TLSv1_2],
            "max_version = 1.2 must remove TLS 1.3, not just prefer it"
        );
        assert_eq!(
            versions(TlsVersion::V1_2, None),
            vec![
                rustls::ProtocolVersion::TLSv1_3,
                rustls::ProtocolVersion::TLSv1_2
            ],
            "an absent max keeps both versions"
        );
        assert_eq!(
            versions(TlsVersion::V1_3, Some(TlsVersion::V1_3)),
            vec![rustls::ProtocolVersion::TLSv1_3]
        );
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn client_identity_is_loaded_and_a_mismatched_key_is_rejected_at_once() {
        let identity = ClientIdentity {
            cert_chain_pem: MTLS_CLIENT,
            key_pem: MTLS_CLIENT_KEY,
        };
        client_config_with_policy(
            Some(MTLS_CA),
            true,
            Some("localhost"),
            &["http/1.1".to_owned()],
            TlsVersion::V1_2,
            Some(identity),
            &KxPolicy::default(),
        )
        .expect("a matching client certificate and key build a client");

        // A key from another pair must fail while loading, not at the first
        // backend handshake.
        let mismatched = ClientIdentity {
            cert_chain_pem: MTLS_CLIENT,
            key_pem: KEY,
        };
        let err = client_config_with_policy(
            Some(MTLS_CA),
            true,
            Some("localhost"),
            &[],
            TlsVersion::V1_2,
            Some(mismatched),
            &KxPolicy::default(),
        )
        .expect_err("a mismatched client key must be rejected");
        assert!(
            err.to_string().contains("client certificate and key"),
            "{err}"
        );
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn require_pins_tls13_and_a_changed_kx_policy_cannot_be_adopted() {
        use eqproxy_core::tls_policy::{KxGroupName, PqMode};

        let required = KxPolicy::new(PqMode::Require, Some(vec![KxGroupName::X25519MlKem768]));
        let versions = protocol_versions(TlsVersion::V1_2, None, &required)
            .iter()
            .map(|version| version.version)
            .collect::<Vec<_>>();
        assert_eq!(
            versions,
            vec![rustls::ProtocolVersion::TLSv1_3],
            "require must remove TLS 1.2 even when min_version = 1.2"
        );
        let live = server_config_with_policy(
            CERT,
            KEY,
            &[],
            None,
            &["http/1.1".to_owned()],
            TlsVersion::V1_2,
            None,
            &required,
        )
        .expect("require policy builds");

        // An incoherent policy is refused by the runtime guard, not only by
        // the configuration gate.
        let incoherent = KxPolicy::new(
            PqMode::Require,
            Some(vec![KxGroupName::X25519MlKem768, KxGroupName::X25519]),
        );
        let err = server_config_with_policy(
            CERT,
            KEY,
            &[],
            None,
            &[],
            TlsVersion::V1_2,
            None,
            &incoherent,
        )
        .expect_err("require with a classical fallback must be refused");
        assert!(err.to_string().contains("only the hybrid group"), "{err}");

        // The policy is part of the non-certificate fingerprint: a renewal
        // with a different policy is a full configuration replacement for new
        // QUIC connections, not an in-place certificate adoption, while the
        // same policy stays adoptable.
        let same_policy_other_cert = server_config_with_sni_and_max(
            BETA,
            BETA_KEY,
            &[],
            None,
            &["http/1.1".to_owned()],
            TlsVersion::V1_2,
            None,
        )
        .expect("default policy acceptor");
        assert!(
            !live.can_adopt_certificates(&same_policy_other_cert),
            "require and prefer are different frozen policies"
        );
        let prefer_acceptor = server_config_with_sni_and_max(
            CERT,
            KEY,
            &[],
            None,
            &["http/1.1".to_owned()],
            TlsVersion::V1_2,
            None,
        )
        .expect("prefer acceptor");
        assert!(same_policy_other_cert.can_adopt_certificates(&prefer_acceptor));

        // `off` removes the hybrid group from the effective list; `prefer`
        // keeps the pinned default order with the hybrid first.
        assert!(
            !KxPolicy::new(PqMode::Off, None)
                .effective_groups()
                .iter()
                .any(|group| group.is_hybrid())
        );
        assert_eq!(
            KxPolicy::default().effective_groups().first(),
            Some(&KxGroupName::X25519MlKem768)
        );
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn a_live_acceptor_does_not_adopt_a_changed_version_range() {
        let live = server_config_with_sni_and_max(
            CERT,
            KEY,
            &[],
            None,
            &[],
            TlsVersion::V1_2,
            Some(TlsVersion::V1_2),
        )
        .expect("live");
        let capped = server_config_with_sni_and_max(
            CERT,
            KEY,
            &[],
            None,
            &[],
            TlsVersion::V1_2,
            Some(TlsVersion::V1_2),
        )
        .expect("capped");
        assert!(live.can_adopt_certificates(&capped));
        let wider =
            server_config_with_sni_and_max(CERT, KEY, &[], None, &[], TlsVersion::V1_2, None)
                .expect("wider");
        assert!(
            !live.can_adopt_certificates(&wider),
            "a live QUIC endpoint freezes the version range"
        );
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls13_session_ticket_resumes_on_a_second_connection() {
        use rustls::HandshakeKind;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        async fn echo(acceptor: TlsAcceptor, io: TcpStream) {
            let mut stream = acceptor.accept(io).await.expect("server handshake");
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.expect("read request");
            stream.write_all(&buf).await.expect("write echo");
            stream.shutdown().await.expect("close");
        }

        async fn one(
            connector: TlsConnector,
            name: ServerName<'static>,
            addr: SocketAddr,
        ) -> HandshakeKind {
            let client_io = TcpStream::connect(addr).await.expect("TCP connect");
            let mut client = connector
                .connect(name, client_io)
                .await
                .expect("client handshake");
            let kind = client
                .get_ref()
                .1
                .handshake_kind()
                .expect("handshake completed");
            client.write_all(b"ping").await.expect("write request");
            let mut got = [0u8; 4];
            client.read_exact(&mut got).await.expect("read echo");
            assert_eq!(&got, b"ping");
            // The server may close first after writing the echo; a second
            // close_notify is then a BrokenPipe, not a failed resume.
            let _ = client.shutdown().await;
            kind
        }

        let server = server_config(CERT, KEY, None, &["http/1.1".to_owned()], TlsVersion::V1_3)
            .expect("server config");
        let acceptor = TlsAcceptor::from(Arc::clone(&server.config));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind real TCP listener");
        let addr = listener.local_addr().expect("listener address");
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.expect("accept");
                tokio::spawn(echo(acceptor.clone(), stream));
            }
        });
        let mut roots = RootCertStore::empty();
        for cert in parse_certs(CERT).expect("fixture certificate") {
            roots.add(cert).expect("fixture root");
        }
        let mut client_config =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_no_client_auth();
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_config));
        let name = ServerName::try_from("localhost".to_owned()).expect("server name");

        let first = one(connector.clone(), name.clone(), addr).await;
        assert_ne!(
            first,
            HandshakeKind::Resumed,
            "the first connection has no ticket to resume"
        );
        let second = one(connector, name, addr).await;
        assert_eq!(
            second,
            HandshakeKind::Resumed,
            "the ticket from the first connection must resume the second"
        );
        server_task.await.expect("server listener task");
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn client_config_rejects_invalid_server_name() {
        let err = client_config(None, true, Some("not a name .."), &[], TlsVersion::V1_2)
            .expect_err("must reject the name");
        assert!(matches!(err, TlsError::ServerName(_)), "error: {err}");
    }

    #[cfg_attr(miri, ignore = "uses rustls/aws-lc-rs (FFI not emulatable by miri)")]
    #[test]
    fn server_name_defaults_to_server_ip() {
        let client = client_config(None, false, None, &[], TlsVersion::V1_2).expect("client");
        let addr: SocketAddr = "127.0.0.1:9000".parse().expect("addr");
        assert!(matches!(
            server_name_for(&client, addr),
            ServerName::IpAddress(_)
        ));
    }
}
