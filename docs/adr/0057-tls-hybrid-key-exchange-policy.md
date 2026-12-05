# ADR-0057: hybrid TLS key exchange (`X25519MLKEM768`) behind a validated policy

Language: **English**.

- State: **Accepted** (2026-12-04)
- Date: 2026-12-04
- Related: [ADR-0004](0004-network-stack-and-crate-layout.md) (rustls +
  `aws-lc-rs`, no own cryptography), [ADR-0046](0046-tls-version-range-and-minor-gaps.md)
  (the previous "no cipher/curve knob" decision this ADR supersedes for key
  exchange), [ADR-0025](0025-certificate-renewal-without-restart.md) (frozen
  material of a live QUIC endpoint), [ADR-0002](0002-configuration-format.md)
  (additive `schema_version = 1` fields), issue #132 of a sibling project
  (functional reference for the three modes, adapted here to this
  configuration and stack).

## Context

TLS 1.3 key exchange is what a passive recorder can capture today and decrypt
with a future quantum computer (*harvest now, decrypt later*). The pinned
stack already contains the hybrid group: `rustls 0.23.46` enables
`prefer-post-quantum` by default, so
`rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS` is
`[X25519MLKEM768, X25519, SECP256R1, SECP384R1]` and `aws-lc-rs 1.18.2`
implements X25519 + ML-KEM-768. EQProxy configured no provider and no group
list, so this was an implicit default with no operator control and no
observability: a hybrid handshake and a classical fallback looked identical in
every status and metric. "It is in the dependency" is not a contract, and
`require` (no silent downgrade) was impossible to express.

Three constraints shaped the decision:

1. **No own cryptography.** The groups come from the provider rustls already
   links; EQProxy only selects and orders them. The provider is cloned from
   `aws_lc_rs::default_provider()` and only `kx_groups` is replaced, so cipher
   suites, signature schemes, the ticket implementation and the absence of
   `ring` in the compiled feature graph are unchanged (ADR-0004, ADR-0013).
2. **Server-side selection follows the client.** rustls picks the first group
   in the ClientHello that the server also supports
   (`server/hs.rs::choose_suite_and_kx_group`), so a server-side `prefer` can
   only *offer* the hybrid first; it cannot force a peer that orders
   differently. Only `require` (remove every classical group) is a guarantee.
   The documentation and the configuration names say exactly that instead of
   promising priority EQProxy cannot enforce.
3. **The fields must fit the existing gates.** Optional fields with defaults
   inside `schema_version = 1` are how every earlier field arrived (ADR-0002);
   this is not a change of accepted meaning, so no version bump. The default
   must preserve today's behaviour: `prefer` with the pinned default order is
   exactly what the current build already negotiates.

## Decision

### 1. Configuration: `tls.pqc` + `tls.groups`, input and output separately

Both the listener TLS section (`[listener.*.tls]`) and the backend TLS section
(`[backend.*.tls]`) accept:

- `pqc = "off" | "prefer" | "require"`, default `"prefer"`.
  - `off`: the hybrid group is neither offered nor accepted. TLS 1.2 and the
    classical groups are unchanged.
  - `prefer`: offer `X25519MLKEM768` first and keep at least one classical
    fallback, so a peer without ML-KEM still connects. This is an offer, not a
    guarantee: the peer selects from the offered list (see Context 2).
  - `require`: only `X25519MLKEM768`, TLS 1.3 only. A peer without a common
    hybrid group fails the handshake; it never degrades to a classical group
    and TLS 1.2 is never an alternative path.
- `groups = ["…", …]` (optional): the explicit preference order. Absent = the
  mode default. Accepted names: `X25519MLKEM768`, `X25519`, `secp256r1`,
  `secp384r1`, case-insensitive, plus `P-256`/`prime256v1`/`P-384` aliases.
  Other hybrid IANA names (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, pure
  `MLKEM768`, …) are **rejected**: this build does not ship them, and
  announcing parity would be a lie.

Coherence is validated before startup and on every reload/admin write, with
the field path in the diagnostic (`listener.<name>.tls.groups`,
`backend.<name>.tls.groups`): an empty list, a duplicate, an unsupported name,
a hybrid group under `off`, a missing hybrid or missing classical fallback
under `prefer`, and anything but `X25519MLKEM768` under `require` are errors.
`require` also rejects an explicit `max_version = "1.2"`: a TLS 1.2 cap makes
the requirement unreachable, and silently ignoring the cap is not an option.
`min_version` is not rejected because it is a lower bound, not a competing
policy; `require` pins the offered versions at TLS 1.3 regardless. The names
and rules live once, in `eqproxy_core::tls_policy`, used by the configuration
gate and by the dataplane's runtime guard.

### 2. Application: one provider per acceptor, same derivation for TCP and QUIC

The listener acceptor and the QUIC endpoint are built from the same
`rustls::ServerConfig` (ADR-0013), now with
`ServerConfig::builder_with_provider(provider)`. The client to backends does
the same with `ClientConfig::builder_with_provider`. `require` pins the version
list at `[TLS13]` in both directions.

The key-exchange policy participates in the *frozen-material* fingerprint of a
live QUIC endpoint, like ALPN, the client-CA verifier and the version range:
that fingerprint decides between an in-place certificate adoption and a full
configuration replacement. It never forces a restart. A SIGHUP or admin write
that changes `tls.pqc`/`tls.groups` on a listener with `quic = true` builds the
candidate `quinn::ServerConfig` before commit and installs it with
`Endpoint::set_server_config`; established connections keep the policy they
handshaked with and new handshakes use the new one (ADR-0058). A TCP-only TLS
listener adopts the new acceptor for new connections in the same swap.

### 3. 0-RTT and resumption

0-RTT is not enabled anywhere: `rustls::ServerConfig::max_early_data_size`
stays `0` (set explicitly in `quic_server_config`, where quinn's
`TryFrom<Arc<ServerConfig>>` preserves it), because early data is protected by
the ticket's PSK and not by the new hybrid exchange; accepting it would let
application bytes flow before a `require` policy is enforced. TLS 1.3
resumption still performs (EC)DHE with the configured policy, so a resumed
handshake under `require` negotiates the hybrid group again or fails; the real
matrix includes a resumed connection. A reload builds a new ticketer, so
tickets issued before a policy change do not resurrect the old policy.

### 4. Observability: negotiated facts, never inferred ones

`GET /metrics` gains one labelled, bounded family
`eqproxy_tls_handshakes_total{direction,transport,tls_version,kx_group}` with
`direction ∈ {ingress,egress}`, `transport ∈ {tcp,quic}`,
`tls_version ∈ {1.2,1.3,unknown}` and `kx_group ∈
{X25519MLKEM768,X25519,secp256r1,secp384r1,unknown}`: at most 60 series, fixed
by construction. The values come from the completed rustls connection
(`protocol_version()`, `negotiated_key_exchange_group()`), never from the
configuration. `GET /api/v1/status` exposes the same rows under
`tls_negotiations`. QUIC's TLS 1.3 is a protocol fact (RFC 9001 §4.2) and is
reported as `1.3`; the QUIC group is read from the session's `HandshakeData`,
which the narrowly patched `quinn-proto` 0.11.19 publishes
([ADR-0059](0059-vendored-quinn-proto-negotiated-group.md)). `unknown` remains
only for a handshake that has not settled the value (for example a resumed
TLS 1.2 session with no new exchange), never as a stand-in for an unread
field.

### 5. What this does not do

- It protects the **key exchange** only. Certificates and signatures
  (RSA/ECDSA) remain classical; there is no ML-DSA, no post-quantum
  authentication and no end-to-end protection across a TLS termination.
- No FIPS claim: the build is not the AWS-LC FIPS module, and this ADR does not
  verify any validated-module scope.
- It does not itself add TLS health checks or client certificates for
  backends; the production-scope follow-up (ADR-0058) adds `type = "https"`
  checks and mTLS egress (`client_cert`/`client_key`). Other hybrid groups
  remain out.
- It does not claim `prefer` priority over the peer: the peer's order wins in
  rustls's selection; use `require` for a guarantee.

## Consequences

- Existing configurations keep today's behaviour with `prefer` as the
  default order (hybrid first, classical fallback), so the default activation
  required no compatibility exception and no configuration migration.
- An operator can now disable the hybrid (`off`), express an explicit order
  (`groups`) or turn the offer into a requirement (`require`) per listener and
  per backend, and the invalid combinations fail at the gate with the field
  and a fix example.
- A live QUIC listener changes the policy without a restart and without
  dropping established connections (ADR-0058); the swap is fail-closed because
  the candidate QUIC configuration is built before commit.
- The compiled feature graph is unchanged (no dependency, no feature flag
  turned on by EQProxy: `prefer-post-quantum` was already rustls' default) and
  `ring` is still not compiled. Only `CryptoProvider::kx_groups` differs per
  endpoint.
- The evidence is per transport and direction with the group observed on the
  connection; a hybrid group in a listing or in the binary is never accepted as
  negotiation evidence.

## Evidence

- `docs/evidence/v010-tls-hybrid-kx.md`: real-binary matrix on TCP (TLS
  1.2/1.3, HTTP/1.1 and HTTP/2), QUIC/HTTP/3, egress against a second real
  EQProxy acting as the controlled HTTPS backend, certificate/hostname/mTLS
  failures, reload/refusal, resumption, the metrics/status facts, and the
  classic vs hybrid handshake measurements on native amd64 and arm64. The TCP
  and QUIC acceptance matrices are cross-checked with an independent OpenSSL
  4.1 client, which prints the negotiated hybrid group.
- Tests: `eqproxy-cli/tests/e2e_tls_hybrid.rs` (real binary and real peers),
  `eqproxy-config/src/validate.rs` (gate), `eqproxy-core/src/tls_policy.rs`
  (single source of the names/rules), `eqproxy-net/src/tls.rs` (runtime
  provider, TLS 1.3 pinning, fingerprinting).

## Amendment (2026-12-04, production scope)

The limitations recorded here were closed in the same working tree by
[ADR-0058](0058-live-quic-replacement-egress-mtls-and-https-health.md) and
[ADR-0059](0059-vendored-quinn-proto-negotiated-group.md): the QUIC group is
observed from the session instead of inferred from a restricted offer, a live
QUIC endpoint replaces its TLS configuration for new connections (no restart,
no dropped session), egress mTLS is configurable (`client_cert`/`client_key`),
and `type = "https"` health checks reuse the backend TLS configuration. The
evidence page was extended with those journeys, the ticket/0-RTT cases, the
TLS 1.2 resumed-`unknown` case, the independent `openssl s_server` egress
matrix and the cross-host WAN trip; the Docker/Scout leg remains NOT EXECUTED
where the environment forbids it.
