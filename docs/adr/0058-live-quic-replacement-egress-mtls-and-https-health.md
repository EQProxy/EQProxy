# ADR-0058: live QUIC TLS replacement, egress mTLS and HTTPS health checks

Language: **English**.

- State: **Accepted** (2026-12-04)
- Date: 2026-12-04
- Related: [ADR-0057](0057-tls-hybrid-key-exchange-policy.md) (hybrid key
  exchange policy this ADR hardens for production), [ADR-0059](0059-vendored-quinn-proto-negotiated-group.md)
  (the patch that makes the QUIC group observable), [ADR-0025](0025-certificate-renewal-without-restart.md)
  (live certificate renewal; this ADR extends the replaceable material),
  [ADR-0013](0013-tls-single-rustls-config.md) (TCP and QUIC share one
  `rustls::ServerConfig`), [ADR-0043](0043-unix-domain-backends.md) (Unix
  backends cannot use TLS).

## Context

ADR-0057 shipped the hybrid policy on all three real paths and stated four
limitations: the QUIC key-exchange group was reported as `unknown`, a policy
change on a live QUIC listener was refused with a restart requirement, mTLS
egress had no configuration (only a 502 when a backend demanded a client
certificate), and TLS health checks did not exist. A production review of that
slice also had to confirm that a reload cannot keep using a pooled backend
connection established under the previous policy, that tickets do not bypass
the new policy, and that 0-RTT is really unavailable.

`quinn 0.11.12` exposes `Endpoint::set_server_config(Option<ServerConfig>)`
with documented semantics "affecting new incoming connections only", and its
`ServerConfig` is exactly the TLS configuration this project builds. The
existing swap (ADR-0025) already builds every fallible piece before commit, so
the replacement fits the two-phase `apply` without a new window in which
handshakes are refused.

## Decision

### 1. A live QUIC endpoint replaces its TLS configuration for new connections

`Proxy::apply` prepares, in phase 1, a complete `quinn::ServerConfig` from the
candidate `ServerTls` (`quic_server_config`, which is where an unusable policy
surfaces). Committing the swap calls
`Endpoint::set_server_config(Some(new))` on the kept endpoint; the endpoint,
its UDP socket and every established connection stay. `QuicEntry.server_tls`
then tracks the acceptor whose resolver the new configuration captured, so a
later certificate-only renewal still adopts in place. The old
`QuicTlsReload` error variant is retained for API compatibility but is no
longer returned; the frozen-material fingerprint no longer blocks the swap.
Established connections keep the handshake and keys they already have; new
handshakes use the new ALPN, client CA, version range and key-exchange policy.
0-RTT remains disabled, so a stale 0-RTT ticket cannot carry old-policy bytes.

### 2. mTLS egress: `client_cert` + `client_key`

`[backend.*.tls]` accepts an optional client certificate chain and its private
key. Both or neither: the gate rejects a half identity with the field path.
The PEMs are read at startup/reload (no handshake-time surprise), the
certificate/key match is validated by rustls while building the
`rustls::ClientConfig`, and the identity is independent of backend
verification (`verify = false` still presents it). Absent fields keep exactly
the previous behaviour (no client certificate). The identity is part of the
client configuration, so a reload that changes it installs a new
`ResolvedBackend` and therefore a new connection pool (section 4).

### 3. `type = "https"` health checks reuse the backend TLS configuration

`[backend.*.health_check]` accepts `type = "https"`: the same HTTP probe over a
real TLS handshake performed with the backend's own `[backend.*.tls]` (CA,
`server_name`/SNI, ALPN, key-exchange policy and, when configured, the client
certificate). The gate requires that TLS section and refuses a Unix-domain
server target; the runtime still fails an HTTPS attempt on a Unix socket
defensively instead of probing plaintext. A failed TLS handshake is a failed
attempt and feeds the existing `fall`/`rise` machine; `healthy = false` makes
the listener answer `503` when no server remains, as with any other check.
`type = "tcp"` and `type = "http"` are unchanged.

### 4. A reload cannot reuse a pooled connection from the previous policy

The keep-alive pool and the h2 session pool live inside a
`ResolvedBackend` instance; a swap installs new `ResolvedBackend` objects for
the new generation, the old pools become unreachable and their connections
are dropped. No pool key change was needed. This is a property to keep, so an
E2E test pins it: with a `prefer` front and a hybrid-capable backend, a request
is pooled, the front is reloaded to `require`, the next request still succeeds
and the egress handshake counter increases — i.e. a new hybrid handshake, not
the old pooled classical connection.

### 5. Evidence expectations

The increment adds real journeys for: egress mTLS against a real second
EQProxy (correct identity accepted, wrong CA refused), egress against an
independent `openssl s_server` controlled by group, TLS version and client
certificate requirement, `type = "https"` healthy/down transitions, live QUIC
replacement with an established HTTP/3 connection surviving a policy change,
ticket invalidation across a policy change, TLS 1.2 resumption reported as
`unknown`, and 0-RTT refusal on TCP and QUIC. The cross-host WAN journey runs
from the arm64 evidence host to the amd64 host's deployed listener over the
real route with certificate verification.

## Consequences

- No QUIC restart is needed for ALPN/CA/version/policy changes; no established
  QUIC session is dropped by the swap. A client that needs a policy the new
  configuration refuses is refused at its next handshake, not silently
  downgraded.
- The swap still fails closed: an invalid candidate quinn configuration is
  built before commit and the running configuration keeps serving.
- mTLS egress and HTTPS checks reuse code paths already covered by the data
  plane; there is no second TLS stack and no new dependency.
- The QUIC group is now observed from the session (ADR-0059) instead of being
  proven only by restricted offer.
- Health-check failure after a TLS-level failure is necessarily coarser than
  the handshake detail: the check records up/down, not a TLS error taxonomy.

## Limits

- 0-RTT stays disabled; this ADR does not add 0-RTT support.
- Client certificates cannot be rotated without a reload/admin write (same as
  server certificates; the in-place cert endpoint does not cover the egress
  identity).
- HTTPS health checks cannot probe Unix sockets and do not add a separate
  metric family; their verdict is the existing server state.
- The image/Docker journey is not part of this ADR's evidence (reported as NOT
  EXECUTED where the environment forbids it).
