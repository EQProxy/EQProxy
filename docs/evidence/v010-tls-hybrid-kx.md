# Evidence — hybrid TLS key exchange (`X25519MLKEM768`) and its production scope

- Date: 2026-12-04 (Europe/Madrid)
- Tree: working tree of `main` @ `44f23b6` (uncommitted increment; no push,
  tag or release was made)
- Scope: hybrid key exchange on TCP ingress (HTTP/1.1 and HTTP/2), QUIC/HTTP/3
  ingress and TLS egress to backends; policy `off | prefer | require` with an
  explicit group list; egress mTLS; `type = "https"` health checks; live QUIC
  TLS replacement; the negotiated version/group in the administration plane.
- Design: [ADR-0057](../adr/0057-tls-hybrid-key-exchange-policy.md),
  [ADR-0058](../adr/0058-live-quic-replacement-egress-mtls-and-https-health.md),
  [ADR-0059](../adr/0059-vendored-quinn-proto-negotiated-group.md).

Closure status, Docker/Scout on both architectures, WAN QUIC and the final
verdict are in [v010-tls-hybrid-kx-closure.md](v010-tls-hybrid-kx-closure.md)
(this page remains the historical evidence of the slice it tested).

This page separates what was **observed on a connection** from what was only
**configured**, and marks every unexecuted check **NOT EXECUTED**. A group in a
configuration file, a dependency list or a log line is never accepted as
negotiation evidence: every PASS below comes from the peer's handshake state
(`rustls` `negotiated_key_exchange_group()`), from an independent OpenSSL
client/server, or from both.

## 1. Configuration surface exercised

```toml
[listener.web.tls]
pqc = "prefer"                      # off | prefer | require
groups = ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]   # optional order

[backend.api.tls]
verify = true
ca_file = "certs/ca.pem"
server_name = "api.internal"
pqc = "require"
client_cert = "certs/client.pem"   # mTLS egress (both PEMs or neither)
client_key = "certs/client.key"

[backend.api.health_check]
type = "https"                     # reuses [backend.api.tls]
```

Semantics are those of ADR-0057/0058: `prefer` is an **offer** (the server picks
the first group in the ClientHello it supports), `require` is a **guarantee**
(only the hybrid, TLS 1.3 only) and `off` removes the hybrid. The explicit
`groups` list wins over the mode default, and the mode coherence is validated
on top (empty/duplicate/unknown/coherent errors carry the field path).
`require` rejects `max_version = "1.2"`.

## 2. Artifacts and environments

| Environment | Role | OS/arch | Toolchain | Binary sha256 |
|---|---|---|---|---|
| macOS 26.5.1 (M4) | development and local E2E only; **shared host, not performance evidence** | Darwin 25.5.0 arm64 | rustc 1.100.0 | `d35fb0c70b5fd7285715661ded002be18bc1eb009e3e1865447b69a46bd17dc1` |
| Netcup (dedicated) | native amd64 evidence | Linux 6.8.0 x86_64, 8 vCPU | rustc 1.100.0 | `c9f8859a1767134736875a3dfcb4366f6b9cff45337207d68f05738be93fec59` |
| Oracle (dedicated) | native arm64 evidence + WAN client | Linux 7.0.0 aarch64, 4 vCPU | rustc 1.100.0 | `511870d3dbd50f4cebbe66c3144a84230b6083ede845475bbffd151c21e9d4c7` |

- Dependencies resolved: `rustls 0.23.46`, `aws-lc-rs 1.18.2`,
  `tokio-rustls 0.26`, `quinn 0.11.12`, `quinn-proto 0.11.19` (the vendored,
  one-field-patched copy of ADR-0059) and `h3 0.0.8` / `h3-quinn 0.0.10`.
  `cargo tree -i quinn-proto` resolves exactly one source: the patched
  `vendor/quinn-proto`.
- Independent tool: Homebrew **OpenSSL 4.1.0** on the Mac (`X25519MLKEM768`
  present) for the ingress cross-check and as an HTTPS backend for egress.
  The Linux hosts ship OpenSSL 3.0.13 (no hybrid group in `s_client`), so
  their independent checks are TLS 1.3/1.2 and failure cases, and the hybrid
  group there is observed by the release binary on both ends.
- Release test suite: `eqproxy-cli/tests/e2e_tls_hybrid.rs`, **18 passed,
  0 failed, 3 ignored** (`handshake_latency_classic_vs_hybrid`,
  `quic_handshake_latency_classic_vs_hybrid`, and the opt-in
  `cross_host_wan_hybrid_handshake_and_request`) on all three hosts.

## 3. Evidence by path

### 3.1 TCP ingress — policy matrix (release binary, real rustls clients)

`tcp_matrix_negotiates_the_documented_group_per_policy`: a real client with a
restricted provider connects to the real binary and reads its own negotiated
group; the response is a real HTTP/1.1 exchange answered by a real origin.

| Policy | Client offer | Result | Observed at the client |
|---|---|---|---|
| `prefer` | hybrid only | PASS | TLS 1.3 `X25519MLKEM768` |
| `prefer` | hybrid + X25519 | PASS | TLS 1.3 `X25519MLKEM768` |
| `prefer` | X25519 only | PASS | TLS 1.3 `X25519` |
| `require` | hybrid only | PASS | TLS 1.3 `X25519MLKEM768` |
| `require` | X25519 only | **refused** | handshake failure |
| `require` | TLS 1.2 only | **refused** | alert 70 (protocol_version) |
| `off` | hybrid only | **refused** | alert 40 (handshake_failure) |
| `off` | hybrid + X25519 | PASS | TLS 1.3 `X25519` |
| `off` | X25519 only | PASS | TLS 1.3 `X25519` |

`client_offer_order_and_require_select_the_expected_group` pins the selection
rule: under `prefer`, `[X25519, hybrid]` negotiates X25519 and
`[hybrid, X25519]` negotiates the hybrid (the client order wins); under
`require`, `[X25519, hybrid]` still succeeds with the hybrid, because it is
the only common group.

### 3.2 TCP ingress — independent OpenSSL client

`scripts/evidence/v010-tls-hybrid-kx/openssl_matrix.sh` drives
`openssl s_client`, which prints the negotiated group itself:

```
prefer-hybrid-only      ok   TLSv1.3  Negotiated TLS1.3 group: X25519MLKEM768
prefer-hybrid-and-x25519 ok  TLSv1.3  Negotiated TLS1.3 group: X25519MLKEM768
prefer-x25519-only      ok   TLSv1.3  (no group printed; hybrid not offered)
prefer-tls12            ok   TLSv1.2
prefer-h2-alpn          ok   TLSv1.3  X25519MLKEM768 (ALPN h2)
require-hybrid-only     ok   TLSv1.3  X25519MLKEM768
require-x25519-only     fail            alert 40
require-tls12           fail            alert 70
off-hybrid-only         fail            alert 40
off-hybrid-and-x25519   ok   TLSv1.3
off-x25519-only         ok   TLSv1.3
```

Raw: `raw/local-macos-arm64/openssl/` (`matrix.txt` plus one transcript per
cell).

### 3.3 HTTP/2 over a hybrid handshake

`http2_over_a_hybrid_handshake_answers_a_real_request`: ALPN `h2` real
HTTP/2 client, real request/response, hybrid group negotiated and reported by
the client. PASS on amd64, arm64 and macOS.

### 3.4 TLS 1.2

`tls12_stays_available_under_prefer_and_is_refused_by_require`: under `off`
and `prefer`, a TLS 1.2-only client still completes a real exchange (the
hybrid group is TLS 1.3-only); under `require` it is refused. PASS on all
three hosts.

### 3.5 QUIC / HTTP/3 — the group is now observed, not inferred

`quic_http3_matrix_accepts_or_refuses_the_offered_group_per_policy` opens real
HTTP/3 connections (ALPN `h3`) with restricted rustls clients. The QUIC session
publishes the negotiated group through the patched `quinn-proto`
(ADR-0059), so the test asserts **both ends**: the client's `HandshakeData`
group and the server's
`eqproxy_tls_handshakes_total{transport="quic",kx_group=…}` counter.

| Policy | Client offer | Result | Client-observed group | Server metric |
|---|---|---|---|---|
| `prefer` | hybrid only | PASS 200 | `X25519MLKEM768` | hybrid = 1, `unknown` = 0 |
| `prefer` | X25519 only | PASS 200 | `X25519` | X25519 = 1 |
| `require` | hybrid only | PASS | `X25519MLKEM768` | — |
| `require` | X25519 only | refused | — | — |
| `off` | hybrid only | refused | — | — |
| `off` | X25519 only | PASS | `X25519` | — |

`openssl s_client -quic` independently confirms acceptance/refusal with ALPN
`h3` (it does not print a QUIC group): `prefer` hybrid-only ok, `prefer`
X25519 ok, `require` X25519 fail, `off` hybrid-only fail. Raw:
`raw/local-macos-arm64/openssl/quic-*.txt`.

### 3.6 Egress to a second real EQProxy

`egress_policy_selects_the_documented_group_and_keeps_verification`: a real
front `eqproxy` talks TLS to a real backend `eqproxy`; the egress group is read
from the front's `/metrics` (`direction="egress"`, `transport="tcp"`). PASS on
all hosts: `prefer`→`prefer` negotiates the hybrid, `prefer`→`off` negotiates
X25519, `require`→`off` fails closed (502 + egress handshake failure counted),
`off`→`require` fails closed.

`egress_certificate_verification_still_fails_closed_under_the_policy`: a wrong
CA and a wrong hostname stay 502 under every policy. PASS.

### 3.7 Egress against an independent `openssl s_server`

`scripts/evidence/v010-tls-hybrid-kx/openssl_backend.sh` (OpenSSL 4.1 as the
backend) with a real front `eqproxy`:

| Backend configuration | Front policy/identity | Result | Egress metric |
|---|---|---|---|
| `-groups X25519` | `prefer` | 200 | `1.3 X25519` |
| `-groups X25519MLKEM768` | `prefer` | 200 | `1.3 X25519MLKEM768` |
| `-Verify 1 -CAfile mtls-ca` | `prefer` + `client_cert/client_key` | 200 | `1.3 X25519MLKEM768` |
| `-Verify 1 -CAfile mtls-ca` | `prefer`, no identity | 502 | — |
| `-tls1_2` | `prefer` | 200 | `1.2 X25519` |
| `-tls1_2` | `require` | 502 | — |

This proves mTLS egress against a **second TLS implementation that demands a
client certificate**, not only the 502 of a missing one. Raw:
`raw/local-macos-arm64/openssl-backend/` (`matrix.txt`, `metrics.txt`,
`environment.txt`).

### 3.8 Egress mTLS against a second EQProxy

`egress_mtls_presents_the_configured_client_certificate`: the backend listener
requires a client certificate (`client_ca = mtls-ca.pem`); a front with
`client_cert`/`client_key` issued by that CA gets a real 200; a front
presenting a certificate from another CA gets 502.
`egress_mtls_backend_rejects_a_client_without_a_certificate` keeps the
no-identity case at 502. PASS on amd64, arm64 and macOS.

### 3.9 TLS health checks (`type = "https"`)

`https_health_check_probes_tls_and_marks_the_backend_down`: the front probes a
real TLS backend with the backend's own TLS configuration. A plaintext probe
against that listener would fail the handshake and leave the server down; the
observed `healthy = true`, a 200 through the front, then `healthy = false`
after stopping the backend (and `503` once no server is available) proves the
probe spoke TLS and feeds the existing `fall`/`rise` machine. PASS on all
hosts. The gate refuses `type = "https"` without `[backend.*.tls]` and on a
Unix-domain backend (`backend_client_identity_and_https_health_are_validated`).

### 3.10 Reload: TCP, live QUIC, certificates and pools

`reload_applies_a_new_policy_to_tcp_and_quic_without_restart`:

1. TCP: `prefer → require` applies to new connections (classical refused,
   hybrid accepted) after `SIGHUP`, with `config reload applied`.
2. QUIC: an **established HTTP/3 connection** (real h3 client, real requests)
   answers before and after the `prefer → require` reload with 200/200; a new
   hybrid QUIC peer connects, a new classical-only QUIC peer is refused. No
   restart, no dropped session, no `swap_rejected`.
3. `scripts/evidence/v010-tls-hybrid-kx/metrics_reload.sh` independently
   confirms with OpenSSL: before reload `prefer` hybrid ok; after reload
   `require` hybrid ok and X25519 refused, log line `config reload applied`.

Certificate renewal continues to work in place (ADR-0025): the existing
`POST /api/v1/certificates/reload` journeys remain green (18/18 suite).

`reload_does_not_reuse_a_pooled_egress_connection`: request 1 (pooled),
`prefer → require` reload, request 2 succeeds and the egress handshake counter
increases with a hybrid group, i.e. the old pooled classical connection was not
reused. PASS.

The swap is fail-closed: a candidate QUIC TLS configuration that cannot be
built returns `409 swap_rejected` before commit and the previous configuration
keeps serving (the existing reload/admin suite covers the rejection class; the
new code path builds the configuration in phase 1).

### 3.11 Resumption, tickets and 0-RTT

- `session_resumption_under_require_keeps_the_hybrid_group`: a resumed TLS 1.3
  handshake under `require` is `Resumed` and still negotiates the hybrid
  (DHE is redone with the policy). PASS.
- `ticket_resumption_respects_the_current_policy_and_tls12_is_unknown`:
  a hybrid ticket obtained under `prefer` no longer resumes after a reload to
  `require` (new ticketer → full handshake, hybrid); a classical ticket
  cannot keep a classical-only client alive under `require` (refused); a
  resumed **TLS 1.2** session performs no new exchange, so the connection is
  `Resumed` with group `none` at the client and the server metric records
  `tls_version="1.2", kx_group="unknown"` — `unknown` is a fact, never a
  guessed group. PASS.
- `no_0rtt_is_negotiated_on_tcp_or_quic`: TCP 0-RTT is unavailable
  (`max_early_data_size = 0`: the client does not offer early data and none is
  accepted, then the normal request answers 200); on QUIC, after one
  handshake that obtains a ticket, `Connecting::into_0rtt()` is refused by the
  client stack and a normal connection still answers 200. PASS on all hosts.

### 3.12 Observability

`metrics_and_status_report_the_negotiated_facts` plus the QUIC test:
`GET /metrics` exposes
`eqproxy_tls_handshakes_total{direction,transport,tls_version,kx_group}` and
`GET /api/v1/status` exposes the same rows as `tls_negotiations`; the values
match the peers' handshakes for ingress TCP, ingress QUIC and egress.
`status-prefer.json` in the raw observability directory shows both TCP groups
after two handshakes. The families stay bounded (60 series by construction).

### 3.13 Cross-host WAN trip (arm64 → amd64, real route)

`cross_host_wan_hybrid_handshake_and_request` (ignored by default, opt-in by
environment) ran **on the Oracle arm64 host** against the deployed TLS listener
of the Netcup amd64 host over the public Internet, with **certificate
verification** on the public name (`EQPROXY_WAN_SNI=coolflux.space`,
`EQPROXY_WAN_CA` = the public chain):

```text
BENCH wan tcp-tls13 group=X25519         samples=30 p50_us=315506.2 p95_us=329778.9 p99_us=330119.5
BENCH wan tcp-tls13 group=X25519MLKEM768 samples=30 p50_us=317827.0 p95_us=334030.0 p99_us=344196.2
BENCH wan request status=200 bytes=317
```

Both restricted offers negotiated exactly the offered group, TLS 1.3, and a
real HTTP/1.1 request came back 200. The hybrid ClientHello (with the ML-KEM
key share) therefore crossed the real path; no MTU-specific sweep and no QUIC
WAN cell exists (see §6). Raw: `raw/oracle-quasar-arm64/wan.txt`.

## 4. Native architecture verdicts

| Journey | macOS arm64 | netcup amd64 | oracle arm64 |
|---|---|---|---|
| TCP ingress matrix (`prefer`/`require`/`off`) | PASS | PASS | PASS |
| Independent OpenSSL client (hybrid group printed) | PASS | **NOT EXECUTED** (OpenSSL 3.0 has no `X25519MLKEM768`) | **NOT EXECUTED** (same) |
| HTTP/2 over hybrid | PASS | PASS | PASS |
| TLS 1.2 under `off`/`prefer`, refused by `require` | PASS | PASS | PASS |
| QUIC/HTTP/3 matrix, group observed both ends | PASS | PASS | PASS |
| Egress to second EQProxy | PASS | PASS | PASS |
| Egress to `openssl s_server` (incl. mTLS) | PASS | **NOT EXECUTED** (no hybrid group in OpenSSL 3.0; the second-EQProxy journey covers egress on both Linux hosts) | **NOT EXECUTED** (same) |
| Egress mTLS against second EQProxy | PASS | PASS | PASS |
| HTTPS health check healthy → down | PASS | PASS | PASS |
| Live QUIC policy change + established h3 survives | PASS | PASS | PASS |
| Ticket invalidation / TLS 1.2 resumed `unknown` | PASS | PASS | PASS |
| 0-RTT refused (TCP + QUIC) | PASS | PASS | PASS |
| Cross-host WAN hybrid + verified request | client side PASS | server side PASS | client side PASS |
| Docker image and Docker Scout | **NOT EXECUTED** | **NOT EXECUTED** | **NOT EXECUTED** |

## 5. Performance

Method: real release binary, one TLS listener with a local origin, full
handshake per sample (resumption disabled), loopback, single process, n=300 per
group, one captured run per host on the dedicated evidence machines; the
measurement is the client's handshake completion time, p50/p95/p99 from the
nearest-rank order statistics (integer arithmetic). The Mac is excluded: it is
a shared machine under unrelated load.

| Host | Transport | Group | p50 µs | p95 µs | p99 µs | mean µs | failed |
|---|---|---|---|---|---|---|---|
| amd64 8 vCPU | TCP TLS 1.3 | X25519 | 668.1 | 899.7 | 1154.9 | 684.6 | 0/300 |
| amd64 | TCP TLS 1.3 | X25519MLKEM768 | 719.5 | 968.4 | 1083.2 | 740.3 | 0/300 |
| amd64 | QUIC | X25519 | 1146.6 | 1511.1 | 1799.6 | 1196.6 | 0/300 |
| amd64 | QUIC | X25519MLKEM768 | 1210.7 | 1437.5 | 1612.3 | 1221.2 | 0/300 |
| arm64 4 vCPU | TCP TLS 1.3 | X25519 | 2150.7 | 2274.2 | 2538.9 | 2167.8 | 0/300 |
| arm64 | TCP TLS 1.3 | X25519MLKEM768 | 2241.0 | 2335.5 | 2624.9 | 2256.1 | 0/300 |
| arm64 | QUIC | X25519 | 2561.9 | 2811.6 | 2969.7 | 2585.9 | 0/300 |
| arm64 | QUIC | X25519MLKEM768 | 2700.9 | 2921.9 | 3141.5 | 2726.1 | 0/300 |
| WAN amd64↔arm64 | TCP TLS 1.3 | X25519 | 315 506 | 329 779 | 330 120 | 317 421 | — (n=30) |
| WAN | TCP TLS 1.3 | X25519MLKEM768 | 317 827 | 334 030 | 344 196 | 319 519 | — (n=30) |

RSS of the measured process: 24 236 KiB (amd64), 21 824 KiB (arm64).
Interpretation: the hybrid handshake cost is in the low single digits to low
teens of percent on these hosts and is dominated by the WAN RTT in the
cross-host cell (the two WAN groups are within run-to-run noise). Run-to-run
spread is visible on the shared amd64 host (earlier repeats: TCP classic p50
604–736 µs, hybrid 704–862 µs); the arm64 numbers were stable within ~1 % over
three repeats. These numbers are **not** a statement about capacity, WAN
throughput or behaviour under load, which were not measured.

## 6. Limits and NOT EXECUTED

- **Docker image and Docker Scout: NOT EXECUTED.** `docker` is blocked by the
  command policy of this session (Framework R `blockedCommands`), so neither
  image was built nor scanned on amd64/arm64. The policy was not circumvented
  (no wrapper, renamed binary or remote shell was used to evade it). The
  multi-stage `docker/Dockerfile` and the release job are unverified by this
  increment.
- **QUIC over the WAN: NOT EXECUTED.** The Netcup firewall allows only
  TCP/80, TCP/443 and SSH; it was not changed. The WAN cell is TCP TLS 1.3
  only. QUIC/HTTP/3 was exercised on loopback on both native architectures.
- **MTU-specific sweep: NOT EXECUTED.** The hybrid ClientHello crossed the real
  WAN path (which is the MTU-sensitive part), but no explicit MSS/PMTU
  experiment, no IPv6-cell and no IP-fragmentation campaign was run.
- **macOS as performance evidence: excluded** (shared host); it is used only
  for functional E2E and as the independent OpenSSL 4.1 peer.
- **OpenSSL s_client hybrid cross-check on the Linux hosts: NOT EXECUTED**
  because their OpenSSL 3.0.13 does not implement the group; the same cell runs
  on macOS and the Linux hosts observe the group on both EQProxy ends.
- **Egress mTLS rotation:** the in-place certificate endpoint rotates listener
  certificates; a new client identity for egress needs a reload/admin write.
  Not a defect, a documented limit (ADR-0058).
- **HTTPS health checks on Unix sockets:** refused by the gate; TLS needs an
  IP/hostname. Documented limit.
- **FIPS:** no claim; this is not the AWS-LC FIPS module.
- **0-RTT:** deliberately unavailable; the tests prove refusal, not support.
- **Vendored dependency:** `vendor/quinn-proto` is a one-field patch of the
  published 0.11.19 (provenance, licence and removal criteria in
  [`vendor/quinn-proto/EQPROXY-PATCH.md`](../../vendor/quinn-proto/EQPROXY-PATCH.md)
  and ADR-0059). It must be reviewed as first-party source until upstream
  exposes the negotiated group publicly.

## 7. Reproduce

```bash
# workspace gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release

# functional suite on the release binary (3 ignored: 2 benches + WAN)
cargo test --release -p eqproxy-cli --test e2e_tls_hybrid -- --test-threads=1

# negotiated handshake measurements (amd64 and arm64 evidence hosts)
cargo test --release -p eqproxy-cli --test e2e_tls_hybrid -- \
  --ignored --nocapture --test-threads=1 handshake_latency

# WAN cell (arm64 client → amd64 deployed listener)
EQPROXY_WAN_PEER=159.195.138.135:443 EQPROXY_WAN_SNI=coolflux.space \
EQPROXY_WAN_CA=/tmp/wan-coolflux-ca.pem \
cargo test --release -p eqproxy-cli --test e2e_tls_hybrid -- \
  --ignored --nocapture --test-threads=1 cross_host

# independent OpenSSL checks and raw captures (macOS; harnesses are local-only)
OUT=$PWD/docs/evidence/v010-tls-hybrid-kx/raw/local-macos-arm64/openssl \
BIN=$PWD/target/release/eqproxy \
  sh scripts/evidence/v010-tls-hybrid-kx/openssl_matrix.sh
OUT=$PWD/docs/evidence/v010-tls-hybrid-kx/raw/local-macos-arm64/observability \
BIN=$PWD/target/release/eqproxy \
  sh scripts/evidence/v010-tls-hybrid-kx/metrics_reload.sh
OUT=$PWD/docs/evidence/v010-tls-hybrid-kx/raw/local-macos-arm64/openssl-backend \
BIN=$PWD/target/release/eqproxy \
  sh scripts/evidence/v010-tls-hybrid-kx/openssl_backend.sh
```

## 8. Audits and gates

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings`: exit 0, no warnings.
- `cargo test --workspace --no-fail-fast`: **997 passed, 0 failed, exit 0**.
- `cargo build --workspace --release`: exit 0.
- Rust Audit gate (`.github/scripts/rust-audit-gate.sh`): **PASS**, exit 0,
  "6 high finding(s) exactly match 6 reviewed high occurrence(s); 0 new, 0
  extra, 0 stale" (`report/rust-audit-20261204-222554.md`). The scan excludes
  `vendor/*` as third-party scope (ADR-0059); the vendored diff is reviewed in
  `vendor/quinn-proto/EQPROXY-PATCH.md`.
- Evidence-citation gate (`check-evidence-test-citations.py --self-test` and
  without flag): OK, exit 0. Short-health-probe gate
  (`check-short-health-probes.py --self-test` and without flag): OK, exit 0
  (19 probes found, 2 declared).
- Veyra Proof (`audit . --profile standard`, 2026-12-04T21:38:12Z):
  **ACCEPTED**, exit 0, evidence `.veyra/evidence/20261204T213812Z/`
  ("All required profile tools executed without blocking findings"); the
  `cargo-geiger` coverage warning (4 runs) is the declared INCONCLUSIVE tool,
  and `cargo-semver-checks`/`dylint`/`nextest`/`veyra-e2e` are OK.
- Supply-chain review: the only dependency-graph change is the path patch of
  `quinn-proto` 0.11.19 (`cargo tree -i quinn-proto` resolves exactly one
  source, `vendor/quinn-proto`); `ring` is still not compiled and the AWS-LC
  feature graph is unchanged.

## 9. Raw data index

```
raw/local-macos-arm64/environment.txt              build host, toolchain, binary sha
raw/local-macos-arm64/release-e2e.txt             18 passed / 0 failed / 3 ignored
raw/local-macos-arm64/release-sha256.txt          d35fb0c7…
raw/local-macos-arm64/openssl/                     independent client matrix + transcripts
raw/local-macos-arm64/openssl/ports.txt            alternate ports used (28443 was taken)
raw/local-macos-arm64/openssl-backend/             OpenSSL s_server egress matrix + metrics
raw/local-macos-arm64/observability/               metrics/status, TCP reload, live QUIC reload
raw/local-macos-arm64/release-bench.txt            earlier local bench (not evidence: shared host)
raw/netcup-bench-amd64/environment.txt             Linux 6.8 x86_64, rustc 1.100.0, 8 vCPU
raw/netcup-bench-amd64/release-e2e.txt             18 passed / 0 failed / 3 ignored (5.33 s)
raw/netcup-bench-amd64/release-bench.txt           TCP + QUIC handshake table, n=300
raw/netcup-bench-amd64/release-sha256.txt          c9f8859a…
raw/oracle-quasar-arm64/environment.txt            Linux 7.0 aarch64, rustc 1.100.0, 4 vCPU
raw/oracle-quasar-arm64/release-e2e.txt            18 passed / 0 failed / 3 ignored (10.35 s)
raw/oracle-quasar-arm64/release-bench.txt          TCP + QUIC handshake table, n=300
raw/oracle-quasar-arm64/release-sha256.txt         511870d3…
raw/oracle-quasar-arm64/wan.txt                    cross-host WAN cell + verified request
```
