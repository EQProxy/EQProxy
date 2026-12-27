# v0.10.5 — input coverage: correction fuzzing and real integration

Language: **English**.

**What this page answers:** what the three original fuzz targets and the seven
added correction targets exercise; which inputs are EQProxy's own logic and
which are delegated to a library; what the 30-second-per-target campaign
actually found and how it was fixed; and what the real integration tests prove
for the Admin API, HTTP/2, HTTP/3/QUIC, TLS/mTLS and ACME. It also names the
criteria that remain **NOT EXECUTED**.

- Base commit: `b6db4682804a094d2c14848efc98b876232c3a11` plus the v0.10.5
  working tree (the audit fixes described below).
- Host for fuzzing and the integration commands below: macOS arm64 (Darwin),
  Rust 1.100.0; libFuzzer targets built with `cargo +nightly fuzz build`
  (cargo 1.101.0-nightly) and the libFuzzer argv shown in each raw log.
- Raw logs and crash artifacts: [`raw/`](raw/). The CI scheduled/manual
  workflow now builds and runs all ten targets in the matrix
  ([`.github/workflows/fuzz.yml`](../../../.github/workflows/fuzz.yml)).

## 1. Surface map: own logic vs delegated behaviour

| Surface | What EQProxy itself interprets/transforms | Delegated to a dependency | Correction fuzzing | Real integration evidence |
|---|---|---|---|---|
| HTTP/1 framing & rules | Strict request/response head parser, chunking/limits; rule language and actions | TLS provider for encrypted bytes | existing `framing`, `rules`; new `http_semantics`, `expectation` | existing real-socket suites + `cli_e2e` (full suite) |
| HTTP/2 | Listener/backend glue, ALPN choice, header/rule/action transforms, rejection counters; no own h2 frame parser | `h2` (frame/HPACK state machine), `rustls` handshake | `http_semantics`, `auth`, `expectation`, `compression_policy`, `cache_policy` | `e2e_http2_input` (real TLS + TCP, malformed preface/SETTINGS/HEADERS, origin untouched, listener keeps serving) |
| HTTP/3 / QUIC | Listener binding, TLS/QUIC config, ALPN/SNI glue, request forwarding and status/metrics | `quinn`/`quinn-proto` (QUIC, crypto), `h3`/`h3-quinn` (HTTP/3 framing), `rustls` | same shared value/rule/auth policy targets; no own HTTP/3 frame parser exists to fuzz | `e2e_http3_input` (real Quinn client over UDP; ALPN mismatch, wrong root/hostname, garbage datagrams, DATA before HEADERS; listener keeps serving) |
| TLS / mTLS | Group/version policy and its validation (`tls_policy`), SNI selection, listener/backend config, identity fingerprints, failure accounting | `rustls` + `aws-lc-rs` handshake/certificate verification, `weirdnet-tls` wrappers | `tls_policy` (mode/group list coherence, canonical group round-trip, dataplane policy agrees with shared gate) | `e2e_tls_validation` (verifying client rejects unknown CA, wrong hostname, ALPN mismatch; accepted SNI leaf); `e2e_resilience::mtls_requires_a_certificate_issued_by_the_client_ca`, `e2e_tls_hybrid::egress_mtls_presents_the_configured_client_certificate`; `operate_without_restart_e2e::hot_rotation_of_server_client_and_ca_keeps_zero_handshake_failures` (all in the full suite run below) |
| ACME | Config gate (`validate_acme`: https-only directory, challenge/name/wildcard rules), listener glue with `Http01Board`, bootstrap/readiness and certificate install in the resolver | RFC 8555 order/account/JWS, ARI and CA transport inside `weirdnet_tls::Acme`; system `openssl` signs local test certificates; DNS/HTTP network is external | own gate covered by unit tests (`plain_http_directory_is_rejected_because_the_client_is_https_only` etc.); protocol transport is not EQProxy code | `acme_bootstrap_e2e` (real binary: self-signed bootstrap, verifying client rejects, listener keeps serving, failed order reported) and `acme_http01_local_ca_e2e` (real HTTP listener + real `Http01Board` + real `Acme` manager; local CA transport test double + openssl-signed chain; published token answered before routing, removed after issue, certificate installed, unknown token reaches origin) |
| Admin API | Bearer-role authorization, Basic denials, action routing, body/head/JSON validation and state transitions; no new HTTP parser | HTTP/1 parser (own `http1`), JSON parsing via `serde_json` (dependency) | `auth` (auth-url/htpasswd/Basic gate, CRLF/control-byte rejection, deterministic 401 challenge); `config_values` (server targets/durations/raw error pages) | `e2e_admin_input` (real TCP: malformed/oversized state and config bodies, ambiguous/truncated framing, malformed Authorization, wrong path/method; state re-read and unchanged on refusal) |
| Config values & parser | Server target grammar (`IP:PORT`, hostname, bracketed IPv6, `unix:/path`), human durations, raw error-page head/body, cache/compression/expectation/rule values | TOML parser for file syntax; HTTP parsing as above | seven new targets: `auth`, `tls_policy`, `expectation`, `http_semantics`, `compression_policy`, `config_values`, `cache_policy` | unit + integration tests; `config_values` fuzzing found and fixed a real canonicalisation defect (below) |

The added targets call the production functions directly
(`eqproxy_core::auth`, `eqproxy_core::tls_policy`, `eqproxy_core::expectation`,
`eqproxy_core::rules`, `eqproxy_core::compression`, `eqproxy_config::{schema,
duration, error_page}`, `eqproxy_net::cache`, `eqproxy_net::auth`,
`eqproxy_net::tls` and `eqproxy_net::panel`) with synthetic seed corpora under
`fuzz/seeds/*`. They assert round-trips, canonical forms, agreement between
the shared config gate and the dataplane policy, and explicit error messages;
they do not call a third-party parser as the only oracle.

## 2. Campaign executed (2026-12-25, 30 s per added target)

Build: `cargo +nightly fuzz build` (all targets, exit 0); stable shim check
`cargo check --manifest-path fuzz/Cargo.toml --bins --locked` (exit 0).
Each target ran against its committed seeds copied into a temporary corpus,
with `-max_total_time=30 -rss_limit_mb=2048 -print_final_stats=1`.

| Target | Seeds | Wall s | LibFuzzer runs | Result | Raw log |
|---|---:|---:|---:|---|---|
| `auth` | 6 | 34 | 52 763 | exit 0 | [`fuzz-auth.log`](raw/fuzz-auth.log) |
| `tls_policy` | 5 | 154 | 227 430 | exit 0 | [`fuzz-tls_policy.log`](raw/fuzz-tls_policy.log) |
| `expectation` | 4 | 33 | 1 034 746 | exit 0 | [`fuzz-expectation.log`](raw/fuzz-expectation.log) |
| `http_semantics` | 3 | 35 | 216 141 | exit 0 | [`fuzz-http_semantics.log`](raw/fuzz-http_semantics.log) |
| `compression_policy` | 3 | 32 | 795 865 | exit 0 | [`fuzz-compression_policy.log`](raw/fuzz-compression_policy.log) |
| `config_values` — first run | 2 | 10 | 119 099 | **exit 1: assertion found a production canonicalisation defect** | [`fuzz-config_values.log`](raw/fuzz-config_values.log) |
| `config_values` — retest 1 | 3 | ~31 | 210 568 | exit 1: fuzz oracle still assumed a lowercase-only Unix prefix after the production fix | [`fuzz-config_values-retest.log`](raw/fuzz-config_values-retest.log) |
| `config_values` — final retest | 4 | ~31 | 578 697 | **exit 0** | [`fuzz-config_values-retest2.log`](raw/fuzz-config_values-retest2.log) |
| `cache_policy` | 4 | 36 | 210 252 | exit 0 | [`fuzz-cache_policy.log`](raw/fuzz-cache_policy.log) |
| `framing` (existing) | 11 | 38 | 236 950 | exit 0 | [`fuzz-existing-framing.log`](raw/fuzz-existing-framing.log) |
| `rules` (existing) | 990 | 33 | 86 959 | exit 0 | [`fuzz-existing-rules.log`](raw/fuzz-existing-rules.log) |
| `config_import` (existing) | 26 | 34 | 9 841 | exit 0 | [`fuzz-existing-config_import.log`](raw/fuzz-existing-config_import.log) |

After the Rust Audit gate flagged a `panic!` and an `.unwrap()` in two
fuzz-target oracles (not production code), both guards were rewritten as
assertions and the two targets were re-run for the same 30 s budget:
`expectation` completed 930 471 runs (exit 0) and `cache_policy` completed
215 344 runs (exit 0); control and logs are in
[`raw/fuzz-post-audit-retest.txt`](raw/fuzz-post-audit-retest.txt),
[`raw/fuzz-post-audit-expectation.log`](raw/fuzz-post-audit-expectation.log)
and [`raw/fuzz-post-audit-cache_policy.log`](raw/fuzz-post-audit-cache_policy.log).
The other eight targets were unchanged after their passing campaigns. The
campaign control file is [`fuzz-campaign.txt`](raw/fuzz-campaign.txt) and
the existing-target control is
[`fuzz-existing-targets.txt`](raw/fuzz-existing-targets.txt). The `auth`
target ran after the earlier production fix to `parse_auth_url` (reject raw
CR/LF/control bytes, spaces and port 0) and exercised the canonical URL
round-trip; no failure remained. Other historical crashes/fixes are not
claimed as found by this campaign.

### Defect found and fixed: mixed-case `unix` scheme vs canonical lowercase

`config_values` line 59 asserted that an accepted hostname target round-trips
through its lowercase canonical form. The minimized failing input was
`Unix:99`:

1. `parse_server_target("Unix:99")` accepted `Name { host: "unix", port: 99 }`
   because the Unix-scheme prefix check was case-sensitive.
2. The canonical form is lowercase `unix:99`, which then entered the Unix
   branch and was rejected as a relative Unix socket path, breaking the
   parser's own fixpoint contract.

Fix in `eqproxy-config/src/schema.rs`: `unix:` and `unix@` prefixes are
matched case-insensitively, so any casing is the Unix-scheme branch (host
`unix` is reserved by the scheme and is no longer accepted as a hostname).
Regression unit tests:
`unix_targets_and_source_bind_choose_their_valid_combinations` and
`hostname_servers_parse_and_validate_actionably` (both passed). The fuzz
oracle in `fuzz/fuzz_targets/config_values.rs` was aligned to the
case-insensitive scheme contract. Both crash artifacts are preserved:
[`config_values-crash-d0c68d0e…bin`](raw/config_values-crash-d0c68d0e6c42c4661b2d5a035ccf122ec784683b.bin)
and
[`config_values-crash-637c7ec1…bin`](raw/config_values-crash-637c7ec1e52be47b371be94cf90ff7a2a2fa9a41.bin);
their bytes are also committed as regression seeds
`fuzz/seeds/config_values/crash_unix_scheme_case` and
`crash_unix_mixed_case_scheme`, and the final retest passed 578 697 runs.

## 3. Real integration tests executed

Commands (macOS arm64, Rust 1.100.0, 2026-12-25):

```bash
cargo check --manifest-path fuzz/Cargo.toml --bins --locked     # exit 0
cargo +nightly fuzz build                                      # exit 0
cargo test --locked -p eqproxy-net --test e2e_admin_input -- --nocapture      # 6 passed
cargo test --locked -p eqproxy-net --test e2e_http2_input -- --nocapture      # 4 passed
cargo test --locked -p eqproxy-net --test e2e_http3_input -- --nocapture      # 4 passed
cargo test --locked -p eqproxy-net --test e2e_tls_validation -- --nocapture   # 4 passed
cargo test --locked -p eqproxy-cli --test acme_bootstrap_e2e -- --nocapture   # 2 passed
cargo test --locked -p eqproxy-cli --test acme_http01_local_ca_e2e -- --nocapture # 1 passed
```

The full workspace run `cargo test --workspace --locked` (final tree: see the
[release record](../../release-0.10.5.md)) also passed the existing mTLS,
HTTP/2/HTTP/3, ACME and rotation tests; those tests run over real TCP/UDP
sockets and TLS/QUIC handshakes (the names are cited in the surface map above).
The input tests verify observable effects, not starts:

- **Admin:** malformed JSON bodies, oversized state and config-table bodies
  (413), ambiguous/truncated framing (400), malformed Authorization (401), and
  wrong path/method (404/405) are refused and a subsequent authenticated
  read shows state unchanged.
- **HTTP/2:** a non-h2 preface, a SETTINGS frame with a non-multiple-of-six
  length, uppercase header names and a missing `:method` produce protocol
  refusal (GOAWAY/RST_STREAM), zero origin hits, rejected-request accounting,
  and the same listener then serves a valid h2 request.
- **HTTP/3/QUIC:** real QUIC handshakes reject a non-`h3` ALPN and wrong
  root/hostname; malformed UDP datagrams and DATA-before-HEADERS do not serve
  the origin, and the same listener still serves a valid h3 GET.
- **TLS:** a standard verifying client rejects a certificate from an unknown
  CA, a name the certificate does not cover, and an ALPN mismatch; the SNI
  leaf selected by the server is the one accepted by a verifying client.
- **ACME:** bootstrap and local-CA HTTP-01 prove EQProxy's own listener/board
  and install glue. The local CA transport is an in-process test double and
  is explicitly labelled as such; it is integration evidence for EQProxy's
  use of the library, not for a public CA.

## 4. Limits and NOT EXECUTED criteria

- **External ACME staging was NOT EXECUTED on this candidate.** There is no
  authorized public name, DNS zone/credentials or ACME staging account
  available in this environment; pointing the candidate at a public CA
  without an authorized domain cannot complete HTTP-01/TLS-ALPN-01/DNS-01.
  The unverified criteria are: real issuance/renewal/ARI against an
  authorized staging directory, DNS-01 provider hooks, external EAB, and
  renewal behaviour on a public network. Historical v0.10.3 staging runs are
  recorded in [`v0103-acme.md`](../v0103-acme.md) but were not re-executed
  for this release.
- Fuzzing budgets are 30 seconds per added target on macOS arm64, not a
  long-running coverage proof; CI runs the same ten-target matrix for a
  configurable campaign. No coverage percentage or absence-of-bugs claim is
  made.
- EQProxy has no own HTTP/2, HTTP/3 or cryptographic primitive parser to
  fuzz: those paths are covered by real-library integration tests, while
  correction fuzzing targets the value/rule/auth/policy code EQProxy owns.
- No camera-ready external CA, public DNS, or cross-architecture fuzz host
  was used for these 30-second campaigns; those criteria remain **NOT
  EXECUTED**.
