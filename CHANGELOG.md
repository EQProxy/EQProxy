# Changelog — EQProxy

Language: **English**. Format follows "Keep a Changelog" (Added / Changed /
Fixed); versions are `vMAJOR.MINOR.PATCH` git tags.

## [v0.10.7] — 2027-01-02

**v0.10.7 is prepared for its local release commit; remote preflight, tag run
and publication are NOT EXECUTED.** The versioned candidate passes the local
gates recorded in [docs/release-0.10.7.md](docs/release-0.10.7.md). The
preflight, tag, release assets and container publication remain pending their
authorizations.

### Added

- **Exact `map` semantics (S-01, S-02).** `hostnames` accepts exact names,
  suffix matching and wildcard patterns; `default` covers the fallback case.
  `volatile` recomputes the value on each use instead of caching it for the
  request. Evaluation order and the volatile difference are documented and
  covered by real-binary E2E tests.
- **Configurable `100 Continue` fields (S-05).** HTTP/1.1 can emit configured
  header fields in the proxy-generated interim. H2 remains status-only, H3
  omits the interim, and gRPC, upgrade and CONNECT tunnels never carry the
  configured fields; the regression matrix links each behavior to a real
  wire test.
- **Published semantics matrix and ADRs.** ADR-0062 records the `Date` and
  cache policy, ADR-0063 records the `100 Continue` contract and the
  importer limitation, and `docs/v0107-semantics-matrix.md` lists what EQProxy
  does, what the reference proxies do and how the difference is detected.

### Changed

- **`error_pages format="raw"` (S-03).** End-to-end headers from the raw page
  are preserved, `Content-Length` is recalculated, and hop-by-hop and
  proxy-owned fields are filtered through an explicit list. HAProxy
  `errorfile` imports as a raw error page.
- **Origin `Date` policy (S-04).** The origin's valid `Date` remains relayed by
  default; cache freshness follows the value actually relayed. The optional
  policy can force a proxy-generated `Date`, as recorded in ADR-0062.
- **Importers (S-08).** Supported source formats convert the equivalent
  constructs and no longer emit the four former review findings. No importer
  invents `100 Continue` fields: the supported sources have no equivalent
  directive for configuring the generated interim.
- **Documentation closure (S-06, S-07, S-09).** `KNOWN_GAPS.md` removes the
  four closed entries, keeps the source-justified importer limitation and
  links the permanent tests. The semantic matrices are updated with H2, H3,
  gRPC, upgrade and CONNECT evidence.

### Fixed

- **`map` hostname and volatile gaps.** Hostname matching no longer behaves as
  pure equality, and volatile values can change within a request.
- **Lost raw error-page headers.** Raw pages no longer collapse to status,
  `Content-Type` and body.
- **Ambiguous `Date` and cache behavior.** The relay/default policy and cache
  effect are explicit rather than implicit.
- **Missing `100 Continue` fields.** Operators can configure fields for the
  generated HTTP/1.1 interim; unsupported paths remain explicit and tested.

### Verification

- Workspace and crates at **0.10.7**; lockfiles and example aligned. The
  versioned candidate passes the local format, Clippy, locked metadata,
  unprivileged/root workspace suites, release build reporting
  `eqproxy 0.10.7`, fuzz check, supply-chain, documentation, Veyra Proof and
  Rust Audit gates; exact commands and evidence are in
  [docs/release-0.10.7.md](docs/release-0.10.7.md).
- Remote `workflow_dispatch` preflight, Docker Scout, the tag workflow,
  GitHub Release, GHCR/Docker Hub publication and `sync-main` remain
  **NOT EXECUTED**.

## [v0.10.6] — 2026-12-25

**v0.10.6 is the first stable release carrying the prepared v0.10.5 content.**
The signed `v0.10.5` tag (commit `dd088c3…`) remains in history, but its
release workflow failed at the Docker Scout gate on the old Wolfi base and no
v0.10.5 GitHub Release, stable image tag or Docker Hub update was published;
see [docs/release-0.10.5.md](docs/release-0.10.5.md). This cut fixes that base
pin and completes the release preflight.

### Added

- **Pre-tag full-image release preflight.** A manual `release.yml`
  `workflow_dispatch` now runs the same guard, native Linux builds, multi-arch
  candidate image build on netcup-bench/oracle-quasar, per-architecture Docker
  Scout gate, native image E2E and Admin ACL E2E as a tag run, but pushes only
  commit-scoped candidate tags (`VERSION-candidate-SHA12`) and never creates a
  release, promotes `:VERSION`/`:latest` or mirrors to Docker Hub. Docker
  Scout scans each architecture's complete image manifest digest (not only the
  index) and the artifact keeps Scout version, build info, raw Markdown/CVEs
  and a CycloneDX SBOM per architecture. Stable promotion stays tag-only and a
  tag run rebuilds, re-scans and verifies its own digests before promoting.
- **Dependency-update evidence** in
  [docs/evidence/v0106-deps/README.md](docs/evidence/v0106-deps/README.md).

### Changed

- **Workspace and crates at 0.10.6.** `Cargo.toml`, all four workspace members,
  `Cargo.lock`, `fuzz/Cargo.lock` and `eqproxy.toml.example` aligned; internal
  requirements are `^0.10.6` through `[workspace.dependencies]`.
- **Reviewed dependency updates.** Compatible updates were applied for the CLI
  (clap 4.6.10 and styling crates), compression (brotli 9.1.6, flate2 1.1.11,
  crc32fast 1.5.6, zlib-rs 0.6.10), build/proc-macro support and other
  non-measured-path transitive crates (full lockfile diff recorded). The
  runtime path measured by O-09 was deliberately kept on its prior versions
  (tokio 1.53.3, libc 0.2.190, mio 1.2.4, socket2 0.6.5, bytes 1.12.1,
  http 1.5.0, httpdate 1.0.3, memchr 2.8.3, regex 1.13.1, thiserror 2.0.21,
  tracing 0.1.44, smallvec/hashbrown/indexmap and related crates), so the
  24 h soak evidence keeps its measured-path attribution.
- **TLS stack kept at its tested versions.** rustls 0.23.49/aws-lc-rs 1.20
  changed key-exchange group selection to module-internal server ranking
  (`NamedGroup::rank`), breaking the documented `prefer` client-order
  semantics and the classical fallback tests. The update was reverted to
  rustls 0.23.46 / aws-lc-rs 1.18.2 (with hyper-rustls 0.27.10, h2 0.4.20,
  hyper 1.13.0 and their matching support crates) and the tests keep proving
  the old behaviour; no TLS policy regression ships.
- **Docker Scout CLI pinned to v1.30.0** (install script commit
  `871b9c1…`) for both preflight and tag gates; Rust toolchain stays pinned
  at 1.100.0 (the available 1.100.1/1.101.0 would change the built artifact and
  require revalidating the soak binary; no RustSec advisory requires it).
- **Supply-chain exemptions** regenerated for the updated lockfile
  (`cargo vet --locked`: 317 exempted); no new crate dependency was added to
  the shipped crates.

### Fixed

- **Docker Scout failure on the runtime base.** The old Wolfi pin
  `sha256:2e22ccbd…` (glibc 2.44-r31) had 33 HIGH findings; the runtime base
  and OCI `base.digest` label are
  `sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc`
  (glibc 2.44-r39). The full candidate images are built natively on amd64 and
  arm64 and scanned on their manifest digests before tag; see the release record.
- **HTTP/3 input test race.** `e2e_http3_input` waits for the server-side
  `tls_handshake_failures_total` counter instead of racing the client-observed
  TLS alert; the Linux CI flake is fixed.
- **v0.10.5 content is included** (first stable publication): O-01…O-10,
  importer alignment, correction fuzzing and real Admin/HTTP2/HTTP3/TLS/ACME
  tests, `parse_auth_url` control-byte rejection, HTTPS-only ACME directory
  gate, rejected-only report paths and Unix target canonicalisation. External
  ACME staging remains **NOT EXECUTED** (no authorized public name/CA access).

### Verification

- Local candidate gates: `cargo fmt --all -- --check`, `cargo metadata
  --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings`,
  `cargo test --workspace --locked`, `cargo build --workspace --release
  --locked`, `cargo deny check`, `cargo vet --locked`, `cargo audit`,
  `cargo semver-checks --baseline-rev v0.10.1 --release-type major`, doc gates,
  Veyra Proof and Rust Audit gate. Detailed counts and the preflight/tag run
  results are in [docs/release-0.10.6.md](docs/release-0.10.6.md).

## [v0.10.5] — 2026-12-25

### Added

- **Operate without restarting (O-01…O-10).** An explicit bounded `--scale`
  mode raises the combined listener+backend section ceiling from 1 024 to
  4 096 for a process started with the flag (the 1 MiB file budget, rule and
  resource limits stay in force; default processes still reject 2 800
  sections). The O-01 literal benchmark (800 frontends, 2 000 backends,
  10 000 rules) was measured with `--scale` on native amd64 and arm64 hosts.
  Configuration apply now keeps operational state when the new configuration
  does not contradict it (health/drain/maintenance, slow-start, completed
  drains), reports and counts contradictions, reconciles retired detail
  metric series without reusing them, appends a bounded in-memory apply audit
  trail exposed at `GET /api/v1/audit/apply` (origin, operation, input
  SHA-256, result, revision, duration), keeps a failed apply from leaving
  partial state, and gives `SIGHUP` and the admin reload the same observable
  result. Certificate rotation for server, client and CA is covered under
  live mTLS traffic, hot map/list swaps do not count as a config apply, and
  `docs/haproxy-migration.md` documents migrating without a restart window.
- **Correction fuzzing and real input integration.** `fuzz/Cargo.toml` now
  carries seven new correction targets — `auth`, `tls_policy`,
  `expectation`, `http_semantics`, `compression_policy`,
  `config_values` and `cache_policy` — with committed seed corpora and the
  scheduled workflow matrix updated. New real-socket integration tests cover
  the Admin API boundary (`e2e_admin_input`), HTTP/2 (`e2e_http2_input`),
  HTTP/3/QUIC (`e2e_http3_input`), TLS validation
  (`e2e_tls_validation`), ACME bootstrap and local-CA HTTP-01
  (`acme_bootstrap_e2e`, `acme_http01_local_ca_e2e`).
- **Importer contract tests and live journeys.** `import_contract` and
  `import_contract_e2e` pin exit codes, reports, generated-TOML validation
  and real-origin routing for the Caddy, Traefik, Envoy and ingress-nginx
  scopes described below.

### Changed

- **Workspace and internal dependency versions 0.10.5.** All four workspace
  crates are 0.10.5; internal path dependencies are declared once under
  `[workspace.dependencies]` with `version = "0.10.5"` and inherited with
  `workspace = true`. `Cargo.lock` and `fuzz/Cargo.lock` change only those
  workspace versions (no external dependency update). `eqproxy.toml.example`
  names v0.10.5.
- **Importer scope and documentation aligned with the candidate.** The CLI
  help, README, SPEC, converter reference and Caddy/Traefik/ingress-nginx
  migration guides distinguish usable conversions from partial ones: Envoy is
  partial (static bootstrap routes, redirects, direct responses and
  prefix rewrites convert; regex-only routes and xDS are rejected with exit
  2), Caddy/Traefik keep their declared boundaries, and ingress-nginx is a
  file-object importer, not a Kubernetes controller.
- **ACME directory validation.** `acme.directory` must be an `https://` URL;
  an `http://` directory is rejected with the fix, matching the HTTPS-only
  ACME client.

### Fixed

- **Caddy import.** `reverse_proxy *` no longer turns the wildcard matcher
  into an upstream (`*:80`); single-line `header`, `handle`/`route`
  order, `redir`, `map` and weighted balancing continue to route real
  traffic. Caddyfile `respond`, block `header` and static-file directives
  are reported as rejected; a site blocked by a rejected directive or
  placeholder returns exit 2 with its report and no TOML.
- **Traefik import.** A TLS entrypoint is rejected (exit 2, report row) while
  plain entrypoints still convert and validate; a missing middleware/service
  is an input error (exit 1, named reference, no TOML/report); missing
  `--static` exits 2 with report and no TOML.
- **ingress-nginx import.** `spec.defaultBackend` is translated to a
  host-less fallback route; host rules sort before host-less fallback, with
  fail-closed denies first and the longest path within a host. A fallback
  without a declared default is marked `fallback` review. Existing snippet
  fail-closed and ConfigMap precedence tests stay green.
- **Rejected-only report paths.** The CLI error path now substitutes the real
  input/output paths in a report instead of leaving `@input@`/`@output@`.
- **Server target canonicalisation.** `parse_server_target` matches
  `unix:`/`unix@` case-insensitively so `Unix:99` can no longer parse as
  hostname `unix` and fail its own lowercase canonical round-trip (found by
  `config_values` fuzzing).
- **Security: auth-url validation.** `parse_auth_url` rejects raw CR/LF and
  other ASCII control bytes, spaces in the path, and port 0 before an
  internal auth subrequest can be built; regression tests cover CRLF
  injection and port zero.
- **O-09-RSS allocator drift.** The release binary enables mimalloc's
  `no_thp` feature (no new crate). With THP off, the final 24 h soak on
  netcup-bench amd64 with `--scale` passed the unchanged criteria: RSS
  baseline-hour mean 12 935.2 → last-hour 13 195.7 KiB (+2.014 %, limit
  5 %), FDs growth −1, apply p95 52.84 → 52.79 ms, 288/288 applies and
  432 001 traffic requests with 0 errors. Historical PASS (2026-12-19,
  `b2b4bc8c…`) and the earlier final-tree FAIL (2026-12-21, +9.006 %) stay
  recorded separately; O-09 scope is amd64, O-01 scope is amd64/arm64.
- **HTTP/2 refusal accounting.** Malformed HTTP/2 handshakes and rejected
  exchanges increment `http_requests_rejected_total` consistently with the
  listener's observable refusal.
- **Test-only stabilisation.** The slow-start balancer E2E uses a 10 s ramp
  window (2 s previously) so its unchanged ratio assertions do not flake
  under host load; no production behaviour changes.

### Verification

- Local gates on the candidate: `cargo fmt --all -- --check`, `cargo clippy
  --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace
  --locked` (1 253 passed, 0 failed, 8 ignored), `cargo build --workspace
  --release --locked`, repository secret/citation/health-probe/docker-target
  gates and release-notes check.
- Evidence pages: [input coverage](docs/evidence/v0105-input-coverage/README.md),
  [importer audit](docs/evidence/v0105-importer-audit/README.md),
  [workspace versions](docs/evidence/v0105-workspace-versions/README.md),
  [operate without restart](docs/evidence/v0105-operate-without-restart.md).
  External ACME staging validation remains **NOT EXECUTED** (no authorized
  public name/CA access in this environment); the full record is in
  [docs/release-0.10.5.md](docs/release-0.10.5.md).

## [v0.10.4] — 2026-12-18

### Added

- **`config explain` names the decision and its source (D-01).** The report
  evaluates rules in order and stops at the first match (later rules are
  reported as not evaluated), gives each evaluated rule its failed predicate
  and `archivo:línea:columna`, and names the winning rule or fallback
  (`backend`, `redirect`, `default_response`) with its source location, the
  chosen backend/pool and server. `--json` carries the same decision as a
  stable object.
- **Configuration error contract with exact locations and stable codes
  (D-02, D-07, D-10).** Schema and semantic errors carry
  `archivo:línea:columna`, field path, a stable `E_*` code, cause and example;
  `docs/config-errors.md` publishes the contract, the accepted
  `schema_version` range (N-1 rule) and the breaking-change policy, with
  golden tests pinning ten representative messages. Import errors carry
  `input:line[:column]` when the importer knows the position (nginx/Caddy/
  YAML/JSON) and never invent one otherwise.
- **Unreachable rules and disabled split targets warn (D-03).** A rule that
  can never win because an earlier rule's proven conditions subsume it is
  reported with both rule names and lines; a split target left at weight 0 is
  reported as disabled. The migration corpus produces no shadowing warning.
- **`config import --explain` traces every walked directive (D-04).** Outcome
  carries a `trace` (`walked`, `entries` with context, directive, severity,
  units and reason) built from the same notes as the report; the text and
  `--json` forms explain each classification, and an internal guard refuses a
  trace that hides a walked unit.
- **A failed apply leaves a consultable trail (D-05).**
  `eqproxy_config_apply_total{result="ok|invalid|rejected|precondition"}` counts
  every attempt monotonically; `GET /api/v1/status` exposes `config_apply`
  (`serving_previous`, `last_result`, last failure `code`/`message`/`seconds_ago`
  and the totals). An invalid or rejected candidate keeps the previous
  generation serving, the failure is logged once, and a later successful
  apply never resets the counters.
- **Traffic-oriented `config diff --journey` (D-06).** The diff classifies
  added/removed/changed rules (conditions, actions, rewrites, headers, split
  weight-only changes), affected backends/pools, TLS and limits/timeouts;
  named journeys are evaluated on both sides with the same engine as
  `config explain` and reported unchanged or changed.
- **Stable `--json` for validate, explain, diff and import (D-08).** All four
  commands emit one versioned JSON object on stdout (errors use the flat
  `code/file/line/column/field/cause/example` shape; exit codes stay 0/2/1),
  with the schema published in `docs/config-json.schema.json`.
- **Static failures are decided before sockets open (D-09).** Unreadable
  certificates, duplicate ports, dangling references and empty maps are
  reported with actionable errors and a non-zero exit before any listener is
  bound; the port is reusable afterwards.

### Changed

- **Explain and traffic share one evaluator and one first-match decision.**
  `Rule::matches` and `Rule::explain` are one `Rule::evaluate`; the dataplane
  and `config explain`/`diff --journey` both call
  `ResolvedListener::first_matching_route`. A real-proxy differential test
  covers m1/m2/m3/m12 and the route metric attributes the winning rule even
  when two rules reach the same backend.
- **Resolution errors are located.** Unreadable certificates, keys, CAs, map
  files, error-page files and admin secret files now report
  `archivo:línea:columna`, field, stable code, cause and example (text and
  `--json`); YAML block and nested-flow errors recover their exact line and
  column (nested maps/sequences, quoted strings, bad escapes, Unicode text and
  later lines). The location criterion is explicit in `docs/config-errors.md`:
  exact coordinates are required for errors tied to a directive/value; errors
  with no source position (a CLI option, file I/O, a source that produced no
  listener, an internal check) name the option/cause/fix or the condition and
  keep `location: null`. Under that clarified criterion D-02 is closed.
- **Security: wasmtime patched to 50.0.5.** The final Veyra Proof run was
  rejected because three RustSec advisories published 2026-12-17 affect
  wasmtime 50.0.4 (RUSTSEC-2026-0691, RUSTSEC-2026-0692, RUSTSEC-2026-0693;
  fixed in >=50.0.5). `Cargo.lock` is updated to wasmtime 50.0.5 (with its
  cranelift 0.137.5/50.0.5 ecosystem); no product version change. `cargo
  audit` and `cargo deny check` pass and the full suite (1191 passed) was
  re-run on the patched tree.

## [v0.10.3] — 2026-12-15

### Added

- **ingress-nginx migration toolkit (`0.10.3`, I-01…I-12).** `eqproxy config
  import --from ingress` converts the ingress-nginx surface as files, with an
  explicit per-key verdict: **117 annotations** (12 converted, 99 to review,
  6 rejected) and **192 ConfigMap options** are classified in the generated
  tables and reports; unsupported values are named, not silently dropped. The
  release adds the annotation/ConfigMap reference pages, the operator
  migration guide (inventory, import, validate, shadow, cutover, rollback,
  retirement), the Kubernetes boundary statement, and a real journey from a
  `kind` cluster with ingress-nginx 1.13.3. EQProxy is **not** a Kubernetes
  controller: it does not watch the API server or reconcile Ingress objects.
- **Snippet and unsafe-import policy (I-02/I-03/I-06).** The five snippet
  annotations (`configuration-snippet`, `auth-snippet`, `modsecurity-snippet`,
  `server-snippet`, `stream-snippet`) are rejected, never executed or
  translated; the report keeps the key, Ingress identity, line and bounded
  redacted fragment, and explains the conditional reload risk without claiming
  the upstream cluster is blocked. `use-regex` is converted to host-wide
  case-insensitive `path_regex` routes, literal `rewrite-target` becomes
  `path_replace`, capture rewrites require `use-regex`, and unsafe capture
  rewrites are rejected host-wide instead of silently changing matching.
  `ssl-passthrough` and UDP are rejected with their limit and a TCP/TLS
  alternative, and YAML non-string values (I-05) are rejected with the actual
  type instead of being coerced.
- **Integrated ACME.** A listener can request a certificate from an ACME
  directory instead of reading files. HTTP-01 is answered by EQProxy's own HTTP
  listener, TLS-ALPN-01 on the TLS listener, and DNS-01 through Cloudflare,
  acme-dns or a hook publisher; wildcards require DNS-01. Account and
  certificate state persist under `storage`, renewal uses ARI or two thirds of
  the lifetime, and new TCP/QUIC/HTTP2/HTTP3 handshakes see a rotated chain
  while established connections continue. A self-signed bootstrap certificate
  is served before the first issue; clients that verify certificates fail until
  the order completes. `SIGUSR1` requests an immediate renewal. Certificate
  files remain supported.
- **Adoption metrics and importer report time (I-12).** Import reports carry
  occurrence counts per verdict and their own duration; the CLI and reference
  pages explain the fields, and the ingress-nginx inventory/parity rows are
  part of the documentation surface (I-10).
- **Fuzz target for config import (I-11).** `config_import` is exercised with a
  hostile YAML corpus and re-parses every successful TOML; the amd64 campaign
  ran **32,850 executions in 61 s** with no crash (64 KiB cap; the oversized
  seed was also replayed complete in a separate test).

### Changed

- **Per-route upstream limits (I-04).** `connect_timeout`,
  `backend_read_timeout`, `backend_send_timeout` and `response_head_bytes` are
  resolved per rule and applied per request/stream, without mutating the
  listener; the importer copies the annotations to each rule. HTTP/2 and HTTP/3
  relays keep the route's response-head limit independent from the request
  limit.
- **ConfigMap and Ingress conversion report.** Converted/reviewed/degraded/
  rejected outcomes are explicit, the ConfigMap table is generated from the
  same registry, and the migration guide uses the report as the decision log.
- **Documentation and parity surface.** The 117-annotation table, 192-option
  ConfigMap table, migration guide, snippet/reload notes, Kubernetes boundary
  and I-01…I-12 evidence pages are published under `docs/`; the parity matrix
  carries the new ingress-nginx rows.

### Fixed

- **H2/H3 response-head limit was re-applied by the relay.** The translation
  layer used the listener's global `response_head_bytes` (and, in an earlier
  fix, the request `max_head_bytes`) after the HTTP/1 engine had accepted the
  route's override. It now allows the engine's per-route decision and uses an
  independent 1 MiB relay memory bound; `/buf-small` (1024) is 502 and
  `/buf-large` (4096) is 200 with a 3000-byte header, on H2 and H3.
- **Route `send_timeout` was ignored on chunked bodies and could be preempted
  on H3.** Chunked forwarding now uses the route's send timeout for upstream
  writes while retaining the client idle timeout; the H3 body loop no longer
  aborts a slow route with the listener idle. End-to-end regressions cover
  HTTP/1 chunked and H3.
- **Send under backpressure: observed contract.** The client receives a stream
  reset when the upstream write timeout expires; no readable 504 was received.
  H2 resets with `RST_STREAM(INTERNAL_ERROR=2)` and H3 with
  `H3_INTERNAL_ERROR=258`; the healthy `/ok` stream completes 200. This is not
  presented as a 504 response.
- **Snippet import and reload diagnosis.** Snippet annotations no longer
  produce a usable TOML rule; the diagnostic explains conditional reload risk
  and what was not verified, rather than asserting an upstream syntax error.

## [v0.10.2] — 2026-12-06

### Security

- **`wasmtime` 50.0.2 → 50.0.4** for the plugin runtime after the 2026-12-04
  RustSec batch: eight advisories applied to 50.0.2, including
  `RUSTSEC-2026-0634` (CVSS 9.8, Cranelift spill-slot offsets), and the
  patched release is 50.0.4. `cargo audit` against the 2026-12-05 advisory
  database reports 0 vulnerabilities and 0 warnings; the workspace suite,
  the release E2E, the images and Docker Scout were re-run on the updated
  binary. See `docs/evidence/v010-tls-hybrid-kx-closure.md`.

### Changed

- **Release image base repinned to a Wolfi digest with zero known CVEs.**
  Docker Scout on the previous `wolfi-base` pin reported 27 high findings in
  its OpenSSL 4.0 packages. The runtime base digest in `docker/Dockerfile`
  (and its `org.opencontainers.image.base.digest` label) was updated to
  `sha256:2e22ccbd…`, rebuilt natively on amd64 and arm64 and rescanned:
  0 critical, 0 high, 0 medium, 0 low, with the SBOM kept as evidence. See
  `docs/evidence/v010-tls-hybrid-kx-closure.md`.

### Added

- **Hybrid TLS key exchange (`X25519MLKEM768`) with an explicit policy.**
  `[listener.*.tls].pqc` / `[backend.*.tls].pqc` select `off` (classical
  only), `prefer` (default: offer X25519 + ML-KEM-768 first, keep a classical
  fallback) or `require` (hybrid only, TLS 1.3 only, no silent downgrade), and
  `groups` sets the explicit order from the groups this build really ships
  (`X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1`); unknown names,
  duplicates and incoherent lists fail the gate with the field path. It
  applies to TCP listeners (HTTP/1.1 and HTTP/2), QUIC/HTTP/3 and TLS to
  backends, and `require` also refuses TLS 1.2. The **negotiated** TLS version
  and key-exchange group are exported in `GET /metrics`
  (`eqproxy_tls_handshakes_total{direction,transport,tls_version,kx_group}`)
  and in `GET /api/v1/status` (`tls_negotiations`), never inferred from the
  configuration, on TCP **and** QUIC/HTTP/3 (the QUIC session publishes the
  group through a locally vendored, one-field `quinn-proto` 0.11.19 patch,
  [ADR-0059](docs/adr/0059-vendored-quinn-proto-negotiated-group.md)).
  Certificates/signatures stay classical and no FIPS claim is made. Verified
  against the real binary on TCP, HTTP/2, QUIC/HTTP/3 and backend TLS,
  including reload, resumption and failure cases; see
  [ADR-0057](docs/adr/0057-tls-hybrid-key-exchange-policy.md) and
  [the evidence](docs/evidence/v010-tls-hybrid-kx.md).

- **TLS production scope around the hybrid policy.** A SIGHUP or admin write
  that changes ALPN, the mTLS client CA, the TLS version range or the
  key-exchange policy of a live QUIC listener now replaces the endpoint TLS
  configuration for **new** connections (`Endpoint::set_server_config`); the
  established QUIC connections keep serving and no restart is needed
  ([ADR-0058](docs/adr/0058-live-quic-replacement-egress-mtls-and-https-health.md)).
  `[backend.*.tls]` accepts `client_cert` + `client_key` for mTLS egress (both
  or neither, independent of `verify`), and
  `[backend.*.health_check] type = "https"` probes over TLS with that exact
  backend TLS configuration (CA, SNI, policy and client certificate). Verified
  against a second real EQProxy, an independent `openssl s_server` (group, TLS
  1.2 and required client certificate cases), a real cross-host WAN trip and
  the 0-RTT/ticket/resumption journeys.

- **Safe public deployments: listener `default_response` and an abuse-scan
  check.** `[listener.*].default_response` answers requests that match no rule
  locally (the recommended `404` above) instead of forwarding every path to
  the fallback backend; it coexists with `backend`, is exclusive with
  `redirect`, and `config explain` shows it. A public listener (`0.0.0.0`/`::`)
  without rules and without a 4xx default makes `doctor` warn, and
  `doctor --probe-backends` (opt-in) requests a random path from each
  reachable plain-HTTP backend and warns when it answers `200`.
  [Public deployment guide](docs/public-deployment.md).

- **Caddy importer (`0.10.2` batch `a`).** `eqproxy config import --from caddy`
  parses the Caddyfile grammar (site addresses, nested blocks, quoted
  arguments, embedded placeholders, heredocs and comments) with `línea:columna`
  for every token, backed by a 20-file corpus. It converts site-level
  `reverse_proxy` pools (all documented `lb_policy` values: `round_robin`,
  `least_conn`, `weighted_round_robin` with weights, `ip_hash` as source
  affinity; `random` and the rest are explicit reviews, never a silent
  round-robin), health checks and `https://` upstreams. Named and inline
  matchers, `handle`/`handle_path`/`route` are emitted in Caddy's effective
  order with path specificity and an overlap warning. `redir` keeps its status
  and `Location`; C-12 replaces the old blind placeholder substitution with a
  measured table (only `{http.request.hostport}` → `$host` is exact). An exact `rewrite`
  is approximated as a prefix with a review, and `file_server`/`root`/
  `try_files`/`php_fastcgi` reject the site **without partial TOML**. `map`
  with string equality becomes `[maps.*]` plus a rule condition; several
  destinations become several maps, and a map used in a `redir` status,
  `Location` or response header is expanded into one rule per value (no
  runtime string substitution). The three `tls` forms are classified (ACME/
  `internal`/`on_demand` rejected, certificate files reviewed without copying
  their paths), and Caddy's native JSON (`caddy adapt`) imports
  `reverse_proxy` and `static_response`/redirect with the same IR and
  validation. Scope and staged plan:
- **Caddy global block and placeholders (C-12, `0.10.2-a`).** The importer now
  classifies `email`, `admin`, `auto_https` and `servers` per option:
  `admin off` and `auto_https off` are recorded as explicit decisions
  (`auto_https off` no longer turns a host site into HTTP:80 — Caddy keeps it
  on HTTPS), `0rtt off` maps to EQProxy's existing no-0-RTT guarantee,
  `servers` options are reviewed one by one and never applied across listeners,
  and duplicate `servers` blocks are rejected like Caddy. Caddyfile globals are
  no longer mistaken for native JSON. Placeholders are decided by behaviour
  measured on Caddy v2.11.9 and EQProxy 0.10.1: only
  `{http.request.hostport}` is byte-identical to `$host`; `{http.request.host}`,
  `{http.request.uri.path}`, `{http.request.uri}`, its query and
  `{http.error.status_code}` are reviewed with cause, impact and action (Caddy
  strips the port and decodes escapes; EQProxy does not). A site with an
  untranslatable placeholder in an emitted position is not generated: the
  import exits `2`, the report keeps every occurrence with location, context
  and original text, and a final scan refuses to write any TOML containing a
  raw Caddy placeholder. Evidence:
  [C-12 differential](docs/evidence/v0102-caddy-c12.md), table in
  [Caddy migration](docs/caddy-migration.md#5-global-options-and-placeholders-c-12),
  decisions in [ADR-0060](docs/adr/0060-caddy-globals-and-placeholders.md).
  [ADR-0056](docs/adr/0056-caddy-importer-scope.md); the operator-facing
  differences and migration loop are in
  [Caddy migration](docs/caddy-migration.md), with the real Caddy differential
  in [the v0.10.2 evidence](docs/evidence/v0102-caddy-differential.md).

### Added

- **Traefik importer (`0.10.2` batch `b`, T-01…T-13).** `eqproxy config import
  --from traefik --input dynamic.{yaml,toml} --static static.yaml` imports
  routers, services and middlewares; `--from traefik-labels` reconstructs them
  from a real `docker inspect` dump. Static `entryPoints` become listeners
  (TLS entrypoints are never emitted as plain HTTP); providers, ACME resolvers,
  API, ping and metrics are rejected. Rules are parsed structurally (Host,
  HostRegexp, Path, PathPrefix, Method, Headers, Query, ClientIP, `&&`, `||`,
  parentheses); routers are emitted in Traefik priority order; references are
  resolved before emitting and missing ones reject the route. Middlewares:
  stripPrefix/addPrefix, headers (two middlewares merged), redirectScheme,
  rateLimit, ipAllowList and entrypoint defaults are converted; retry,
  circuitBreaker, errors, replacePathRegex and compress are reviewed. Services
  support weighted servers (3:1 measured), HTTP health checks and cookie
  affinity. Traefik v3.8.0 differential on native amd64/arm64:
  `docs/evidence/v0102-traefik.md`; scope in ADR-0061; guide in
  `docs/traefik-migration.md`. T-09 health/sticky E2E passed on Netcup/amd64
  and Oracle/arm64; T-02 seven-source matrix and T-13 corpus/positive-negative
  cross-provider evidence are complete: the batch is **T01_T13_COMPLETADAS**.

### Fixed

- **The importer keeps the promise for the configurations it is handed
  (0.10.2).** Envoy bootstraps with flow-style YAML (`{ address: … }` and
  `[{ name: … }]`, nested) parse instead of failing; route `direct_response`
  (with `inline_string`), `redirect` (`path_redirect`/`host_redirect`/
  `https_redirect`/`response_code`) and header conditions (`:method`,
  `cookie`, exact/regex/present/prefix/suffix/contains) are emitted instead of
  silently dropped, with exact paths ahead of the prefix that would swallow
  them and the `*` virtual host last. nginx `location ^~` is a prefix (not a
  regex) and keeps its `rewrite … break`; `limit_req_zone`/`limit_req` become
  `rate_limit`. HAProxy's `hdr(host),lower,field(1,:)`, `cook(…)`, named and
  inline ACLs, negated `!{ path_beg … }` (`not_path_prefix`, a new rule
  condition), `http-request return` (with its `content-type`)/`redirect` and
  `set-path` with a literal `regsub` translate. File-based error pages (`error_page`, `errorfile`) are
  rejected with their path in the report instead of emitting a TOML that
  `config validate` rejects; the three `docs/migration` references are now part
  of the import corpus gate.

### Changed

- **HTTP/3 and the WASM host are maintained; the 0.10.8 retirement is
  withdrawn.** HTTP/3 keeps its experimental label until the QUIC
  interoperability evidence exists (browser and `curl` h3 journeys,
  `THREAT_MODEL` T19), but it is no longer deprecated; the WASM plugin host
  (ABI v1) stays after ADR-0054 moved it off the async worker. No runtime or
  configuration change. The `eqproxy_migrate.py` retirement is unaffected.
  [ADR-0055](docs/adr/0055-http3-and-wasm-stay.md).
- **The GitHub release body is the short `docs/release-notes/vX.Y.Z.md`
  file**, not the whole CHANGELOG section: 3–6 one-line bullets in the
  style of nginx's `CHANGES` and OpenLiteSpeed's release notes, at most 30
  lines. `release.yml` copies it and validates it with
  `.github/scripts/check-release-notes.py` (the `guard` job and CI run the
  same gate), and `v0.10.1`'s published notes were rewritten to it. The
  CHANGELOG keeps the full record.

## [v0.10.1] — 2026-11-28

### Security

- **EXT-M-03: the TLS SNI and the HTTP `Host` must name the same server.** A
  listener used to serve whichever virtual host the `Host` named after a
  client had validated a certificate for a different SNI — domain fronting
  between listeners. A request whose `Host` (or h2 `:authority`) does not
  match the SNI the handshake carried is answered **`421 Misdirected
  Request`** before rules, cache and backend selection; port, case and one
  trailing dot are ignored, and a client without SNI keeps the previous
  behaviour. Covered on HTTP/1.1 and HTTP/2; HTTP/3 is experimental and
  maintained (the 0.10.8 retirement was withdrawn,
  [ADR-0055](docs/adr/0055-http3-and-wasm-stay.md)), so its QUIC path is
  declared a known limit. Decision and migration:
  [ADR-0053](docs/adr/0053-sni-and-host-must-match.md).
- **EXT-M-06: a WASM filter no longer blocks the async worker.** The guest is
  CPU-bound and fuel/epoch bound, but running it inline stalled unrelated
  requests on the same worker for up to its deadline (measured: a local `400`
  waited 728 ms behind a 500 ms plugin). `PluginHost::run` now executes on
  Tokio's blocking pool; each invocation keeps its own `Store`, the request
  order and `on_error` policy are unchanged, and a panicking host task maps to
  `Failed` instead of dropping the connection.
  [ADR-0054](docs/adr/0054-wasm-runs-on-the-blocking-pool.md) supersedes the
  execution model of ADR-0031 §4.
- **EXT-M-10: one process-wide stream budget for HTTP/2 and HTTP/3.** The
  per-connection `SETTINGS_MAX_CONCURRENT_STREAMS` (128) left the product
  unbounded across sessions. Every accepted h2/h3 stream now reserves a slot
  from a process ceiling of 1024 and releases it when the exchange ends; over
  the ceiling the stream is answered `503` explicitly (not dropped, not
  queued) and the connection and process keep serving.
- **EXT-M-11: the rate-limiter bucket map has a hard ceiling.** At 65 536
  tracked IPs it used to prune idle buckets and then insert anyway, growing
  without bound. It now reclaims only idle buckets; with every bucket active a
  **new** IP is refused (`429`) instead of evicting an active one, which would
  reset its window and bypass the limit. `evicted()` and `over_capacity()`
  expose both counters. Measured: 65 536 buckets, 200 000 refused IPs, RSS
  +336 KiB.
- **Supply chain is a gate.** `cargo deny check` (advisories, licenses, bans,
  sources) and `cargo vet` run in CI and in the release guard; every GitHub
  Action and the Docker Scout installer are pinned by commit SHA; the
  candidate image carries a signed build-provenance attestation; and
  `wasmtime` moves 50.0.1 → **50.0.2**, which clears two RustSec advisories
  (`RUSTSEC-2026-0573` and the related wasmtime advisory) that made the new
  `cargo deny` gate fail.

### Fixed

- **EXT-M-01: a cache HIT no longer duplicates the rule/CORS headers.** The
  stored entry already carries the origin's end-to-end CORS fields and the
  served response appended the rule policy on top, so a HIT (and a MISS with
  an origin CORS reply) advertised `Access-Control-Allow-Origin` twice — a
  CORS failure in every browser. The policy is applied once, replacing the
  representation's CORS fields and folding `Vary` into one line that keeps the
  origin's tokens.
- **EXT-M-02: HTTP/1 responses are sanitized before reaching the client.**
  `Connection` and every header it nominates, `Proxy-Connection`,
  `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`
  and `Upgrade` no longer cross the proxy in either direction; `Upgrade`
  survives only in a negotiated `101`, `Transfer-Encoding` stays as framing,
  and the client-facing `Connection` is the proxy's own.
- **EXT-M-04: duplicated request fields have one representation.** Repeated
  list-valued fields are combined into one `name: a, b` before the rules and
  forwarding (`Cookie` keeps `; `, RFC 6265 §5.4), so a rule evaluates exactly
  the value the backend receives; a duplicated singleton (`Host`,
  `Content-Length`, `Transfer-Encoding`, `Connection`) is a `400`.
- **EXT-M-05: a non-UTF-8 request field value is an explicit `400`,** not a
  lossy recoding that made the rule's decision and the forwarded bytes
  disagree. Upstream response values keep their bytes.
- **EXT-M-13: a cache entry is measured by its real weight before it is
  assembled.** `max_entry_bytes` used to be compared only with a declared
  `Content-Length`, so the headers and the 256-byte overhead could push the
  entry over `max_memory_bytes` and it was stored anyway. The planning step
  now cuts before assembly, the store refuses an entry heavier than the
  budget (including a `304` waiter's direct store), the client still receives
  the whole body, and a chunked body — which this tree already streamed
  without assembling — keeps streaming.
- **EXT-M-14: every header line is bounded by `MAX_LINE_BYTES`.** The limit
  applied to the request line only; one oversized field could consume the
  whole head budget. A header line over the bound is a `431` before the field
  is parsed (upstream, the existing contract maps it to `502`).
- **`config_import`: a duration that cannot fit is reviewed, not wrapped.** The
  scheduled `Fuzz` run of 2026-11-18 found `attempt to add with overflow` in
  `convert_duration` (`eqproxy-config/src/import/mod.rs`): `1e400` parses to
  `f64::INFINITY`, the `as u64` cast saturates to `u64::MAX` and the next part
  of the same duration overflows. A release build wraps the total — a wrong
  duration, not a crash — while any overflow-checked build aborts. The
  accumulator now rejects a part that is not finite or does not fit
  (`checked_add`) and the existing «duración no reconocida» review classifies
  the directive. Regression: `a_duration_that_cannot_fit_is_reviewed_not_wrapped`.
  Landed on `main` in `513f6c9` and on this branch in `f55c432`; the `Fuzz`
  run on `main` after the fix
  ([44324110633](https://github.com/EQProxy/EQProxy/actions/runs/44324110633))
  is green. Finding and red→green evidence:
  [docs/release-0.10.0.md](docs/release-0.10.0.md#post-tag-finding-fuzz-overflow-in-convert_duration).

### Changed

- **B-08 / P1-9 rest: the importers give every per-server directive its own
  verdict.** HAProxy `server ...` parameters that were silently dropped or
  collapsed to the whole backend now either convert per server (`weight`,
  `maxconn`, `backup`, `source`, uniform `ssl`/`check`, uniform
  `send-proxy`) or are rejected/reviewed with a specific, actionable reason
  (divergent TLS or check settings, `send-proxy` on only some servers,
  `crt`/mTLS without a field, PROXY v2 TLVs, `maxqueue`, `minconn`, agents,
  state hooks, nginx `max_fails`/`fail_timeout`/`slow_start`/`service` and
  unknown parameters). The corpus gains no `Degraded` without a reason, and
  `config import` is covered end to end over a mixed-backend fixture.
- **CI executes the migration matrix and refuses to queue forever.** The
  `migration` differential (14 cases × 5 real implementations) runs in CI
  with real containers; `concurrency` cancels superseded runs; every job has
  a `timeout-minutes`; the supply-chain and migration jobs run on every push.
  This closes the process finding of the 16-day queued run `43097461103`
  (GitHub cancelled it on 2026-11-27) and makes a queued run unable to squat.
- **The fuzz campaign is a release step, not a post-tag finding.** The
  checklist requires the `Fuzz` workflow to finish green on the candidate
  commit **before** the tag is created; the run id is recorded in
  [docs/release-0.10.1.md](docs/release-0.10.1.md).

### Release engineering

- **Every artifact is compiled on its own architecture.** The release pipeline
  builds the amd64 binaries and image on `netcup-bench` and the arm64 ones on
  `oracle-quasar` over dedicated SSH keys; the GitHub runner only aggregates
  the multi-arch index, scans it with Docker Scout, attests it and promotes the
  scanned digest. The QEMU steps are gone from `release.yml`, so no compiled
  byte comes from emulation. A `native-preflight` job fails the release in
  minutes when either builder is unreachable.

### Notes

- This release closes the `EXT-M` groups of the external audit of 2026-11-10
  (P1-5…P1-9) except the limits named in [KNOWN_GAPS.md](KNOWN_GAPS.md); the
  production verdict stays **NOT PRODUCTION READY** for the reasons on
  [docs/production-verdict.md](docs/production-verdict.md).
- Migration: a TLS client must send a `Host` that names the SNI it presented
  (ADR-0053). Imported backends whose servers disagree on TLS, PROXY or check
  settings are now rejected with the reason instead of being silently
  collapsed.

## [v0.10.0] — 2026-11-16

### Changed

- **`SHA256SUMS.txt` covers every published asset from this release on.** The
  release job assembles a flat `dist/` — both Linux binaries, the source
  tarball, one CycloneDX SBOM per crate and both Docker Scout reports — and
  writes one checksum line per asset after the three lines earlier releases
  shipped, so those keep their byte-identical form and the existing install
  instructions still work. The release fails before it is created when a crate
  SBOM or an architecture's Scout report is missing, and the checksum step
  exits non-zero when the file covers fewer assets than are published
  (`SHA256SUMS.txt covers N of M published assets`). The `v0.10.0` release
  carries nine lines for ten assets and verifies `9/9 OK`; the `v0.9.5`
  artifacts are unchanged and their file still lists only the two binaries and
  the source tarball.
- **The release is `0.10.0`, not the `0.9.6` patch it started as.** On the
  prepared tree `cargo-semver-checks` against `v0.9.1` reports one major-class
  change — the new `ListenerConfig.redirect` field breaks exhaustive struct
  literals — plus four `#[must_use]` additions in `eqproxy-config` and
  `eqproxy-net`. Under the pre-1.0 convention the tool applies, the
  major-class step is the middle digit, so the version moves `0.9.6 -> 0.10.0`
  and the semver leg passes. Details:
  [docs/release-0.10.0.md](docs/release-0.10.0.md), ADR-0052.

### Fixed

- **P0-8: HAProxy `hdr(<name>)` and `hdr_dom(<name>)` stay distinct.** The
  importer emits literal header conditions for `hdr(...)` and the port-free
  Host matcher for `hdr_dom(host)`; a bare `hdr`/`hdr_dom` token is rejected
  instead of becoming a Host rule. The real-binary E2E proves that
  `hdr(host)` keeps the port, `hdr_dom(host)` strips it, and
  `hdr(X-Tenant) -i` remains a header match. Evidence:
  [v095-p0-8-p0-9](docs/evidence/v095-p0-8-p0-9.md).
- **M-01: HTTP/1.0 chunked framing remains fixed and is re-verified.** An
  HTTP/1.0 request carrying `Transfer-Encoding` is rejected, and a chunked
  origin response is dechunked, stripped of `Transfer-Encoding`/`Trailer`,
  close-delimited and marked `Connection: close`. The unit test and both E2E
  tests were red without the two HTTP/1.0 halves (exit 101) and green after
  restoring them; the exact output is in
  [v095-p0-8-p0-9](docs/evidence/v095-p0-8-p0-9.md). The fix is inherited
  from v0.9.5, which is an ancestor of this tree.
- **P0-10 / EXT-H-01: a compressed HIT cannot mix two representations.**
  `cache::store_representation` is the single place that decides
  `Content-Encoding`, `Content-Length`, `Vary` and the cache key, so a stored
  entry keeps the origin's bytes and re-derives the negotiated coding on every
  serve instead of pairing one representation's header with another's body.
- **P0-12 / EXT-H-03: the PROXY header precedes the TLS handshake.** A backend
  configured with `proxy_protocol` and backend TLS used to receive the PROXY
  line **inside** the negotiated stream, so a backend that requires PROXY over
  TLS rejected the connection. The header is now the first thing on the raw
  TCP stream; the real-binary E2E records `PROXY TCP4 …` followed by the TLS
  record and serves `200` through a second `eqproxy` process with
  `proxy_receive = true`.
- **P0-11 / EXT-H-02: gRPC runs the WASM filter and the body bound.** The gRPC
  path in `eqproxy-net/src/http2.rs` skipped `limits.max_body_bytes` and the
  request filter, so a gRPC client could bypass both. The plugin now runs
  where every other request runs it (denial → `403` with `grpc-status: 7`, a
  runtime failure with `on_error = "closed"` → `503` with `grpc-status: 14`),
  and a body over the bound is refused with `413`/`grpc-status: 8` before the
  backend is dialed.
- **P0-13 / EXT-H-04: `proxy_pass https://` keeps TLS to the backend.** The
  nginx importer converts the scheme instead of degrading it to cleartext, and
  a directive whose TLS material cannot be derived is reported as **revisar**,
  never as **convertida**.
- **P0-14 / EXT-H-05: the backend certificate is verified by name.**
  `BackendConfig::declared_host` supplies the declared host as the default
  `[backend.*.tls].server_name`, with the resolved address only as an explicit,
  documented fallback.
- **P0-15 / EXT-H-06: `maxconn` is scoped to the listener.** The cap used one
  process-wide counter, so the busiest listener could refuse traffic on a
  listener whose own configuration still had slots. Each listener now has its
  own slot counter (TCP and QUIC) and `eqproxy_connections_active` stays the
  sum, so the exported series keeps its meaning.
- **P0-15 on QUIC is verified, not inferred.** A real-binary journey runs a
  plain-TCP listener with `maxconn = 1` and a QUIC listener with `maxconn = 2`:
  a served, held TCP connection does not stop two real quinn `h3` handshakes
  from being admitted, a third handshake is refused with the QUIC
  `CONNECTION_REFUSED` close code (asserted on the code, not an error string),
  and the admitted TCP connection keeps answering `200` while the QUIC listener
  is full. The journey reads no gauge at all: the sum the public
  `eqproxy_connections_active` exports is proved by
  `maxconn_is_scoped_to_each_listener` in `eqproxy-core`, so the E2E asserts
  only what each listener grants, with no poll and no idle timeout. Against the
  process-wide counter the same journey is red (`CONNECTION_REFUSED` on the
  QUIC handshake, caused by the TCP listener's connection), not on a timeout.
- **N-2: a degraded conversion can no longer be reported as `convertido`.**
  `Severity::Degraded` carries a mandatory, typed `Degradation` reason and is
  counted in the report's «revisar» column with its own section.
- **P1-9 / EXT-M-08, EXT-M-09: the import report carries no credential, and
  the generated TOML is replaced by rename.** A source directive such as
  `proxy_set_header Authorization "Basic …"` or haproxy `stats auth user:pass`
  used to reach the report verbatim; the value is now masked, and the
  directive name stays so the report still says what was converted. The report
  and the TOML are written through the same rename-based helper `config apply`
  uses, so a failed import cannot leave a half-written `eqproxy.toml` in place
  of a complete one, and the certificate the source names is still only named,
  never copied.

All six `EXT-H` defects reproduced by the external audit are fixed in this
release, each with a regression that fails without the change. The gRPC, PROXY
and `maxconn` fixes were verified with the real binary through its public
interface, not with in-process doubles alone.

### Deprecated

- **HTTP/3 stays experimental and leaves the release contract.** Browsers and
  `curl` over h3 are unverified and `THREAT_MODEL` T19 is not executed
  ([ADR-0013](docs/adr/0013-http3-quic.md)). Retirement: **0.10.8**,
  withdrawn on 2026-11-28 ([ADR-0055](docs/adr/0055-http3-and-wasm-stay.md)).
- **The standalone `eqproxy_migrate.py` converter is deprecated.** It is
  superseded by `eqproxy config import`; retirement: **0.10.8**. It is
  maintainer-local and never shipped in a release.

### Pending

- **P0-7 is green for `main`, not for the published tag.**
  `.github/workflows/fuzz.yml` ran green on `main` (`44124253752`) and on this
  branch (`44119523205`) before the tag; the scheduled run of 2026-11-18 then
  found the `convert_duration` overflow, fixed on `main` in `513f6c9` (run
  `44324110633` green) and on this branch in `f55c432`. The tagged `v0.10.0`
  still carries that defect, so this release does not claim P0-7 as verified
  for the published artifact.
- **P1 is not closed.** P1-9 is fixed in this tree; the rest of the group
  (P1-1, P1-2 and P1-10, with the remote journeys and supply-chain artifacts)
  remains open in the roadmap and the production verdict.
- **The post-0.9.5 local changes are not release-cleared.** The `a0ac3fc`
  tree contains the `Metrics` compatibility, importer-report and cache-auth
  changes, with local tests recorded in
  [v095-p1](docs/evidence/v095-p1.md); the P1 group remains open and none of
  them is claimed as a completed release item in this section.

Release evidence: [docs/release-0.10.0.md](docs/release-0.10.0.md).

## [v0.9.5] — 2026-11-11

### Fixed

- **AUD-01: a `304` cannot pollute a shared cache entry.** A revalidating
  `304` now applies the same storability policy as a `200`. `Set-Cookie`,
  `Cache-Control: private`/`no-store`, `Vary: *`, a session `Vary`, or a
  changed `Vary` invalidate the entry in memory and on disk; only the
  end-to-end refresh headers are merged. The current request retries
  unconditionally, a second `304` to that retry is `502`, and the private
  `Cache::cache_304_invalidations` counter records each revocation. Evidence:
  [`docs/evidence/v095-aud-01.md`](docs/evidence/v095-aud-01.md).
- **AUD-02: client cache directives are honored.** `Cache-Control: max-age`,
  `min-fresh` and `max-stale` are parsed per request and applied without
  storing the client policy in the shared entry; `max-age=0` forces
  revalidation. Evidence:
  [`docs/evidence/v095-p0-2.md`](docs/evidence/v095-p0-2.md).
- **ADV-01/P0-3: bodyless responses cannot declare body framing.** A
  `1xx`/`204` with `Content-Length`, or any `1xx`/`204`/`304`/`HEAD` with
  `Transfer-Encoding`, is refused with `502` instead of leaving a delayed
  body on a pooled backend. A `304` or `HEAD` with `Content-Length` remains
  legal metadata, but its backend connection is not reused; the client
  keep-alive is preserved. The HTTP/1.0 M-01 rewrite still removes the
  framing and closes the connection. Evidence:
  [`docs/evidence/v095-p0-3-p0-4.md`](docs/evidence/v095-p0-3-p0-4.md).
- **ADV-02/P0-4: h2/h3 strip `Connection`-nominated headers; h1 verified
  E2E.** The h2↔h1 translation removes every header named by repeated
  `Connection` fields in both directions, and h3 inherits those helpers. The
  h1 path strips the same names; the real HTTP/1.1 probe sends
  `Connection: x-evil` + `x-evil` and the origin receives neither, while a
  normal header survives. `Connection: x-evil, content-length` is refused
  with `400`, and raw h2c with `Connection` is rejected with
  `RST_STREAM PROTOCOL_ERROR` before translation.
- **AUD-03: HTTP trailers are bounded on h1, h2 and h3.** A shared
  `TrailerBudget` enforces 64 KiB and 128 fields per trailer section in the
  h1 chunked paths (including compression), the h2 relay and the h3 relay.
  A request that exceeds it receives `400`; a response whose head is already
  committed closes the connection instead of fabricating a `502`; h2 resets
  with `ENHANCE_YOUR_CALM` and h3 with `H3_GENERAL_PROTOCOL_ERROR`; the
  private `trailer_limit_exceeded` counter records each refusal. A real
  binary journey with a compressed origin and 100 000 trailers measured
  RSS `14 048 → 18 704 KiB` (4 656 KiB growth) against a 64 MiB budget;
  normal 0–2 trailer responses are unchanged. Evidence:
  [`docs/evidence/v095-p0-5.md`](docs/evidence/v095-p0-5.md).
- **Reused backend sockets are checked for liveness at pool checkout.** The
  first HTTP/1.1 request after an h2c exchange could inherit a backend
  connection the origin had already closed and fail with `502` while reading
  the response head. The proxy now polls the idle socket at checkout and
  drops a closed peer before counting it as reused; the S12 preflight returns
  `200` on the final lab run.
- **The `rules` fuzz target builds again.** `RequestFacts` gained the `maps`
  field; the target now supplies `MapRegistry::empty()`, so the committed
  rule-evaluator fuzz coverage compiles. CI still does not run a fuzz
  campaign; that remains in AUD-04.

Release evidence: [`docs/evidence/v095-release.md`](docs/evidence/v095-release.md).

## [v0.9.4] — 2026-11-08

### Fixed

- **H-01: one URI and Host normalization before rules and forwarding.**
  `parse_request_head` resolves dot segments, collapses duplicate slashes
  and decodes unreserved `%XX` once; it also lowercases the Host and removes
  one trailing DNS dot (an exact `host` rule ignores that root dot too).
  Rules, cache keys, rewrites and the origin now see
  that same normalized request line and Host, so `//admin`,
  `/public/../admin`, `%2e%2e` and `Host: admin.example.com.` no longer
  bypass a rule. Encoded slashes, backslashes (`\` or `%5c`), path
  parameters (`;` or `%3b`), invalid escapes, NUL bytes, fragments and `..`
  above the root are refused with 400; a CONNECT authority must carry a
  valid host and numeric port and is normalized before routing. An HTTP/1.0
  request without Host is refused when a rule constrains the Host. h2/h3 and
  gRPC inherit the normalization through the same parser and head builder.
- **M-01: HTTP/1.0 framing.** An HTTP/1.0 request that carries
  `Transfer-Encoding: chunked` is refused with 400 before the backend is
  dialed. A chunked origin response to an HTTP/1.0 client is dechunked: the
  status line is downgraded to HTTP/1.0, `Transfer-Encoding` and `Trailer`
  are removed, the body is close-delimited and the connection closes after
  it. This also covers a bodyless HEAD, 204 or 304 response whose origin
  still advertises `Transfer-Encoding`: the header is removed and the
  connection closes even though there is no body. Trailers are validated
  and discarded, never forwarded to a client that cannot represent them.
- **H-01 residuals: CONNECT authority, upgrade negotiation and proxy
  credentials.** A CONNECT whose `Host` disagrees with the authority-form
  target is refused with 400 before routing, so the two values cannot select
  different backends. An upgrade requires both `Upgrade` and
  `Connection: upgrade` (RFC 9110 §7.8). `Proxy-Authorization` and
  `Proxy-Authenticate` are stripped as hop-by-hop in the h1 and h2
  translators, so client proxy credentials never reach an origin.

## [v0.9.3] — 2026-11-07

### Added

- **Reproducible GHCR manifest checker.**
  `.github/scripts/check-ghcr-manifest.py` fetches an anonymous token, hashes
  the exact index bytes, checks the expected digest, `Docker-Content-Digest`,
  both platforms and both attestations. It guards the release-documentation
  change and has live passes for `0.9.1`, `0.9.2` and `latest`.

### Changed

- **Release images publish to the EQProxy GHCR namespace.** The release
  workflow requests `packages: write`, logs in as `eqproxy` with its automatic
  `GITHUB_TOKEN`, and pushes `ghcr.io/eqproxy/eqproxy`; Docker Hub remains
  `exyonq/eqproxy`. The long-lived `GHCR_TOKEN` PAT is no longer required.
  Before this release, all 28 historical tags were copied without rebuilding
  and their digests compared between both namespaces.
- **Docker documentation follows the new namespace.** The Dockerfile examples
  and the Docker Hub page point at `ghcr.io/eqproxy/eqproxy`.

No dataplane or configuration behavior changed in this patch; the release
validates the migrated publishing path end to end.

## [v0.9.2] — 2026-11-06

### Added

- **TLS 1.3 session resumption (A16).** Listener TLS now installs rustls'
  stateless `aws-lc-rs` ticketer: 12 h ticket lifetime, 6 h key rotation, no
  new dependency and no operator secret. A TLS 1.3 client that keeps the
  ticket resumes on its next connection instead of paying for a full
  handshake. Keys are process-local, so a restart or another replica does not
  resume; shared-key deployment configuration and 0-RTT remain out of scope.
  Verified over a real TCP socket: first handshake full, second resumed
  (`tls13_session_ticket_resumes_on_a_second_connection`). Evidence:
  [v092-tls-resumption](docs/evidence/v092-tls-resumption.md).

### Changed

- **HTTP/2 stream pipe: 16 KiB default.** The per-stream pipe between an h2
  client stream and the h1 engine drops from 64 KiB to 16 KiB, matching h3
  and reducing the memory held by the 400-stream shape. The five-repetition
  re-measurement (`run-20261104T182135Z` netcup, `run-20261104T182404Z`
  Oracle) keeps it as a memory-bounded change: peak memory fell from 50.37 to
  49.52 MiB and from 52.46 to 48.98 MiB respectively, while S-H2-01 remains
  Worse on RPS (0.594x and 0.744x vs HAProxy). No speedup is claimed; ADR-0048
  and roadmap box 16 remain open for the other profiles.

- **Product banner: the dataplane sends `Server: EQProxy`.** v0.9.1 shipped
  `Server: eqproxy`; the policy is unchanged (the origin's value is replaced,
  never appended, and no build number is advertised), only the capitalisation
  follows the product name. Every path that stamps the banner moves together:
  proxied HTTP/1.1, the h2/h3 paths through the h1 engine, cached entries,
  local errors, redirects, auth denials, gRPC and the `101`/CONNECT switch
  head. The administration plane keeps its own responses. Evidence:
  [v092-server-banner](docs/evidence/v092-server-banner.md).

### Fixed

- **Graceful shutdown on SIGTERM.** The `run` loop now treats SIGTERM like
  SIGINT, so `docker stop` drains connections and reports the final metrics
  instead of killing the process with 143; the profile image also writes its
  flamegraph on that path. A SIGTERM E2E joins the existing SIGINT one
  (`run_shuts_down_gracefully_on_sigterm`).

- **Profiler dependency chain: quick-xml advisories cleared.** The optional
  `profile` feature now renders the flamegraph with `inferno 0.12.8`
  (`quick-xml 0.41`) instead of `pprof`'s `flamegraph` feature, which pins
  `inferno 0.11` / `quick-xml 0.26` (RUSTSEC-2026-0194/0195). `deny.toml`
  allows CDDL-1.0 for `inferno` only, under ADR-0049; the release image does
  not enable the feature. The SVG format and the `PPROF_SVG_*` markers are
  unchanged.

- **Profiler empty-report diagnostic.** A pprof report with no samples no
  longer creates a zero-byte SVG or emits the `PPROF_SVG_*` markers;
  `write_flamegraph` returns `Ok(false)` and `finish` logs a warning. The new
  unit test is `empty_report_is_not_rendered`.

### Security

- **Test TLS keys are generated, not committed.** Debug and test builds now
  create the self-signed certificate/key fixtures in `OUT_DIR/fixtures` with
  OpenSSL; release builds skip generation, so the release binary and image
  carry no test keys and the build does not need OpenSSL. The 12 test
  fixtures and the 22 private keys kept with historical benchmark evidence
  are removed; the 11 public evidence certificates remain. The no-allowlist
  secret gate now scans the tracked tree, staged blobs and every commit added
  by a push or pull request, so a key added and later deleted in the same
  change is still detected. A pre-commit hook runs the staged check, and the
  release guard repeats all checks and rejects a source tarball containing a
  private key.

## [v0.9.1] — 2026-11-01

### Added

- **Complete parity matrix (v0.9.1 casilla 15; ADR-0047).**
  [docs/parity-matrix.md](docs/parity-matrix.md) classifies all **120** rows
  of HAProxy 3.4.6 LTS, nginx 1.27.1, ingress-nginx and Envoy API v3:
  **11 E1 · 88 E2 · 21 E3, 0 unclassified**. The eleven E1 rows are the cases
  the differential corpus executes against the three references (23/23, real
  containers, binary sha256 `d779bcc…`); every other row names its test and
  documented difference, or its ADR and alternative. ADR-0047 closes the
  rows that were still `Designed (scope)` (A5, B2, B6, B10, C2, C7, C8, D10,
  D12 and the nginx non-proxy features) and records B9 and A6 as E2. The
  IPv6 path gained a real-socket E2E
  (`an_ipv6_listener_proxies_to_an_ipv6_backend`). Evidence:
  [v091-parity-matrix](docs/evidence/v091-parity-matrix.md).
- **TLS version range and `errorloc` (B-I16 · B-N16 · B-H16; ADR-0046).**
  `[listener.*.tls] max_version` (`"1.2"` or `"1.3"`, absent = 1.3) closes
  the range opened by `min_version`; validation refuses a cap below the
  minimum and a QUIC listener capped at 1.2, and the cap is enforced on the
  wire. It converts from nginx `ssl_protocols`, HAProxy
  `ssl-min-ver`/`ssl-max-ver` and Envoy `tls_params`; cipher suites, OCSP,
  DH parameters and the session cache remain provider-managed by decision
  (ADR-0035/ADR-0046). `[[listener.*.error_pages]] location` implements
  HAProxy `errorloc`/`errorloc302`/`errorloc303`: a static path or absolute
  URL answered as a bodyless 3xx (302 by default, `intercept` allowed,
  placeholders refused), converted from `defaults` and
  `frontend`/`listen`. The rest of B-H16 is closed by the ADR's E2/E3 table.
  Verified with real TLS handshakes (`openssl s_client` TLS 1.3 refused,
  TLS 1.2 still served), local and intercepted redirects over real sockets,
  conversion tests and a release-binary journey:
  [v091-tls-gaps](docs/evidence/v091-tls-gaps.md).
- **Custom error pages (B-H15 · B-E18 · B-N14; ADR-0045).**
  `[[listener.<name>.error_pages]]` replaces a locally generated error with a
  configured body (`body` or `file`, resolved against the TOML's directory),
  optionally answering another `status`; `format = "raw"` keeps HAProxy
  `errorfile` files working (a complete HTTP response, parsed and bounded at
  load), and `intercept = true` also replaces a matching **upstream** response,
  dropping that connection instead of pooling a half-read one. Pages are
  resolved once, served from memory, counted in
  `eqproxy_error_pages_served_total`, and a missing or contradictory page
  rejects the snapshot before the listener serves. Validation refuses TCP
  listeners, duplicate codes, `raw` with `body`, `raw` with `intercept` and
  204/304 pages. The converter maps HAProxy `errorfile`, nginx server-level
  `error_page` with `proxy_intercept_errors`, and Envoy `local_reply_config`
  mappers, and classifies location-scoped pages, filters it cannot express and
  ingress-nginx `custom-http-errors` (the body lives in the default backend)
  as reviews. Verified with real sockets (local failure, `HEAD`, interception
  and connection drop, raw file, missing file) and a release-binary journey:
  [v091-error-pages](docs/evidence/v091-error-pages.md).
- **Unix-domain backend sockets and per-server `source` bind (B-H14 · B-N15;
  ADR-0043).** `servers[].addr` accepts `unix:/run/app.sock` (nginx) and
  `unix@/run/app.sock` (HAProxy), pooled and health-checked by path; an
  optional `servers[].source` binds the outbound socket to a literal local
  address. Both are validated (absolute path, no NUL, IP-only source) and the
  forbidden combinations (TLS/PROXY/`source` on a Unix target) are refused
  with field, cause and example. Verified over real sockets in HTTP and TCP
  modes, missing/stale sockets, `source` observed by the origin and the
  converter spellings:
  [v091-unix-backends](docs/evidence/v091-unix-backends.md).

### Changed

- **Product banner: every dataplane response carries `Server: eqproxy`.**
  The origin's `Server` value is replaced, never appended, and the proxy does
  not advertise its build number. The normalizer covers proxied HTTP/1.1 and
  the h2/h3 paths that traverse the h1 engine, cached entries, local errors,
  redirects, auth denials, gRPC responses and the `101`/CONNECT switch head;
  the administration plane keeps its own responses unchanged. There is no
  `server_header_transformation` toggle: the policy is fixed. Evidence:
  [v085-server-header](docs/evidence/v085-server-header.md).

### Fixed

- **A certificate and a private key from different pairs no longer load**
  (found by the B-E9 lifecycle certification). `certified_key` now calls
  rustls' `CertifiedKey::keys_match` and refuses the snapshot when the key's
  public key does not match the leaf certificate: startup fails, and a live
  renewal answers `400` while the previous certificate keeps serving,  instead of answering `200` and breaking every later handshake. Covered by
  `server_config_rejects_a_key_from_another_pair` and the real-binary
  fail-closed step of [v091-tls-certification](docs/evidence/v091-tls-certification.md).
- **`Date` on every response the proxy generates.** Local errors, the custom
  error page and `errorloc`, redirects and direct responses, auth denials, the
  h2/h3 stream refusals, the WebSocket refusals and gRPC local answers now
  carry one IMF-fixdate `Date` (RFC 9110 §6.6.1); before this they carried
  none. Proxied responses keep the origin's value and are never given a second
  one, and a rule that sets `Date` cannot forge it. No new dependency: one
  formatter in `eqproxy-net/src/date.rs`. Covered by five formatter unit tests
  and date assertions in the real-socket E2E suites for h1, h2, h3, gRPC,
  error pages and local rules: [v091-date-header](docs/evidence/v091-date-header.md).

## [v0.8.5] — 2026-10-31

### Added

- **Official configuration converter: `eqproxy config import` (Phase 8a,
  CE6/Q9/CE8).** Reads an nginx, HAProxy, ingress-nginx or Envoy
  configuration (dialect detected from the file or forced with `--from`),
  writes `eqproxy.toml` and a Markdown report that classifies **every**
  source directive as converted, to-review or rejected. Two properties are
  enforced in code, not promised: a directive that produces no
  classification fails the conversion (the report prints walked vs
  classified), and the generated TOML is parsed and semantically validated
  with the product's own parser and validator before it is written. Exit
  `0` = clean, `2` = valid file with rejected directives named in the
  report, `1` = nothing written. The Python reference migrator stays in the
  maintainer tree as a reference only. Verified over a four-source corpus, a
  convert → validate → serve real traffic journey with the binary, and a
  libFuzzer target (20 000 runs, 0 crashes):
  [v085-config-import](docs/evidence/v085-config-import.md).
- **Per-server `maxconn` (B-H16, first step).** `servers[].maxconn` (HAProxy
  `server … maxconn N`, nginx `max_conns=N`) caps the concurrent exchanges a
  backend server accepts; `0` keeps only the listener cap. At the cap the
  slot leaves rotation like a drained one and its load moves to the
  siblings; when every slot is capped the request fails with an explicit
  `503` (or waits in the backend's bounded queue if `maxqueue > 0`). Validation refuses a cap above 1 000 000 and a
  cap on a `weight = 0` slot. Both dialects translate it in the converter.
  Verified with a balancer unit test and an E2E that holds one exchange on
  a `maxconn = 1` server (200 → 503 → 200 once released):
  [v085-config-import](docs/evidence/v085-config-import.md).
- **Hot TLS secrets both directions and the multi-instance drift runbook
  (B-E9/B-H10 fin, D10 detection; ADR-0035).** No SDS client: files plus
  the existing reload action (`SIGHUP` / `POST /api/v1/certificates/reload`)
  cover listener cert/key/SNI and backend `ca_file`/`verify`/`server_name`
  through the same single writer and the same dataplane swap, failing closed
  on both sides. Cipher suites and OCSP stapling are explicitly out
  (rustls+AWS-LC negotiates modern suites only; `tls_fingerprint` in status
  is the monitoring hook). Drift has no control plane: compare topology +
  `tls_fingerprint` across instances — the revision orders generations on
  one instance and never identifies content across them — and repair by
  re-applying the shared file (`SIGHUP` drops runtime edits). Verified with
  a backend-trust rotation E2E (three phases on the same socket) and a
  13-check drift journey against the release binary (two instances, one
  file; divergent `PUT`; `SIGHUP` repair with `v3` vs `v1` left standing as
  the documented rule) ([evidence](docs/evidence/v085-hot-secrets-drift.md)).

- **Message limits and per-stream buffers, per listener (B-N19/B-I17/B-E19,
  CE3).** `[listener.<name>.limits]` bounds the request and response head
  (`max_head_bytes`, `max_headers`), the request body (`max_body_bytes`, 413)
  and the internal pipe of every HTTP/2, HTTP/3, WebSocket and backend-h2
  stream (`stream_buffer_bytes`). Every default is the constant the dataplane
  already used — 16 KiB head, 100 fields, unlimited request body and the
  protocol's own pipe (64 KiB; 16 KiB for h3) — so an absent table changes
  nothing. A declared `Content-Length` over the cap is refused **before** the
  backend is dialed; a chunked body is refused as soon as the next frame would
  cross it, and the exchange is never pooled. The configured head bound also
  becomes h2's `max_header_list_size`. The E2E journeys found a real gap in
  the old fixed constant: `read_head` checked the budget only while the
  terminator was missing, so a whole oversized head delivered by one read was
  accepted; the bound is now checked against the head itself (431 for a
  client, 502 for a backend). Verified with 10 new tests (3 unit parser, 1
  config-gate and 6 socket E2E, including 16 streams × 512 KiB through 1 KiB
  pipes) and the full suite (576 passed); 10/10 passes under 10 saturated
  cores ([evidence](docs/evidence/v085-limits.md)).
- **WASM request-filter plugins (B-I5/B-E4, ADR-0031; B-N17 decided in
  ADR-0032).** `[listener.<name>.plugin]` runs a Wasm module compiled once at
  config resolution for every proxied HTTP request. The ABI v1 exports
  `memory`, `eqproxy_alloc` and `eqproxy_on_request` and may import only
  `eqproxy.set_request_header` and `eqproxy.remove_request_header`: there is
  no WASI, network or filesystem capability to grant, and any other import
  rejects the snapshot with the import named. The plugin can add, replace or
  remove forwarded request headers, or reject with `400..=599`; framing and
  connection headers (`content-length`, `transfer-encoding`, `host`, …) are
  reserved and a plugin that touches them fails. Fuel (instructions),
  a 1 ms epoch deadline, a per-instance memory cap and a mutation budget
  bound each call; `on_error = "closed"` (default) answers 503 on a
  trap/timeout, `"open"` forwards unchanged. A fresh store per request keeps
  plugins stateless and leaks nothing between exchanges. Runtime 50 with only
  `cranelift`, `runtime` and `std` ([ADR-0031](docs/adr/0031-wasm-plugin-host.md));
  Cranelift's `foldhash` is Zlib, allowed explicitly by
  [ADR-0033](docs/adr/0033-zlib-license-for-foldhash.md);
  FastCGI/uwsgi/scgi are explicitly rejected by
  [ADR-0032](docs/adr/0032-fastcgi-uwsgi-scgi-decision.md). Verified with 9
  unit tests, 9 socket E2E (header injection, deny without dial, real head
  inspection, fuel, deadline, fail-open, memory growth, reserved header, h2
  stream) and the config gate; full suite 595 passed. S-PLG-01 (10×15 s per
  arm, 64 keep-alive connections, 1 KiB, loopback co-located, final binary):
  medians 6369.6 → 5526.0 RPS (−13.2 %), p50 8.99 → 9.82 ms (+9.3 %), p99
  30.9 → 41.9 ms (+35.6 %), proxy CPU 118.9 → 135.9 % of a core (+17 pp). At
  the 50 ms default deadline, 22 of 825 294 requests were answered 503 by the
  fail-closed policy under a saturated host (0.0027 %); with `timeout =
  "500ms"` the same run answered 0/87 493 ([evidence](docs/evidence/v085-wasm-plugins.md)).
  This closes **Q2**: the flexibility-vs.-CVE dilemma (CVE-2021-25742, the
  ingress-nginx 1.12.0 incident) is resolved by deny-by-default extensions —
  no WASI/network/filesystem capability exists to grant, framing headers are
  reserved, and every bound is enforced with a test.
- **Per-listener HTTP response cache (B-N7/H1, ADR-0034).**
  `[listener.<name>.cache]` (`mode = "http"` only, absent = disabled) stores
  `GET` responses (200/301/308/404/410) with a TTL (`default_ttl`, 1 s..=1 day;
  `s-maxage`/`max-age` shorten, never extend), a RAM budget (`max_memory_bytes`,
  LRU eviction) and a per-entry cap (`max_entry_bytes`; larger bodies stream
  through uncached, never truncated), plus optional write-through disk
  persistence (`disk_path`, relative to the config file; expired or corrupt
  files are skipped and counted). The H1 honesty contract is structural: requests
  with `Cookie`/`Authorization`/`Range`/`no-store`, responses with `Set-Cookie`
  (plus 206/302), `Vary: *` or `Vary` over session headers, and backends with
  cookie affinity never touch the store; the key is method + scheme + host +
  target + `Vary` values. Stale entries revalidate with `If-None-Match` /
  `If-Modified-Since` and an origin `304` refreshes headers without touching the
  body; one origin fetch per key at a time (cache-lock). Every served response
  carries `X-Cache: HIT | MISS | REVALIDATED`, `GET /api/v1/cache` lists entries
  with age/TTL/hits/size, and label-free counters track the whole lifecycle.
  Verified with 13 socket E2E (sessions, `Set-Cookie`, `Vary`, ETag/304, TTL,
  lock, HEAD, bypasses, oversized, affinity, disk restart) plus store unit tests
  and the config gate; the revalidation journey caught a real bug (the
  conditional glued onto the last forwarded header, so origins never saw the
  validator). Deliberately out of v1: `stale-while-revalidate`, `stale-if-error`,
  `only-if-cached`, client `If-Modified-Since`
  ([evidence](docs/evidence/v085-http-cache.md)).

### Fixed

- **HTTP/3 no longer resets a response that raced the client's request FIN.**
  When the h1 engine answered early (a dead backend's 502) and closed its
  pipe, a late `BodyEnd` tried to write the chunked terminator, failed and
  sent `H3_REQUEST_INCOMPLETE` before the already-produced 502 reached the
  client. A request body that can no longer be forwarded now ends quietly and
  the relay delivers the engine's answer. Found by Veyra's `nextest` pass
  (1 failure in 82 stress iterations) and verified with 300/300 after the fix;
  assertions unchanged ([evidence](docs/evidence/v085-limits.md#4-bis-la-carrera-de-h3-que-destapó-veyra-y-su-arreglo)).

## [v0.8.0] — 2026-10-27

### Added

- **Web panel (v0.8 slice 11, D6/Q1/CE1; ADR-0029).** `[admin] panel = true`
  (off by default; with it off every `/panel` path is a `404` like any other
  unknown route) serves a server-rendered client of the administration plane:
  a dashboard with the live listeners and, per backend, its policy and its
  servers with `state`/`healthy`/`active`/`drained`, plus a `ready`/`drain`/
  `maintenance` form per slot, a form per `[backend.*]`/`[listener.*]` table
  and the certificate reload. No JavaScript is shipped, so every action is a
  plain `POST` form: `POST /panel/login` exchanges the bearer token once for
  an `HttpOnly`, `SameSite=Strict` cookie scoped to `Path=/panel`, plus a CSRF
  token that every later form carries and the server checks against that
  session (a cross-site `POST` would need a token it cannot read). Sessions
  live in memory only — 30 minutes idle, at most 16, and a logout revokes just
  its own session — and a read-role session reads but cannot write. Every
  action calls the same function the JSON API calls (`apply_server_state`, the
  configuration writer with the form's `revision` as `If-Match`, and the
  certificate action), so the panel cannot drift from the API; each attempt
  writes its `AUDIT` line and no secret is echoed. The page is one template
  and a stylesheet under `default-src 'none'; style-src 'self';
  form-action 'self'`, so there is no script to audit. Tests: five E2E over a
  real admin socket (login flow with the token never echoed, session required
  and a stale cookie cleared, CSRF plus `Origin`, a read session cannot write,
  and the panel absent unless the configuration turns it on) and a journey
  over the real binary that logs in, applies a backend table and drains a
  server through the forms
  ([e2e_panel.rs](eqproxy-net/tests/e2e_panel.rs)).
- **Per-server `maintenance` closes the idle material (v0.8 slice 10,
  D6/H3/B-H12/B-E8; ADR-0028).** The third per-server administration state:
  `maintenance` removes the slot from selection exactly as `drain` does and,
  at the transition, closes what the proxy has parked on it — the keep-alive
  pool and the backend HTTP/2 session, which leaves the hub and ends when its
  last stream does —, so nothing of ours stays on a machine about to be
  patched. Afterwards the slot refuses to park a finished exchange on it, and
  selection never picks it. The window opens as an event, not a poll:
  `INFO server ready for maintenance: backend=… target=… active=0` is written
  where the last in-flight guard drops, the label-free
  `eqproxy_backend_servers_maintenance` gauge counts the windows, and
  `eqproxy_backend_drains_completed_total` keeps its one meaning — a
  maintenance window never moves it. The wire route is
  `PUT …/servers/{target}/state` with `{"state":"maintenance"}`. Tests: admin
  and balancer unit cases (round trip, the slot is never selected, a finished
  exchange is not re-parked, gauge and counters), two dataplane E2E cases with
  a real HTTP/2 origin (an idle session ends at the transition; an in-flight
  stream is cut loose only when it ends), the wire route in the admin E2E, and
  a journey over the release binary whose origin counts **its own** open
  sockets — `open: 1` before the window, `open: 0` at it, the client
  connection untouched and an in-flight exchange only ending when it finishes
  ([evidence](docs/evidence/v08-maintenance.md)).
- **Backup servers, `backup = true` (v0.8, B8).** A server slot can be
  declared a backup: the balancer keeps a second tier and consults it only
  when no primary is eligible (down, draining, `weight = 0`, unresolved or
  excluded by a retry), so primaries take traffic back on the next request
  after recovery and the backup stays cold otherwise. Inside the tier **one
  rung serves at a time** — the first operational backup, which is the
  reference default (`all_backups = true` selects `option allbackups`, below)
  — and the check
  happens inside the one selection function both algorithms (round-robin,
  leastconn) share with the affinity and hash paths. `GET /api/v1/status`
  reports `backup` per slot so the read plane says which role a server plays.
  Tests: schema parse/validation, seven balancer unit cases (idle backup,
  failover and recovery, drained and weight-0 primaries, retry exclusion,
  affinity, all-backups, leastconn), a CLI E2E that fails a primary over to
  the backup and revives it, and a journey over the release binary with three
  real origins and HTTP health checks
  ([evidence](docs/evidence/v08-backup.md)).
- **Backup failover ladder, `priority` (v0.8, B8; EQProxy extension).** The
  backup tier is ordered: `priority` (0..=255, backup only) is the failover
  order, higher first, and ties keep configuration order. Only the first
  operational rung serves; when it fails the next one takes over, and a
  recovered higher rung takes the traffic back on the next request. The
  reference has no numeric priority on `server` lines, so the field is
  documented as an extension, rejected on a non-backup slot instead of being
  a silent no-op, bounded and reported in `GET /api/v1/status` and
  `config diff` (`addr(weight,backup,priority)`), and declared with its range
  in the public JSON Schema. Tests: config validation (range and
  backup-only), four balancer unit cases (ladder order and ties, retry across
  rungs, affinity, leastconn), a CLI E2E that walks the ladder down and back
  up through the real binary, and a journey against the release binary with
  one primary and two real backup origins
  ([evidence](docs/evidence/v08-priority.md)).
- **Backup pooling, `all_backups = true` (v0.8, B7/B8; `option allbackups`).**
  A backend can balance its whole backup tier instead of serving one rung at
  a time: when no primary is eligible, every operational backup is a
  candidate, so the configured algorithm (`roundrobin`, `leastconn`) and the
  server `weight`s spread the load across the pool — and, as the reference
  states, there is no priority order between the backups anymore. Pairing it
  with a `priority` rung, or enabling it in a backend with no `backup = true`
  slot to balance, is a configuration error instead of a silent no-op (both
  named with the field path and a fix), and the public JSON Schema declares
  the field. `GET /api/v1/status` publishes the live policy per backend,
  `config explain` names it and `config diff` reports the transition
  (`all_backups: false -> true`). Tests: config validation, six balancer unit
  cases (2:1 pool split, ladder dropped, dead member out with retry
  exclusion, all-down, leastconn inside the pool, affinity inside the pool),
  status/diff assertions, a CLI E2E that walks primary → pool → survivor →
  pool → primary with exact weighted counts, and a journey over the release
  binary with three real origins for both algorithms
  ([evidence](docs/evidence/v08-allbackups.md)).
- **Endpoint-by-endpoint authorization matrix (v0.8 gate, SPEC §9).** A new
  E2E asserts, over real sockets and for all three callers (anonymous, read
  token, write token), what every admin route answers: `GET /api/v1/status`
  and `GET /metrics` (401/200/200), `PUT …/servers/{target}/state`
  (401/403/200), both document writes and `POST /api/v1/certificates/reload`
  (401/403, and 503 `config_unavailable` when the role gate passes but no
  applier is attached — never a 200 it cannot back), an unknown route
  (401/404/404) and an unserved method (401 without a token, 405 with the
  plane's `Allow` list). Every answer is swept for the two bearer tokens
  (T17), a 401 must disclose neither the topology nor anything about the
  token, and the run ends by proving that no refusal changed the server state or the
  revision. The gate's other two clauses are covered by existing tests: the
  dataplane keeps serving after the admin task is aborted
  (`the_dataplane_keeps_serving_when_the_admin_task_dies`) and the binary
  journeys assert no token in the process log.
- **Per-server and per-route metrics, opt-in and budgeted (v0.8 slice 9, CE4;
  ADR-0026).** `[metrics] detailed = true` (off by default) makes the
  dataplane attribute each completed exchange to the server that served it
  and to the rule that matched it: `eqproxy_server_requests_total` and
  `eqproxy_server_errors_total` (`backend`, `server`) plus
  `eqproxy_route_requests_total` (`listener`, `route` — only for a matched
  rule; default-backend traffic gets no invented label). `max_series`
  (default 128, validated 1..=4096) is a hard ceiling counted across both
  families: a series that does not fit is refused and counted in
  `eqproxy_metrics_detail_dropped_total`, an existing series keeps counting,
  and four label-free `eqproxy_metrics_detail_*` series report enabled, live
  series, budget and refusals in every scrape — so "no traffic", "detail
  off" and "budget refused it" are distinguishable, and a flag that promises
  detail without measuring it is no longer possible. `GET /api/v1/status`
  carries the same rows under `metrics_detail`; `detailed` moves on `SIGHUP`
  (enabling starts an empty window, disabling drops it), while `max_series`
  is fixed at startup and a reload that changes it warns and keeps the live
  budget. Label values are escaped before the exposition format. Detail
  follows `http_requests_proxied` — h1/h2/h3 through the h1 engine and gRPC
  streams — and protocol switches (including WebSocket) stay pending. Tests:
  config validation (`0` and `4097` rejected, default 128), the core registry
  (budget refusal, refusal counting, disable-drops-window, escaping), admin
  rendering/status, and a journey against the release binary that enables on
  `SIGHUP`, asserts exact per-server and per-route counts with a 5xx split,
  disables and proves the window is gone, then runs a second process with
  `max_series = 2` that tracks two series and counts the observation it
  refused.
- **Certificate renewal without a restart (v0.8 slice 8, D7; ADR-0025).**
  `POST /api/v1/certificates/reload` (write token, no `Origin`, no body)
  re-reads the configuration and its certificate files through the same
  single writer as `SIGHUP` and answers only after the dataplane committed,
  with `listener`, `listen`, `fingerprint` (`sha256:<hex>` of the leaf really
  served), `changed` and `quic` per TLS listener; `GET /api/v1/status`
  reports the same `tls_fingerprint`. The material moved behind a resolver
  every handshake consults, so a renewal is one atomic swap: established
  connections keep running, new h1/h2/h3 handshakes get the new certificate,
  and a live QUIC endpoint — which cannot be reconfigured — no longer forces
  a restart for a chain, key or SNI-name change (ALPN, the mTLS client CA and
  the minimum version are still refused with `QuicTlsReload` and a message
  that names them). A candidate that fails validation (a PEM that does not
  parse, a key that does not match) answers `400`, keeps the previous
  certificate serving, and now also logs `ERROR config reload rejected: …`
  and moves `config_reload_failures` — a rejected `SIGHUP` used to be silent.
  The fingerprint uses AWS-LC, already the rustls provider: no new crate.
  Tests: TLS unit tests (fingerprint identity, adoption allowed for material
  and refused for ALPN/mTLS/version), the h3 rotation E2E (the connection
  opened before the renewal keeps serving, the rotated-out root fails, the
  new one works), the kept-socket TCP rotation E2E extended with a live
  in-flight connection, admin-plane unit tests (RBAC, `Origin`, body, method
  list) and a journey against the release binary that rotates the files on
  disk, checks the DER a real TLS client receives before and after, and
  proves a corrupt PEM is rejected without touching the live certificate.
- **A finished drain is observable (v0.8 slice 7, H3; ADR-0024).** The
  per-server status gained `drained` (`state = "drain"` with no exchange left
  in flight), `PUT …/state` answers it too, and the moment the last in-flight
  exchange ends is recorded where it happens — in the drop of its in-flight
  guard — as one `INFO server drained: backend=… target=… active=0` line and a
  counter, instead of being inferred from polling. `/metrics` gained two
  label-free series, `eqproxy_backend_servers_draining` (slots declared in
  drain) and `eqproxy_backend_drains_completed_total` (finished episodes), so
  cardinality cannot grow with the topology (CE4); the per-slot detail stays
  in the JSON status, where the budget is the configured config. Tests: two
  balancer unit tests (the event fires exactly once, an idle drain reports
  finished without an event) and a new E2E journey with the real binary and a
  gated origin — `active=1`/`drained=false` while the drain is open,
  `active=0`/`drained=true`/counter `1` when the held exchange ends, one log
  line naming the slot, and `503` for new traffic; a control run with the
  event disabled fails that journey.

- **Named users in the admin socket's POSIX ACL (v0.8 slice 6, B-H14;
  ADR-0023).** `unix_socket_acl_uids = [501, 502]` grants those uids `rw` on
  the socket file through its POSIX access ACL, **in addition to** the owning
  group, so a user outside the group can `connect` without widening it. The
  kernel enforces the ACL at `connect`, before the process sees a peer; the
  peer-uid allowlist and the bearer token still apply afterwards. The option
  requires `unix_socket_mode = "0660"` plus `unix_socket_gid` (the mode's
  group class is the ACL mask), is Linux-only, deduplicates and caps the list
  at 64 entries. There is no `libacl`: the entries are written as the
  `system.posix_acl_access` extended attribute in its documented kernel
  layout, then replaced or **removed** on `SIGHUP` together with the rest of
  the socket policy, so an emptied list leaves no stale user. Tests: encoder
  unit tests (tag order, mask, dedup, size), validation (Linux-only, `0660`
  pairing, duplicates, cap, TCP socket), an encoder/reload test on Linux and
  a container journey with four real uids — owner, ACL-only, group-only and
  outsider — plus `getfacl` before and after the reload. The journey asserts
  every observation and runs against the image of **each** published
  architecture (`linux/arm64`, `linux/amd64`); a control run that names the
  outsider in the ACL fails it, so its green is not vacuous. The release
  workflow runs that journey on the `-candidate` image of both architectures
  and stops before promoting the digest if either fails. A
  pull-request job runs the same published file on **native** `amd64` and
  `arm64` runners (`ubuntu-24.04-arm`), so no leg depends on syscall
  emulation; each leg checks its own `uname -m` before starting and fails if
  the label did not land on the architecture the matrix declares.

- **Hot reload of the admin socket policy (v0.8 slice 6, B-H14; ADR-0022).**
  `unix_socket_mode`, `unix_socket_gid` and `unix_socket_allow_uids` are no
  longer startup-only: a `SIGHUP` applies them to the socket the running
  process already bound. The file policy is written `chown`-then-`chmod` and
  the accept loop reads the peer-uid list per connection from a shared cell,
  so the next peer is judged by the new list while the listener, its queue
  and every open connection stay untouched. The policy moves before the
  dataplane swap and is put back when the swap is refused, so a rejected
  generation leaves neither a new mode nor a new list behind; a policy the
  process cannot write (a group it does not belong to) is rejected as a whole
  with the failing syscall named and the previous policy still in force. The
  endpoint and the tokens remain fixed at startup and a reload that changes
  them warns instead of pretending. Tests: in-process E2E (widen to `0660` +
  group, deny the owner through the reloaded list, restore owner-only, refuse
  a foreign gid with the live policy unchanged) and CLI E2E with the real
  binary (three SIGHUPs: applied, rejected, applied again; the dataplane keeps
  serving throughout and the socket file is still removed on shutdown).

- **Group-shared admin socket and peer-uid allowlist (v0.8 slice 6, B-H14;
  ADR-0022).** `unix_socket_mode = "0660"` plus a numeric
  `unix_socket_gid` lets a group reach the admin plane instead of only the
  owner; `0600` remains the default and refuses a gid, and no other mode is
  accepted. The socket is `chown`ed before `chmod` (which can clear mode
  bits); a failed group change aborts startup and removes the file it just
  created. `unix_socket_allow_uids` adds a fail-closed uid allowlist checked
  against the kernel's `SO_PEERCRED`/`getpeereid` answer immediately after
  `accept` and before any HTTP byte: a peer outside the list, or one whose
  uid the kernel does not report, is closed with a warning and learns
  nothing about the route. The bearer token still applies afterwards; the
  three layers (filesystem, uid, token) are independent. Tests: validation
  (mode/gid pairing, unsupported mode, duplicate and socket-less uid lists),
  in-process E2E with the real credential (allowed uid, 0660 + group owner,
  denied uid gets EOF) and CLI E2E with the real binary (allowed run answers
  `200`; denied run closes the connection but keeps proxying traffic).
  Named users joined the ACL in the next slice (ADR-0023, below); group names,
  abstract sockets and socket activation remain pending for v0.9.1, and the
  policy itself (mode, gid, uid allowlist, ACL) now reloads on `SIGHUP`.

- **Admin plane on a Unix domain socket (v0.8 slice 5, B-H14 first step;
  ADR-0021).** `[admin]` now takes `unix_socket` as the alternative to
  `listen`: exactly one endpoint, resolved against the configuration file.
  The socket is created with mode `0600`, so the filesystem decides who may
  connect while the bearer token (and the separate write token) still decides
  what the caller may do; the routes, limits and `AUDIT` lines are unchanged,
  and a Unix peer is audited as `unix-socket:uid=<uid>`. Startup refuses a
  path that is already served (no stealing), replaces a stale socket left by
  a crash, and refuses to delete any file that is not a socket. A clean
  shutdown unlinks only the inode this process created, so a restart does not
  inherit a dead name; `allow_remote` with `unix_socket` is rejected instead
  of ignored. Tests: unit (validation of both/neither/empty/`allow_remote`),
  in-process E2E (mode `0600`, token gate, status/metrics, live-socket
  conflict, stale replacement, regular-file preservation, unlink on
  shutdown) and CLI E2E with the real binary over the socket plus proxied
  traffic and SIGINT. Remaining for v0.9.1 (B-H14): shared-group sockets,
  `SO_PEERCRED` allowlists, abstract sockets and socket activation.

- **Structured access log (v0.8 slice 4, B-N14/B-I14/B-E8; ADR-0020).** An
  optional `[access_log]` writes one line per HTTP request answered by the
  dataplane engine — HTTP/1.1, every HTTP/2 stream and every HTTP/3 request,
  which all share `http1::serve_http` — to stdout or an append-only file
  (`path`, relative to the configuration file), as `json` (default) or the
  nginx `combined` shape. Entries carry listener, client, protocol, method,
  path without the query string, host, status, duration, backend/server when
  one served and the response byte count when exactly known; an unparsed head
  is logged with `-` fields and an exchange that ended without a response with
  status 0. The sink is a bounded channel (4096) drained by its own task: a
  full or failed sink drops lines and advances `access_log_dropped` instead of
  delaying a request, and shutdown flushes what is queued. Destination and
  format are fixed at startup (a `SIGHUP` that edits them warns and keeps the
  running sink); an unopenable destination fails startup instead of serving
  without the configured log. The query string and request headers other than
  `Referer`/`User-Agent` are never logged. Tests: unit (JSON/combined shape,
  UTC calendar, one-line escaping, drop accounting, flush on shutdown), E2E
  in-process (HTTP/1.1 parsed and unparsed entries, HTTP/2 protocol field) and
  CLI E2E with the real binary under 40 concurrent requests and a SIGINT.

- **Read-only administration plane (v0.8 slice 1, D6/B-H12/B-N14/B-I14/B-E8;
  ADR-0017).** An optional `[admin]` table opens a listener of its own, with a
  bearer token from `token` or `token_file` (at least 16 bytes, constant-time
  comparison, never echoed). It serves `GET /api/v1/status` (version, uptime,
  the validated listeners/backends/servers and the live counters as JSON) and
  `GET /metrics` (Prometheus text with a fixed series set — the only label is
  the build version, so a scrape cannot grow the index). Every route requires
  the token (401 with `WWW-Authenticate` otherwise), only `GET` is served
  (405 + `Allow: GET`), unknown routes are 404, heads over 8 KiB are 431 and
  an exchange has 5 s. The plane is a separate socket and task: the dataplane
  keeps serving with it dead (E2E test aborts it mid-run), and a configured
  plane that cannot bind fails startup. Validation keeps the plane on loopback
  unless `allow_remote = true` (this slice has no TLS there), refuses a
  concrete port already used by a `[listener.*]` (two `:0` binds are not a
  collision: the kernel picks distinct ports) and requires exactly one secret.
  `eqproxy config schema` exports the new keys; `eqproxy.toml.example`
  documents them. Writes, RBAC, auditing and the panel UI were still pending at
  this slice; ADR-0018, ADR-0019, ADR-0025 and ADR-0029 delivered them later
  in v0.8.

- **Per-server drain over the admin plane (v0.8 slice 2, B-H12/B-E8/H3;
  ADR-0018).** `PUT /api/v1/backends/{backend}/servers/{target}/state` with
  `{"state":"ready"|"drain"}` takes a server out of selection without
  touching its in-flight exchanges, and `ready` returns it. The write needs
  its own `write_token`/`write_token_file`, distinct from the read token; with
  no write secret every write is `403 write_disabled`, and the read role gets
  `403 forbidden`. The request must be JSON, at most 1 KiB, declare its
  length, and carry no `Origin` (a browser never belongs on the plane); each
  attempt writes one `AUDIT` JSON line (role, peer, outcome, `from`/`to`,
  never the secret). `GET /api/v1/status` now reports per server the
  configured target, the resolved address, weight, `state`, `healthy` and
  `active`, so a drain is observable (H3). The state registry is shared by
  every balancer and survives `SIGHUP`; with every server drained the proxy
  answers the existing explicit `503` and counts `no_available_server`. With
  `maintenance` and the idle-pool closure still pending at this slice (ADR-0028
  delivered them for the window); the durable audit sink and a live-updating
  topology view remain pending.

- **Hot backend and listener configuration through the API (v0.8 slice 3,
  B-E1/H2/CE2; ADR-0019).** `PUT /api/v1/backends/{name}` and
  `PUT /api/v1/listeners/{name}` take that TOML table — bare body or the full
  section copied from the file — (`application/toml`, declared length up to
  64 KiB, `Origin` refused, write role), create the name when absent and
  replace the table otherwise. The
  status answer now carries a `revision` and the same value as `ETag`; every
  write is conditional: missing `If-Match` is `428`, a stale one is `412`
  with the current revision. One configuration task serializes API writes
  and `SIGHUP`, validates and resolves the **whole** document first (missing
  certificates or maps, unknown backends, invalid tables are `400` and never
  reach the dataplane), and answers `200` only after the swap commits; a bind
  conflict or a frozen QUIC endpoint is `409` and leaves the old generation
  serving. A listener kept by name and address keeps its socket, so four
  concurrent clients proxied across a backend change, a backend creation and
  a listener repoint with **zero failed requests** in the E2E (real binary,
  real origins), each generation observed in the responses. Runtime changes
  are not written to the file: the next `SIGHUP` re-reads the baseline and
  replaces them (asserted in the same test). `DELETE`, persistence, drift and
  RBAC beyond the two tokens remain pending.

### Changed

- **Roadmap milestone numbering (owner decision, 2026-10-25).** After v0.8
the roadmap advances `0.8.5`, `0.9.0`, `0.9.1`… and continues `0.9.2`, `0.9.3`
up to `0.9.50`; `1.0.0` only when the owner decides. The
extensions-and-converter milestone is now **v0.8.5** (was v0.9) and the
parity-certification gate **v0.9.1** (was v1.0). The forward references in
this changelog, `README.md`, ADR-0021/0022/0023, `docs/equivalences.md` and the
two v0.8 admin-socket evidence pages were updated to the new numbers; the
roadmap's own files are local-only and are renumbered in the maintainer's
tree.

- **The Docker Hub page is published by CI, not edited on the website.**
  `docs/docker-hub-readme.md` is the single source: after every stable release
  (and on demand, to repair drift) `.github/workflows/dockerhub-page.yml`
  renders `{{version}}` from `Cargo.toml` and `{{packages}}` from the Scout
  SBOM of the published image, re-checks the 0 critical / 0 high sentence with
  `--exit-code` on both architectures, PATCHes the description and reads it
  back, so a page that disagrees with the release fails the run instead of
  shipping. The page drifted twice by hand: v0.7.0 still carried 0.6.3 strings
  and the wrong package count.

## [v0.7.0] — 2026-10-24

### Added

- **HTTP/3 over QUIC (v0.7 slice 9, B-H2/B-E2/B-E13).** A listener with
  `quic = true` and a `[listener.X.tls]` table serves real **h3** on its own
  address and port over UDP (QUIC, TLS 1.3, ALPN `h3` forced; the same
  certificate, SNI entries and client CA as TCP). The configuration gate
  requires `mode = "http"`, rejects `alpn = ["h3"]` on the TCP table and
  rejects `proxy_receive` (QUIC has no preamble). Each h3 request becomes one
  HTTP/1.1 exchange through the existing engine — routing rules, auth, rate
  limiting, header actions, mirroring, retries, the keep-alive pool and
  compression decide exactly once — with `:authority` → `host`, hop-by-hop
  headers stripped, `content-length` preserved, bodies without a length sent
  upstream as `chunked` and no-body requests kept unframed; h3 trailers map
  to h1 trailers and back. `CONNECT` answers `501`, a backend `101` resets
  the stream, a truncated body resets instead of ending cleanly, interim 1xx
  are skipped (h3 0.0.8 has no informational frame) and a dead backend is the
  engine's `502`. QUIC connections count in `maxconn` (explicit refusal when
  full); startup is fail-closed (the UDP endpoint opens before traffic); a
  hot reload keeps a kept endpoint and can turn QUIC on/off, but a **TLS
  material change on a live endpoint needs a restart** (the swap is rejected,
  never half-applied). h3's server grease is disabled for interoperability:
  aioquic 1.2.0 lost the end of stream when an unknown frame followed DATA.
  Verified with 8 new tests (7 real-socket dataplane E2E with a real `h3`
  client + 1 configuration-gate test) and independent `aioquic` 1.2.0
  through the release binary (GET, 256 KiB streaming POST, trailers, gzip,
  a rule `418`, `CONNECT` `501`, clean SIGINT). The interop gate closed with a
  second independent implementation: `quic-go` 0.64.1 (its own QUIC/h3/QPACK
  stack) repeated the HTTP journeys through the same binary — GET, 256 KiB
  streaming POST without a length, trailers, gzip and a rule `418`, with
  `proxied=4` — and the aioquic run was repeated after the harness change;
  both pass. WebSocket over h3, gRPC over h3, 0-RTT, connection migration and
  HTTP/3 to backends stay out. Design in
  `docs/adr/0013-http3-quic.md`, evidence in `docs/evidence/v07-http3.md`.
- **WebSockets over HTTP/2 (RFC 8441 extended CONNECT, v0.7 slice 8).** An
  h2 client opens the socket with `CONNECT` + `:protocol = websocket`; the
  proxy advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL`, renders the stream as
  the real h1 handshake (`GET`, `Upgrade: websocket`, a generated
  `Sec-WebSocket-Key`, the client's subprotocols) and runs it through the
  same h1 engine, so routing rules, auth, rate limiting, header actions,
  `forwarded_headers` and the tunnel stay one implementation. A backend
  `101` becomes an h2 `200` (never a `101`, and never the internal
  `Sec-WebSocket-Accept`); bytes are relayed both ways with the client's
  flow-control window as the only buffer. A non-`101` answer is relayed as a
  normal HTTP/2 response (status, headers, body), an unknown `:protocol` and
  a classic CONNECT stay `501`, and a silent tunnel is cut by
  `idle_timeout`. New counters: `ws[tunnels=… failures=…]`. Verified with 10
  new tests (4 unit + 6 real-socket dataplane E2E) and `hyper-h2` 4.2.0
  through the release binary. Backends that speak **only** h2 and
  `permessage-deflate` negotiation are out of this slice.
- **gRPC over HTTP/2, end to end (v0.7 slice 7).** A `POST` whose
  `content-type` is `application/grpc` (or `application/grpc+…`, never
  `grpc-web`) is relayed as a real HTTP/2 stream when the chosen backend
  negotiated ALPN `h2`, instead of the h1 translation that cannot answer
  before the client half-closes. The request HEADERS are built from the same
  h1 head the engine would forward, so routing rules, the rate limiter,
  authentication, rule header actions, forwarded headers and `rewrite`
  behave identically; `te: trailers` is sent to the backend; DATA and
  trailers are relayed in both directions at once with HTTP/2 flow control
  as the only buffer, and `grpc-status` reaches the client in trailing
  HEADERS (including a trailers-only answer). `idle_timeout` cuts a silent
  stream (counted as inactivity) and `max_stream_duration` ends a running
  one with `grpc-status: 4` (DEADLINE_EXCEEDED) trailers, or a `504` before
  the response head. A refused stream is never replayed (gRPC is not
  idempotent); connect-phase failures keep the B-H7 rule. Compression and
  mirroring do not apply to gRPC streams, and a redirect/direct rule or a
  backend without `h2` keeps the h1 translation. New counters:
  `grpc[streams=… errors=…]`. Verified with 12 new tests (4 unit + 8
  real-socket dataplane E2E: bidi echo before half-close, 256 KiB across
  both flow-control windows, two concurrent streams on one backend session,
  idle cut, deadline status, forwarded headers, h1 fallback and a dead
  backend's explicit `502`) and with the real `grpcio` 1.66.1 stack: a TLS
  server and a client through the release binary exercise bidi, 256 KiB,
  `NOT_FOUND` in trailers and a 6-minute stream with a message every 20 s.
  <!-- soak:gate:start -->
  The 24-hour soak of the version gate **passed** on 2026-10-23T23:09:55Z:
  86400.0 s, 4267 messages,
  0 broken streams and 0 failed probes, final `grpc-status: OK`
  (binary `0672763af6af`). Evidence in
  `docs/evidence/v07-grpc-soak-24h.md`.
  **The soak criterion is met; the remaining gate items are listed in
  the roadmap.**
<!-- soak:gate:end -->
- **Response compression: gzip and Brotli, streaming and measured (v0.7
  slices 5–6).** A `http` listener can opt in with
  `[listener.X.compression]`: `gzip = true` (`level` 1–9, default 6) and/or
  `brotli = true` (`brotli_quality` 0–11, default 5), plus `min_size` (default
  1 KiB) and `types` (text/JSON/JS/XML/SVG). Negotiation follows RFC 9110
  §12.5.3: explicit entries decide, `q=0` refuses, `*` covers the coding,
  malformed q-values refuse; the higher q-value wins and a tie goes to Brotli,
  and a coding the listener did not enable is never selected. Eligible bodies
  are compressed **while they are relayed** (nothing buffered whole) and sent
  as a chunked response: `Content-Length` is dropped, `Content-Encoding:
  gzip`/`br` and `Transfer-Encoding: chunked` are added, `Vary:
  Accept-Encoding` appears once, and the status line is presented as HTTP/1.1.
  gzip is a member written by EQProxy over `flate2` raw deflate; Brotli is the
  pure-Rust `brotli` crate's streaming writer, flushed after every relayed
  block so nothing is held back. Nothing is re-encoded: bodies with
  `Content-Encoding`/`Content-Range`/`Cache-Control: no-transform`, `HEAD`,
  1xx/204/206/304, HTTP/1.0 clients, media types outside the list and declared
  bodies below `min_size` stay identity. Backend chunked trailers are
  validated and re-emitted after the compressed stream. h2 clients receive the
  same bytes as DATA through the existing h1⇄h2 translation (no second
  compressor). The gate rejects either coding on a `tcp` listener, gzip levels
  outside 1–9, Brotli qualities outside 0–11 and media types that are not
  `type/subtype`, `type/*` or `*/*`, using the runtime grammar. New counters:
  `compression[gzip=… brotli=… bytes_in=… bytes_out=…]`. Verified with 16
  compression tests (3 core unit on negotiation, 8 dataplane on both encoders
  and the response decision, 5 CLI E2E through the real binary: every gzip
  refusal case, Brotli preference/q-values/refusals/trailers with the decoded
  body compared, validate/explain for both codings, and h2c with real curl for
  each). Measured with the release binary against an independent Python origin
  over loopback (`scripts/evidence/v07-compression/bench.py`, raw data
  committed): 771 214 B of text → 49 799 B with gzip 6 (ratio 0.065) and
  12 726 B with Brotli 5 (0.017); 1 037 124 B of JSON → 77 132 B (0.074) and
  30 380 B (0.029); a 256 KiB `application/octet-stream` body stays at 1.000
  because the type is not eligible. Every compressed response was decoded with
  an independent decoder (zlib, Brotli reference module) and compared with the
  origin's bytes. Design in
  [ADR-0010](docs/adr/0010-response-compression.md); evidence in
  [docs/evidence/v07-compression.md](docs/evidence/v07-compression.md).

- **HTTP/2 backend session lifecycle (v0.7 fourth slice).** Sessions now have
  the lifecycle their name implies. An idle session (no exchange for the
  listener's `idle_timeout`) is removed from the hub and closed, and an
  exchange in flight is never cut by that close: admitting an exchange and
  closing the session are one critical section. A peer `GOAWAY` retires the
  session (new exchanges dial a fresh one) while the streams it already
  accepted finish — the drain. A stream the peer refused **before processing
  it** — a received `GOAWAY`, or `RST_STREAM` with `REFUSED_STREAM` (RFC 9113
  §8.1.4) — is replayed **once** on a fresh session with the same request
  head, when no request body was consumed; a stream cut after processing, or
  one whose body was already forwarded, is never replayed, so nothing runs
  twice. New counters: `h2_sessions_idle_closed`, `h2_goaway_received`,
  `h2_refused_retried` (rendered as the `h2[...]` METRICS group). Verified
  with 3 dataplane E2E journeys over real sockets (an idle close that skips
  an exchange in flight, a graceful server GOAWAY draining the accepted
  stream while the next exchange takes a fresh session, and a refused stream
  replayed exactly once) and two journeys through the release binary against
  an independent Python `hyper-h2` origin. Design in
  [ADR-0009](docs/adr/0009-http2-session-lifecycle.md), evidence in
  [docs/evidence/v07-http2-session-lifecycle.md](docs/evidence/v07-http2-session-lifecycle.md).

- **HTTP/2 backend multiplexing (v0.7 third slice).** An `h2` backend now
  serves concurrent requests on **one session**: every exchange takes its own
  stream behind a private 64 KiB pipe, and the engine's pool is bypassed on
  that path (a pipe belongs to exactly one exchange, so it is never checked
  in). The first exchange to a cold server handshakes under a per-address
  gate, so simultaneous first requests share the session it installs instead
  of dialing one each — without the gate, two concurrent requests produced
  two backend TCP connections (measured by the dataplane test). A session
  that dies is forgotten by its connection task and replaced by the next
  exchange; the request that races the death fails with `502` and sends
  nothing, so no request is delivered twice. Counters keep their meaning:
  a stream on a live session counts as `reused`, a new session as `opened`.
  A `tcp` listener never interprets ALPN and still relays bytes even when the
  backend negotiates `h2`. Verified with 3 new dataplane E2E journeys (two
  in-flight exchanges completing only on a single multiplexed session, a
  killed session being replaced exactly once, a TCP tunnel unaffected by
  `h2` ALPN) and a journey through the release binary: four concurrent
  `curl` requests, each held 1.2 s by an independent hyper-h2 origin, all
  completed in 1.20–1.21 s (1.29 s wall) on **one** connection with streams
  1/3/5/7, over both an h1 listener and an h2/TLS listener. Design in
  [ADR-0008](docs/adr/0008-http2-backend-multiplexing.md), evidence in
  [docs/evidence/v07-http2-multiplexing.md](docs/evidence/v07-http2-multiplexing.md).

- **HTTP/2 to the backend (`http2_protocol_options` parity, v0.7 second
  slice).** A backend whose TLS handshake negotiates `h2` — `[backend.X.tls]
  alpn = ["h2"]` — is now reached with a **real HTTP/2 session** instead of
  HTTP/1.1 bytes: framing, HPACK and flow control from the `h2` crate, one
  HTTP/1.1 message per stream through the existing engine (same routing,
  actions, retries, pool and errors). The h2 handshake runs in the connect
  phase, so a backend that cannot speak h2 fails as a connect error (retried,
  `502`) rather than an open connection that fails per request.
  Translation, both directions: `content-length` kept only when the h1 side
  declared one, chunked bodies sent as DATA, h1 trailers as trailing HEADERS;
  a backend `content-length` preserved, anything else relayed as `chunked`,
  and h2 trailers arriving as h1 trailers. `CONNECT` and host-less requests
  are refused (`502`), and a body shorter or longer than declared cuts the
  connection instead of ending a message cleanly. One exchange at a time per
  session (the pool is exclusive): no h2-to-backend multiplexing yet. This
  makes HTTP/2 end to end possible (h2 client → h2 origin) and is the
  prerequisite for gRPC. Verified with 4 unit tests, 7 E2E journeys against a
  real h2-over-TLS server (h1→h2, h2→h2, pooled session reuse, trailers in
  both directions, `HEAD`, `CONNECT` refusal, failed ALPN negotiation), 1 CLI
  E2E, and a live journey through the release binary and `curl` against an
  independent Python `h2` origin (one backend session serving five exchanges,
  `opened=1 reused=4 proxied=5`). Design in
  [ADR-0007](docs/adr/0007-http2-backend.md), evidence in
  [docs/evidence/v07-http2-backend.md](docs/evidence/v07-http2-backend.md).

- **HTTP/2 termination on `mode = "http"` listeners (v0.7, first slice).** A
  client that negotiates `h2` — ALPN on TLS, or the h2c connection preface on
  a plaintext listener, detected with `peek` so an HTTP/1.1 connection is
  never disturbed — gets real HTTP/2: framing, HPACK and flow control from the
  `h2` crate, one stream mapped to exactly one HTTP/1.1 exchange inside the
  existing engine (routing rules, auth, rate limiting, mirroring, redirects,
  direct answers, retries, pool and timeouts are the same code, not a
  copy), and the answer translated back into HEADERS/DATA. Request bodies
  without `content-length` go upstream as `chunked`; chunked responses are
  decoded into DATA and their trailers become trailing HEADERS; hop-by-hop
  headers never cross in either direction. (The upstream side got its own
  HTTP/2 slice in this same release — see the entry above.) Explicit
  failures instead of silent ones: a `101` from a backend resets the stream,
  `CONNECT` over h2 answers `501`, and a body shorter than its declared
  `content-length` resets the stream instead of ending cleanly. Bounded by
  design: 128 concurrent streams per connection, 16 KiB DATA reads, capacity
  reserved before every frame. The h2 behaviour of the `h1 ⇄ h2` translation
  is verified over real sockets with a real h2 client (6 E2E journeys,
  including three streams that only finish if they advance together, chunked
  bodies with trailers, TLS `h2` ALPN and the truncation reset) and through
  the real binary with real `curl` clients (`HTTP/2 200` over h2c and over
  TLS, plus the same listener still answering HTTP/1.1). Design rationale in
  [ADR-0006](docs/adr/0006-http2-termination.md).

### Changed

- **The container image runs on Wolfi.** The runtime stage is
  `cgr.dev/chainguard/wolfi-base` pinned by index digest (ADR-0016) instead of
  `scratch`: 36 packages, **0 critical / 0 high** from Docker Scout on
  linux/amd64 and linux/arm64, and `docker exec … sh` works for operators. The
  binary is still a statically linked musl executable (the Dockerfile's `file`
  gate fails the build otherwise), it runs as 65532, and `config apply` still
  writes its state directory. The release workflow repeats the journeys on
  both architectures and promotes only the scanned digest.
- **HTTP/3 per-request cost cut by 60 % (B-H2, S-H3-01).** Profiling the
  released HTTP/3 artifact (`perf` on a DWARF build plus a counting-allocator
  build) put ~18 % of CPU in musl's malloc lock and ~11 % more in the kernel
  spinlock/futex path it drives, at **108 allocations and 44 KiB of zeroed
  memory per proxied request**. Three changes follow the measurement: the
  process uses **mimalloc** as its global allocator (ADR-0014), body-less h3
  requests relay the answer directly onto the stream (no relay task, no
  command channel, no timer per step) and answer chunks are read into
  exact-size `BytesMut`s instead of a 16 KiB zeroed scratch buffer plus a
  second copy, with a 16 KiB pipe instead of 64 KiB. Same host and generator,
  S-H3-01: 18 403.7 → **32 587.4 req/s** (+77 %), p50 3.26 → **1.73 ms**, CPU
  per request 205 → **88 µs**. The full 5×2 campaign re-measured 32 941.3 vs
  HAProxy's 49 279.1 req/s (**0.668×**, up from 0.341×), p99 5.42 vs 4.39 ms;
  **peak memory rose from 9.23 to 44.93 MiB** (mimalloc per-thread heaps, now
  above HAProxy's 32.55 MiB — the one metric that regressed) and S-H3-02 is
  unchanged (0.707×). Still classified **Worse**, not Comparable. Evidence in
  [v07-h3-profile.md](docs/evidence/v07-h3-profile.md), decision in
  [ADR-0014](docs/adr/0014-global-allocator.md).


- **`alpn = ["h2"]` is accepted on a `mode = "http"` listener and on a
  backend used by one.** v0.6.3 rejected both because the dataplane could
  neither serve h2 nor speak it; now it does both, so the gate no longer
  refuses a configuration that works. The CLI E2Es that asserted the
  rejections check the acceptance instead (real fixtures, exit 0, `config
  OK`), and the listener-side acceptance test is unchanged. An empty backend
  ALPN list keeps HTTP/1.1, exactly as before.

- **The release pipeline now re-pulls the published image and replays the
  journeys on it.** After promotion and the Docker Hub mirror, the workflow
  pulls `:<version>` from both registries on both architectures, asserts the
  pulled image is the scanned index, and runs `--version`, the `alpn = ["h2"]`
  rejection, `config apply` and live proxied traffic. A tag that resolves to
  the right digest is no longer the last word: the bytes users pull have to
  run. The step is exercised on the next tag; for v0.6.3 the same journeys
  were run by hand against the published artifacts.
- **Every release also ships the source tarball of the tagged commit,
  checksummed in `SHA256SUMS.txt`.** `eqproxy-<version>-src.tar.gz` is
  exported with `git archive` from the released commit, so only tracked
  files travel: the maintainer-local material (`ROADMAP EQPROXY/`,
  `SERVIDORES.md`, `.dockerignore`, `scripts/`) cannot leak into an asset.
  Before upload the export is asserted against the same commit (every
  workspace member plus `Cargo.lock` present, the `Cargo.toml` version is the
  released one, no local-only path) and the same commit yields byte-identical
  bytes, so re-running a tag refreshes the asset with the same digest. The
  four binary lines of `SHA256SUMS.txt` are written exactly as before and the
  tarball line is appended (five lines, verified with `-c` before upload), so
  no existing checksum changes.
- **The Scout report requirement is scoped to tag runs.** A manual
  `workflow_dispatch` dry run never reached the checksum steps: it demanded
  `SCOUT-<version>-linux-<arch>.md` that only a tagged, pushed image produces,
  and aborted right after assembling `dist/`. A dry run now assembles,
  exports and checksums (`dry run: no Scout reports expected`); a tag run still
  refuses to create a release without both reports.
- **Release pages carry only the notes of their own version.** The release job
  passed `CHANGELOG.md` whole to `gh release create/edit`, so every release
  page from v0.5.0 onwards also listed all previous releases: v0.6.3's page had
  45 201 characters of changelog, from v0.1.0 up. The notes are now extracted
  for the released version — heading, date and that section only, 3 678
  characters for v0.6.3 — and a tag whose version has no section fails the
  release instead of publishing a stale body. The published v0.6.3 page was
  corrected the same way.

### Fixed

- **An exchange that races the backend's GOAWAY is no longer answered with
  `502`.** When the peer announced GOAWAY while a bodiless request was being
  admitted, h2 could report the refused stream as `RST_STREAM(CANCEL)`
  instead of a GOAWAY error; EQProxy classified that as a protocol error and
  answered `502` on Linux (the macOS timing took the GOAWAY branch, so the
  suite passed there). The session now probes the h2 handle for the stored
  GOAWAY before admitting a stream and is retired when the peer already
  announced it; if the GOAWAY lands between the lookup and the admission, the
  exchange is moved to a fresh session, and a request that carried **no
  body** is replayed once when the race is lost on the wire. A body-carrying
  request is still never replayed. Reproduced on Linux against the real
  `h2::server` (`RST_STREAM(CANCEL)`, previously a deterministic failure) and
  verified with 5/5 single-journey runs, 3×13/13 for
  `e2e_backend_h2`, the whole `eqproxy-net` suite on Linux and
  `cargo test --workspace` on macOS (424 passed); details in
  `docs/evidence/v07-http2-session-lifecycle.md` §5.1.
- **A clean HTTP/3 close is no longer counted as a protocol error, and no
  longer floods the log (S-H3-02).** The h3 error alone does not say whether a
  peer ended the session normally, so EQProxy wrote
  `WARN [h3] HTTP/3 connection error … ApplicationClose: 0x0` for every
  connection a client closed the way RFC 9114 §8.1 describes and counted it in
  `h3_connection_errors`: a 10 s handshake run produced **13 859–15 123** such
  lines, one per handshake. `classify_h3_close` now reads the QUIC close reason
  kept next to the connection: `H3_NO_ERROR` or application code `0` (what
  aioquic and quic-go send) counts `h3_clean_closes` and logs nothing, while a
  protocol code, a transport error, a stateless reset or a timeout still
  counts `h3_connection_errors` and logs the cause — at both ends, the h3
  handshake and the session. The periodic line reads
  `h3[clean_closes=… connection_errors=…]`. Verified with 4 new unit tests
  (one close code at a time, the transport errors that must stay errors, and
  the two operator lines verbatim), 3 new dataplane E2E tests (application
  code `0`, `H3_NO_ERROR`, and a protocol-error close that still counts and
  logs while the listener keeps serving) and the release binary against
  `aioquic` 1.2.0: two clean closes leave **0** WARN, an
  `H3_GENERAL_PROTOCOL_ERROR` close leaves
  exactly **1**, and the proxy serves again afterwards
  (`h3[clean_closes=3 connection_errors=1]`). The S-H3-02 before/after
  campaign on `netcup-bench` (two amd64 images built from one tree, five
  repetitions each) measures **15 227 → 26 WARN lines** and **1.67 MiB →
  5.08 KiB** of log per run at the same offered load, i.e. the noise is gone;
  handshakes/s moved 1 251.5 → 1 331.7 (**+6.4 %**), which is inside the
  −4.4 % drift the HAProxy control shows on the same scenario and is therefore
  **not** claimed as a speedup. Evidence in
  [docs/evidence/v07-h3-close.md](docs/evidence/v07-h3-close.md).
- **Backend idle pool sized from the load actually in flight (S-H2-01).** The
  A16 pool kept at most 64 idle connections per server, so a workload with
  **400 streams in flight** parked 64 of them per wave and re-dialled the
  other 336: the S-H2-01 campaign measured **141 155 backend connections**
  (192.85 per 1 000 requests) against HAProxy's 6 106 (1.22), exhausted the
  ephemeral port range and answered **7 473 × `502`**. The cap now follows
  the peak of exchanges in flight on that server, reported by the balancer
  when a connection is borrowed (never at check-in, which would race a burst
  that is still starting), clamped between the previous 64 and **4 096**;
  the 60 s idle expiry is unchanged, so a burst's leftovers are released.
  A new dataplane E2E (`pool_sizing_keeps_a_400_stream_burst_without_churn`)
  drives 4 h2 connections × 100 streams against a keep-alive h1 origin that
  holds every request while a wave is open (so the 400 exchanges really are
  concurrent instead of depending on scheduling) and asserts that the first
  wave dials exactly 400, that the second dials **zero** new connections
  while reusing all 400, and that the origin accepts no new connection during
  the second wave; with the cap fixed at 64 it fails (wave 2 dials 336 more:
  736 vs 400).
  The S-H2-01/02 campaign was repeated with the new image on the same host:
  S-H2-01 **5 704.0 → 40 872.0 req/s** (0.099× → **0.742×** HAProxy), backend
  connections per 1 000 requests **192.85 → 0.55**, **7 473 → 0** `502`s, p99
  470.39 → 22.51 ms; S-H2-02 **0.975× → 1.081×** (still 1.24× the CPU and 3.2×
  the memory). Design in
  [ADR-0015](docs/adr/0015-backend-idle-pool-sizing.md), evidence in
  [docs/evidence/v07-h2-pool-sizing.md](docs/evidence/v07-h2-pool-sizing.md).
- **Keep-alive idle wait used the client header-phase bound.** A connection
  that had already served an exchange was closed after
  `client_header_timeout` (default 5 s) of silence even though
  `idle_timeout` (default 60 s) is the documented inactivity window: a client
  that kept a connection idle for 5 s lost it. The wait for the next request
  on a keep-alive connection is now bounded by `idle_timeout` and counted as
  `idle_timeouts`; the header phase of a new connection keeps its bound and
  still answers `408`. The hot-maps E2E test (a keep-alive connection held
  across a data swap) exposed this as a flake that became deterministic under
  load; it passes now because the product honours the documented window, not
  because the test was relaxed
  (`keepalive_wait_is_bounded_by_idle_timeout_not_the_header_one`).

### Documentation

- **HTTP/3 benchmarked against HAProxy 3.4.6 (S-H3-01/S-H3-02), with the
  loss published.** Both products served h3 on the same port, certificate,
  congestion controller and origin, on an idle Linux host, 5 repetitions
  each, raw data in `docs/evidence/v07-h3-bench/run-20261023T134656Z/`.
  EQProxy is **Worse** on both scenarios: S-H3-01 16 838.6 vs 49 323.8 req/s
  (0.341×), p50 3.58 vs 1.06 ms, 351 % vs 198 % of one core (5.2× CPU per
  request); S-H3-02 1 209 vs 1 637 handshakes/s (0.739×), p50 13.0 vs
  8.8 ms. Memory is lower (9.2 vs 32.7 MiB peak). The handshake path is
  single-core bound and every peer close logs a warning (13.9k–15.1k lines
  per 10 s run), both disclosed in `docs/evidence/v07-h3-bench.md`; no
  favourable scenario is omitted and no claim of parity is made.

## [v0.6.3] — 2026-10-21

Patch release closing the two defects found while measuring TLS parity: a
configuration that asked for HTTP/2 could pass the gate and then fail every
request, and the container had no writable state directory, so `config apply`
and `config rollback` always failed inside it. No wire behaviour of a valid
configuration changes.

### Fixed

- **`alpn = ["h2"]` / `["h2c"]` is rejected by the config gate instead of
  silently negotiating a protocol the dataplane cannot speak.** With
  `mode = "http"` rustls completed the handshake for h2, then every request
  failed (`curl` exit 52) while the proxy counters showed
  `client[accepted=0]`. The error names the field, the cause and the fix
  (`alpn = ["http/1.1"]`), with the file/line context of the other gate
  errors. `mode = "tcp"` is untouched: it relays bytes without parsing them,
  so an h2 hint there is a legitimate tunnel choice. A backend TLS entry is
  rejected only when an HTTP-mode listener routes to that backend, because
  that listener only ever sends HTTP/1.1 over the connection.
- **`config apply` and `config rollback` work in the published image.** The
  state directory defaulted to `./.eqproxy`, which is `/` in the container,
  and uid 65532 cannot write there: both commands exited 1 with
  `Permission denied`. The runtime stage now ships
  `/var/lib/eqproxy` owned by 65532 and sets `EQPROXY_STATE_DIR` to it, so the
  commands work out of the box; mount a volume on that path to keep history
  across container replacements. The image also exposes 8443, the port the
  documented TLS listener uses.
- **Reports no longer panic when the reader closes the pipe.** `println!`
  aborts on `EPIPE`, so `eqproxy config explain | head` (and any long report
  piped into `grep -q`, as the release script does) died with "failed
  printing to stdout: Broken pipe". Reports now go through a writer that
  treats a closed reader as success; the exit code stays 0.

### Documentation

- The Docker Hub page used the `0.6.1` tag in every example, named uid
  **65534** for a file-readability requirement when the image runs as
  **65532**, and did not mention the state directory or volume. All three are
  corrected and the page points at v0.6.3.
- The TLS parity report's note that `alpn = ["h2"]` "is accepted by the
  config gate" is now historical: v0.6.3 rejects it at validation time.
- **Erratum:** the v0.6.1 parity report labelled one column "glibc", but that
  column ran the release asset — which is a static musl build — inside Debian.
  Both sides were the same binary, so the report measured the image base and
  the user, not libc. The erratum is at the top of
  `docs/evidence/v0.6.1-parity/README.md`; its "no measurable cost" result
  stands for packaging only.
- TLS parity measured with **genuinely built glibc binaries** on both
  architectures (`docs/evidence/v0.6.2-tls-parity/`). Findings: ECDSA P-256
  termination works and is at parity on arm64 (−2.4 %, p 0.28) but the musl
  build is **20 % behind on amd64** under load (p 0.001) and **11 % behind with
  no TLS at all** (p 0.0001), so the gap is libc-general, not handshake cost;
  **TLS 1.2 sessions resume and TLS 1.3 ones do not** (no ticketer is
  configured, so no ticket is ever sent); and HTTP/2 does not exist, while
  `alpn = ["h2"]` was accepted by the config gate (v0.6.3 rejects it) and
  negotiates a protocol the proxy cannot serve (curl exit 52, zero accepted
  connections).
- The published Linux binaries are musl only, so the glibc build that carries
  the tier-1 performance claims is not the artifact users download. Shipping
  glibc variants is an open decision, not a claim.

## [v0.6.2] — 2026-10-20

Patch release with two goals: the image is now scanned **and** exercised on
both architectures before a release tag exists, and the two RustSec advisories
published after v0.6.1 (`webpki-roots` 1.0.9, `rustls-webpki` 0.103.15) are
fixed. No configuration key, wire behaviour or rule semantics changed.

### Changed

- **Docker Scout now gates both image architectures, before any release
  exists.** The image job built and scanned only `linux/amd64`;
  `linux/arm64` reached the registries unscanned. It now builds the
  multi-arch manifest once, pushes it under a throwaway
  `<version>-candidate` tag, records the index digest, scans **both**
  `linux/amd64` and `linux/arm64` (`docker scout cves --only-severity
  critical,high --exit-code`), runs the container E2E journeys
  (`--version`, `config validate`, live proxied traffic) on both
  architectures, and only then promotes that exact digest to `<version>` /
  `:latest` and mirrors it to Docker Hub — no rebuild, so the scanned bytes
  are the published bytes. The GitHub release job now `needs` the image job,
  so a release cannot be created next to an unscanned image, and the two
  `SCOUT-<version>-linux-<arch>.md` reports ship as release assets. A
  post-promotion step re-reads every published tag's digest and fails if it
  differs from the scanned one.

### Security

- `webpki-roots` 1.0.9 → 1.0.10 and `rustls-webpki` 0.103.15 → 0.103.16.
  RUSTSEC-2026-0381 (2026-10-19, "Bundled root certificates allow trust in
  distrusted emSign intermediates") and RUSTSEC-2026-0382 (2026-10-20,
  "Certificate verification may accept distrusted intermediates") were
  published after the v0.6.1 audit and turned the next `veyra audit` into
  REJECTED. The bump is the advisory's own fix, not a suppression: no test or
  check changed, `cargo fmt`/`clippy -D warnings`/`cargo test --workspace`
  (327 passed, 0 failed) still pass. **The published v0.6.1 binaries and image
  were built before the advisories and keep the old roots** — the fix ships
  with the next tag.

### Documentation

- README and the Docker Hub page now state what the artifacts already were:
  the `eqproxy-linux-amd64` / `eqproxy-linux-arm64` release binaries are
  **static musl** (no libc, no interpreter, runnable from `FROM scratch`),
  verified against the published v0.6.1 assets in
  `docs/evidence/release-v0.6.1-scout-both-arch.md`.

## [v0.6.1] — 2026-10-20

«Rules, routing and traffic», patch release. It closes every scope box that
v0.6.0 had postponed by owner decision: multi-certificate TLS per SNI, the
two Envoy rule actions (`hash_policy` and `request_mirror`), the native
filter equivalence table (B-E4) and the public JSON Schema with editor
autocompletion (Q1/CE1, which also completes CE8). The v0.6 roadmap now
reads 32/32 scope boxes and 6/6 version-gate criteria. No behaviour of an
existing deployment changes: every addition is opt-in and every new key is
rejected by the config gate when malformed.

### Added

- Multi-certificate TLS per SNI (B-I2/B-H10/B-E9; Envoy `filter_chains` per
  SNI, nginx multiple `ssl_certificate`): `[[listener.*.tls.certs]]` entries
  add `cert`/`key`/`names` to a listener. The `cert`/`key` pair of
  `[listener.*.tls]` stays the **default** certificate — it answers clients
  without SNI and names no entry claims, like nginx's default server — and
  each entry answers the names it declares: exact names first, then the
  longest wildcard, with `*.example.com` covering exactly one extra label
  (RFC 6125). Names are case-insensitive and tolerate a trailing dot; the
  config gate rejects an empty `names` list, a name claimed by two
  certificates, malformed labels, a wildcard that is not the leftmost label
  and IP literals (a TLS client never sends an IP as SNI, RFC 6066) — each
  error naming the field, the cause and a valid example. `config explain`
  lists the names of each listener (`sni=[…]`). The hot certificate reload
  path rebuilds the resolver, so the SNI set swaps in hot (verified: the
  same name answers with the previous certificate, then with the reloaded
  one, on the same listener). Verified end to end: unit tests for the name
  grammar and the resolver preference order, a dataplane E2E with real
  handshakes that records the presented leaf per SNI (exact, wildcard,
  two-label miss, unknown name, no SNI, case-insensitivity) and the real
  binary driven by
  `openssl s_client -servername … -showcerts` for both names plus the
  default fallbacks, with traffic through the SNI tunnel.
- Envoy rule actions `hash_policy` and `request_mirror` (B-H3), the last two
  pieces of the rule engine. `hash_policy = { key = "source" | "path" |
  "host" | "cookie:NAME" | "header:NAME" }` makes a `split` pick its target
  by **weighted rendezvous hashing** instead of the rotation: the same key
  keeps its target across requests and connections, the weight sets each
  target's share of keys, and removing a target only remaps the keys it
  owned (no state, no ring to rebuild); a request without the key falls back
  to the smooth weighted rotation. `request_mirror = { backend,
  percentage = 1..=100 }` sends a **copy** of the matching request to a
  shadow backend on a detached task — the client keeps the primary answer,
  a mirror that is down or slow changes nothing (`requests_mirrored`,
  `mirror_failures`, `mirror_skipped` in METRICS), the copy carries the
  same forwarded head (and body, up to a 256 KiB budget — larger is not
  mirrored and counted, never truncated). The config gate names field,
  cause and fix for a hash policy without a split, with fewer than two live
  targets or with an unknown key, and for a mirror to a missing backend,
  with a percentage outside 1..=100 or on a local action. `config explain`
  shows `(hash cookie:session …)` and `mirror 100% -> shadow`. Verified end
  to end: stickiness, spread and consistency under target removal, a real
  copy observed on the shadow socket, a dead shadow backend without client
  impact, and the same through the real binary.
- Public JSON Schema of the configuration (Q1/CE1): `eqproxy config schema
  [--output FILE]` prints or writes a draft 2020-12 schema generated from
  the same Rust types the parser deserializes (so it cannot drift from the
  accepted format), published as
  [`eqproxy.schema.json`](eqproxy.schema.json). `eqproxy.toml.example`
  starts with the `#:schema ./eqproxy.schema.json` directive, which gives
  Taplo/Even Better TOML users completion and inline validation — including
  `additionalProperties: false` (from `deny_unknown_fields`), so a typo is
  flagged before `config validate` rejects it. Three gates keep it honest:
  the generated schema must match the repository file byte for byte, the
  documented example must satisfy it (and the real gate), and a typo plus a
  numeric duration must be rejected by it.
- Filter equivalence table (B-E4) in [docs/equivalences.md](docs/equivalences.md):
  CORS, `ext_authz` and `rate_limit` mapped from Envoy, nginx, HAProxy and
  ingress-nginx to EQProxy, with the semantics that differ stated explicitly
  (fail-closed auth without `failure_mode_allow`, a per-instance token
  bucket, HTTP-only `ext_authz`) and what still needs WASM.

### Changed

- Container image runtime: `scratch` with a **static musl** binary instead of
  `debian:bookworm-slim`. Docker Scout scanned the previous image with 4
  critical + 13 high findings, every one of them in packages inherited from
  the Debian base (perl, util-linux, openssl, zlib) and none in EQProxy; the
  fix removes that surface rather than patching it: the image now carries
  **0 packages** (binary + `/etc/ssl/certs/ca-certificates.crt` only, 15.8 MB
  locally vs 164 MB), reports `0C 0H 0M 0L` and passes the non-root and
  copyleft policies. The builder stage fails if the binary stops being
  statically linked, and it now copies `eqproxy.schema.json` before compiling
  (`eqproxy-config` embeds it with `include_str!`, so the image build was
  broken by the Q1/CE1 increment and this fixes it).
- Release pipeline: the image is scanned with Docker Scout (`critical,high`,
  `--exit-code`) **before** the push, builds use `--pull` so the recorded
  base digest is current, and the pushed manifest carries provenance
  (`mode=max`) plus an SPDX SBOM.

### Verification (this release)

- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D
  warnings` (0 warnings) and `cargo test --workspace` green: 23 suites,
  327 passed, 0 failed, 2 ignored (the two Docker-gated harnesses, last
  measured 23/23 differential and 65/65 migration on the v0.6.0 tree; this
  patch does not touch those paths).
- `veyra audit . --profile standard`: ACCEPTED, plus the Rust Audit static
  scan and an EvoForge `mcp_submit_eval` on a real slice.
- Image scanned with Docker Scout **before** publishing (see the image
  section of the release evidence).
- Parity of the two runtimes measured on the released artifacts over both
  architectures and both transports (S-H1-04, 16 reps per cell): arm64 HTTP
  +1.6 % (p 0.51) and arm64 TLS +2.0 % (p 0.68) for the container, amd64 HTTP
  +6.2 % (p 0.062) and amd64 TLS +6.0 % (p 0.027), with p50/p95 within a few
  percent, RSS at parity (5.3–7.2 MiB both sides) and every response a real
  `200` in all 128 measured reps. The sign flips between campaigns, so the
  supported reading is "no meaningful regression", not "musl is faster".
  Report: [`docs/evidence/v0.6.1-parity/`](docs/evidence/v0.6.1-parity/README.md)
  (it also records the correction of the first version, which bind-mounted the
  glibc binary and produced virtiofs TLS outliers and a false −40 % RSS).

## [v0.6.0] — 2026-10-20

«Rules, routing and traffic» (Phase 4), complete: requests are routed by
typed rules, a request can be shaped on the way up and back, traffic is
balanced, split, limited, pinned and authenticated per rule, DNS changes
in hot, and migrations from the four reference implementations are
demonstrated case by case. The version gate closes with every criterion
measured (below). `v0.6.0-alpha` published the first slice of this same
phase; everything in the next section is part of this release.

### Added

- Typed routing rules per listener (B-H3/B-H4/B-N2/B-N3): ordered
  first-match-wins conditions — `host`/`host_prefix`/`host_regex`
  (case-insensitive, port-free), `path`/`path_prefix`/`path_regex`
  (literal, no normalization), `methods`, `headers`, `cookies` (RFC 6265),
  `map` (hot data, below), `ip` CIDR blocks — routing to exactly one action;
  the listener's `backend` is the default server when nothing matches.
- Rule actions (B-N5/B-I6/B-I11): `use_backend`, `split` (weighted
  traffic with smooth round-robin shares and `weight = 0` rollback),
  `redirect` (3xx with a `$host`/`$uri`/`$request_uri` template) and
  `direct_response` (local answer, no backend contacted), plus
  `rewrite.path_prefix_rewrite`/`host_rewrite`.
- Request and response header actions (B-N4/B-I4/B-E17): `set_headers`,
  `add_headers`, `del_headers`, `response_headers`, templated with
  `$remote_addr`/`$host`/`$scheme`; the `forwarded_headers` policy is
  applied last so a rule can never spoof it, and framing headers are
  rejected.
- Balancing (B-H5/B-N12/B-E6): `roundrobin`, `leastconn` (weighted
  least-connections with SWRR tie-breaking) and `slow_start` dynamic
  weighting that ramps a recovered server from ~0 to its weight.
- Source and cookie affinity (B-H8/B-N13/B-I8), bounded by construction
  (no stick tables): `mode = "source"` hashes the client IP, `mode =
  "cookie"` inserts a slot token re-issued only when stale.
- Canary and weighted traffic (B-I11; ingress `canary-weight`,
  `canary-by-header`, `canary-by-cookie`; Envoy `weighted_clusters`) and
  hot data maps (C10/PP-02): `[maps.*]` re-read on `reload_interval` and
  swapped atomically **without a config reload and without losing any
  other state**; a bad update is rejected once, the last good data keeps
  serving, `maps[reloads= failures=]` counts it.
- Per-rule rate limiting (B-N8/B-I7/B-E16): token bucket per client IP
  with explicit `429` + `rate_limited` counter, no network in the hot
  path.
- CORS and HSTS (B-I10): local preflight for `OPTIONS`
  (`204` + allow-methods/headers/max-age, the backend never sees it) and
  `access-control-*`/`vary: origin` on rule responses, with `"*"` +
  credentials rejected at the config gate.
- Per-rule authentication (B-N9/B-I9): `type = "basic"` against htpasswd
  (`$apr1$` pinned to `openssl passwd -apr1`, plain allowed, bcrypt/crypt
  rejected by name) and `auth-url` subrequests carrying the client
  headers and `X-Original-Method`/`X-Original-URL`, failing closed
  (`500` for a refusing auth service, `502` when it is down or times out,
  counted in `auth_denied`/`auth_service_errors`).
- Non-blocking dynamic DNS (B-H13/B-N18/B-E15): listeners bind and serve
  immediately whatever DNS does, unresolved slots answer an explicit
  `503` (counted in `no_available_server`), `resolve_interval` re-resolves
  and swaps addresses in hot keeping the last-known one on failure, with
  `dns[ok= failures= updates=]` in METRICS.
- WebSocket upgrades and `CONNECT` tunnels (B-H15/B-I18/B-E11) with
  per-direction idle timeouts, and PROXY protocol v2 send + autodetected
  receive (B-H9/B-E10).
- Timeouts per phase and direction (Q5/B-H11(p)/B-E12):
  `stream_idle_timeout`, `max_stream_duration` (total exchange cap,
  `504` when it fires), `request_headers_timeout`, each documented in
  `config explain` (`timeout_on_fire`).
- Migration matrix (v0.6 gate «migración demostrada»): `docs/migration/`
  holds the same demo deployment written in HAProxy 3.4, operator nginx,
  static Envoy 1.34 and ingress-nginx Kubernetes objects (plus the config
  the controller generates) and its translation to `eqproxy.toml`; the
  harness `eqproxy-cli/tests/migration.rs` runs all four originals in real
  containers next to the EQProxy binary and asserts **13/13 cases** on
  every implementation (**65/65 checks**, no exclusions), covering pool
  choice, canary by header/cookie, method routing, prefix rewrites,
  redirects, local answers and the default backend.
- `schema_version` compatibility policy (Q3, ADR-0002): the binary accepts
  `1..=SCHEMA_VERSION`, rejects unknown fields and versions outside the
  range by name, and version validation moves only with a declared
  transition.

### Changed

- Workspace version and the internal path-dependency pins move to
  `0.6.0` (the release tag must match the workspace version).
- `config validate`, `doctor`, `config explain` and the config gate now
  cover the rules, actions, maps, CORS, rate limit, auth, affinity and
  DNS fields, each error naming the field, the cause and a valid example.

### Fixed

- HTTP health checks complete at the HTTP message boundary (RFC 9112 §6)
  instead of waiting for the origin to close (`Content-Length`, chunked,
  `HEAD`/1xx/204/304 and close-delimited bodies), so a keep-alive origin
  no longer flaps a healthy server to `down`.

### Version gate (all criteria measured)

- Property-test corpus + live fuzzing of the rule evaluator: green
  (26,834 executions, 0 crashes).
- Differential corpus against HAProxy 3.4.6, nginx, the ingress-nginx data
  plane and static Envoy v1.34.2: **23/23 cases**, 0 exclusions
  (`cargo test -p eqproxy-cli --test differential -- --ignored`).
- Migration demonstrated: **13/13 cases × 5 implementations = 65/65
  checks** (`cargo test -p eqproxy-cli --test migration -- --ignored`),
  evidence in `docs/evidence/v06-migration/`.
- `config explain` explains the routing decision per rule; hung-DNS
  startup serves (or answers an explicit `503`); benchmarks S-H1-04/05 on
  amd64 and arm64 with raw data in `docs/evidence/v06-bench{,-arm64}/`.
- `cargo fmt --check`, `cargo clippy --workspace --all-targets` (0
  warnings) and `cargo test --workspace` green.

### Declared gaps (postponed by owner decision, 2026-10-20)

- `hash_policy` (consistent hashing / keyed sessions) and
  `request_mirror` → v0.6.x.
- Multi-certificate TLS per SNI (B-I2/B-H10/B-E9) → v0.6.x/v0.7.
- Public JSON Schema / editor autocompletion (Q1/CE1) → v0.6.x.
- The B-E4 native-filter equivalence table (CORS, ext_authz, rate_limit
  already exist under their own names) → v0.6.x.
- Map values are consumed through `equals` matching only (not as backend
  names or header values), and map files must be written atomically.

## [v0.6.0-alpha] — 2026-10-19

Prerelease slice of v0.6 «Reglas, enrutado y tráfico»: typed routing rules,
rule actions and the differential harness; superseded by **v0.6.0** above,
which carries the complete feature set. Published as a **prerelease** (the
`:latest` image tags kept pointing at v0.5.0).

### Added

- Typed routing rules per listener (B-H3/B-H4, first slice):
  `[[listener.*.rules]]` evaluates ordered, first-match-wins conditions
  per request — `host`/`host_prefix`/`host_regex` (case-insensitive,
  compared port-free), `path`/`path_prefix`/`path_regex` (literal,
  case-sensitive, no normalization: `/v1` also matches `/v10`),
  `methods` (case-sensitive tokens), `headers` (exact byte-for-byte /
  unanchored regex / presence, all ANDed) and `ip` (effective source in
  one of the CIDR blocks) — and routes the match to `use_backend`; the
  listener's `backend` remains the fallback when no rule matches. The
  semantics are defined once in `eqproxy-core::rules` and pinned by
  property tests and fuzzing (Q8: defined once, never silently changed).
- Actionable rule validation (Q1/CE1): a bad rule is rejected naming its
  field, the cause and a concrete valid example
  (`listener.web.rules[0].host_regex`); at most one host and one path
  variant per rule, and at least one condition is required (the
  catch-all case is the listener's default backend, not a rule).
- `config explain` traces routing per rule (H4): every rule with why it
  matched or not (`rule[0] "api": no match (host: expected …)`), then
  `route_decision` naming the chosen backend — never a bare backend
  without the path to it.
- Rule actions (B-N5/B-I6, second slice; Envoy `prefix_rewrite`/
  `host_rewrite`, `redirect`, `direct_response`): each rule carries
  exactly one action — `use_backend` (optionally with a
  `[listener.*.rules.rewrite]` subtable: `path_prefix_rewrite` replaces
  the rule's matched `path_prefix` in the forwarded target (literal;
  `""` strips it) and `host_rewrite` sets the upstream `Host`),
  `redirect` (that 3xx with `Location` rendered per request from a
  template with `$host`, `$uri` and `$request_uri`; statuses
  301/302/303/307/308) or `direct_response` (that status, `content_type`
  and `body`, served locally). The local actions never contact a backend
  and drain the request body to keep keep-alive aligned (else close);
  they are counted in the new `redirects_served` /
  `direct_responses_served` metrics. `config explain` reports each
  action (`redirect 301 -> "/new"`, `direct_response 200 …`,
  `use_backend … (rewrite: …)`) and labels local responses
  `no backend contacted`.
- Action validation (Q1): `rewrite` is accepted only on `use_backend`
  rules and needs the rule's `path_prefix`; redirect templates reject
  unknown `$…` placeholders; every error names its field
  (`listener.web.rules[0].redirect.status`) with a concrete example.
- Differential test harness for the v0.6 gate (declared corpus in
  `docs/differential-corpus.md`): the same 16 shared-semantics cases run
  against EQProxy (the built binary), HAProxy 3.4.6, the ingress-nginx
  data plane and static Envoy v1.34.2 in real containers, comparing the
  normalized status, `Location` and body. Run 2026-10-19: 16/16 cases
  agree across the four implementations
  (`cargo test -p eqproxy-cli --test differential -- --ignored`).
- Header cases in the differential corpus (the B-N4/B-I4 executable
  spec): `h1` XFF append, `h2` XFF/X-Real-IP anti-spoofing, `h4`
  X-Forwarded-Proto, `h5`–`h8` set/add/del-header on the way up and a
  response marker on the way back — each on an `append` and an
  `anti-spoofing` endpoint per implementation, with declared
  expectations. The client address is calibrated at run time (the
  `CLIENT` token) and comma-joined header values are normalized. Run
  2026-10-19: 23/23 cases agree across their applicable implementations
  — `h1`/`h2` (implemented)  agree on all four columns; `h4`–`h8` ran as spec ahead of the
  EQProxy implementation with `PENDING` skips, removed when the header
  slice landed in this release.

- Header actions and variables (B-N4/B-I4/B-E17; nginx
  `proxy_set_header`/`add_header`/`proxy_hide_header`, HAProxy
  `set-header`/`del-header`/`add-header`, Envoy
  `request_headers_to_add/remove`): per-rule `set_headers` (replace or
  insert), `add_headers` (append, keeping the client's), `del_headers`
  (remove before forwarding) and `response_headers` (on the response
  the client sees, proxied or local). Values are templates with
  `$remote_addr`, `$host` and `$scheme`, validated at the config gate
  (unknown placeholders and CR/LF rejected naming the field).
  Request-side actions require `use_backend`; the `forwarded_headers`
  policy is applied last and a rule can never override it;
  `content-length`/`transfer-encoding` are rejected (the proxy owns
  framing). `forwarded_headers` now also sets `X-Forwarded-Proto` to
  the client-facing scheme (a single-value header: replaced, never
  chained). `config explain` shows each action. Differential corpus:
  23/23 cases with all four columns asserted, 0 exclusions.
- Advanced balancing (B-H5/B-N12/B-E6, first slice) + slow start (B14):
  `balance = "leastconn"` (aliases `least_conn` (nginx) and
  `least_request` (Envoy `LEAST_REQUEST`)) is weighted
  least-connections — the pick minimizes `active exchanges / effective
  weight`, ties smoothed by the SWRR rotation. Slow start is the
  dynamic-weighting engine: with `slow_start = "30s"` (`"0s"` = off,
  maximum `"1h"`) the *effective weight* ramps linearly from ~0 to
  `weight` over the window after every transition to operational
  (startup or recovery after `rise`), so a cold or recovered server is
  never hammered with full traffic. The in-flight slot is taken under
  the same lock as the pick (no pick/lease race) and released by an RAII
  guard at exchange end. Out of this slice (explicitly open): `source`
  (≈ affinity `mode = "source"`), `uri`/`hdr()` hashing and consistent
  hashing (RING_HASH/MAGLEV). E2E over real sockets (leastconn routes to
  the idle server; a 2:1 weighted backend splits 4:2 in flight; the
  recovered server ramps and then gets exactly 1:1) and against the real
  binary (`run_leastconn_sends_new_requests_to_the_idle_server`,
  `run_slow_start_ramps_the_recovered_server_up`, plus the config gate:
  aliases accepted, `slow_start` bounded, unknown algorithms rejected by
  name).
- Non-blocking dynamic DNS (B-H13/B-N18/B-E15) + startup with hung DNS
  (CE7): `servers = [{ addr = "HOSTNAME:PORT" }]` are resolved in a
  background task started after `bind` — listeners serve from the first
  moment whatever DNS does, unresolved slots answer an explicit 503
  (counted in `no_available_server`) instead of blocking, and
  `resolve_interval` (default `"30s"`, `"0s"` = resolve once at startup,
  maximum `"24h"`) re-resolves periodically and swaps addresses in hot
  (nginx `resolver valid=` / Envoy `dns_refresh_rate` semantics; the raw
  DNS TTL is not visible through `getaddrinfo`). A failed, empty or
  timed-out round keeps the last-known address (nginx `valid=` /
  HAProxy `init-addr last`) and counts in `dns_resolution_failures`; a
  changed address restarts the health machine and the slow-start ramp.
  New `dns[ok= failures= updates=]` cluster in METRICS. E2E: hot
  re-resolution and hung DNS at dataplane level (injected resolver seam,
  never the request path) plus the real binary with the OS resolver (a
  broken `.invalid` name → immediate listener + counted 503; a
  `localhost` backend → traffic + periodic rounds counted). Limitations
  declared: multi-A records use the first address (nginx `server
  name:port` semantics; STRICT_DNS-style expansion is a gap); affinity
  tokens are stable slot indexes across re-resolutions.
- Canary and weighted traffic (B-I11; ingress-nginx `canary`,
  `canary-weight`, `canary-by-header`, `canary-by-cookie`; Envoy
  `weighted_clusters`): the `split` rule action fans requests out
  across backends by weight — smooth weighted round-robin with exact
  shares in rotation (3:1 = 3 of every 4 requests), deterministic per
  request order; `weight = 0` disables a target without touching the
  rest (canary rollback). Canary-by-header is a rule with a `headers`
  condition and canary-by-cookie a new `cookies` condition (RFC 6265
  pair parsing in the `Cookie` header: `;`-separated, pairs without `=`
  ignored, first occurrence wins, names case-insensitive; exact /
  unanchored regex / presence). `split` is mutually exclusive with the
  other actions; `rewrite` and header actions apply to the forwarded
  request whatever target wins. E2E against the real binary
  (`run_canary_split_routes_by_weight_with_header_and_cookie_overrides`:
  3:1 over 8 requests = 6:2, both overrides route 100 % to the canary,
  `config explain` shows `split [stable w=3, canary w=1]` and the
  cookie gate offline) and over real sockets
  (`split_traffic_shares_requests_by_weight_across_backends`,
  `canary_by_cookie_and_header_overrides_route_to_the_canary`, plus the
  weight-0 rollback). Selection is deterministic SWRR (documented
  difference: Envoy's `weighted_clusters` selects randomly).
- Hot data maps (C10/PP-02): named `key → value` tables consulted by
  the new `map` rule condition and updatable **in hot**. `[maps.*]`
  sections hold `file` maps (line format `key value`, `#` comments at
  line start, duplicate keys rejected; optional `default` like nginx
  `map`) or static inline `entries`; file maps are re-read every
  `reload_interval` (default `"5s"`, `"0s"` = load once) and the new
  data swaps in atomically **without a config reload and without losing
  any other state** — counters, buckets, pools and live connections
  survive (the PP-02 success criterion). A malformed or oversized
  update is rejected once (counted in the new `maps[reloads=
  failures=]` METRICS cluster) and the last good data keeps serving.
  The `map` condition selects its lookup key from the request
  (`key = "ip" | "host" | "path" | "method"`, or `header = "name"`) and
  matches on presence or `equals` (the mapped value). E2E against the
  real binary (`run_hot_maps_swap_under_traffic_without_config_reload`:
  a 100 000-entry map updated under traffic — the modified entries
  change, the untouched ones keep working, a held keep-alive connection
  survives the swap and METRICS shows `maps[reloads=1 failures=1]` with
  `cfg[reloads=0`) and over real sockets
  (`map_condition_consults_hot_data_and_swaps_in_hot`). Caveat: write
  map files atomically (write + rename) so the watcher never sees a
  torn file; map values are not yet usable as backend names or header
  values (only via `equals` matching).

### Changed

- HTTP listeners route each request through the listener's rule list
  before falling back to the default backend (TCP mode is unaffected).
- Repository layout (owner decision 2026-10-19): `scripts/` (release and
  benchmark harnesses) is maintainer-local and no longer published; the
  release pipeline is self-contained in `.github/workflows/release.yml`
  (it absorbed `scripts/release.sh`), so CI builds and verifies every
  artifact without the folder.

### Fixed

- HTTP health checks complete at the HTTP message boundary (RFC 9112 §6)
  instead of waiting for the origin to close: `Content-Length` bodies end
  at the declared length, chunked bodies at the terminal chunk,
  `HEAD`/1xx/204/304 carry no body whatever the headers announce, and
  only close-delimited bodies (no framing header) are read to EOF. A
  keep-alive origin that holds the socket open no longer times every
  check out and flaps a healthy server to `down` (interop pinned by E2E
  tests against never-closing origins, Content-Length and chunked, at
  library and real-binary level).

Verified against the built binary (E2E: multi-backend routing, rule
order, fallback and negative cases; the rewrite/redirect/direct_response
actions end to end and their actionable errors) with a property-test
corpus and a live fuzz target for the evaluator (26,834 executions, 0
crashes). The v0.6 benchmark campaign (S-H1-04/05, BENCHMARK_PLAN §3)
was repeated on the second supported architecture (linux/arm64,
oracle-quasar, 4 vCPU): S-H1-04's gaps replicate within noise (rps
ratio 1.150 vs 1.141 on amd64, e2e p95 1.38× vs 1.33×), while S-H1-05
narrows from 4.51× to 1.30× rps because HAProxy's S-H1-05 throughput is
host-dependent; EQProxy leads on both architectures and both scenarios
(raw data + cross-arch comparison in `docs/evidence/v06-bench-arm64/`).

## [v0.5.0] — 2026-10-18

«Operabilidad y confianza» (completa Phase 3). The two blocks that sat
under `Unreleased` (planned as 0.4.6 — hot reload and release
automation) fold into this release.

### Added

- HTTP health checks with `expect` matching (B-H6/B-N11/B-I19/B-E5):
  `type = "http"` with `http_path`, `http_method`, `http_host`,
  `expect_status` (ranges like `"200-299"`) and `expect_rstring`
  (regex over the body). One real exchange per probe with a hard
  timeout; E2E-verified (a backend answering 500 is marked DOWN and
  traffic moves to the healthy server).
- Passive failure detection (B-N10): with `passive = true` on the health
  check, live-traffic verdicts feed the same fall/rise machine —
  connect-phase failures and HTTP 5xx responses count as failures, other
  completed exchanges as success. Passive marks only apply when an
  active checker exists that can bring the server back (safe restart).
- Safe connect-phase retries and bounded backend queues (B-H7/B-E7):
  `retries` (extra dials, max 5) with the documented replay rule
  (idempotent methods only unless `retry_non_idempotent = true` opts in;
  the failed server is excluded from redials), and `maxqueue` +
  `timeout_queue` (never more than `maxqueue` waiters, never unbounded
  waits). A full queue is rejected immediately with 503 and an expired
  waiter with 503 — never a silent hang. Counters: `queue_full`,
  `queue_timeout`, `retry_attempts`.
- Incoming PROXY protocol v1 with an origin allowlist (B-H9/B-E10):
  `proxy_receive = true` + `proxy_allow = ["10.0.0.0/8", …]` turns the
  listener into a strict front door — non-allowlisted origins and
  malformed or timed-out headers are closed without a byte forwarded
  (`proxy_protocol_denied`, `proxy_protocol_invalid`). The claimed
  client address becomes the peer for logs, forwarded headers and
  outgoing PROXY.
- mTLS (A15): `client_ca` under `[listener.*.tls]` requires client
  certificates issued by that CA (verified E2E: no cert and foreign
  certs are rejected, the right cert round-trips).
- Forwarded headers (B-N4, first step): `forwarded_headers =
  "off" | "append" | "replace"` handles `X-Forwarded-For` /
  `X-Real-IP` on the forwarded copy of the head — `append` keeps the
  chain and grows it, `replace` drops spoofed hops. Off by default.
- Custom local responses (C9 minimal): `local_response` (status,
  content_type, body) serves the "no server available" class with the
  configured body; counted in `local_responses_served`.
- Hot certificates (D7): a reload now applies new TLS material on kept
  sockets (verified E2E: after rotation the old root fails and the new
  one works on the same socket), and the swap latency is measured and
  published (`cfg[… last_swap_us=N]`, PP-04/05 — measured, never
  assumed).
- `config explain` documents what each timeout does when it fires
  (Q4/H5/CE5): `timeout_on_fire` maps every phase to its client-visible
  outcome (408/502/504/close), plus the queue, retry and local-response
  policy of the backend.
- Soak harness (`scripts/soak.py`) with published budgets (BENCHMARK_PLAN
  §9): the real binary under sustained load with RSS/CPU sampled from
  `/proc`, and an honest verdict (no measurement, no PASS). The 24h gate
  itself passed on netcup-bench (2026-10-18): 17.28M requests, 0 errors,
  0 bad status, steady RSS 8.86 MiB (budget 64), peak 9.32 MiB (budget
  128), clean SIGINT shutdown (exit 0).

### Changed

- Keep-alive pool hardening (A16): before pooling, the connection is
  probed for EOF — a backend that closed (even without announcing
  `Connection: close`) is dropped instead of handed to the next
  exchange, which used to fail with 502 on its first write.
- Metrics snapshot rendering groups counters by failure origin
  (client/proxy/network/backend/phases; Q4/H5/CE5) with bounded
  cardinality (CE4: fixed counter set, no labels).

### Added (folded from the planned 0.4.6)

- Hot config reload (S-CFG-01): `kill -HUP` re-reads the config file and
  applies it to the running proxy. The candidate goes through the same
  gate as startup (parse + validate + resolve); a rejected one logs
  `config reload rejected` with the cause and the running config keeps
  serving (fail-closed). Accepted swaps match listeners by name: same
  name + address keeps the socket (no rejection window for new
  connections), missing addresses are bound before anything mutates
  (all-or-nothing), removed listeners stop, and established connections
  drain with the config they were accepted with. Counters never reset
  (PP-03) and the new `cfg[reloads=N reload_failures=N]` metrics group
  makes reloads alertable.

- Release automation (`.github/workflows/release.yml`): pushing a `v*`
  tag runs the exact `scripts/release.sh` stages on the runners that can
  execute them (macos-15 for darwin, ubuntu + containers for linux),
  E2E-verifies every artifact (real CLI journeys and live proxied
  traffic) before anything is published, then creates the GitHub release
  (binaries + SHA256SUMS + SBOM) and builds, verifies and pushes the
  multi-arch image to ghcr. `release.sh` gained stages (`darwin`, `linux`,
  `sbom`, `sums`, `verify-image`) so local runs and CI share one verified
  pipeline; the image artifact itself is verified (version, config gate
  and live proxied traffic through the container).

### Fixed

- Release-pipeline E2E backend no longer starts Python's `http.server`
  CLI: on Python 3.14 `HTTPServer.server_bind` resolves reverse DNS
  (`socket.getfqdn()`) between `bind()` and `listen()`, which hung on the
  macOS runners and left the probe bound but never listening. The
  verification backend is now a raw socket with zero name resolution,
  and the loopback wait in CI reports what actually blocked.

## [v0.4.5] — 2026-10-15

### Fixed

- HTTP/1.1 interim responses (1xx) no longer desync a keep-alive client or a
  pooled backend connection. Before, a `100`/`103` head from the backend was
  mistaken for the final response: the client saw the interim as its only
  answer and the real response stayed queued for the next exchange. Interim
  responses are now forwarded (RFC 9112 §6.2) and the loop keeps reading
  until the final message; a redundant backend `100` after the proxy's own
  is consumed exactly once. `101 Switching Protocols` is refused with 502
  (upgrade tunneling is unsupported) and 1xx floods are bounded (8 max).
- `Expect: 100-continue` deadlocked until the inactivity timeout: the client
  waited for an interim response that never came while the proxy waited for
  the body. The proxy now releases the client with a real `100 Continue`
  (RFC 9112 §10.1.2) once the request head has reached the backend.
- Unsupported `Expect` values are rejected explicitly with 417 instead of
  being silently forwarded (RFC 9112 §10.1.2). HTTP/1.0 requests ignore the
  `100-continue` expectation as the RFC requires.
- Malformed backend status lines (`HTTP/1.1 999 …`, `016`, …) are rejected
  with 502; status codes outside 100–599 were previously accepted.
- Backend bytes sent past the end of a response were silently discarded and
  the connection returned to the keep-alive pool, breaking the A16
  byte-alignment contract (the next exchange could consume the stale tail).
  The connection is now dropped instead of pooled, the bytes are never
  forwarded to the client, and the drop increments the new bounded
  `backend_connections_discarded` counter (metrics snapshot) so operators
  can alert on it (audit finding on the interim-response change; also
  reachable before it via `response_carry`).
- `100 Continue` is only generated when the request actually expects a body
  (a bodiless request with `Expect: 100-continue` gets no interim).
- Upstream failures are now diagnosable: invalid response heads, refused
  protocol switches (101) and interim floods log a WARN with listener,
  backend and peer (no secrets); pool drops are counted in the metrics
  (`backend_connections_discarded`).

## [v0.4.4] — 2026-10-15

### Added

- `eqproxy doctor [--config <file>]`: pre-flight environment diagnostics
  (Phase 3). With a config it gates exactly like `run`, then reports one
  `ok:`/`warn:`/`err:` line per check: a momentary TCP bind per listener
  (proves the port is free and permitted), the TLS state per listener
  (material already parsed by the gate), and the FD budget from SPEC §7.3
  and T07 (2 FDs per connection across all `maxconn` plus one per
  listener with 10 % margin, against the soft `NOFILE` limit; a short
  budget warns, never fails). Verdict line last (`doctor: PASS/FAIL` with
  counts); exit 0 unless the gate fails or any check errors. With no
  `--config`, environment only (FD limit + pointer to `--config`).
  Backend reachability is deliberately not probed: a down backend is not
  a config error, and dialing would pollute backends. New dependency:
  `rlimit` 0.10 (safe `NOFILE` reads; `unsafe` stays forbidden).

## [v0.4.3] — 2026-10-15

### Fixed

- `config apply` consumed `/dev/stdin` (or any pipe) on its first read
  and then failed gating on the empty second read. It now reads the
  candidate once and gates from those bytes (found by the Veyra audit's
  `apply-stores-first-configuration` scenario; no released file-based
  workflow was affected).
- Two Clippy lints in the new code (`collapsible_if` in history listing,
  `needless_borrow` in the SIGINT-shutdown test helper).

## [v0.4.2] — 2026-10-15

### Added

- `config apply` / `config rollback` (offline versioned state): `apply`
  gates the candidate exactly like `run` (load, validate, resolve; exit 1
  leaves the state untouched), pushes the previous `current.toml` to
  `history/` (capped at 32, oldest pruned) and installs the candidate via
  atomic rename; re-applying identical bytes is a no-op report.
  `rollback` re-gates the newest backup (relative cert paths resolve
  against the apply-time directory recorded in its header) and pops it
  into current, so walking back takes one rollback per apply. State lives
  in `./.eqproxy` (`EQPROXY_STATE_DIR` overrides it). Hot-apply to a
  running process stays pending (S-CFG-01).

### Changed

- Dependencies: `equivalent` 1.0.2 → 1.0.3 (transitive, semver-compatible).

## [v0.4.1] — 2026-10-15

### Added

- `config plan`: dry run of `run` — loads, validates and resolves (real
  certificate reads, address parsing, backend assembly), then reports the
  full activation inventory (listeners, timeouts, backends, servers)
  without binding or dialing. Exit 1 carries the same actionable errors
  `run` would fail with.

## [v0.4.0] — 2026-10-14

First distributable release: containers and binaries, English-only docs.

### Added

- Backend keep-alive pool (A16): per-server idle pool with a reuse-safety
  contract (clean exchanges only), reuse/dial counters.
- `config explain`: offline simulation of one routing decision (listener,
  backend, selected server with health state), no side effects (SPEC §8).
- `config diff`: offline comparison of two configurations (`+`/`-`/`~`
  vocabulary) for the pre-apply safety workflow.
- Official multi-arch container image (`docker/Dockerfile`, linux/amd64 +
  linux/arm64): locked release build, `debian:bookworm-slim` runtime as
  `nobody`, `ca-certificates` for `ca_file` against the system bundle.
- Reproducible release pipeline (`scripts/release.sh`): four binaries +
  SHA256SUMS + SBOM, every artifact E2E-verified before checksums are
  written.

### Changed

- **Documentation is English-only** from this release (code, messages,
  comments and all published docs). ADRs renamed to English slugs.

### Scope honesty

- This release is **not declared production ready** (Phase 9 gate pending):
  no hot config reload, no rollback, HTTP/1.1 + TCP only, no HTTP/2/3.
  The verified scope per phase is tracked in the maintainer's plan.

## [v0.3.0] — 2026-10-13

- Real HTTP/1.1 proxy with strict framing (smuggling rejected pre-backend),
  TLS termination and verified backend TLS, weighted round-robin, TCP health
  checks, PROXY v1 send, per-phase timeouts, framing fuzz corpus.

## [v0.2.0] — 2026-10-12

- Real minimal TCP proxy with validated TOML config, resource budgets,
  graceful shutdown, basic metrics.

## [v0.1.0] — 2026-10-12

- Research and architecture: SPEC, threat model, parity matrix, ADRs,
  benchmark plan.
