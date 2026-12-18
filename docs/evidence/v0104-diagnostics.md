# v0.10.4 — diagnostics: errors that teach (Roadmap 0.10.4, D-01…D-10)

Status: **CLOSED — D-01, D-02 and D-09 CERRADO** on the working tree after
the 2026-12-18 follow-ups (not committed, not tagged, not published:
publication needs the owner's authorization). Base revision `2fd7879` (`main`,
v0.10.3 published) plus the working-tree changes listed below. The roadmap
records **10/10** after the location criterion was clarified (§3.1): exact
`archivo:línea:columna` is required when the error corresponds to a directive
or value with a real source position; errors with no such position name their
available origin (CLI option/cause/fix, file, condition) without invented
coordinates. The final Veyra Proof and Rust Audit results in §9 were executed
on the final tree (2026-12-18); the earlier 2026-12-17/earlier-2026-12-18
runs are kept as prior evidence where relevant.

## 1. Artifact and gates

- Release binary on the final 2026-12-18 tree (after the wasmtime 50.0.5
  security patch): `target/release/eqproxy`, SHA-256
  `df3ff7acdbcaffab9ce8db79ca717b8bd5be4a7ec3744eb9ae17efd4fa4eaba0`
  (`cargo build --workspace --release`, exit 0); it supersedes the earlier
  follow-up binaries `74336246…e2d262`, `32ab6983…d2405700` and
  `f91a5667…7aaa2b`. It reports version `0.10.3`: the version bump, tag and
  release record are part of the publication procedure, which was **NOT
  EXECUTED** (no publication authorization).
- Final debug binary: SHA-256
  `05ccc0440d830281b3e1053a02227ad069da30bb2f9dc974bf49284659fe74fd`.
  The D-09 bind trace in [raw/bind-trace.txt](v0104-diagnostics/raw/bind-trace.txt)
  was taken earlier on 2026-12-18 with debug binary
  `1f6ab43de32287776537ac5c2745292958ca62ee0e9bdeb58ae3fc8f32d4ac49`; the D-09
  gate path was not modified by the D-02 follow-up, and per the owner's
  instruction D-09 was not re-run by routine. That trace is therefore prior-tree
  evidence for an unchanged path, not a trace of the final binary. Linux
  traces of the published `v0.10.4` release binaries were added on 2026-12-19:
  aarch64 on `oracle-quasar`
  ([raw/bind-trace-linux.txt](v0104-diagnostics/raw/bind-trace-linux.txt)) and
  amd64 on `netcup-bench`
  ([raw/bind-trace-linux-amd64.txt](v0104-diagnostics/raw/bind-trace-linux-amd64.txt)),
  both with `strace 6.8`; see §7.
- Working tree: the modified and new files listed by `git status --short`
  (including `docs/evidence/v0104-diagnostics/` raw runs and the local-only
  `scripts/evidence/0104-bind-trace/` harness); `git diff --check` exit 0.
- Gates on the final 2026-12-18 tree: `cargo fmt --all -- --check` exit 0;
  `cargo clippy --workspace --all-targets -- -D warnings` exit 0;
  `cargo build --workspace --release` exit 0. The full suite on the exact final
  tree is the final Veyra run's `cargo test --locked --workspace`: exit 0 —
  **55 targets, 1191 passed, 0 failed, 8 ignored** (the 8 ignored are the
  declared Docker/performance harnesses; transcript
  `raw/full-suite-final-test.log` (local-only transcript; `*.log` is ignored by the global gitignore),
  summary [raw/final-test-summary.txt](v0104-diagnostics/raw/final-test-summary.txt));
  an earlier local `cargo test --workspace --no-fail-fast` on the same
  tree before the two test-only stabilizations also reported 55 targets /
  1191 passed / 0 failed / 8 ignored. The final nextest run: **1191 run / 1191
  passed / 8 skipped**.
  Earlier same-day transcripts are kept: 55 targets/1188 passed
  (`raw/full-suite-followup-test.log` (local-only transcript))
  and the 2026-12-17 54 targets/1184 passed
  (`raw/full-suite-test.log` (local-only transcript)).
- **Dependency security patch (2026-12-18):** the first Veyra final-tree run
  (`20261218T154726Z`) was **REJECTED** because three RustSec advisories
  published 2026-12-17 affect wasmtime 50.0.4 — RUSTSEC-2026-0691,
  RUSTSEC-2026-0692, RUSTSEC-2026-0693 (fixed in >=50.0.5) — and cargo-deny
  reported their vulnerability entries. `Cargo.lock` was updated to wasmtime
  50.0.5 with its cranelift 0.137.5 / wasmtime-internal 50.0.5 ecosystem (no
  `Cargo.toml` or product-version change). After the patch `cargo audit` exits
  0 and `cargo deny check` reports `advisories ok, bans ok, licenses ok, sources
  ok`; the full suite (1191) and release build were re-run on the patched tree.
- **Test-only stabilization for coverage/nextest (2026-12-18):** (a)
  `eqproxy-net/src/health.rs::check_task_marks_server_down_and_up_again`
  replaced a fixed 150 ms sleep before asserting a dead server drops with a
  bounded (3 s) wait loop for the state transition; (b) the shared
  `http_listener_cfg` helper in `eqproxy-net/tests/e2e_http1.rs` raised its
  test connect timeout from 2 s to 5 s after a live loopback connect missed the
  2 s bound under `cargo llvm-cov nextest`. Neither changes production code or
  weakens an assertion (the dead server must still drop; the 1xx/keep-alive
  semantics are unchanged). The relevant tests were re-run: health test passes
  under cargo test and full nextest (1191 passed); `e2e_http1` 31 passed. The
  rejected/aborted Veyra runs and their diagnoses are in §9.
- The release binary's explain/diff/validate/import raw outputs in
  [raw/explain-m1.txt](v0104-diagnostics/raw/explain-m1.txt) and siblings were
  regenerated with the final release binary.
- Rust Audit gate: see §9 (final-tree result below).
- Veyra Proof: see §9 (final-tree result below).

## 2. D-01 — `config explain` names the decision and its source

`eqproxy config explain` evaluates rules in order and stops at the first
match, prints each evaluated rule with its failed predicate and
`[source: archivo:línea:columna]`, and names the winning rule or fallback with
the backend/pool and server.

**Same evaluation as the dataplane (2026-12-18 follow-up).** The traffic path
`ResolvedListener::decide_routed` (`eqproxy-net/src/proxy.rs`) selects
`ResolvedListener::first_matching_route` (`routes.iter().position(|route|
route.rule.matches(facts))`); `Rule::matches` and `Rule::explain` are now one
shared `Rule::evaluate` (`eqproxy-core/src/rules.rs`), conditions ANDed in rule
order with a reason built only for the requested explanation. `config explain`
and `config diff --journey` (`trace_routes` in `eqproxy-cli/src/main.rs`) call
the same `first_matching_route` for the winner and `Rule::explain` only for the
failed predicates of rules evaluated before it, so there is no copied
condition or first-match evaluator left in the diagnostics. The server/pool
line remains a throwaway-balancer simulation and is labelled as such; live
health, drain and rotation state are not presented as a real pick.

Release-binary journeys against `docs/migration/eqproxy.toml` (`--listener web`):


| Journey | Request | Winning rule (line) | Backend |
|---|---|---|---|
| m1 | `GET /` host `shop.example.com` | `shop` (97) | `web` |
| m2 | `GET /api/x` host `shop.example.com`, `Cookie: canary=on` | `canary-cookie` (63) | `canary` |
| m3 | `GET /` host `shop.example.com`, `X-Canary: on` | `canary-header` (69) | `canary` |
| m12 (no match) | `GET /x` host `other.example.com` | default backend `fallback` (114) | `fallback` |

Raw outputs (release binary):
[raw/explain-m1.txt](v0104-diagnostics/raw/explain-m1.txt),
[raw/explain-m2.txt](v0104-diagnostics/raw/explain-m2.txt),
[raw/explain-m3.txt](v0104-diagnostics/raw/explain-m3.txt),
[raw/explain-m12.txt](v0104-diagnostics/raw/explain-m12.txt).

Tests: `eqproxy-cli/tests/config_diagnostics_e2e.rs::explain_migration_journeys_name_the_rule_location_and_backend`,
`explain_json_matches_the_trace_and_round_trips`; the shared engine is also
exercised by the real-traffic test
`run_routes_by_rules_first_match_wins_with_default_fallback` (same rules
proxied over real sockets and explained offline). Unit goldens:
`explain_report_golden_is_stable_with_locations`,
`explain_report_golden_fallback_states_the_default_backend_location`.

**Differential proof on the migration journeys (2026-12-18)** —
`eqproxy-cli/tests/explain_traffic_e2e.rs`,
`explain_agrees_with_real_traffic_and_route_metrics_on_migration_journeys`:
the real binary runs the corpus adapted only for the isolated environment
(loopback ephemeral listener/admin, real HTTP origins for the six backends,
`[metrics] detailed = true`; every rule, order, host, path, cookie, header and
rewrite is the corpus text). For m1, m2, m3 and m12 it checks: the real
proxied response body (web / canary / canary / fallback); the real detailed
route metric `eqproxy_route_requests_total{listener="web",route="<rule>"}`
increments only for the expected rule — m2 and m3 reach the same `canary`
backend, so the metric attributes `canary-cookie` vs `canary-header` instead
of relying on an identical body; the offline `config explain` names the same
winning rule/backend (and for m12 the default backend with its table
location); the next request's metric deltas exclude other rules. The 55-target
run (1188 passed) includes it. Fallback action/location assertions (text and
JSON): `explain_fallbacks_name_action_and_location_for_default_response_and_redirect`,
`explain_default_backend_fallback_names_backend_location` (listener table line
for `default_response`/`redirect`, `[backend.<name>]` line for the default
backend).

## 3. D-02, D-07, D-10 — error contract, exact locations, stable codes, goldens

- `docs/config-errors.md` publishes the contract: `archivo:línea:columna`,
  field path, stable `E_*` code, cause, example, the `schema_version` policy
  (accepted `1..=SCHEMA_VERSION`; N-1 accepted when a newer schema exists;
  invalid 0; newer rejected), the JSON shape and the breaking-change rules.
- Schema/semantic errors get their location from `SourceMap` over the TOML
  text (exact key or table line+column; longest resolvable prefix for inline
  arrays/tables).
- **Resource resolution errors (2026-12-18 follow-up).** Certificates, keys,
  CAs, map files, error-page files, admin secret files and the access-log
  destination are read after semantic validation and before any listener
  socket. `resolution_config_error` in `eqproxy-cli/src/main.rs` turns a
  resolver failure that begins with its field path into the same `ConfigError`
  using `SourceMap`: `archivo:línea:columna`, field, code of the field family
  (`E_TLS`, `E_MAP`, `E_ERROR_PAGES`, `E_ADMIN`, `E_ACCESS_LOG`, `E_ACME`,
  `E_BACKEND`, `E_LISTENER`, `E_GLOBAL`), cause naming the affected resource and
  OS error, and a copy-ready example. This applies in text and `--json` for
  `validate`, `explain`, `plan`, `run`, `diff --journey`, offline `apply`, hot
  reload when its source text is available, `rollback`, `doctor` and
  `healthcheck`. A resolver message without a field path keeps its plain
  operator text; no location is invented. Example:
  `configuration error in eqproxy.toml:7:1 — field \`listener.web.tls.cert\` [E_TLS]: "/nonexistent/cert.pem": could not read /nonexistent/cert.pem — No such file or directory (os error 2)`.
- Import errors carry `ImportError::location` (`line`, `column`) for nginx
  tokenizer/parser/include, Caddy/Caddy-JSON, serde_json and YAML, rendered as
  `input:line:column`. **YAML columns recovered (2026-12-18 follow-up 2):**
  the block reader tracks indentation and block-value offsets, and the flow
  splitter now returns each part's byte offset inside its collection so nested
  sequences/mappings propagate the original column. Every YAML error tied to a
  value reports its exact 1-based Unicode character column: nested flow map
  missing a colon, unclosed nested flow map, unterminated quoted string,
  unsupported escape (the backslash), anchors, block errors; quoted strings,
  Unicode before the failure and errors on later lines are covered. Columns
  reset at each line and count source characters, not bytes. Example:
  `error: /tmp/bad-nginx-0104.conf:3:5 is not a convertible nginx configuration: sintaxis nginx: la directiva «listen» no termina en «;» antes de «}»`.
- The ten-case table with real copied messages is §6 of
  `docs/config-errors.md` (unknown key, wrong type, dangling backend,
  unreachable rule, TLS without certificate, negative `maxconn`, duplicate
  `map` key, future `schema_version`, duplicate listener address, rule
  without action); every message names its line.
- Tests: `eqproxy-config/tests/error_messages.rs` (12 golden tests assert
  the exact displayed message, including code/field/line/column),
`eqproxy-config/tests/config_errors_contract.rs` (documented codes == emitted
  constants, every used code declared and documented, `schema_version`
  policy, golden table completeness),
`eqproxy-config/tests/import_error_location.rs` (8 tests: nginx line/column,
  include positions, Caddy/JSON, YAML block exact columns
  (`yaml_block_errors_report_exact_columns`), YAML nested-flow exact columns for
  missing colon/unclosed map/unclosed quote/bad escape/Unicode/later line
  (`yaml_nested_flow_errors_report_original_columns`), `location: None` only
  for errors without a source position (`errors_without_a_known_position_leave_location_none`),
  corpus unaffected, JSON serialisation);
  `eqproxy-cli/tests/static_gate_e2e.rs` (6 tests) checks the located
  certificate/map-file resolution errors in `run` and
  `resolution_errors_carry_file_line_and_json` checks `validate --json`
  (`code=E_TLS`, file, line 7, column 1, field, cause, example).
  `eqproxy-cli/tests/config_diagnostics_e2e.rs` adds
  `import_json_reports_nested_flow_yaml_line_and_column` (real binary, text
  `input:1:24` and JSON `line:1, column:24`) and
  `cli_option_error_names_option_cause_and_fix_without_location` (option,
  cause and example in text/JSON; `file/line/column/field/code` null).

### 3.1 D-02 state: **CERRADO** with the clarified location criterion

The ten representative error cases of the acceptance (D-02/D-10) all carry
`archivo:línea:columna`, field, cause and example, in text and JSON; schema,
semantic, resource-resolution and import errors tied to a directive/value all
name their source position now: import YAML nested flow is fixed (exact line
and column for nested maps/sequences, quoted strings, Unicode text, bad
escapes and later lines), and resource-resolution errors (certificates, keys,
CAs, maps, error pages, admin/access-log files) carry the directive location
and code.

**Criterion clarified in `docs/config-errors.md` §1.3 and in the roadmap:**
exact location is required whenever the error corresponds to a directive or
value with a real source position. When no such position exists — a CLI option
selection error, a file read/write error, a source that produced no listener,
or an internal consistency check — the error must identify its available
origin without fabricating coordinates: option name + cause + solution, file
path, or condition; `location` stays `null` (`errors_without_a_known_position_leave_location_none`;
`cli_option_error_names_option_cause_and_fix_without_location` checks the CLI
frame and JSON shape). Those are not directive/value errors and are not
treated as missing positions. With that clarification D-02 and the roadmap are
**CERRADO / 10/10**.

**Follow-up verification (2026-12-19).** The release record had an obsolete
sentence claiming the YAML nested-flow column stayed `null`; it was corrected
in `docs/release-0.10.4.md` and `docs/production-verdict.md`. On tag code the
test `yaml_nested_flow_errors_report_original_columns` passes (7 cases,
including `1:24` for a map inside a sequence). The published `v0.10.4`
`eqproxy-linux-arm64` binary (SHA-256 `8e63cabc…`) reports
`error: /tmp/d02-a.yaml:1:24 …` for `root: { a: [x, { b: y, c }] }` and
`error: /tmp/d02-b.yaml:1:20 …` for `clave: [{ ñ: "ok", 错误 }]`; with `--json`
the error carries `"line": 1, "column": 24`. No case was found in the tag where
a YAML nested-flow parse error with a recoverable position returns a `null`
column (`YamlError` stores `column: usize` and envoy/ingress/traefik attach
`Some(err.location())`), so no code change was needed.

## 4. D-03 — unreachable rules and disabled split targets

`check_rule_shadowing` in `eqproxy-config/src/validate.rs` warns when a later
rule is provably subsumed by an earlier one (first match wins), naming both
rules and their `archivo:línea`, and warns when a split target is left at
weight 0 (disabled). The implication check is conservative: it covers host
(exact/prefix/regex), path (exact/prefix/regex), `not_path_prefix`, methods,
headers, cookies, IP CIDR containment and map conditions; unprovable overlaps
stay silent. A split target with weight 0 is explicit in the schema (0 =
disabled), so the warning explains it is left without traffic and how to
re-enable it; all-zero splits remain the `E_SPLIT` error.

Tests in `eqproxy-config/src/validate.rs`:
`identical_rule_condition_is_reported_unreachable_with_both_lines`,
`broader_earlier_rule_shadows_a_narrower_later_rule`,
`narrow_before_broad_is_not_shadowed`,
`cookie_and_header_rules_do_not_shadow_each_other`,
`split_target_with_zero_weight_warns_as_disabled`,
`migration_corpus_produces_no_shadowing_or_zero_weight_warnings` (the
migration corpus produces zero shadowing/weight-0 warnings; its pre-existing
cleartext-listener warning remains).

## 5. D-04 — `config import --explain` traces every walked directive

`Outcome.trace` (`Trace { walked, entries }`, each entry `{context,
directive, severity, units, message}`) is built from the same notes the report
renders; `Conv::note` is the only writer of both the note list and `walked`,
and `check_trace` refuses to return a trace whose units do not cover every
walked unit or whose entry lacks a reason. Text `--explain` prints
`[severity] context: directive -> message` after the verdict; `--json`
embeds the trace object.

Corpus coverage (`walked` = source units; `seen` = distinct occurrences):
nginx.conf 36/33, haproxy.cfg 30/29, ingress.yaml 19/19, envoy.yaml 39/39,
ingress-nginx-generated.conf 42/39 (raw trace in
[raw/import-explain.txt](v0104-diagnostics/raw/import-explain.txt) and
[raw/import-json.json](v0104-diagnostics/raw/import-json.json)).

Tests: `eqproxy-config/tests/import_trace.rs` (5 tests: stable labels,
corpus coverage and counts, wrappers share the trace, degraded directives
keep label+reason, multi-unit notes carry units) and
`eqproxy-cli/tests/config_diagnostics_e2e.rs::import_json_exit_codes_and_trace`,
`import_explain_prints_the_trace_after_the_verdict`.

## 6. D-05 — a failed apply leaves a consultable trail

`eqproxy_config_apply_total{result="ok|invalid|rejected|precondition"}` is
exported by `/metrics` (all four series at 0 on a fresh process, monotonic,
independent of `config_reloads`). `GET /api/v1/status` carries `config_apply`
with `serving_previous`, `last_result`, `last_failure {code, message,
seconds_ago}` (retained as history after a later success) and `totals`. The
single `ConfigApplier` records exactly one result per handled message
(admin PUT, certificate reload and SIGHUP) and logs an invalid candidate once;
swap rejections are logged by the dataplane.

Binary E2E (`eqproxy-cli/tests/apply_observability_e2e.rs::failed_apply_is_observable_and_keeps_serving_the_previous_config`, 1 passed):
real origin, real proxy/admin sockets, invalid full reload -> 400
`invalid_config` naming `eqproxy.toml:6:1`, traffic still served by the
previous generation, `/metrics` shows `invalid=1`, status shows
`serving_previous=true` with cause; invalid `PUT` backend -> 400, still
serving; valid reload with a new `/new` rule -> 200 `new-config`, status
`serving_previous=false`, `ok=1`, `invalid=2`; stale `If-Match` -> 412 counted
as precondition and not a failed apply; SIGTERM exits 0.

Library/integration tests: `eqproxy-net/src/apply_state.rs` (7 unit tests),
`eqproxy-net/tests/apply_state.rs` (6 tests over a real bound loopback admin
plane, concurrency and exact JSON keys), `eqproxy-net/src/admin.rs`
`status_exposes_config_apply_null_without_an_applier`,
`status_and_metrics_show_a_failed_then_successful_apply`, and
`eqproxy-core/src/metrics.rs` `prometheus_exports_all_four_config_apply_results`,
`config_apply_counters_are_monotonic_and_independent`.

## 7. D-06, D-08, D-09 — traffic diff, JSON, static gate

**D-06** — `config diff` keeps the legacy difference lines and adds a
traffic section (rules added/removed/changed with conditions/action/rewrite/
headers, split weight-only changes, backends referenced_by/servers/weights/
TLS, limits/timeouts) plus `--journey` classifications computed by the same
`trace_routes` engine as explain. Release-binary diff of the v0.9.5 migration
fixture (copy of `git show v0.9.5:docs/migration/eqproxy.toml` in
`eqproxy-cli/tests/fixtures/migration-v095.toml`) against the current
`docs/migration/eqproxy.toml`: added rule `tls-origin`, added backend
`tls_origin` with `verify: true -> false`, and m1/m2/m3 all **unchanged**
(rule `shop`/`canary-cookie`/`canary-header`). Raw:
[raw/diff-journeys.txt](v0104-diagnostics/raw/diff-journeys.txt). Tests:
`diff_v095_to_migration_classifies_three_journeys_unchanged`,
`diff_v095_to_migration_json_lists_traffic_changes`,
`diff_reports_a_weight_only_split_change`,
`diff_rejects_an_invalid_side_and_a_malformed_journey`.

**D-08** — `--json` on `config validate`, `explain`, `diff` and `import` emits
one object on stdout (`schema_version: 1`, `command`, `ok`, command fields;
errors use the flat `code/file/line/column/field/cause/example` shape) while
exit codes stay `validate` 0/1, `explain` 0/1, `diff` 0/1, `import` 0/2/1.
Published: `docs/config-json.md`, `docs/config-json.schema.json` (draft
2020-12, 1399 lines). Raw invalid validate:
[raw/validate-json-invalid.json](v0104-diagnostics/raw/validate-json-invalid.json).
Tests: `validate_json_reports_ok_errors_and_exit_codes`,
`json_schema_covers_every_emitted_top_level_key`,
`explain_json_matches_the_trace_and_round_trips`, plus the import JSON test.

**D-09** — order verified in the real binary: `run` parses and validates
(`load_and_check_with_source`), then `gate(..., GateMode::Serve)` performs the
access-log open, ACME runtime build, `resolve_with` (certificate/key/CA and map
file reads) and `resolve_admin`, and only after that calls
`bind(listeners, ...)` and later `admin::bind` (`eqproxy-cli/src/main.rs`).
Every statically detectable failure returns before the `bind` call; the
`doctor` probe bind is a separate, intentional command after its gate, not
`run`. DTrace was unavailable on this host (SIP: "DTrace requires additional
privileges"), so the observation used an equivalent real-process mechanism: a
Mach-O `__DATA,__interpose` library (local-only
`scripts/evidence/0104-bind-trace/bindtrace.c` + `run_cases.py`) that logs
every libc `bind`/`listen` call of the real binary. Raw output:
[raw/bind-trace.txt](v0104-diagnostics/raw/bind-trace.txt).
The valid two-listener control records **4 events**: `bind`+`listen` for
`127.0.0.1:62274` (dataplane) and `127.0.0.1:62275` (admin), matching the two
announced addresses, exit 0 and port released afterwards. Each of the five
static failure cases — unreadable certificate, duplicate listener ports,
dangling backend, empty map without default and missing map file — exits 1
with its located actionable error (`unreadable-cert` at `…:7:1`, E_TLS;
`missing-map-file` at `…:14:1`, E_MAP; etc.), records **0 bind/listen events**
during execution, and leaves the configured port bindable. Only the two
configured listeners appear in the valid run, so no unrelated socket is
confused with them. Tests: `eqproxy-cli/tests/static_gate_e2e.rs` (6 passed):
`unreadable_tls_certificate_fails_before_serving`,
`duplicate_listener_ports_fail_with_file_line_and_cause`,
`dangling_backend_reference_fails_with_file_line_and_field`,
`empty_map_without_default_fails_with_file_line_and_field`,
`missing_map_file_fails_before_serving`,
`resolution_errors_carry_file_line_and_json`; certificate and map-file cases
now assert `archivo:línea:columna`, field, code and cause. Port-released-after-
exit remains an additional assertion, not the proof of "never opened".

**Linux trace (follow-up 2026-12-19).** On `oracle-quasar` (aarch64, Ubuntu
24.04, kernel 7.0.0-1013-oracle) with `strace 6.8` (`strace -f -e
trace=bind,listen -o strace.log <binary> run --config eqproxy.toml
--metrics-interval 1h`), the published `v0.10.4` release asset
`eqproxy-linux-arm64` — SHA-256
`8e63cabc182b4998d9937430440f37b2c78279aa51ca3cbb6da920b7c0de7e7d`, matching
`SHA256SUMS.txt` — was exercised with the same valid control and five invalid
cases ([raw/bind-trace-linux.txt](v0104-diagnostics/raw/bind-trace-linux.txt),
local-only harness `scripts/evidence/0104-bind-trace/run_cases_linux.py`).
Valid control: exit 0, **4 syscalls** (`bind`+`listen` on `127.0.0.1:55579`
and `127.0.0.1:33713`), port released afterwards. Each invalid case: exit 1,
the located actionable error (`…:7:1` E_TLS; `…:6:1` E_LISTENER_ADDRESS;
`…:5:1` E_BACKEND; `…:14:1` E_MAP twice), **0 bind/listen syscalls**, and the
configured port bindable after exit. Overall: OK.

**Linux trace — amd64 (follow-up 2026-12-19).** On `netcup-bench` (x86_64,
Ubuntu, kernel 6.8.0-147-generic) with `strace 6.8`, the published `v0.10.4`
release asset `eqproxy-linux-amd64` — SHA-256
`f33fa9245acba5b56efae7f359e4348e4efe64849848dbff17d68e597d10ecd8`, matching
`SHA256SUMS.txt` — was exercised with the same harness and cases
([raw/bind-trace-linux-amd64.txt](v0104-diagnostics/raw/bind-trace-linux-amd64.txt)).
Valid control: exit 0, **4 syscalls** (`bind`+`listen` on `127.0.0.1:40415`
and `127.0.0.1:56723`), port released afterwards. Each invalid case: exit 1,
the located actionable error (`…:7:1` E_TLS; `…:6:1` E_LISTENER_ADDRESS;
`…:5:1` E_BACKEND; `…:14:1` E_MAP twice), **0 bind/listen syscalls**, and the
configured port bindable after exit. Overall: OK.

## 8. Audits and memory

- **Rust Audit** (leg 2): `bash .github/scripts/rust-audit-gate.sh` — see §9
  for the executed verdict and report path.
- **Veyra Proof** (leg 1): `veyra audit . --profile standard` — see §9.
- **Hindsight** (memory read): `hindsight-recall --area
  config,import,admin,metrics,explain,error,migration,cli --kinds
  lesson,discarded,env,fix,decision,evidence --check-tree` returned exit 2
  ("sin memorias en el banco eqproxy para el área …"): the bank answered and
  had no prior notes for these areas, so recall is **NOT EXECUTED** (empty
  bank); no note was applied or superseded. The closing note is written at
  the end of the increment (see §9).

## 9. Audit results (executed)

### 9.1 Final tree (2026-12-18)

- **Leg 2 — Rust Audit** (`bash .github/scripts/rust-audit-gate.sh`): **exit 0,
  PASS** — `6 high finding(s) exactly match 6 reviewed high occurrence(s); 0
  new, 0 extra, 0 stale` (raw log:
  [raw/rust-audit-final-gate.txt](v0104-diagnostics/raw/rust-audit-final-gate.txt)).
  Report: `report/rust-audit-20261218-185049.md`; not-executed report:
  `report/not-executed-2026-12-18.md` (both local-only under `report/`).
  Summary: critical 0, high 0 after the versioned baseline, medium 663, low
  186; the report lists 848 findings absent from the deliberately small
  baseline (all non-gating heuristics). The six raw highs are the baseline's
  reviewed false positives and none was added by this increment: R20 `pprof`
  in `Cargo.toml` (real crates.io package, optional behind the profile
  feature); R21 `eqproxy-cli/build.rs` and `eqproxy-net/build.rs` (each runs
  the checked-in local `gen-test-certs.sh` into `OUT_DIR`, returns before it
  for release builds, no network); R18c `rustc_ast` and R18a
  `rustc_errors`/`rustc_lint` in `lints/eqproxy-lints` (compiler-sysroot
  crates under `rustc_private`, not crates.io dependencies). The findings in
  the new files are medium/low static heuristics (test time/sleep reads,
  lock unwrap in tests, long test functions, one case-sensitive extension
  note in `source.rs`); no high or critical finding is among them.
- **Leg 1 — Veyra Proof** (`/Users/toni/.veyra/.venv/bin/veyra audit . --profile standard`):
  **exit 0, Decision ACCEPTED** — "All required profile tools executed without
  blocking findings". Evidence: `.veyra/evidence/20261218T170629Z/`
  (`report.md`, `report.json`, `manifest.json`; copy in
  [raw/veyra-final-report.md](v0104-diagnostics/raw/veyra-final-report.md),
  run log in `raw/veyra-final-run.log` (local-only run log; report copy tracked in `raw/veyra-final-report.md`)).
  OK: rustfmt, cargo check, clippy, cargo test (**55 targets, 1191 passed, 0
  failed, 8 ignored**), cargo-audit, veyra-anti-theater, cargo-nextest (**1191
  run, 1191 passed, 8 skipped**), cargo-llvm-cov (OK; total line coverage
  **83.69%**), cargo-deny (`advisories ok, bans ok, licenses ok, sources ok`),
  cargo-machete, dylint, cargo-semver-checks, veyra-e2e. **Errors:
  `cargo-geiger` INCONCLUSIVE** — coverage warnings in 4 runs (some dependency
  files not scanned or not parsed, so unsafe counts are a lower bound); not a
  pass and not counted as one. Skipped: none. Excluded: none. Manifests/lock
  unchanged during the run.

### 9.2 Veyra runs leading to the final tree (diagnosis, nothing suppressed)

1. `20261218T154726Z` — **REJECTED** on the first final-tree attempt: cargo-audit
   reported RUSTSEC-2026-0691, RUSTSEC-2026-0692 and RUSTSEC-2026-0693
   (published 2026-12-17) affecting `wasmtime 50.0.4` (fix: >=50.0.5 in the
   50.x line), and cargo-deny repeated them as vulnerability entries; all
   other tools executed OK except `cargo-geiger` INCONCLUSIVE. Remediation:
   `cargo update -p wasmtime --precise 50.0.5` updated `Cargo.lock` to
   wasmtime 50.0.5 with cranelift 0.137.5 and the wasmtime-internal 50.0.5
   crates (no `Cargo.toml` or product-version change); `cargo audit` exit 0
   and `cargo deny check` reports `advisories ok, bans ok, licenses ok,
   sources ok`. The full test suite (1191 passed) and release build were
   re-run on the patched tree.
2. `20261218T161728Z` — stopped after **cargo-nextest FINDINGS**: the existing
   `eqproxy-net health::tests::check_task_marks_server_down_and_up_again`
   asserted the dead-server drop after a fixed 150 ms sleep, which was too
   tight under parallel nextest. Fix (test-only): wait for the state
   transition with a bounded 3 s deadline; the assertion (the dead server
   must drop) is unchanged. `cargo nextest run --workspace` on the fixed tree:
   1191 passed, 8 skipped.
3. `20261218T164659Z` — cargo-test, nextest, audit, deny and anti-theater OK;
   **cargo-llvm-cov failed** on the existing
   `eqproxy-net e2e_http1 interim_1xx_is_forwarded_and_never_desyncs_keepalive`:
   the proxy logged `connect timeout ... after 2s` and returned 502 because
   the test helper's fixed 2 s test connect timeout was exceeded under
   coverage. Fix (test-only): `http_listener_cfg` in `e2e_http1.rs` uses a
   5 s test connect timeout (protocol assertions unchanged); `e2e_http1`
   all 31 tests pass and the full coverage run passes in the accepted run.
   The run was stopped before geiger completed; it is not an accepted run.
4. `20261218T170629Z` — **ACCEPTED** (the final tree, exit 0), details in §9.1.

### 9.3 Earlier evidence kept as history

- The 2026-12-17 Veyra run (`.veyra/evidence/20261216T234349Z/`, ACCEPTED,
  1184 tests, `cargo-geiger` INCONCLUSIVE) and Rust Audit report
  `report/rust-audit-20261217-002536.md` belong to the earlier tree; they are
  superseded by §9.1 for the final tree. Rejected runs
  `20261216T232157Z` and `20261216T233046Z` remain on disk with their
  diagnoses (double load and the 45 s apply-E2E deadline, since raised to
  120 s; see §10). Earlier same-day Rust Audit reports
  `rust-audit-20261218-164719.md` / `-171720.md` / `-174651.md` are kept
  alongside the final `-185049.md`.
- **Memory (Hindsight)**: the original read
  (`hindsight-recall --area config,import,admin,metrics,explain,error,migration,cli
  --kinds lesson,discarded,env,fix,decision,evidence --check-tree`) exited 2
  ("sin memorias en el banco eqproxy para el área …"): the bank answered
  empty for those areas, reported **NOT EXECUTED** (empty bank), no note
  applied or superseded. The 2026-12-17 increment note is document
  `be5b5782-89b1-4df6-b662-617dd4651cd6`. The 2026-12-18 follow-up note was
  pending while Hindsight was down (`Connection refused`, preserved in
  [raw/hindsight-note-pending.txt](v0104-diagnostics/raw/hindsight-note-pending.txt));
  Hindsight was healthy again on 2026-12-18 16:24 and the final closing note
  was stored: document `ce5bbbb5-3713-48f9-aab1-99d594c27207` (title
  "Roadmap 0.10.4 cierre D-02 (YAML flujo + criterio), wasmtime 50.0.5, Veyra
  ACCEPTED y Rust Audit PASS"; 17 memories; literal verified 5089 B). The
  earlier pending note text is retained; storing it separately was not
  needed because the final note supersedes it.

## 10. Not executed / limits

- Commit, tag, push, release record, version bump and publication: **NOT
  EXECUTED** (publication requires the owner's authorization). The release
  binary identifies itself as `0.10.3`.
- Docker image build, multi-arch journeys and Scout gate: **NOT EXECUTED**
  (no publication/image change in this increment).
- Unreachable-rule warnings are conservative by design: arbitrary regex
  inclusion and regex-vs-prefix relationships are not proven, so they stay
  silent.
- **D-02 is CERRADO** under the clarified criterion (§3.1 and
  `docs/config-errors.md` §1.3): every error tied to a directive or value carries
  exact line+column (schema/semantic, resource resolution, nginx/Caddy/JSON and
  all YAML block and nested-flow errors, including quoted strings, escapes,
  Unicode and later lines). Errors with no source position (CLI option
  selection errors, file I/O, a source that produced no listener, internal
  consistency checks) name the option+cause+fix or the file/condition and keep
  `location: null` without fabricating coordinates; the CLI option messages
  (`--include-root`, `--controller-log`, `--labels`, `--file`, `--static`,
  `--input`, etc.) were made explicit and tested. An error inside an nginx
  `include`d file points at the `include` directive in the requesting file and
  names the included file in the message.
- **D-01 / D-09** remain closed. The D-09 trace was first observed on macOS
  with the Mach-O interpose harness because DTrace was refused by SIP; that
  trace was captured with the earlier 2026-12-18 debug binary before the D-02
  follow-up. On 2026-12-19 Linux traces with the published v0.10.4 release
  binaries were added: aarch64 on `oracle-quasar` (`eqproxy-linux-arm64`,
  SHA-256 `8e63cabc…`, §7 raw/bind-trace-linux.txt) and amd64 on `netcup-bench`
  (`eqproxy-linux-amd64`, SHA-256 `f33fa924…`, §7
  raw/bind-trace-linux-amd64.txt), both with `strace 6.8`: valid control 4
  syscalls, five failures 0 syscalls, in both architectures. The harness is
  local-only under `scripts/evidence/0104-bind-trace/` (not a shipped feature).
- Audits (final tree, 2026-12-18): Veyra Proof **ACCEPTED** (exit 0,
  `.veyra/evidence/20261218T170629Z/`) with `cargo-geiger` **INCONCLUSIVE** (not
  a pass); Rust Audit **PASS** (exit 0, report in §9). Both ran on the exact
  final tree after the test-only stabilizations; earlier runs and their
  diagnoses are kept in §9. `cargo-geiger` remains inconclusive and is never
  counted as a pass.
- The 2026-12-17 full run had three environment-only failures in a reduced
  sandbox (`/bin/ps` denied: `trailer_budget_e2e`, `e2e_cache`,
  `e2e_stream_budget`); after widening the environment they passed and the
  full run passed 1184/1184. The 2026-12-18 follow-ups passed 1188/1188 and
  finally **1191/1191** (55 targets; 8 ignored declared harnesses) in the
  current environment.
- `apply_observability_e2e` waits up to 120 s for the two binds under
  coverage/parallel load, captures the child stderr for diagnosis and fails
  fast if the child exits; it passed standalone and in the full runs.
