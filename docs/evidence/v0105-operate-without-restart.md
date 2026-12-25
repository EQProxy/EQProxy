# v0.10.5 «Operar sin reiniciar» — estado por tarea y evidencia (2026-12-19/20)

Language: **English**.

**What this page answers:** what was implemented and measured for Roadmap
0.10.5 (O-01 … O-10) in the working tree on top of `main` `b6db468`,
including the exact commands, raw files and the checks that remain pending.

> **Release-track note (2026-12-25).** This page records measurements made on
> 2026-12-19/24 while the working tree still declared version `0.10.4`; the
> v0.10.5 release candidate bumps metadata to `0.10.5` and adds the
> post-soak importer/input/parser fixes (see the release record §3). Those
> changes do not alter the soak path: O-09's final 24 h PASS remains
> attributed to binary `e316346d…`/archive `7bd6ebd3…`, the historical PASS
> `b2b4bc8c…` and earlier FAIL `47ec4aeb…` stay separate, and O-09 scope is
> amd64 only. O-01 was revalidated on the final candidate in both
> architectures (new native binaries `0e19aee2…` amd64 and `d00b7d51…`
> arm64); raw JSON is in [`v0105-o01/candidate-final-netcup-amd64.json`](v0105-o01/candidate-final-netcup-amd64.json)
> and [`v0105-o01/candidate-final-oracle-arm64.json`](v0105-o01/candidate-final-oracle-arm64.json).
> The v0.10.5 tag was pushed but its release workflow failed at the Docker Scout gate on the old pinned Wolfi base, so **v0.10.5 is not published**. The prepared changes were first published as **v0.10.6** ([release record](../release-0.10.6.md)); the blocked attempt is recorded in [`release-0.10.5.md`](../release-0.10.5.md) and [`v0105-release/README.md`](v0105-release/README.md).

- Base commit: `b6db4682804a094d2c14848efc98b876232c3a11`.
- Current final source archive (after the O-09-RSS `no_thp` fix, 2026-12-23):
  `7bd6ebd346b0c4b02e8f93120427a568a730b01c51f45980425df5a9a709d18a`; its
  native binaries are `amd64 e316346dd0aaddee1f185508bea15e2bd247596d3477babc6b935397335109af`
  and `arm64 89d779954df25d5bcd26b11cbf1518e145a0f003f10dd3752486c5bc9b98920d`.
  The O-09-RSS diagnosis and controlled measurements are in
  [`v0105-o09-rss/`](v0105-o09-rss/).
- Working tree: uncommitted v0.10.5 changes. O-01 scale-mode Linux
  binaries were built from a source archive of this tree with
  `sha256 e35eee2c41cd6f0c4b400bd53ca51b41a7fab7da7a61c7492fef4f1d3f47519c`
  through the repository's `docker/Dockerfile` on each native host (no QEMU).
  The downloaded archive `e35eee2c…` was extracted and diffed against the
  current `eqproxy-cli`, `eqproxy-config`, `eqproxy-core`, `eqproxy-net`,
  `Cargo.toml`, `Cargo.lock` and `docker/`: no differences (only macOS
  AppleDouble metadata was excluded). The 24 h soak of O-09 ran the earlier
  binary built from archive
  `245038b2f2ba1fdab16b7791ccac959cce9af0a8e66c8b6e8f3d6b62ac63ca2e`
  (product code before the O-01 scale-mode change); its result belongs to
  that binary and is kept as such: a diff of the two extracted archives shows
  `eqproxy-cli/src/main.rs`, `eqproxy-config/src/{lib,schema,validate}.rs`
  and test files changed by O-01 after the soak binary was built.
- Real binaries:
  O-01 literal benchmark: `amd64 sha256 47ec4aebfcc5ccf13a8ad889c0125b13a0852827ec79d976c13f1778bc773998` (netcup-bench),
  `arm64 sha256 cc068307a56ec378d505292375ac54b39da98a997382814549cd0b31cc937377` (oracle-quasar).
  O-09 soak (earlier tree): `amd64 sha256 b2b4bc8c9e47fd681615c7b8a8e1158fb2c1075644a2f16f4328adba6ff3d6b6` (netcup-bench).
- Status (2026-12-24 01:50 UTC): **10 / 10 tasks closed**. O-01 is closed with
  the explicit bounded `--scale` mode and the literal amd64/arm64
  measurements. O-09 has a **historical PASS for the tested binary**
  `b2b4bc8c…`: the real soak ran 2026-12-19 02:15:31.86 UTC → 2026-12-20
  02:15:32.53 UTC (86 400.675 s, 24.0002 h) on netcup-bench and met every
  stability criterion. Its raw harness output says `NOT EXECUTED` only
  because of a duration-gate bug in the harness (last periodic sample
  86 340.18 s vs 86 400 s); the raw files are preserved unchanged and the
  independent reanalysis [`v0105-o09/analysis.json`](v0105-o09/analysis.json)
  applies the same thresholds to the full wall duration and raw CSV and
  gives **PASS**. That PASS belongs to `b2b4bc8c…`, not to the later O-01
  binary.
- **O-09 final-tree validation COMPLETED with FAIL (2026-12-21 12:28 UTC);
  O-09 is NOT closed for the final tree.** The real 24 h soak on netcup-bench
  with the final amd64 binary `47ec4aebfcc5…` (source archive
  `e35eee2c…`) started with the real global `--scale` flag ran
  2026-12-20 12:28:01 UTC → 2026-12-21 12:28:01 UTC, monotonic active duration
  `86400.008 s` (24.0000 h), 1 440 samples, 288/288 applies ok, 432 001
  traffic ok, 0 errors, exit 0. The harness verdict is **FAIL** because the
  unchanged RSS criterion failed: baseline hour mean 22 682.7 KiB → last-hour
  mean 24 725.5 KiB = **+2 042.8 KiB (+9.006 %)** vs the 5 % line (the
  +8 192 KiB branch was not crossed); FDs, TIME_WAIT, applies, traffic and
  apply latency all passed and liveness checks were healthy. Raw evidence is
  in [`v0105-o09-final/`](v0105-o09-final/) and the analysis of the RSS
  pattern is in [`v0105-o09-final/rss-investigation.json`](v0105-o09-final/rss-investigation.json).
  Task **O-09-RSS** is opened to investigate/fix the drift; O-09 stays open
  and 10/10 is not claimed.
- **O-09-RSS diagnosis and fix (2026-12-23):** the drift was dominated by
  transparent-huge-page accounting in mimalloc's heap, with no matching
  growth in committed memory. In the 30 s smaps probe 3 620 of the 3 724 KiB
  process delta was inside one 64 MiB `[anon]` mapping with `VmFlags … hg`
  (about 104 KiB in other anonymous mappings); RssAnon
  rose 11 440 → 15 164 KiB (+3 724 KiB), AnonHugePages rose 10 240 → 12 288
  KiB (+2 048 KiB) and RssFile stayed 10 732 KiB. Thus **2 048 KiB of the
  3 724 KiB step is accounted in AnonHugePages; the remaining 1 676 KiB are
  non-huge anonymous pages** — not the whole step is a huge-page delta. With
  `MIMALLOC_ALLOW_THP=0`, 300 rapid applies held RSS at 13 234 KiB
  (growth 0.0 %) versus 25 857 KiB with THP on, with mimalloc committed
  memory 12.7–12.8 MiB in both. That controlled THP-off trial, the comparable
  committed memory and the final 24 h PASS under the original criteria
  support the feature; the conclusion is limited to the drift observed under
  this load and does not rule out every possible leak. Fix: mimalloc feature `no_thp`
  ([ADR-0014](../adr/0014-global-allocator.md)) + manifest guard test
  `global_allocator_keeps_mimalloc_no_thp_enabled`. O-01's literal benchmark
  was re-run on the rebuilt final binaries (`v0105-o01/final-no-thp-*.json`).
- **O-09 final-tree validation after the fix — COMPLETED with PASS
  (2026-12-24 01:50:29 UTC).** The new real 24 h soak on netcup-bench
  (amd64, x86_64, 8 vCPU; **O-09 scope is this amd64 host only, while O-01
  covers amd64 and arm64**) used binary
  `e316346dd0aaddee1f185508bea15e2bd247596d3477babc6b935397335109af`
  from archive `7bd6ebd346b0c4b02e8f93120427a568a730b01c51f45980425df5a9a709d18a`,
  `--scale` observed in the proxy cmdline, harness PID 3385033 / proxy PID
  3385038, isolated `/tmp/eqproxy-o09-final-nothp2/`, same 5 req/s, apply
  every 300 s, sample every 60 s, 1 h warm-up. Active period 2026-12-23
  01:50:29 UTC → 2026-12-24 01:50:29 UTC, monotonic duration **86 400.066 s =
  24.0000 h**, exit 0, 1 440 samples, 288/288 applies ok, 432 001 traffic ok,
  0 errors. **Raw harness verdict PASS** with unchanged thresholds: RSS
  baseline-hour mean 12 935.2 KiB → last-hour mean 13 195.7 KiB =
  **+260.5 KiB (+2.014 %)** vs the 5 % line; the harness-sampled VmRSS peak is
  13 232 KiB over 1 440 samples (the +8 192 KiB branch far from crossed);
  FDs last-hour max 11 vs baseline 12 (growth −1,
  max 13); TIME_WAIT max 321; threads 9; apply n=288, p50 52.447 / p95 52.945
  / p99 53.638 ms, first-hour p95 52.841 → last-hour 52.932 ms; liveness
  healthy (max sample gap 60.11 s, min traffic delta 299/min, final 300,
  last apply 86 100 s). Mimalloc stats at exit: committed 12.2 MiB and its
  separate process-info peak RSS 21.5 MiB (Linux `getrusage` `ru_maxrss`
  lifetime high-water), a different metric from the sampled 13 232 KiB
  VmRSS peak. Raw evidence is in
  [`v0105-o09-final-nothp/`](v0105-o09-final-nothp/) (identical hashes to
  the remote originals). **O-09 and O-09-RSS are closed; roadmap 10/10.**
  The historical PASS for `b2b4bc8c…` and the failed run `47ec4aebfcc5…`
  remain preserved above as their own evidence.

## O-01 — apply latency at scale (CERRADO por modo de escala explícito)

**Criterion and literal shape.** 800 frontends (listeners), 2 000 backends
and 10 000 rules = **2 800 combined sections**. The default 1 024-section
budget rejects that file (`too many sections: 2800 … maximum 1024`); the
original rejection is kept at
[`v0105-o01/gate-limit-800-2000-10000.txt`](v0105-o01/gate-limit-800-2000-10000.txt)
and is reproduced by the E2E below.

**Capacity decision (ADR-0002, 2026-12-19).** The default stays **1024**.
An explicit, bounded opt-in `--scale` (global CLI flag on `eqproxy run` and
the `config` commands that validate a file) raises only that process's
combined-section ceiling to `MAX_SECTIONS_SCALED = 4096` (four times the
default; admits 2 800 with 1 296 sections of headroom). The 1 MiB
`MAX_CONFIG_BYTES`, `MAX_RULES = 256` per listener and every other check
stay in force. Entry points confirmed: `eqproxy-config`
`validate::check` (default) and `check_with_max_sections` now called from
`load_and_check_with_source`, `parse_and_check`, `gate`/resolve,
`ConfigApplier` (startup file, `SIGHUP`/admin reload and API table applies),
`config validate/explain/diff/plan/apply/rollback/doctor/healthcheck`;
`config import` keeps the default budget (not a serving path). A scaled
process validates every apply it accepts against **its** 4 096 budget; a
default process still rejects the same candidate. The admin table `PUT`
bodies stay bounded at 64 KiB by `MAX_CONFIG_BODY_BYTES`, and the resulting
whole candidate is re-checked against the process ceiling.

**What the section ceiling counts, and the budgets that remain.**
`MAX_SECTIONS` counts one per top-level `[listener.<name>]` and one per
`[backend.<name>]` map entry (`config.listener.len() + config.backend.len()`);
`[[listener.<name>.rules]]`, `[admin]`, `[metrics]`, `[access_log]`,
`[maps.*]`, TLS blocks and the other tables are not sections. They are bounded
independently and none is relaxed by `--scale`: `MAX_CONFIG_BYTES = 1 048 576`
is enforced on disk metadata by `load` and on the text before parsing by
`parse_str` (the literal file is 1 007 697 bytes); `MAX_RULES = 256` per
listener; `MAX_MAP_ENTRIES = 200 000` and `MAX_MAP_FILE_BYTES = 16 MiB`;
`MAX_METRICS_SERIES = 4096`; `MAX_AUTH_USERS = 1024` per rule;
`MAX_ADMIN_ACL_UIDS = 64`; error pages and local bodies up to 8 KiB each;
`MAX_QUEUE = 10 000`, `MAX_RETRIES = 5`, `MAX_SERVER_MAXCONN = 1 000 000`.
Resolution builds one `ResolvedListener` per listener and one
`ResolvedBackend` (with its server list) per backend without an additional
numeric cap; the scaled benchmark resolved and served 800 listeners, 2 000
backends and 2 000 servers from a 2 800-section file, while the unit tests show
the ceiling is inclusive at 4 096 and rejects 4 097.

**Directed checks (all passed):**

- `validate::tests::scale_mode_admits_the_2800_section_shape_on_top_of_the_default`
  and `scale_mode_budget_is_inclusive_at_4096_and_rejects_4097`; the
  historical default tests `too_many_sections_are_rejected_with_budget_reason`,
  `sections_at_the_budget_are_accepted` and
  `budget_counts_listeners_and_backends_by_their_sum` stay green.
- E2E `scale_mode_boundary_default_rejection_and_rejected_apply`: a 1 101-
  section file is rejected by default `config validate` and default `run`
  (`maximum 1024`, naming `--scale`), accepted by `--scale config validate`
  and served by `run --scale`; a dangling backend under `--scale` still
  fails with `E_BACKEND`; a 4 097-section candidate via admin reload
  answers 400 `invalid_config` (`maximum 4096`), the revision and 1 100
  backends stay, live traffic keeps returning 200 and the audit records
  `invalid`.

**Literal benchmark — 800 frontends / 2 000 backends / 10 000 rules.**
Run with the explicit `--scale` mode (the only mode that admits 2 800
sections; recorded in each JSON under `method.mode = "scale"`,
`method.limits.max_sections = 4096`), real binaries built from the working
tree, 3 warm-up + **60 measured applies**, identical configuration
re-applied each time (full parse, validate, resolve, swap),
`POST /api/v1/certificates/reload` over a new TCP connection per attempt;
nearest-rank percentiles. `handler_ms` is the applier audit `duration_ms`;
`swap_elapsed_ms` is the dataplane commit from the reply. Effective
topology read from `GET /api/v1/status`: **800 listeners, 2 000 backends,
2 000 servers, revision v1** on both hosts; config **1 007 697 bytes**
(≤ 1 MiB), 10 000 rules (12–13 per listener, ≤ 256), sha256
`46c1cda7…` (amd64) / `c6f0829a…` (arm64). No apply failed on either host
(60/60 HTTP 200).

| Host | Arch | binary sha256 | wall p50 / p95 / p99 (ms) | handler p50 / p95 / p99 (ms) | swap p50 / p95 / p99 (ms) | RSS steady mean / peak HWM (MiB) | startup (s) | apply errors |
|---|---|---|---|---|---|---|---|---|
| oracle-quasar (`vnic-quasar`, 4 vCPU, kernel 7.0.0-1013) | aarch64 | `cc068307a56e…` | 222.0 / 244.3 / 252.3 | 170 / 191 / 199 | 11 / 12 / 15 | 116.5 / 152.6 | 0.260 | 0 |
| netcup-bench (`v2202606373957475879`, 8 vCPU, kernel 6.8.0-147, CPUs 1–7 allowed) | x86_64 | `47ec4aebfcc5…` | 222.8 / 240.4 / 249.2 | 170 / 187 / 196 | 7 / 12 / 13 | 113.0 / 150.7 | 0.264 | 0 |

- Raw JSON (every sample, RSS series, machine, topology, config and binary
  digest): [`v0105-o01/literal-oracle-arm64.json`](v0105-o01/literal-oracle-arm64.json),
  [`v0105-o01/literal-netcup-amd64.json`](v0105-o01/literal-netcup-amd64.json).
  The earlier gate-ceiling measurement (800/224/10 000, 923 421 B) stays as
  historical reference in
  [`v0105-o01/netcup-amd64.json`](v0105-o01/netcup-amd64.json) and
  [`v0105-o01/oracle-arm64.json`](v0105-o01/oracle-arm64.json).
- RSS: the first applies raise RSS and the 60 samples then oscillate
  around ~105–135 MiB without a monotonic trend; peak HWM is 150.7 MiB
  (amd64) and 152.6 MiB (arm64). No drift conclusion is drawn from 60
  applies — O-09 is the 24 h measurement (see §O-09).
- **Independent recheck (same binaries, same harness, same shape):** run
  again with both hosts idle (loadavg 0.42/0.15/0.12 on oracle-quasar and
  0.38/0.10/0.03 on netcup-bench; the soak was pinned to CPU 0 and the
  benchmark to CPUs 1–7 as before): arm64 wall p50/p95/p99
  **223.7 / 244.8 / 293.6 ms** (handler 171/192/241, swap 11/12/12, RSS
  steady 113.7 / peak HWM 131.6 MiB) and amd64 wall **220.4 / 237.5 /
  252.8 ms** (handler 167/184/200, swap 7/12/13, RSS steady 111.3 / peak
  HWM 160.6 MiB); 60/60 HTTP 200 on both. Raw:
  [`v0105-o01/recheck-oracle-arm64.json`](v0105-o01/recheck-oracle-arm64.json),
  [`v0105-o01/recheck-netcup-amd64.json`](v0105-o01/recheck-netcup-amd64.json).
- **Final `no_thp` binary re-measurement (2026-12-23/24, same harness/shape):**
  because O-09-RSS changed the allocator feature, O-01 was re-measured on the
  rebuilt final binaries: amd64 `e316346d…` (2026-12-24T01:52:10Z) wall
  **226.6 / 250.1 / 293.1 ms** (handler 173/198/240, swap 8/11/14, RSS steady
  105.7 / peak HWM 133.0 MiB) and arm64 `89d77995…` (2026-12-23T01:52:24Z)
  wall **223.0 / 239.8 / 243.9 ms** (handler 171/187/192, swap 10/11/13, RSS
  steady 100.4 / peak HWM 134.4 MiB); 60/60 HTTP 200, startup 0.26 s, 800
  listeners / 2 000 backends / 2 000 servers, 1 007 697 bytes, `--scale`.
  Raw:
  [`v0105-o01/final-no-thp-netcup-amd64.json`](v0105-o01/final-no-thp-netcup-amd64.json),
  [`v0105-o01/final-no-thp-oracle-arm64.json`](v0105-o01/final-no-thp-oracle-arm64.json).
- **Default rejection today:** the current amd64 binary on netcup-bench
  still rejects the literal file without `--scale`: `too many sections: 2800
  … (maximum 1024)`, exit 1, no process left serving
  ([`v0105-o01/default-rejection-current-netcup.txt`](v0105-o01/default-rejection-current-netcup.txt));
  the earlier rejection is preserved at
  [`v0105-o01/gate-limit-800-2000-10000.txt`](v0105-o01/gate-limit-800-2000-10000.txt).
- **Latency budget:** no numeric activation-time budget is agreed in SPEC,
  ADR-0002 or Roadmap 0.10.5, so this is reported as observed capacity and
  latency, not PASS/FAIL against a threshold. PP-04's ≤ 5 % p99 delta under
  S-CFG-01 load is a separate experiment and is **NOT EXECUTED** here. The
  result is not declared «instantaneous»: the dataplane swap is
  milliseconds while parse/validate/resolve dominates the handler.
- **Netcup isolation from the soak:** the O-09 soak processes were pinned
  to CPU 0 (`taskset -apc 0 1396642 1396645`), the buildkit builder
  (`buildx_buildkit_eqrel-native0`) was restricted to CPUs 1–7 with
  `docker update --cpuset-cpus 1-7`, and the benchmark ran under
  `taskset -c 1-7`, so the build and measurement used resources isolated
  from the soak. Both affinities were restored to 0–7 afterwards; the soak
  stayed healthy (see O-09).

## O-02 — metrics continuity and retired detail series (CERRADO)

Implementation:

- All fixed counters and gauges live in the shared `Metrics` `Arc` and are
  not rebuilt by `ConfigApplier`; `config_apply_total` accumulates across
  applies. The new `eqproxy_config_apply_state_contradictions_total` is the
  same process-lifetime counter.
- `DetailMetrics::reconcile` runs only after a committed apply: an active
  server or route series whose key is no longer in the new configuration is
  removed from the active families, counted in
  `eqproxy_metrics_detail_retired_total`, and kept with its last counts under
  `GET /api/v1/status` → `metrics_detail.removed` (marked). A later series
  with the same labels starts at zero and never merges the retired counts.
  A backend with unresolved name slots keeps its server series until an
  address is known.
- The completed-drain counter is carried per backend name across an apply
  (`set_drains_completed`), so `eqproxy_backend_drains_completed_total` does
  not reset when a backend's balancer is rebuilt.

E2E (`eqproxy-cli/tests/operate_without_restart_e2e.rs::metrics_continue_across_apply_and_retired_series_are_not_reused`,
**passed**): detailed=true; 1 rule request; a second real exchange held in
flight (gated origin); apply removing the rule → `http_requests_proxied_total`
still 1, `connections_active` still ≥1, `retired_total` 1, route `promo` only
in `metrics_detail.removed` with `requests: 1`, `config_apply_total{ok}=1`;
release the held exchange (generation A) → total 2; apply returning the rule →
the new `promo` series is absent until traffic; one more request → global
total **3** (1 + 2, the sum of both segments, not 2), `promo` = **1** (not the
retired 1 + 1), server series = 3, `config_apply_total{ok}=2`.

Note: the current exporter has **no histogram family** (ADR-0026 lists
latency histograms as pending); the continuity claim covers every exported
counter, the fixed gauges and the detail series. No histogram is claimed.

## O-03 — operational state survives apply, contradictions are reported (CERRADO)

Implementation (`eqproxy-net/src/balancer.rs`, `eqproxy-cli/src/main.rs`):

- `ServerModes` (`ready`/`drain`/`maintenance`) remains shared across
  generations; `ServerModes::prune` runs only after a committed swap and
  returns non-ready entries whose `(backend, target)` disappeared (logged
  and counted).
- `Balancer::health_view` / `restore_health` carry up/down, consecutive
  fail/rise counts, accumulated weight and slow-start base by configured
  target when the backend's `health_check` config is unchanged; a changed
  health check is a contradiction (config wins) and is reported. First DNS
  resolution of a restored name slot no longer wipes the carried health
  state.
- `set_drains_completed` keeps the per-backend drain completion count.
- Contradiction reasons (`health_check changed`, `affinity mapping changed`,
  `server redefined while drain/maintenance`, removed server with
  non-default state) produce `WARN config apply state contradiction: …` and
  increment `eqproxy_config_apply_state_contradictions_total` only after the
  swap committed.

E2E `operational_state_survives_apply_and_contradictions_are_reported`
(**passed**): two origins, cookie affinity; drain the other server via API;
apply config B (unrelated listener added) → drain still `drain`, weights
still 1/1, cookie still pins to the same origin, no contradiction log,
counter 0; apply config C (drained server removed, affinity mapping changed)
→ `WARN … state contradiction`, `affinity mapping changed`, administrative
state drain dropped, counter 2, new topology has one server.

E2E `health_state_survives_apply_and_resets_on_contradiction` (**passed**):
HTTP `/healthz` unhealthy, health check down; apply H2 (unrelated listener,
same health check) → `healthy` remains false immediately; apply H3 changes
the health check interval → contradiction logged (`health state reset:
health_check changed`), counter 1, new state `healthy: true` (fresh, next
probe 30 s later).

## O-04 — server, client and CA rotation with zero failed handshakes (CERRADO)

E2E `hot_rotation_of_server_client_and_ca_keeps_zero_handshake_failures`
(**passed**): real binary TLS + mTLS listener; a real `openssl s_client`
loop performs TLS handshakes and HTTP/1.1 requests with
`-verify_return_error`; the operator rotates (1) the server leaf CA-A → CA-B
in place and reloads, with `certificates[web].changed=true` and a changed
`tls_fingerprint` on the same socket; (2) the client leaf CA-A → CA-B under a
CA-A+CA-B trust bundle; (3) the trusted client CA bundle → CA-B only and
reloads. Loop completed ≥ 9 handshakes with **0 failed handshakes**;
`eqproxy_tls_handshake_failures_total` was **0**; after the loop stopped, a
client leaf signed by removed CA-A was rejected (negative control outside
the loop). The fixture CAs/leaves are generated by
`eqproxy-net/build-support/gen-test-certs.sh` into the build OUT_DIR; no
private key is committed. [ADR-0035](../adr/0035-hot-secrets-and-drift-runbook.md)
records the measured result (client-CA/ALPN rotation on a live QUIC
endpoint remains a restart, unchanged).

## O-05 — hot map/list refresh without a full apply (CERRADO)

Already implemented by `eqproxy-net/src/maps.rs` + `HotMap`; verified by the
existing real-binary E2E
`eqproxy-cli/tests/cli_e2e.rs::run_hot_maps_swap_under_traffic_without_config_reload`
(**passed**). It updates a 100,000-entry map file, proves the next request
sees the change on a held keep-alive connection, an invalid file keeps the
last good map (`map_reloads=1`, `map_reload_failures=1`) and no config reload
happens (`cfg.reloads=0`). The test now also asserts all four
`apply_ok/apply_invalid/apply_rejected/apply_precondition` counters are 0,
which is the acceptance's “the rest of the configuration is not re-applied”
measured by the apply counter; the map file watcher also covers list-like
maps (`file` + `reload_interval`).

## O-06 — a failed apply leaves no partial state (CERRADO)

E2E `failed_apply_keeps_previous_generation_and_state` (**passed**): real
binary, listener + admin; (1) invalid config via reload → 400, revision,
listeners and backends unchanged, traffic 200; (2) valid config adding a
listener on a port already held by a real `TcpListener` → 409
`swap_rejected` naming the address, revision/listeners/backends unchanged
(no partial listener), traffic 200, `config_apply.rejected=1`, audit result
`rejected`, metrics `apply_total{rejected}=1`. Existing D-05 E2E
(`apply_observability_e2e.rs`) remains green for invalid TOML and invalid
backend PUT.

## O-07 — SIGHUP and admin API reach the same observable state (CERRADO)

E2E `sighup_and_api_reload_reach_the_same_observable_state` (**passed**): two
sequential runs from the same base config, one applies config B by SIGHUP
and the other by `POST /api/v1/certificates/reload`; after one real request
before and after, the normalised status (topology, backends, revision,
config_apply, counters minus the volatile reload duration) is equal;
`config_apply_total` results, `config_reloads_total` and
`http_requests_proxied_total` are equal; both audit trails contain the same
startup + reload records with equal sequence, operation, config hash, result
and revision, and differ only in the expected `origin` (`sighup` vs `api`)
and timing.

## O-08 — apply audit trail with roles (CERRADO)

Implementation:

- `ApplyTracker` (`eqproxy-net/src/apply_state.rs`) owns a bounded (256)
  in-memory audit trail. Record fields: `sequence` (monotonic), `at_unix`,
  `origin` (`startup` / `sighup` / `api`), `operation` (`startup` / `reload` /
  `backend` / `listener`), `config_hash` (SHA-256 hex of the applied input:
  the TOML document for startup/SIGHUP/reload, the table body for a runtime
  PUT; `null` if the document could not be read), `result` (`ok` / `invalid`
  / `rejected` / `precondition`), `revision` in service after the attempt and
  `duration_ms` (wall-clock handler duration). Never stores configuration
  text or a secret.
- `GET /api/v1/audit/apply` returns the retained records (oldest first) to
  any authenticated role; unauthenticated is 401. Writes still require the
  write token: with two roles the read token gets 403 `forbidden` on the
  reload action, and a write-less plane keeps returning `write_disabled`.
- `ApplyMessage` carries the origin set by the SIGHUP task or the admin/panel
  path; the startup load is recorded once after the dataplane and admin plane
  are bound. Records persist across reloads because the shared tracker is
  never rebuilt.
- SHA-256 uses `eqproxy-net::tls::sha256_hex` over the existing `aws-lc-rs`
  provider; no new dependency.

E2E `apply_audit_records_origin_hash_result_and_survives_reload` (**passed**):
startup record (`startup`, `startup`, `ok`, `v1`, hash of the config file);
read token cannot apply (403, no audit record added); write-token reload adds
`api`/`reload`/`ok`/`v2` with the new file hash; stale `If-Match` backend PUT
adds `api`/`backend`/`precondition` with the table-body hash; invalid reload
adds `api`/`reload`/`invalid` with the invalid file hash while traffic keeps
serving; earlier records remain; write token can read, no token is 401.

## O-09 — 24 h soak with apply every 5 minutes (CERRADO — PASS árbol final e316346d con no_thp; PASS histórico b2b4bc8c; FAIL anterior documentado)

**Final-tree validation — COMPLETED with FAIL (2026-12-21 12:28 UTC).**
This 24 h soak is the final-tree run; its evidence is kept separately in
[`v0105-o09-final/`](v0105-o09-final/) so the first run stays untouched.
It ran natively on netcup-bench (`v2202606373957475879`, x86_64, 8 vCPU,
kernel `6.8.0-147-generic`) with binary `/tmp/eqproxy-o01-dist4/eqproxy`
sha256 `47ec4aebfcc5ccf13a8ad889c0125b13a0852827ec79d976c13f1778bc773998`
(source archive `e35eee2c41cd6f0c4b400bd53ca51b41a7fab7da7a61c7492fef4f1d3f47519c`,
the same final tree verified above for O-01 and diffed equal to the current
crates), started with the real global flag `--scale` (observed cmdline
`/tmp/eqproxy-o01-dist4/eqproxy --scale run --config
/tmp/eqproxy-o09-final/eqproxy.toml --metrics-interval 1h`). Harness PID
`3734359`, proxy PID `3734365`, detached session (`setsid`, PPID 1),
isolated directory `/tmp/eqproxy-o09-final/`, listener port 44377, origin
port 35503; same load and thresholds: real HTTP origin, 5 req/s, apply every
300 s, sample every 60 s, 1 h warm-up. Real active period: 2026-12-20
12:28:01 UTC → 2026-12-21 12:28:01 UTC, monotonic duration
**86 400.008 s = 24.0000 h**, exit code 0, 1 440 samples, 288/288 applies ok,
432 001 requests ok, 0 traffic errors, 0 apply failures. The adapted harness
(`scripts/evidence/0105-o09/soak.py`, sha256 `5743fb2edc49…`) passes
`--scale`, uses a monotonic active-load clock for the duration/verdict,
writes `run-meta.json` (host, arch, harness/proxy PID, binary and source
SHA-256, argv, UTC/epoch times) and adds liveness gates (samples, traffic and
applies must advance; all passed: max sample gap 60.11 s, min traffic delta
299 per minute, final traffic delta 300, 288 applies with last at 86 100 s).
The `run-meta.json` records `observed_scale_arg: true` and the observed
proxy cmdline includes `--scale`.

**Verdict — FAIL, unchanged thresholds.** Raw
[`summary.json`](v0105-o09-final/summary.json) has `verdict: "FAIL"`,
`reasons: ["RSS drift > 8 MiB or > 5%: +2042.8 KiB (9.01%)"]`; raw
[`report.md`](v0105-o09-final/report.md) is titled “O-09 soak — FAIL” and
contains the 24-row hourly table; [`chart.svg`](v0105-o09-final/chart.svg)
has the RSS/FDs graph; [`soak.csv`](v0105-o09-final/soak.csv) has all
1 440 samples. **The only failing criterion is RSS:** baseline hour
(3600–7200 s) mean **22 682.7 KiB** → last-hour (last 60 samples) mean
**24 725.5 KiB** = **+2 042.8 KiB (+9.006 %)**, above the unchanged 5 %
line (the absolute +8 192 KiB branch was not crossed); peak 26 376 KiB.
Everything else passed: FDs max 11 last hour vs 13 baseline (growth −2,
max 13); `TIME_WAIT` max 321 / last hour 320; threads 9; apply n=288,
p50 52.513 / p95 53.025 / p99 53.343 ms, first-hour p95 54.535 → last-hour
53.306 ms (×0.978); 288/288 applies ok; 432 001 traffic ok / 0 errors.
[`rss-investigation.json`](v0105-o09-final/rss-investigation.json) records
the analysis: hourly means rise 12 times and fall 11 times (oscillating
low/high phases; rolling 60-min mean 20 855.7–24 960.5 KiB), but the fitted
slope is +78.86 KiB/h on the final tree vs +13.26 KiB/h on the historical
binary, first-12 h mean 23 160.0 vs last-12 h 24 021.5 KiB, and the last hour
is in a high phase while the baseline is a low phase. This does not prove a
classic monotonic leak, but the harness criterion is explicit and is a real
FAIL; no threshold was adjusted after seeing the result.
**Task O-09-RSS was opened** (investigate/fix the RSS drift or allocator
high-water shift seen with the final tree; compare against
`b2b4bc8c…`). At that point O-09 was not closed for the final tree and the
roadmap stayed 9/10; the historical PASS below is not transferred to this
binary. The diagnosis/fix and the later final PASS above close O-09 and
O-09-RSS and bring the roadmap to 10/10. See
[`v0105-o09-final/run-meta.json`](v0105-o09-final/run-meta.json) for
identity and [`v0105-o09-final/SHA256SUMS`](v0105-o09-final/SHA256SUMS) for
raw file digests. No leak/drift conclusion is drawn beyond this observed
failure.

**O-09-RSS diagnosis and fix (2026-12-23) — see
[`v0105-o09-rss/README.md`](v0105-o09-rss/README.md).** The delayed +2–4 MiB
RSS drift was dominated by transparent-huge-page accounting in mimalloc's
heap, with no matching committed-memory growth: a 30 s smaps probe put
3 620 of the 3 724 KiB process delta inside one 64 MiB `[anon]` mapping with
`VmFlags … hg` (about 104 KiB in other anonymous mappings);
RssAnon rose 11 440 → 15 164 KiB (+3 724 KiB), AnonHugePages rose
10 240 → 12 288 KiB (+2 048 KiB) and RssFile stayed 10 732 KiB. Thus
**2 048 KiB of the 3 724 KiB step is in AnonHugePages; 1 676 KiB are non-huge
anonymous pages** — not the whole step is a huge-page delta. With THP
disabled (`MIMALLOC_ALLOW_THP=0`), 300 rapid applies held RSS at 13 234 KiB
(0.0 % growth) versus 25 857 KiB with THP on; mimalloc committed memory was
12.7–12.8 MiB in both. The controlled THP-off trial, the comparable committed
memory and the final 24 h PASS under the original criteria support enabling
`no_thp`; this resolves the drift observed under this load and does not rule
out every possible leak under other workloads.
`eqproxy-cli/Cargo.toml` now enables mimalloc's `no_thp` feature
([ADR-0014](../adr/0014-global-allocator.md)); regression test
`global_allocator_keeps_mimalloc_no_thp_enabled` guards it. Rebuilt final
binaries: amd64 `e316346dd0aa…`, arm64 `89d779954df2…` from archive
`7bd6ebd346b0…`.

**Validation after the fix — COMPLETED with PASS for the final binary
(2026-12-24 01:50:29 UTC).** The new real 24 h soak on netcup-bench
(amd64, x86_64, 8 vCPU; O-09 scope is amd64 only, while O-01 covers amd64
and arm64) used
binary `e316346dd0aaddee1f185508bea15e2bd247596d3477babc6b935397335109af`
and archive `7bd6ebd346b0c4b02e8f93120427a568a730b01c51f45980425df5a9a709d18a`,
with `--scale` observed in the proxy cmdline, harness PID 3385033 / proxy PID
3385038, isolated `/tmp/eqproxy-o09-final-nothp2/`, same 5 req/s, apply every
300 s, sample every 60 s, 1 h warm-up and the same thresholds. Active period
2026-12-23 01:50:29 UTC → 2026-12-24 01:50:29 UTC; monotonic duration
**86 400.066 s = 24.0000 h**, exit 0, 1 440 samples, 288/288 applies ok,
432 001 traffic ok / 0 errors. Raw harness verdict **PASS**, unchanged
thresholds: RSS baseline-hour mean 12 935.2 KiB → last-hour mean
13 195.7 KiB = **+260.5 KiB (+2.014 %)** (harness-sampled VmRSS peak
13 232 KiB; +8 192 KiB branch far from crossed); FDs last-hour max 11 vs
baseline 12 (growth −1, max 13);
TIME_WAIT max 321, last hour 321; threads 9; apply n=288, p50 52.447 /
p95 52.945 / p99 53.638 / max 56.541 ms, first-hour p95 52.841 → last-hour
52.932 ms; liveness healthy (max sample gap 60.11 s, min traffic delta
299/min, final delta 300, last apply at 86 100 s). Mimalloc stats at exit:
committed 12.2 MiB and its separate process-info peak RSS 21.5 MiB (Linux
`getrusage` `ru_maxrss` lifetime high-water), distinct from the sampled
13 232 KiB VmRSS peak. Raw artifacts (hashes identical to
remote originals): [`v0105-o09-final-nothp/`](v0105-o09-final-nothp/):
`soak.csv` `d90d76e8…`, `summary.json`/`launch.log` `cc31ff20…`,
`report.md` `d38f5501…`, `chart.svg` `b892a99f…`, `run-meta.json`
`0f2a444d…`. **O-09 and O-09-RSS are closed for the final tree and the
roadmap is 10/10.** The failed `47ec4aebfcc5…` run stays preserved as FAIL
evidence of its own binary and the historical `b2b4bc8c…` PASS stays
historical.

### Historical run for binary b2b4bc8c (PASS, preserved)

**Artifact, method and real duration.** The soak ran natively on
**netcup-bench** (`v2202606373957475879`, x86_64, 8 vCPU, kernel
`6.8.0-147-generic`), PID `1396642`, directory `/tmp/eqproxy-o09/`:

- binary `/tmp/eqproxy-o01-dist3/eqproxy` sha256
  `b2b4bc8c9e47fd681615c7b8a8e1158fb2c1075644a2f16f4328adba6ff3d6b6`,
  built from source archive
  `245038b2f2ba1fdab16b7791ccac959cce9af0a8e66c8b6e8f3d6b62ac63ca2e`
  (the tree before the O-01 scale-mode change; not the O-01 binary);
- command: `python3 /tmp/eqproxy-o09-soak.py --binary
  /tmp/eqproxy-o01-dist3/eqproxy --dir /tmp/eqproxy-o09 --hours 24
  --apply-every 300 --sample-every 60 --rate 5`; the executed harness is
  preserved as `scripts/evidence/0105-o09/soak.executed-20261219.py`
  (sha256 `f546965fe6a9dd475ae69fb455ddd6618233a804de266a41011e52058a410f64`);
- real local HTTP origin, 5 req/s real proxied traffic, one admin reload
  every 300 s alternating two valid configurations, sampling RSS, FDs,
  `TIME_WAIT` sockets on the listener port, threads and apply latency every
  60 s; listener port 33385, origin port 54345;
- real period from `/proc/1396642/stat` start (`btime` + starttime) to the
  `summary.json` write: 2026-12-19 02:15:31.860 UTC → 2026-12-20
  02:15:32.534871 UTC = **86 400.675 s = 24.0002 h**, 1 440 samples,
  process exit code 0 (`v0105-o09/run-meta.json`).

**Raw harness duration-gate defect (preserved, not hidden).** The executed
harness writes a sample every 60 s starting at elapsed 0, so its last sample
is at **86 340.18 s**, while its loop only exits at
`time.time() - started >= 86 400`. Its raw verdict check
`samples[-1]["elapsed_s"] < 86400` therefore labels the completed run
`NOT EXECUTED` even though `reasons` is empty. The raw files are kept exactly
as written: [`soak.csv`](v0105-o09/soak.csv),
[`summary.json`](v0105-o09/summary.json) (raw `verdict: "NOT EXECUTED"`,
`duration_s: 86340.18`, `reasons: []`),
[`report.md`](v0105-o09/report.md) (raw title “IN PROGRESS / NOT
EXECUTED”, 24 hourly rows) and [`chart.svg`](v0105-o09/chart.svg) (RSS and
FDs over the run). `scripts/evidence/0105-o09/reanalyze.py` does not change
any stability threshold: it checks the measured wall duration from
`run-meta.json`, recomputes the same criteria from the raw CSV and raw
summary (its CSV-derived apply percentiles are identical to the raw
summary), and writes [`analysis.json`](v0105-o09/analysis.json) with
`verdict: "PASS"`. The harness in `soak.py` was fixed for future runs to
pass the measured wall duration to the completeness gate; the executed copy
above is the one that produced the raw files.

**Stability criteria defined by the harness (unchanged).**

| Criterion | Threshold (fail if) | Observed over the 24 h | Verdict |
|---|---|---|---|
| RSS drift, first post-warm-up hour (1–2 h) vs last hour | growth > 8 192 KiB or > 5 % | mean 22 867.1 → 23 986.3 KiB, **+1 119.3 KiB (+4.895 %)**; peak 26 440 KiB; hourly means oscillate 22.87–24.77 MiB, no monotonic rise (margin to 5 % is 0.105 pp) | PASS |
| File descriptors | last-hour max − baseline max > 8 | 11 → 11 (growth 0; absolute max 13) | PASS |
| `TIME_WAIT` sockets on listener port | reported, bounded | max 321, last-hour max 320 (near 5 conn/s × 60 s) | PASS |
| Apply failures | any failed apply | **288 / 288 ok, 0 failed** | PASS |
| Traffic errors | any error | **432 000 ok, 0 errors** | PASS |
| Apply latency drift | last-hour p95 > 2× first-hour p95 | 53.24 → 53.35 ms (×1.002); all 288: p50 52.413, p95 52.904, p99 53.353, max 55.504 ms | PASS |
| Process threads | reported | 9 throughout | — |

The full 24-row hourly table (RSS mean/max, FDs max, TIME_WAIT max, applies,
p95 apply ms) is in [`v0105-o09/report.md`](v0105-o09/report.md); the graph
of RSS/FDs is [`v0105-o09/chart.svg`](v0105-o09/chart.svg). Raw digests
(sha256): `soak.csv` `1d679476…`, `summary.json` `4a269e3c…`, `chart.svg`
`b22d004d…`, `report.md` `65b966b4…`, `run-meta.json` `76ddce5a…`,
`analysis.json` `46be12d8…`. No leak opened a task; the RSS percentage is
within but close to the 5 % line, so a future change that raises memory
should be compared against this run before claiming the same margin.

**Attribution stated explicitly.** This PASS belongs to binary
`b2b4bc8c…` built from archive `245038b2…`. O-01 later changed
`eqproxy-cli/src/main.rs`, `eqproxy-config/src/{lib,schema,validate}.rs`
and tests by adding the opt-in `--scale` path; the soak's reload/validate
code path passes through those files. The default path is behaviourally the
same by inspection and directed tests (`max_sections = 1024`), but the final
binary differs. **A new full 24 h run on a binary built from the final
archive `e35eee2c…` is required before attributing O-09 to the O-01/new
tree**; this first run remains the O-09 evidence for its own binary. That
second run was executed on 2026-12-20/21 and failed the RSS criterion (see
the final-tree section at the top of O-09); this historical PASS is not
transferred to it.

## O-10 — «migrar de HAProxy sin ventana de mantenimiento» (CERRADO)

Published [`docs/haproxy-migration.md`](../haproxy-migration.md): the HAProxy
cycle (edit, `-c`, reload, lose stick-tables/stats) compared with the EQProxy
cycle (edit, validate, diff --journey, apply, preserve state), with the
literal O-01 measurements under the explicit bounded `--scale` mode (and the
default 1 024-section rejection stated), O-02 and O-03, each claim linked to
this evidence page, and the limits kept explicit (the historical O-09 PASS
is for the tested pre-O-01 binary `b2b4bc8c…`; the final tree first failed
the 24 h RSS criterion with `47ec4aebfcc5…`, was fixed with mimalloc
`no_thp`, and then passed 24 h with `e316346dd0aa…` — RSS +2.014 %; not
production ready). Updated 2026-12-24 with the literal benchmark, the
historical soak, the FAIL and the final PASS after the `no_thp` fix.

## Gates and tests executed in this tree

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | **exit 0** |
| `cargo clippy --workspace --all-targets -- -D warnings` | **exit 0** |
| `cargo test --workspace` | **exit 0: 56 targets, 1201 passed, 0 failed, 8 ignored** on the final scale-mode tree |
| `cargo build --workspace --release` | **exit 0** |
| `cargo vet --locked` | **exit 0, Vetting Succeeded (316 exempted)** |
| `cargo test -p eqproxy-cli --test operate_without_restart_e2e` | **8 passed, 0 failed** (7 earlier + the scale-mode E2E) |
| `cargo test -p eqproxy-config --lib validate::tests::scale_mode` | **2 passed** |
| `cargo test -p eqproxy-cli --test cli_e2e run_hot_maps_swap_under_traffic_without_config_reload` | **passed** |
| `cargo test -p eqproxy-cli --test cli_e2e sighup_reloads_the_config_under_traffic` | **passed** |
| `cargo test -p eqproxy-cli --test cli_e2e run_document_put_flips_the_backup_pool_live` | **passed** (regression caught and resolved: changed server definition resets health with contradiction log/metric) |

### Gates

Executed 2026-12-19 on the final scale-mode working tree (base `b6db468`),
stdout/stderr recorded locally in `/tmp/gates-v0105-scale.log` and
re-executed for this close-out on 2026-12-19 21:46:46 → 21:53:02 UTC with
identical exits and counts (`/tmp/gates-v0105-recheck.log`, local-only):

```text
cargo fmt --all -- --check                          exit 0
cargo clippy --workspace --all-targets -- -D warnings  exit 0
cargo test --workspace                              exit 0 (1201 passed, 0 failed, 8 ignored; 56 targets)
cargo build --workspace --release                   exit 0
```

Host-load note (earlier part of the increment): while another workspace's
`cargo test` and other desktop processes kept the Mac at load average 18–154,
intermediate runs hit timing-sensitive existing tests
(`slow_start_ramps_the_recovered_server_up`,
`run_document_put_flips_the_backup_pool_live`,
`run_all_backups_spreads_traffic_across_the_backup_pool`,
`run_http_check_interops_with_keep_alive_origin`,
`healthcheck_probes_the_live_admin_plane_and_listener_fallback`); each passed
in isolation. The slow-start test's window was raised 2 s -> 10 s without
changing its ratio assertions; the final full run above (1201 passed) is
clean. Docs gates: `check-secrets.py` OK, `check-evidence-test-citations.py`
OK, `check-release-notes.py --version 0.10.4` OK, `git diff --check` exit 0.
Re-run on 2026-12-21 12:32 UTC after adding the final-tree soak evidence:
`check-secrets.py` exit 0, `check-evidence-test-citations.py` exit 0,
`check-release-notes.py --version 0.10.4` exit 0,
`check-short-health-probes.py --self-test` exit 0, `git diff --check` exit 0,
and all relative links in the modified docs resolve. On 2026-12-21 only
docs/evidence and the local-only harness changed, so source audits were not
re-run then. On 2026-12-23 the O-09-RSS fix changed production source
(`eqproxy-cli/Cargo.toml` mimalloc `no_thp`, `eqproxy-cli/src/main.rs`
regression test); final gates were re-run on that tree (
`/tmp/gates-o09-rss3.log`): **fmt/clippy/test/build all exit 0, 56 targets,
1202 passed, 0 failed, 8 ignored** (existing 1201 + new allocator manifest
guard). Docs gates after the final FAIL/PASS updates: check-secrets exit 0,
check-evidence-test-citations exit 0, check-release-notes --version 0.10.4
exit 0, check-short-health-probes --self-test exit 0, git diff --check exit
0, all modified-doc links resolve.

### Audits (three legs)

- **Leg 1 — Veyra Proof:** earlier runs `20261219T020519Z` and
`20261219T022703Z` were **REJECTED** under external host load on the
timing-sensitive `slow_start_ramps_the_recovered_server_up`; the test window
was raised 2 s -> 10 s (assertions unchanged) and `20261219T024006Z` was
**ACCEPTED**. The final tree after the O-01 scale-mode change was audited
again: `20261219T174144Z` **ACCEPTED, exit 0**, evidence
`.veyra/evidence/20261219T174144Z/` — cargo test, nextest, llvm-cov,
fmt/check/clippy, deny, audit, dylint, semver-checks, veyra-e2e and
anti-theater OK. `cargo-geiger` remains **INCONCLUSIVE** (coverage warnings,
not a pass). A close-out re-run `20261219T220655Z` was **REJECTED (exit 1)**
under external host load (load average up to ~70 from another workspace's
concurrent Rust build): `cargo-llvm-cov` failed when existing timing test
`eqproxy-net` `pool_sizing_keeps_a_400_stream_burst_without_churn` got
connect timeouts (502) instead of 200; every other tool incl. cargo-test,
nextest, clippy, deny, dylint, semver-checks, veyra-e2e and anti-theater was
OK. It is kept on disk and not cited as a pass. After that load cleared and
the docs/evidence were updated, `20261220T021832Z` was **ACCEPTED, exit 0**
(`.veyra/evidence/20261220T021832Z/`, 615 s of tools): rustfmt, cargo-check,
clippy, cargo-test, cargo-audit, veyra-anti-theater, nextest, llvm-cov, deny,
machete, dylint, semver-checks and veyra-e2e OK; `cargo-geiger` still
**INCONCLUSIVE**, not a pass. No check was disabled and no test assertion was
changed for this run. After the O-09-RSS `no_thp` change, `20261223T015302Z`
was **ACCEPTED, exit 0** (`.veyra/evidence/20261223T015302Z/`, 550 s of
tools): rustfmt, cargo-check, clippy, cargo-test, cargo-audit,
veyra-anti-theater, nextest, llvm-cov, deny, machete, dylint,
semver-checks and veyra-e2e OK; cargo-geiger INCONCLUSIVE, not a pass.
- **Leg 2 — Rust Audit:** an earlier run found a new high `R16`
  (`self.topology.read() … .await` in `apply_candidate`); fixed by extracting
  the synchronous `snapshot_backends(&RwLock<AdminTopology>)` helper so no
  read guard exists across an `.await`. On the final scale-mode tree the
gate is **PASS**, exit 0, `report/rust-audit-20261219-184136.md`
(local-only): 6 high findings exactly match the 6 reviewed baseline
occurrences; 0 new, 0 extra, 0 stale. Re-run for this close-out on the same
source tree (2026-12-19 22:04–22:06 UTC): **PASS**, exit 0,
`report/rust-audit-20261219-230550.md` (local-only) — 0 critical, 0 new
high; high gate output: `6 high finding(s) exactly match 6 reviewed high
occurrence(s); 0 new, 0 extra, 0 stale`. Optional deep/supply-chain legs
remain **NOT EXECUTED** as listed in `report/not-executed-2026-12-19.md`.
Re-run on the final `no_thp` source tree (2026-12-23): **PASS**, exit 0,
`report/rust-audit-20261223-024955.md` (local-only) — high gate output:
`6 high finding(s) exactly match 6 reviewed high occurrence(s); 0 new, 0
extra, 0 stale`; optional deep/supply-chain legs remain **NOT EXECUTED** as
listed in `report/not-executed-2026-12-23.md`.
- **Leg 3 — Hindsight:** final O-09 PASS note stored in bank `eqproxy`,
  doc `8aede613-b1c7-4ddc-8423-ed6c01567bea` (12 memories, literal verified
  4 821 B, exit 0) with the no_thp diagnosis/fix, final binary/source
  identity, 24 h PASS (RSS +2.014 %), O-01 re-measurement, audits and docs;
  it supersedes `9b8e5552-b973-44b7-bdeb-93ebbb7c2f9b` (the intermediate
  FAIL-by-RSS note) and the earlier `d628f761-79c8-4bca-bfcb-01552fa5d4e7`.
  Recall for this increment:
  `hindsight-recall --area config,toolchain,audit,release --kinds
  lesson,discarded,env --check-tree` exited **2** (bank answered, no
  matches). Earlier broad recall in a prior close-out had exited 0 with 30
  notes (mostly v0.10.4 task summaries); none contradicted the tree.
