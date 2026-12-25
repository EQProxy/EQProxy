# Migrating from HAProxy without a maintenance window

Language: **English**.

**What this page answers:** how an operator moves routine HAProxy changes
(add a backend, edit a route, rotate a certificate, refresh a map) from the
edit → `-c` → reload → lose state cycle to EQProxy's edit → validate → apply →
keep serving cycle, with the measurements that back each claim. It is the
O-10 guide of Roadmap 0.10.5; every number links to the evidence that produced
it, and anything not measured is named as such.

Status: guide published 2026-12-19 for the v0.10.5 working tree on `main`
`b6db468` (changes uncommitted; workspace version still `0.10.4`). It is not a
production-readiness declaration; see [production-verdict.md](production-verdict.md)
and [KNOWN_GAPS.md](../KNOWN_GAPS.md).

## 1. The cycle difference in one table

| Step | HAProxy | EQProxy |
|---|---|---|
| Edit | rewrite `haproxy.cfg` | rewrite `eqproxy.toml` (or `PUT` the changed table at runtime) |
| Check | `haproxy -c -f haproxy.cfg` | `eqproxy config validate`, `config diff --journey` to see what changes for traffic |
| Activate | reload starts new processes; old ones drain with their connections | `POST /api/v1/certificates/reload` or `SIGHUP`; the single writer validates, resolves and swaps the snapshot in the **same process** |
| Sockets | new processes bind new sockets | a listener whose name and address are unchanged **keeps its socket**; only added/removed listeners open/close sockets |
| Metrics and state | reload resets stats; stick-tables drain; server states are ignored; the 3.0 management docs report one failure per 10 000 new connections/s during reload | `config_apply_total` accumulates; per-server drain/maintenance, health state, slow-start, affinity pin and weights survive unless the new configuration contradicts them (then the log and `config_apply_state_contradictions_total` say why) |
| Failure | old process may have stopped / new one fails | invalid or rejected candidate leaves the previous generation serving; the failure is in `/api/v1/status.config_apply`, `/metrics` and the audit trail |
| Rollback | restart old config | restore the file and reload (the file is the baseline; runtime `PUT`s are replaced), or use the offline `config rollback` state |

HAProxy background used for this comparison: its own documentation and issue
trackers state that new frontends/backends require a reload, that a reload
ignores server states and resets statistics, that stick-tables drain, and that
nginx's equivalent `HUP` replaces every worker (the sources are listed in
the maintainer-local `ROADMAP EQPROXY/ROADMAP/Roadmap 0.10.5.md` and
`USER_PAIN_POINTS.md`; neither is published). No HAProxy measurement was
re-run in this increment.

## 2. What was measured

### Apply latency ({O-01})

The roadmap's literal shape (800 frontends, 2 000 backends, 10 000 rules)
has **2 800** combined sections and 1 007 697 bytes (≤ 1 MiB). It is above
the default `MAX_SECTIONS = 1024` budget (ADR-0002): a default process still
rejects it with `too many sections: 2800 … maximum 1024` — see the preserved
earlier rejection [`evidence/v0105-o01/gate-limit-800-2000-10000.txt`](evidence/v0105-o01/gate-limit-800-2000-10000.txt)
and the current-binary reproduction
[`evidence/v0105-o01/default-rejection-current-netcup.txt`](evidence/v0105-o01/default-rejection-current-netcup.txt).
ADR-0002 (2026-12-19) keeps **1024 as the default** and adds an explicit,
bounded opt-in: the global `--scale` flag on `eqproxy run` (and on the
`config` validation commands) raises only that process's combined-section
ceiling to `MAX_SECTIONS_SCALED = 4096` (four times the default; 2 800 plus
1 296 headroom) while the 1 MiB file budget, 256 rules per listener and every
other check stay in force; a process above its own ceiling rejects the apply
and keeps serving the previous generation.

The numbers below are the **literal shape under that explicit `--scale`
mode**: 800 listeners, 2 000 backends, 2 000 servers and 10 000 rules
(1 007 697 bytes), real Linux binaries built from the working tree, 3
warm-up + 60 applies, each relaying through the full parse → validate →
resolve → swap path, 0 apply errors:

| Host (arch) | wall p50 / p95 / p99 (ms) | applier p50 / p95 / p99 (ms) | dataplane swap p50 / p95 / p99 (ms) | RSS steady / peak HWM (MiB) |
|---|---|---|---|---|
| netcup-bench, x86_64, 8 vCPU | 222.8 / 240.4 / 249.2 | 170 / 187 / 196 | 7 / 12 / 13 | 113.0 / 150.7 |
| oracle-quasar, aarch64, 4 vCPU | 222.0 / 244.3 / 252.3 | 170 / 191 / 199 | 11 / 12 / 15 | 116.5 / 152.6 |

Raw JSON (all 60 samples, RSS series, machine, topology, limits, config and
binary digests): [`evidence/v0105-o01/literal-netcup-amd64.json`](evidence/v0105-o01/literal-netcup-amd64.json)
and [`evidence/v0105-o01/literal-oracle-arm64.json`](evidence/v0105-o01/literal-oracle-arm64.json);
an independent idle-host recheck with the same binaries and method is in
[`recheck-netcup-amd64.json`](evidence/v0105-o01/recheck-netcup-amd64.json)
(220.4 / 237.5 / 252.8 ms) and
[`recheck-oracle-arm64.json`](evidence/v0105-o01/recheck-oracle-arm64.json)
(223.7 / 244.8 / 293.6 ms). The earlier gate-ceiling measurement (800
listeners, 224 backends, 10 000 rules, 923 421 bytes) is kept as historical
evidence in [`netcup-amd64.json`](evidence/v0105-o01/netcup-amd64.json) and
[`oracle-arm64.json`](evidence/v0105-o01/oracle-arm64.json).

The dataplane commit is milliseconds; the full apply is dominated by parsing,
validation and resolution. No numeric activation-time budget is agreed in
SPEC/ADR/roadmap, so this is observed capacity and latency, not a PASS
against a latency threshold; PP-04's ≤ 5 % p99 latency-delta criterion under
S-CFG-01 load is a separate experiment that is **NOT EXECUTED** here. EQProxy
does not claim an “instantaneous” apply: the measured table is the claim.
Full detail and entry points are in §O-01 of the
[evidence page](evidence/v0105-operate-without-restart.md#o-01--apply-latency-at-scale-cerrado-por-modo-de-escala-explicito).

### Metrics continuity ({O-02})

Real-binary E2E `metrics_continue_across_apply_and_retired_series_are_not_reused`:
1 request before the apply, one real exchange held in flight across the apply
(gated origin), then traffic after: `http_requests_proxied_total` is **1**
through the apply and **3** after the later requests — the sum of both
segments, not the second segment; the `connections_active` gauge is not reset
while the exchange is in flight; `config_apply_total{result="ok"}` is 2 after
two applies. With `[metrics] detailed = true`, the route series removed by
the apply is retired (`retired_total = 1`, listed under
`metrics_detail.removed` with its last counts, gone from the active families)
and when the route returns its series starts at **1**, not at the retired
count. See §O-02 of [the evidence page](evidence/v0105-operate-without-restart.md#o-02--metrics-continuity-and-retired-detail-series-cerrado).
There is no latency-histogram family in the exporter (ADR-0026 lists it as
pending); no histogram continuity is claimed.

### Operational state across an apply ({O-03})

Real-binary E2Es over a two-origin backend:

- a server drained through `PUT /api/v1/backends/api/servers/{target}/state`
  stays `drain` after an apply that does not contradict it; both weights stay
  `1`; a cookie-affinity pin lands on the same origin before and after;
- a server marked down by an HTTP `/healthz` check stays down across an apply
  that leaves the health check and server definition unchanged;
- a configuration that changes the health check or the server definitions,
  removes a drained server or changes the affinity mapping logs
  `WARN config apply state contradiction: …` with the reason and increments
  `eqproxy_config_apply_state_contradictions_total`; the new configuration
  wins.

See §O-03 of [the evidence page](evidence/v0105-operate-without-restart.md#o-03--operational-state-survives-apply-contradictions-are-reported-cerrado).

### Other hot operations

- **Certificate/CA rotation ({O-04}):** a real `openssl s_client` loop with
  mTLS completed ≥ 9 handshakes while the server leaf, the client leaf and the
  trusted client CA were rotated in three steps, with **0 failed handshakes**
  and `eqproxy_tls_handshake_failures_total = 0`; the served
  `tls_fingerprint` changed in the reload window; after the loop the removed
  CA was rejected in a negative control. [ADR-0035](adr/0035-hot-secrets-and-drift-runbook.md)
  §4 records it.
- **Map/list refresh ({O-05}):** a 100 000-entry map is reloaded from its file
  without a config reload (`cfg.reloads = 0`, all four `apply_*` counters 0);
  the change is visible on the next request including an open keep-alive
  connection; a malformed file keeps the last good map and increments
  `map_reload_failures`.
- **Failed applies ({O-06}):** invalid TOML returns 400 and an occupied port
  in a valid candidate returns 409 `swap_rejected` naming the address; in
  both cases the previous revision, listeners, backends and live traffic are
  unchanged.
- **SIGHUP vs admin reload ({O-07}):** the two paths produce equal observable
  state, equal selected metrics and equal audit records (origin differs:
  `sighup` vs `api`).
- **Audit trail ({O-08}):** `GET /api/v1/audit/apply` lists the last 256
  attempts (`startup`/`sighup`/`api` origin, operation, SHA-256 of the applied
  input, result, serving revision, duration); the read role can read but not
  apply; records survive reloads.

## 3. The migration runbook

1. **Translate and validate.** Import an existing file with
   `eqproxy config import --from haproxy`, read the report and fix every
   `revisar` line, then `eqproxy config validate --config eqproxy.toml` and
   `eqproxy config diff --journey` against the current file.
2. **Start EQProxy beside HAProxy.** Route a first slice to EQProxy while
   HAProxy keeps serving the rest. This initial cutover still steers traffic;
   it is the only window in the process, and it is a routing decision, not a
   reload.
3. **Routine changes run hot.** Edit the file; validate; apply with
   `POST /api/v1/certificates/reload` (write token, no `Origin`) or `SIGHUP`.
   Check `GET /api/v1/status` → `revision`, `config_apply` and
   `GET /api/v1/audit/apply`; traffic keeps being served by the same process
   and the unchanged listener sockets stay open. A failed candidate leaves the
   previous generation serving (see §2 O-06).
4. **Maps and IP lists.** Put the data in a file-backed map with
   `reload_interval`; replace the file atomically (write + rename). No apply
   and no socket change are needed; counters stay; a bad file keeps the last
   good map and is counted.
5. **Certificates and CAs.** Overwrite the files the configuration already
   names, then reload. For a CA change, serve the overlap bundle first, switch
   clients, then remove the old CA with a second reload; the measured loop in
   §2 O-04 saw no failed handshake. Check `tls_fingerprint` in status after
   each step.
6. **State the operator wants to keep.** Drain/maintenance set through
   `PUT …/state` survives unless that server disappears or is redefined; a
   health verdict survives when its check and server definition are unchanged;
   cookie affinity keeps pointing to the same slot while the server list is
   unchanged. Any contradiction is logged and counted; read the reason before
   assuming the old state is still there.
7. **Rollback.** The file stays the baseline: restore it and reload. Runtime
   `PUT`s are replaced by the file generation on `SIGHUP`; offline rollback
   of recorded `config apply` history remains the `config rollback` CLI path.

## 4. Limits and what is not claimed

- The literal O-01 shape needs the explicit bounded `--scale` mode
  (process ceiling 4 096 combined sections); a default process still rejects
  the 2 800-section file at 1 024. The measurements are observed capacity and
  latency, not a latency budget, and the default is not relaxed.
- The historical 24 h soak (O-09) completed on netcup-bench
  (2026-12-19 02:15:31.860 → 2026-12-20 02:15:32.534871 UTC, 24.0002 h,
  288/288 applies ok, 432 000 requests ok, RSS +4.895 %, FD growth 0, apply
  p95 53.24 → 53.353 ms) and passed the harness criteria on the **pre-O-01
  binary** `b2b4bc8c…`; raw files and the corrected duration-gate analysis
  are in [`evidence/v0105-o09/`](evidence/v0105-o09/). O-01 changed the
  reload and validation code files afterwards. **Final-tree validation ran
  and FAILED the RSS criterion**: the real 24 h soak with the final binary
  `47ec4aebfcc5…` and `--scale` completed on netcup-bench (2026-12-20
  12:28:01 → 2026-12-21 12:28:01 UTC, 24.000 h, 288/288 applies ok, 432 001
  requests ok) with raw verdict **FAIL**: RSS 22 682.7 → 24 725.5 KiB
  (+2 042.8 KiB, **+9.006 %**, above the unchanged 5 % line). FDs, TIME_WAIT
  and apply latency passed. The raw failed-run files and investigation are in
  [`evidence/v0105-o09-final/`](evidence/v0105-o09-final/). That failure was
  diagnosed as mimalloc THP-accounting inflation and fixed with the `no_thp` feature
  (see [`evidence/v0105-o09-rss/`](evidence/v0105-o09-rss/)). **The rebuilt
  final binary `e316346d…` (archive `7bd6ebd3…`, `--scale`) then passed a
  new 24 h soak**: 2026-12-23 01:50:29 → 2026-12-24 01:50:29 UTC, 24.000 h,
  1 440 samples, 288/288 applies ok, 432 001 requests ok, 0 errors; RSS
  12 935.2 → 13 195.7 KiB (**+2.014 %**), FDs max 12 → 11 (growth −1),
  TIME_WAIT max 321, apply p95 52.84 → 52.93 ms. Raw files are in
  [`evidence/v0105-o09-final-nothp/`](evidence/v0105-o09-final-nothp/);
  **O-09 and O-09-RSS are closed and the roadmap is 10/10.**
- No comparative HAProxy-vs-EQProxy benchmark under S-CFG-01 traffic was
  re-run here (that is the 0.10.7 benchmark line); no p99 latency-delta
  claim is made.
- EQProxy still does not promise zero-cut reloads for listeners that
  change address (adding/removing binds or closes those sockets) or for
  configuration fields fixed at startup (admin endpoint/tokens, access-log
  destination, metrics `max_series`); those warn or need a restart as
  documented. No `SO_REUSEPORT` zero-cut design is claimed.
- There is no latency-histogram metric family; counter, gauge and labelled
  detail continuity are what O-02 demonstrates.
- EQProxy remains **not production ready**: no external users yet, the Phase 9
  hardening gate is pending, and the release status is the published v0.10.4.

Evidence index: [v0105-operate-without-restart.md](evidence/v0105-operate-without-restart.md)
· [v0104-diagnostics.md](evidence/v0104-diagnostics.md)
· [release-0.10.4.md](release-0.10.4.md) · [SPEC §9](../SPEC.md).
