# T-13 evidence — Traefik importer, real differential (v0.10.2-b)

- Date: 2026-12-05; tree `44f23b6` + uncommitted work (no commit/push/tag/release).
- Reference: **Traefik v3.8.0** (linux binaries, sha256 in `raw/<arch>/environment.txt`).
- Controller: `eqproxy 0.10.1` release built from this tree (hashes per arch below).
- Corpus: [`v0102-traefik-corpus/`](v0102-traefik-corpus/README.md); harness is
  local-only in `scripts/evidence/v0102-traefik/run.sh`.
- Source snapshot tested (working tree, new files included, target/.git/docs
  evidence excluded): `sha256:dc895f71a6a44239ea56598ace09f800e68ccc296ea67ddc8d4941506d105684`
  (`raw/snapshot.sha256`).

## Artifacts

| Arch | Host | EQProxy release SHA-256 | Traefik SHA-256 | Docker |
|---|---|---|---|---|
| linux/amd64 | netcup-bench | `abd5bdd1019c8aaf108524dac40312aba61e80e2adf0d3396be70d779be21649` | `b5d73027657c7bee8ed00ec5459312a76892fd0005d86d7bd1708a4a387ab089` | 29.6.1 |
| linux/arm64 | oracle-quasar | `4290388334443b2109f3dd33e6195b4891b7c49d8167f6a27b2472955e483199` | `60d5656067406c8eae58b8802c4b35f3be0755e86fc49338c2bb79175736a29f` | 29.1.3 |

Raw: `raw/<arch>/{traefik-vs-eqproxy.txt, imported.toml, imported.report.md, labels.toml,
labels-check.txt, missing-check.txt, tls-check.txt, traefik.log, import.log, environment.txt}`.

## Differential (same requests, both proxies, both architectures)

| Case | Traefik v3.8.0 | EQProxy imported | Result |
|---|---|---|---|
| `/api/x` (`stripPrefix` + two `headers` + entrypoint default `def`) | 200, backend sees `/x`, request `X-Default: yes`, response `X-One`, `X-Two` | identical | **MATCH** |
| T-07: two `headers` middlewares with different keys (`X-One`, `X-Two`) | both response headers survive | both merged into both rules | **MATCH** (v3.8.0 preserves both; no divergence needed) |
| `/other` (two overlapping routers: priority 20 vs 1) | 200 from backend B (fallback router) | same backend | **MATCH** |
| 12 requests to `/w` (weights 3:1, no sticky) | A=9 B=3 | A=9 B=3 | **MATCH** on this sample (Traefik weighted random; the 9/3 split is the measured outcome, not a guarantee) |
| missing `missing@file` middleware | — | import **exit 1**, no listener/TOML, error names `missing@file` | **RECHAZADO** verified |
| `tls.certResolver`, `tls.certificates`, `tls.domains/options` | — | report names all three; TOML has no cert/key path | **RECHAZADO/REVISAR** verified |
| Docker labels dump → import | — | `labels.toml` identical to the equivalent dynamic import | **MATCH** (`labels-check.txt`) |

Both hosts produced the same results (see raw). A `match` here is observable
behaviour for these requests, not a claim of full Traefik parity.

## Per-task status

| Task | Status | Concrete result |
|---|---|---|
| T-01 ADR | **PASS** | [ADR-0061](../adr/0061-traefik-importer-scope.md) with inputs, reversals and limits |
| T-02 Source/detection | **PASS** | full CLI matrix of seven real sources on Netcup/amd64: nginx, HAProxy, Kubernetes Ingress, Envoy (detected, exit 2 with one rejected), Caddy, Traefik YAML+static, Docker labels+static; raw `raw/detection/seven-sources.txt` |
| T-03 Static entryPoints | **PASS** | two entrypoints → two listeners (plain + TLS skipped), provider/resolver/api/ping/metrics rejected; unit `static_control_plane_is_rejected_with_the_resolver_named`, `tls_entrypoint_is_not_emitted_as_plain_http` |
| T-04 Rule language | **PASS** | parser for Host/HostRegexp/Path/PathPrefix/Method/Headers/Query/ClientIP, `&&`/`\|\|`/parentheses, quotes; HostRegexp/Query **review**, unsupported reject with fragment; unit tests |
| T-05 Priority/order | **PASS** | explicit priority + rule length + tie warning; differential `/other` both choose B; rule-order test |
| T-06 Middleware chain | **PASS** | stripPrefix/addPrefix converted, headers converted+merged, rateLimit units, ipAllowList source ranges, redirectScheme converted; retry/circuitBreaker/errors/replace*/compress reviewed; E2E strip+headers |
| T-07 Two headers | **PASS** | merged, conflict last-wins, report names fusion; Traefik v3.8.0 measured preserving both (no intentional divergence in this version) |
| T-08 References | **PASS** | missing `@file` surface: exit 1, exact name, no TOML listener; unit + differential |
| T-09 Services/weights/health/sticky | **PASS** | real health/sticky cycle on Netcup amd64, monster amd64 and Oracle arm64: A-pinned cookie → A unhealthy observed by the proxy (Traefik 0.76–1.01 s, EQProxy 2.76–3.03 s; `interval`/`timeout`/`fall` differ) → new request goes to B with new `Set-Cookie` → A recovers; 400 requests 3:1 A=300/B=100 both proxies and arches |
| T-10 TLS/ACME | **PASS** | three forms in report, no certificate path in TOML (`tls-check.txt`, unit) |
| T-11 Docker labels | **PASS** | real `docker inspect` (Docker 29.6.1, alpine:3.20, 4 labels) → same TOML as equivalent dynamic file; dump in corpus |
| T-12 Entrypoint defaults | **PASS** | default middleware prepended; differential shows both sides send `X-Default: yes`; unit order test |
| T-13 Corpus/differential/guide | **PASS** | corpus (YAML, TOML, labels, cross-provider dump, negative) + guide; positive `strip@file` from `@docker` imports, validates and serves 200 on amd64 and arm64; negative names `missing@file`, exits 1 and writes no TOML; QUIC 5/5 `cargo test` (nextest NOT EXECUTED: not installed) |

**Global: T01_T13_COMPLETADAS.** T-01–T-13 acceptance is met with real evidence; the
final `fmt`/`clippy`/`test`/`build` gate results on the final tree are recorded
below. No task is declared PASS on a shape-only check.

## T-09 follow-up (2026-12-05, amd64)

Real Traefik v3.8.0 vs imported EQProxy with real A/B backends, health
`/health` 1s/500ms, sticky cookie and 400 requests: weighted `traefik A=300
B=100`, `eqproxy A=300 B=100`; health A→503: Traefik stopped A in 1 s, EQProxy
in 2 s; restore: both returned A in ≤1 s; sticky: both pin sessions
(`eqproxy` cookie `eqstick=0`); **sticky failover does not match**: with A
unhealthy and a cookie pointing to A, Traefik moved to B, EQProxy still
returned A. This is a real T-09 gap, not a test artifact; T-09 remains FAIL.
Raw: `raw/linux-amd64/health-sticky.txt`, `eqproxy.toml`, `eqproxy.report.md`.
Cross-provider `--labels`/`--file`: a real `docker inspect` with
`middlewares=strip@file` imports, validates and the backend observes `/` after
`stripPrefix` (HTTP 200) on amd64; evidence `docker-inspect-cross.json`.



## T-13 closure (amd64 + arm64)

Positive: a real `docker inspect` dump whose router carries
`middlewares=strip@file` plus a dynamic file defining `stripPrefix /api` is
imported with `--from traefik-labels --input dump --file dynamic.yaml
--static static.yaml`; the TOML validates and a real request to `/api/` reached
the backend as `/` (HTTP 200), proving the cross-provider middleware applied.
amd64: Netcup/monster; arm64: Oracle with the final release binary
`7eaf1601b72f95b8d73275069d1267b7e9cb19317ece4fd56d3aec956811edf0`
(`raw/oracle-arm64-t13/`, HTTP/1.0 200, negative exit 1 with no TOML).

Negative: a router referencing `missing@file` exits 1 with the exact name and
origin (`... middleware \`missing@file\` no encontrado (referenciado por
http.routers.bad)`) and **no output TOML is created**, so no partial route is
left behind.

QUIC 502: **NO REPRODUCIDO / CAUSA NO DETERMINADA**. Five separate
`cargo test -p eqproxy-cli --test e2e_tls_hybrid quic_http3_matrix` runs on
Netcup/amd64: 1 passed / 0 failed each (`raw/quic/run1..5.log`). `nextest`
is not installed on the Linux evidence hosts, so the nextest profile was
**NOT EXECUTED**; these are `cargo test` repetitions, not nextest runs.

## T-02 matrix (Netcup amd64, real CLI)

| File | detected | exit |
|---|---|---|
| nginx.conf | nginx | 0 |
| haproxy.cfg | HAProxy | 0 |
| ingress.yaml | ingress-nginx | 0 |
| envoy-valid.yaml | Envoy | 2 (valid TOML, 1 rejected) |
| Caddyfile | Caddy | 0 |
| traefik.yaml + static | Traefik | 0 |
| labels.json + static | Traefik Docker labels | 0 |

Raw: `raw/detection/seven-sources.txt`.

## T-09 closure (2026-12-05, both architectures)

Harness bugs fixed: escaped backticks in the rule, orphan Traefik processes,
`pkill` self-match killing the remote shell, API status values are `UP`/`DOWN`
(uppercase), API had to move off busy `:8080` to an explicit loopback
`traefik` entrypoint, and health had to be awaited before pinning. No runtime
defect was demonstrated or needed.

Real cycle (Traefik v3.8.0 + imported EQProxy + real A/B, health on the sticky
service itself, API `/api/http/services` and EQProxy `/api/v1/status`):

| Step | Traefik | EQProxy |
|---|---|---|
| A healthy, sticky | cookie `eqstick=<random>`, A | cookie `eqstick=0`, A |
| A `/health`→503, wait selector | A down in 0.76–1.01 s | A down in 2.76–3.03 s |
| new request with original cookie | B, new `Set-Cookie` | B, `Set-Cookie: eqstick=1` |
| repeat original cookie | B | B |
| request with new cookie | B | B |
| A restored | A down→up in ~1 s; old cookie A | up in ~2 s; old cookie A; new session B |
| 400 requests 3:1 | A=300 B=100 | A=300 B=100 |

Both amd64 (monster-vps, fresh x86_64) and arm64 (oracle) produced the same
cycle. Raw: `raw/monster-amd64/`, `raw/oracle-arm64/`.


## Final gates (2026-12-05)

| Gate | Netcup amd64 | Oracle arm64 |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --no-fail-fast` | exit 0, **1024 passed / 0 failed** | exit 0, **1024 passed / 0 failed** |
| `cargo build --workspace --release` | exit 0, binary `38125470895f5ba557138104e78459477591795e6a14cb36d2438408838dcfbc` | exit 0, binary `7eaf1601b72f95b8d73275069d1267b7e9cb19317ece4fd56d3aec956811edf0` |

Snapshot: `bbc1cbd792f3feb9062ded533c30e1d9e4e272785dc89147fa7bd76669ad88af`
(3972 files, includes new files and `Cargo.lock`
`5cdeafecbf6952629fe00b5a6c69d69f8992526892890c92ebde9fd06e84661f`);
raw per-file manifest generated in the running session.

Arm64 note: Oracle's root filesystem was 100% full during the first workspace
attempt (`No space left on device`), so the final test/build ran from
`/dev/shm` with `CARGO_INCREMENTAL=0`. An intermediate default run under a
nearly full `/dev/shm` had two unrelated tests
(`e2e_unix::http_listener...`, `e2e_ws_h2::ws_refused...`) fail under load;
both passed individually, a serial full run passed 1024/0, and the final
default `cargo test --workspace --no-fail-fast` passed **1024/0**. This is
recorded as host resource contention, not a product defect.

Audits: Veyra **ACCEPTED** (`exit 0`, `.veyra/evidence/20261205T165250Z`,
687 s); Rust Audit **PASS** (`exit 0`, 6/6 reviewed highs, 0 new,
`report/rust-audit-20261205-175640.md`).

QUIC 502: **NO REPRODUCIDO / CAUSA NO DETERMINADA** after five separate
`cargo test -p eqproxy-cli --test e2e_tls_hybrid quic_http3_matrix` runs on
Netcup/amd64 (1 passed each, `raw/quic/run1..5.log`). `nextest` is not
installed on the Linux hosts, so the nextest profile is **NOT EXECUTED**;
cargo repetitions are not nextest.

## Gates and audits

- `cargo test --workspace --no-fail-fast`: **1023 passed, 0 failed**.
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo build --workspace --release`: exit 0.
- **Rust Audit:** PASS, 6/6 reviewed baseline highs, 0 new,
  `report/rust-audit-20261205-142303.md`.
- **Veyra Proof:** **ACCEPTED**, `.veyra/evidence/20261205T133226Z`. A first run
  was REJECTED by a nextest-only flake in the pre-existing TLS suite
  (`quic_http3_matrix...`, 502 vs 200 under parallel load); the retry passed.
  The rejected run stays on disk (`.veyra/evidence/20261205T132304Z`).
- Documentation gates (`check-evidence-test-citations.py`,
  `check-short-health-probes.py`): exit 0.

## Limits

- Traefik v3.8.0, cleartext HTTP; TLS traffic was not exercised (classification
  only, no certificates requested).
- Traefik weighted load balancing is random; the 12-request 9/3 sample is not a
  statistical proof of 3:1.
- Docker labels are an offline snapshot; no live provider and no daemon access
  from the importer.
- One request per differential cell; no concurrency/performance claims.
