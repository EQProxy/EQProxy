# v0.10.5 — release record

> **Superseded as a publication:** v0.10.5 was not published; **v0.10.6 is the
> first stable release carrying the prepared v0.10.5 content** with the fixed
> Wolfi base and the pre-tag Scout preflight. This record is kept as the
> history of the blocked attempt. See [release-0.10.6.md](release-0.10.6.md).

Language: **English**.

**What this page answers:** what the 0.10.5 cut carries, which version and
documentation it contains, the candidate gates executed before the tag, how
the candidate relates to the O-09/O-01 evidence, and the outcome of the
release workflow (attempted 2026-12-25; **blocked at the Docker Scout gate**,
see §6). Anything not executed is marked **NOT EXECUTED**, never counted as a
pass.

- Version: **0.10.5**, from `[workspace.package] version` in `Cargo.toml`.
- Release type: patch (0.10.4 → 0.10.5), Roadmap 0.10.5 “operate without
  restarting” (O-01…O-10) plus the three v0.10.5 findings (input coverage,
  importer alignment, workspace/internal dependency alignment).
- Branch/HEAD at preparation: `main` at
  `b6db4682804a094d2c14848efc98b876232c3a11` plus the v0.10.5 working tree;
  the release commit and annotated, SSH-signed `v0.10.5` tag are cut only
  after the gates in §5 pass and §6 records the publication run.
- Release record at the tag: preparation copy (this page). **Outcome after the tag push: PUBLICATION BLOCKED — the workflow run
  [51784455787](https://github.com/EQProxy/EQProxy/actions/runs/51784455787)
  failed at the Docker Scout gate on the pinned Wolfi base (33 HIGH, 0
  critical); no GitHub Release or stable image tag was created. The signed
  tag `v0.10.5` (object `223a08202a7abc5d2c185ae7554dee3198ee9afa`) over
  commit `dd088c3e6df55fdc1852154648ace122e8b421b5` is preserved. The base
  pin was corrected in a follow-up commit on `main`; see §6 and
  [docs/evidence/v0105-release/README.md](evidence/v0105-release/README.md).**

## 1. What this cut carries

| Item | Change | Where |
|---|---|---|
| O-01 scale mode | Explicit bounded `--scale` (global flag) raises only the combined listener+backend section ceiling from 1 024 to 4 096 for that process; 1 MiB file budget, per-listener rules and all other checks stay; default processes still reject 2 800 sections. Literal 800/2 000/10 000 benchmark revalidated on final candidate amd64 + arm64 | `eqproxy-config/src/schema.rs`, `validate.rs`, `eqproxy-cli/src/main.rs`, ADR-0002, `operate_without_restart_e2e`, `docs/evidence/v0105-o01/` |
| O-02 metrics/state continuity | Shared counters survive apply; retired detail series removed from active families, counted in `eqproxy_metrics_detail_retired_total`, kept under `metrics_detail.removed` marked and never reused; completed drains carried per backend | `eqproxy-core/src/metrics.rs`, `eqproxy-net/src/balancer.rs`, `eqproxy-cli/src/main.rs`, `operate_without_restart_e2e` |
| O-03 state across apply | Admin drain/maintenance survives while `(backend,target)` exists; health-machine state restored when health check/server definition unchanged; contradictions logged/counted after commit; removed state dropped | `eqproxy-net/src/balancer.rs`, `eqproxy-cli/src/main.rs`, `operate_without_restart_e2e` |
| O-04 hot rotation | Server leaf, client leaf and trusted client CA rotation with a real `openssl s_client` loop and mTLS: 0 failed handshakes; negative control after loop; fixture certs generated at build time | `eqproxy-net/build-support/gen-test-certs.sh`, `operate_without_restart_e2e`, ADR-0035 |
| O-05 hot maps | Map/list refresh swaps under a held connection, invalid file keeps last good map, no config apply counted | `cli_e2e::run_hot_maps_swap_under_traffic_without_config_reload` |
| O-06 failed apply | Invalid or swap-rejected candidate leaves previous generation, revision, states and traffic untouched; one failure record | `operate_without_restart_e2e`, `eqproxy-cli/src/main.rs` |
| O-07 SIGHUP/API parity | Same observable status, counters, topology and normalized audit trail across SIGHUP and admin reload | `operate_without_restart_e2e` |
| O-08 apply audit | Bounded 256-record in-memory trail with sequence, UTC time, origin, operation, input SHA-256, result, revision, duration; `GET /api/v1/audit/apply` readable by authenticated roles; no secret/config text stored | `eqproxy-net/src/apply_state.rs`, `admin.rs`, `tls.rs::sha256_hex`, `operate_without_restart_e2e` |
| O-09 soak + RSS fix | `mimalloc` feature `no_thp` (no new crate): final 24 h `--scale` soak PASS on netcup-bench amd64 with unchanged criteria, RSS +2.014 % (limit 5 %), 288/288 applies, 432 001 requests, 0 errors; historical PASS and earlier FAIL preserved separately | `eqproxy-cli/Cargo.toml`, ADR-0014, `docs/evidence/v0105-o09-final-nothp/`, `v0105-o09-final/`, `v0105-o09/` |
| O-10 HAProxy guide | Migration cycle without a restart window, linked to measurements and limits | `docs/haproxy-migration.md`, `docs/README.md` |
| Finding 1: input coverage | Seven correction fuzz targets + seeds + workflow matrix; real-socket Admin/HTTP2/HTTP3/TLS/ACME bootstrap/local-CA tests; `parse_auth_url` rejects controls/spaces/port 0; ACME directory requires https; `config_values` found/fixed mixed-case `unix` scheme canonicalisation | `fuzz/Cargo.toml`, `fuzz/fuzz_targets/*`, `fuzz/seeds/*`, `.github/workflows/fuzz.yml`, `eqproxy-core/src/auth.rs`, `eqproxy-config/src/validate_acme.rs`, `schema.rs`, `eqproxy-net/tests/e2e_*_input.rs`, `e2e_tls_validation.rs`, `acme_*_e2e.rs`, `docs/evidence/v0105-input-coverage/` |
| Finding 2: importer alignment | Caddy wildcard `*`; rejected-only exit 2/report/no TOML; Traefik TLS entrypoint rejected; ingress `defaultBackend` + host-rule ordering + fallback review; rejected-only report path substitution; CLI help/README/SPEC/guides aligned; live tests for Caddy/Envoy/ingress fixes and real Traefik sticky failover | `eqproxy-config/src/import/{caddy,traefik,ingress,mod}.rs`, `eqproxy-cli/src/main.rs`, `import_contract*_e2e.rs`, `import_contract.rs`, `docs/converters.md`, migration guides, `docs/evidence/v0105-importer-audit/` |
| Finding 3: workspace versions | Workspace and all four member crates 0.10.5; internal deps centralised in `[workspace.dependencies]` with `path` + `version = "0.10.5"` and inherited; lockfiles change only workspace versions; no external dependency update | `Cargo.toml`, member manifests, `Cargo.lock`, `fuzz/Cargo.lock`, `eqproxy.toml.example`, `docs/evidence/v0105-workspace-versions/` |
| Test-only | Slow-start balancer E2E window 2 s → 10 s with unchanged ratio assertions; existing slow tests unchanged otherwise | `eqproxy-net/tests/e2e_balancer.rs` |

## 2. Version and documentation state

- `Cargo.toml`: `version = "0.10.5"`; member crates inherit
  `version.workspace = true`; internal requirements `^0.10.5`.
- `CHANGELOG.md`: `## [v0.10.5] — 2026-12-25`.
- `docs/release-notes/v0.10.5.md`: 11 non-empty prose lines, 189 words,
  5 highlights; `python3 .github/scripts/check-release-notes.py --version
  0.10.5` → `release notes OK: v0.10.5 (11 lines, 189 words, 5 highlights)`.
- Evidence pages added/aligned: `docs/evidence/v0105-input-coverage/README.md`,
  `docs/evidence/v0105-importer-audit/README.md`,
  `docs/evidence/v0105-workspace-versions/README.md`, the existing
  `v0105-operate-without-restart.md` and O-01/O-09 raw records.
- Public docs aligned for the audited behaviours: `README.md`, `SPEC.md`,
  `docs/converters.md`, `docs/caddy-migration.md`,
  `docs/traefik-migration.md`, `docs/ingress-nginx-migration-guide.md`,
  ADR-0002/0014/0035/0056; the old v0.10.4 records remain historical.
- Current-release links in README/docs/CONTRIBUTING/KNOWN_GAPS are refreshed
  in the post-publication documentation commit together with this record's
  publication section; the tag contains the preparation copy of this record.

## 3. Evidence attribution: O-09 and O-01 on the final candidate

The 24 h and benchmark evidence was produced before the audit fixes of
2026-12-25. The candidate therefore differs from the measured binaries; this
section records exactly how.

### O-09 (24 h soak; scope netcup-bench amd64 only)

Three separate runs are preserved, never merged:

1. **Historical PASS — binary `b2b4bc8c9e47fd681615c7b8a8e1158fb2c1075644a2f16f4328adba6ff3d6b6`**
   (2026-12-19/20, pre-O-01 tree): 24 h real, every stability criterion met;
   its harness had a duration-gate bug (last periodic sample 86 340.18 s vs
   86 400 s), so the raw harness output says NOT EXECUTED and the independent
   reanalysis in `docs/evidence/v0105-o09/analysis.json` applies the same
   thresholds to the full wall duration/raw CSV and gives PASS. That PASS
   belongs only to that binary and does not cover O-01 scale mode.
2. **FAIL — binary `47ec4aebfcc5ccf13a8ad889c0125b13a0852827ec79d976c13f1778bc773998`**
   (2026-12-20/21, final-tree with `--scale`): 24 h, 288/288 applies,
   432 001 requests, 0 errors, but RSS baseline-hour mean 22 682.7 KiB →
   last-hour 24 725.5 KiB = **+9.006 %**, failing the unchanged 5 %
   criterion. Raw: `docs/evidence/v0105-o09-final/`.
3. **Final PASS after `no_thp` — binary `e316346dd0aaddee1f185508bea15e2bd247596d3477babc6b935397335109af`**
   from source archive `7bd6ebd3…` (2026-12-23 01:50:29 → 2026-12-24
   01:50:29 UTC): 24 h on netcup-bench amd64, real `--scale` argv observed,
   1 440 samples, 288/288 applies ok, 432 001 requests, 0 errors; RSS
   baseline-hour mean 12 935.2 KiB → last-hour 13 195.7 KiB = **+2.014 %**
   (limit 5 %), FDs growth −1, max TIME_WAIT 321, apply p95 52.84 → 52.93 ms.
   Raw: `docs/evidence/v0105-o09-final-nothp/`.

**Relationship of the final candidate to the O-09 PASS.** The `no_thp`
archive `7bd6ebd3…` predates the 2026-12-25 audit work. The source files
changed after that archive are limited to: workspace/member version metadata
(`Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.*`); tests/fuzz targets/seeds;
documentation/evidence; `eqproxy-config/src/import/*` (only `config import`);
`eqproxy-core/src/auth.rs::parse_auth_url` (only when an auth rule is
configured); `eqproxy-net/src/http2.rs` (only an HTTP/2 accepted-error
counter; the soak traffic is HTTP/1.1); `eqproxy-config/src/validate_acme.rs`
(only when `[acme]` is configured); `eqproxy-cli/src/main.rs` `import()`
error-report path; and `eqproxy-config/src/schema.rs::parse_server_target`
plus its regression test. The soak configuration
(`docs/evidence/v0105-o09-final-nothp/eqproxy.toml`) uses only two normal
IPv4 backend targets, no auth, no ACME, no HTTP/2 and no `config import`.
`parse_server_target` returns the same `ServerTarget::Ip` for
`127.0.0.1:PORT` before and after the fix (the new branch only changes
mixed-case `unix:` scheme parsing and allocates nothing), so none of the
measured soak behaviours — RSS drift, FD growth, TIME_WAIT, apply success,
traffic success, apply p95 drift — changes semantically. The historical PASS
remains attributed to `e316346d…` and is not re-labelled as a soak of the
final candidate; **no new 24 h run was required or executed** because no
change affects the measured O-09 path. O-09 scope remains **amd64 only**.

### O-01 (literal 800/2 000/10 000 apply benchmark; scope amd64 + arm64)

The pre-audit final `no_thp` numbers remain in
`docs/evidence/v0105-o01/final-no-thp-{netcup-amd64,oracle-arm64}.json` for
binaries `e316346d…` / `89d77995…` (built from `7bd6ebd3…`; their
`--version` said `0.10.4`). Because the candidate changes
`parse_server_target` (called while validating every server on each reload)
and bumps the version, **O-01 was re-run on the final candidate in both
architectures** on the native hosts:

`@bash
# build each architecture natively from source archive
# sha256 e2b4c2cbfa8f0536cdff1778dfecea5893d84a684030fb1a123f109b2e895bca
docker buildx build --platform linux/<arch> --file docker/Dockerfile \
  --target export --output type=local,dest=... <source-tree>
python3 run_apply_bench.py --binary .../eqproxy --out ... --scale \
  --iterations 60 --tree "candidate working tree 2026-12-25"
`@

| Host / arch | Candidate binary sha256 | wall p50/p95/p99 (ms) | handler p50/p95/p99 (ms) | swap p50/p95/p99 (ms) | RSS steady / peak HWM (MiB) | Startup s | Applies / errors |
|---|---|---|---:|---:|---:|---:|---:|---|
| netcup-bench x86_64 (8 vCPU) | `0e19aee2f45e2a5cdba285fd6f3eec43b19f66b759026506e9691a27470bd068` | 229.2 / 253.2 / 265.2 | 176 / 200 / 212 | 9 / 17 / 18 | 103.3 / 134.9 | 0.261 | 60/60, 0 errors |
| oracle-quasar aarch64 (4 vCPU) | `d00b7d5173faa548a7055bed4a9af9f0387dcada8d6d84047be0909537f50ec5` | 225.6 / 250.0 / 263.4 | 173 / 197 / 211 | 11 / 13 / 14 | 102.1 / 128.2 | 0.259 | 60/60, 0 errors |

Both runs validated the literal shape: 800 listeners, 2 000 backends,
2 000 servers, 10 000 rules, 1 007 697-byte config, `mode = "scale"`,
limits 4 096 sections / 1 MiB / 256 rules per listener, effective topology
revision `v1`, 0 apply errors, `exit_code = 0`, version `eqproxy 0.10.5`.
Raw JSON:
[`v0105-o01/candidate-final-netcup-amd64.json`](evidence/v0105-o01/candidate-final-netcup-amd64.json)
and
[`v0105-o01/candidate-final-oracle-arm64.json`](evidence/v0105-o01/candidate-final-oracle-arm64.json).
These are observed latencies (no numeric O-01 budget exists); they are not a
claim of improving on the reference. The test scripts remain local-only under
`scripts/evidence/0105-o01/` and are not shipped.

## 4. Release commit content

The release commit contains the v0.10.5 source, manifests/lockfiles, tests,
fuzz targets/seeds/workflow, documentation, evidence pages, CHANGELOG,
release notes and this preparation record. Excluded as always (owner policy,
`.git/info/exclude`): `ROADMAP EQPROXY/`, `SERVIDORES.md`,
`.dockerignore`, `.gitignore`, `AGENTS.md`, `scripts/`, `report/`,
`.veyra/`, `artifacts/`, `dist*/`, `target/`, `.agents/`,
`.cloud-attachments/`, `.codegraph/`, `.codemap/`, `.evoforge/`,
`.freebuff/`, `.framework-r/`, `.githooks/`, `.DS_Store`, `wizard-*.sh`.
Commit message has no AI/bot attribution or co-author trailer; ownership
policy predicates are checked on the outgoing range before push.

## 5. Gates executed before the tag

| Gate | Command / evidence | Result |
|---|---|---|
| Format | `cargo fmt --all -- --check` | exit 0 |
| Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 |
| Workspace tests | `cargo test --workspace --locked` | exit 0: 1 253 passed, 0 failed, 8 ignored (64 test-result groups; 2026-12-25 macOS arm64, Rust 1.100.0) |
| Release build | `cargo build --workspace --release --locked` | exit 0; local binary `df0c7126…` `eqproxy 0.10.5` |
| Locked metadata | `cargo metadata --locked --format-version 1 --no-deps` | exit 0; all members 0.10.5; internal req `^0.10.5`; lockfiles only workspace versions changed (no external updates) |
| Fuzz build / check | `cargo check --manifest-path fuzz/Cargo.toml --bins --locked`; `cargo +nightly fuzz build` | both exit 0 |
| Fuzz campaigns | 30 s per target, seeds copied to temp corpus (`docs/evidence/v0105-input-coverage/`) | 7 added targets + 3 existing targets: `auth` 52 763, `tls_policy` 227 430, `expectation` 1 034 746, `http_semantics` 216 141, `compression_policy` 795 865, `cache_policy` 210 252, final `config_values` 578 697, `framing` 236 950, `rules` 86 959, `config_import` 9 841 runs; exit 0. `config_values` initially found a real canonicalisation bug (fixed; §1 Finding 1) |
| Input integration tests | `e2e_admin_input` 6, `e2e_http2_input` 4, `e2e_http3_input` 4, `e2e_tls_validation` 4, `acme_bootstrap_e2e` 2, `acme_http01_local_ca_e2e` 1; existing mTLS/rotation/ACME tests in full suite | all passed; external CA staging **NOT EXECUTED** (no authorized public name/CA access) |
| Importer contract | `import_contract` 11, `import_contract_e2e` 13 (incl. live Caddy/Envoy/ingress traffic); CLI matrix with release binary; Traefik v3.8.0 sticky failover probe | all passed; raw in `docs/evidence/v0105-importer-audit/` |
| O-01 revalidation | native amd64 + arm64 candidate builds and 60 measured applies each (above) | both 60/60, exit 0; raw JSON in `v0105-o01/candidate-final-*` |
| O-09 attribution | semantic diff review of post-soak changes; historical PASS/FAIL preserved | no new 24 h run required (no measured-path change); scope amd64 |
| Doc gates | `check-secrets.py` self-test + normal + `--range origin/main..HEAD`; `check-evidence-test-citations.py` self-test + normal; `check-short-health-probes.py` self-test + normal; `check-docker-build-target.py` self-test + normal; `check-uid-skips.py --self-test`; `check-release-notes.py --version 0.10.5` | all exit 0 (citations: 231 documents, 280 identifiers; probes 19 found/2 declared; notes OK) |
| Supply chain | `cargo deny check`; `cargo vet --locked`; `cargo audit`; `cargo semver-checks --baseline-rev v0.10.1 --release-type major` | deny exit 0 (advisories/bans/licenses/sources ok); vet exit 0 (316 exempted); audit exit 0 (0 vulnerabilities); semver exit 0 (no update required) |
| Veyra Proof | `/Users/toni/.veyra/.venv/bin/veyra audit . --profile standard` | **EXECUTED result recorded in §5.1; evidence `.veyra/evidence/`** |
| Rust Audit gate | `.github/scripts/rust-audit-gate.sh` with Python ≥3.11 and checked-out engine 0.2.9 | **EXECUTED result recorded in §5.1; report `report/`** |
| Hindsight | recall for areas release/fuzz/http2/http3/tls/admin/config | bank answered with no notes for the requested areas (exit 2); note written at close-out if reachable (see final delivery) |
| Docker image / Scout | release workflow job `image` | **FAILED after the tag was pushed**: Docker Scout found 0 critical / **33 high** on the old pinned Wolfi base digest, exit 2; promotion, GitHub Release and Docker Hub mirror skipped (see §6). Corrected base digest scanned locally: 0C/0H/0M/0L on both architectures |

### 5.1 Audit results (filled after execution)

- **Rust Audit gate (Leg 2, blocking): PASS, exit 0.** Command:
  `.github/scripts/rust-audit-gate.sh` with Python 3.13 and engine 0.2.9
  (sha256 `6b086299…`). The strict checker reports **6 reviewed high
  findings exactly matching the 6 baseline occurrences; 0 new, 0 extra, 0
  stale** (report `report/rust-audit-20261225-131206.md`, local-only;
  not-executed report `report/not-executed-2026-12-25.md`). The first run
  did fail with two new R09 highs in fuzz-target oracles
  (`fuzz/fuzz_targets/expectation.rs` `panic!` and
  `fuzz/fuzz_targets/cache_policy.rs` `.unwrap()`); both were rewritten as
  assertions in the targets, not added to the baseline, both targets were
  re-run (930 471 and 215 344 runs, exit 0), and the gate was re-run to the
  PASS above. Medium/low findings are reported by the tool as informational;
  the gate gates high/critical. The deep/supply-chain legs
  (`cargo --deep`, `cargo --supply-chain`, `cargo --miri`,
  `scan --online`) remain **NOT EXECUTED** as listed in the tool's
  not-executed report.
- **Veyra Proof (Leg 1, blocking): ACCEPTED, exit 0, evidence
  `.veyra/evidence/20261225T121242Z/` (timestamp `20261225T121242Z`,
  macOS/aarch64, Rust 1.100.0, profile `standard`).** Command:
  `/Users/toni/.veyra/.venv/bin/veyra audit . --profile standard`.
  Decision reason: “All required profile tools executed without blocking
  findings”. Tools OK: rustfmt, cargo check, clippy, cargo test, cargo-audit,
  veyra-anti-theater, cargo-nextest, cargo-llvm-cov (84.16 % line/region
  total as printed by llvm-cov), cargo-deny, cargo-machete, dylint,
  cargo-semver-checks, veyra-e2e; wall total 523.7 s. **cargo-geiger is
  INCONCLUSIVE** (4 runs reported coverage warnings; unsafe counts are a
  lower bound, not a pass), exactly as in the prior cuts.
- **Hindsight (Leg 3, mandatory attempt): recall executed for areas
  release,docker,fuzz,http2,http3,tls,admin,config,process (exit 2: no
  memories in the eqproxy bank for those areas). Close-out note attempted at
  delivery; outcome reported in the final delivery, not claimed as a pass
  if the bank is unavailable.**

## 6. Publication record — attempted 2026-12-25, BLOCKED at Scout

- **Commit and tag (preserved):** release commit
  `dd088c3e6df55fdc1852154648ace122e8b421b5` pushed to `main`; annotated
  SSH-signed tag `v0.10.5`, tag object
  `223a08202a7abc5d2c185ae7554dee3198ee9afa`, tagger Doken
  <Doken-Tokuyama@users.noreply.github.com>; signature verified with the
  ED25519 key SHA256:CcbIhBxYmPf71LtEYCrMzAVOX/PtTdwwnvCTiTmR+WA. The tag was
  **not moved, deleted or re-signed** after the failure.
- **Workflow:** [run 51784455787](https://github.com/EQProxy/EQProxy/actions/runs/51784455787)
  — **failure** (tag push event, head `dd088c3…`). Native-preflight, guard
  (1 253 tests as unprivileged and as root on the Linux tag tree, uid-skip
  gate, deny, vet, semver, version pin, release notes) and Linux binaries +
  SBOM all succeeded. The `image` job failed at
  **Docker Scout gate (linux/amd64 and linux/arm64, critical/high = 0)**:
  **0 critical / 33 high / 0 medium / 0 low** (11 vulnerable packages,
  glibc 2.44-r31 in the pinned base; exit 2). `release`, `sync-main` and
  `dockerhub_page` were skipped.
- **Visible artifacts after the failure (none were deleted):**
  - No GitHub Release for v0.10.5 (`gh release list` still shows v0.10.4
    as Latest; `releases/tags/v0.10.5` is 404).
  - GHCR candidate tags were pushed before the gate:
    `ghcr.io/eqproxy/eqproxy:0.10.5-candidate` (index
    `sha256:7db7035a72957b881aa4c97984476b47b2b1f8cf7acab475e3714abdb67522fc`;
    amd64 manifest `sha256:80ef0c3f8c33a3a5ba6d46f677bf4cd922ce71bf41d5c1a2c653da41dda1d0ce`;
    arm64 manifest `sha256:0fdf0033b3a185f4da62e4401e60d41142481ce590fc14ca534b4c65e3d719e7`;
    attestations `sha256:3a3441d4…` / `sha256:22995984…`) and the
    per-arch candidate tags, all preserved, not promoted.
  - No stable `:0.10.5` tag on GHCR or Docker Hub; `:latest` on both still
    resolves to the 0.10.4 index
    `sha256:4d312a571c78fe271ed5b26562a09a391cff7c7bc0197c8ea5207ff575e1c99c`.
    Docker Hub was not modified.
  - Workflow binary/SBOM artifacts were not attached to any public release.
- **Root cause / correction prepared on `main` (tag untouched):** the
  pinned Wolfi base `sha256:2e22ccbd…` ships glibc 2.44-r31; Scout flags 33
  HIGH fixes (glibc fixed in 2.44-r38 etc.). The current upstream base index
  `cgr.dev/chainguard/wolfi-base:latest` is
  `sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc`
  (glibc 2.44-r39). Docker Scout v1.28.0 on that base returns **0 critical /
  0 high / 0 medium / 0 low** on `linux/amd64` and `linux/arm64`. The
  follow-up commit on `main` updates the runtime `FROM` pin and
  `org.opencontainers.image.base.digest` label to that digest. It cannot
  be applied to the already-published signed tag without changing the tag's
  identity, which was not done. **Publication of v0.10.5 remains blocked**
  until the owner either authorizes a new patch release from `main` (with
  the corrected base) or explicitly authorizes retiring/re-creating the
  v0.10.5 tag. Raw evidence:
  [docs/evidence/v0105-release/README.md](evidence/v0105-release/README.md).
- **Follow-up commits on `main` (tag untouched):** besides the base pin,
  follow-ups force-add the raw `.log` evidence files linked from
  `docs/evidence/v0105-*` that the maintainer's global `*.log` ignore had
  kept out of the release commit (31 files, ~5.3 MB; the immutable tag tree
  `dd088c3…` does not contain them) and fix a Linux CI race in the new
  `e2e_http3_input` test: run `51784430605` on `dd088c3` failed because the
  test read `tls_handshake_failures` before the server task incremented it.
  The follow-up polls the counter up to the test wait budget; the targeted
  test passes. CI on the final `main` commit is checked after the docs commit
  and reported in the final delivery.

## 7. Limits

- **O-09 is amd64-only** (netcup-bench); **O-01 is amd64 and arm64**. No other
  architecture or platform is claimed for either.
- **O-09 PASS belongs to `e316346d…`/archive `7bd6ebd3…`**; the historical
  PASS `b2b4bc8c…` and FAIL `47ec4aeb…` stay separately recorded. No new
  24 h soak was run on the final candidate because post-soak changes do not
  touch the measured path (rationale in §3); this is a semantic attribution,
  not a claim that the candidate binary hash equals `e316346d…`.
- **ACME external staging is NOT EXECUTED on this candidate** (no authorized
  public name/DNS/CA credentials); local CA HTTP-01 test uses an in-process
  CA transport test double; HTTP-01 board and install glue are real. Existing
  v0.10.3 staging evidence remains historical.
- **Fuzz campaigns are 30 s/short** on macOS arm64, not long-run coverage
  proof; delegated HTTP/2/HTTP/3/crypto parsers are exercised by real
  library integration tests, not fuzzed as EQProxy code.
- **Importer scope is partial** for Envoy (static bootstrap subset; regex
  routes/xDS rejected) and bounded for Caddy/Traefik/ingress-nginx as the
  guides state; ingress-nginx is file-only, not a Kubernetes controller,
  and no live cluster E2E was run for this audit.
- **crates.io publication is not part of this release**; crates remain
  workspace/source-distributed. `cargo package` succeeds for
  `eqproxy-core` and fails for crates with unpublished internal path
  dependencies (expected; see `v0105-workspace-versions`).
- **cargo-geiger** remains **INCONCLUSIVE** if the Veyra report says so;
  deep/supply-chain extra legs (`cargo --deep`, `cargo --supply-chain`,
  `cargo --miri`, `scan --online`) remain **NOT EXECUTED** if not run by
  the environment. Docker Scout and published-image re-pull/replay are
  executed by the tag workflow, not locally.
- No Darwin binary is published; macOS builds from source. HTTP/3 remains
  experimental per the existing ADRs; no production-ready declaration is
  made by this patch cut.
- **v0.10.5 is not published:** the signed tag and GHCR candidate manifests
  exist from the failed attempt, but no GitHub Release, stable image tag or
  Docker Hub update was created. See §6 for the blocked state and the
  corrected base pin prepared on `main`.
