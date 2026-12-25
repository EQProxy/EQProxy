# v0.10.6 — release record

Language: **English**.

**What this page answers:** what the 0.10.6 cut carries (the first stable
release with the prepared v0.10.5 work), its version/documentation state,
dependency and runtime-base review, O-01/O-09 evidence attribution, candidate
gates, the pre-tag Scout preflight, and the publication result. Anything not
executed is marked **NOT EXECUTED**, never counted as a pass. The copy in the
tag is the preparation record; the follow-up documentation commit on `main`
adds the executed preflight and publication results without moving the tag.

- Version: **0.10.6**, from `[workspace.package] version` in `Cargo.toml`.
- Release type: patch (0.10.4 → 0.10.6; **first stable publication** after the
  blocked v0.10.5 tag attempt), carrying Roadmap 0.10.5 (O-01…O-10), the three
  v0.10.5 findings, and the v0.10.6 Scout/dependency/release-preflight work.
- **Historical v0.10.5 tag:** the annotated SSH-signed tag `v0.10.5`
  (object `223a08202a7abc5d2c185ae7554dee3198ee9afa`) points to
  `dd088c3e6df55fdc1852154648ace122e8b421b5` and is preserved. Its workflow
  run [51784455787](https://github.com/EQProxy/EQProxy/actions/runs/51784455787)
  failed at the Docker Scout gate (0 critical / 33 high, old Wolfi base
  `sha256:2e22ccbd…`); no v0.10.5 GitHub Release or stable image tag exists.
  The blocked attempt is documented in [release-0.10.5.md](release-0.10.5.md)
  and [evidence/v0105-release/README.md](evidence/v0105-release/README.md).
  **v0.10.6 is the first stable publication that carries the prepared
  v0.10.5 changes.**
- Last public release before this cut: **v0.10.4** (2026-12-18).
- **Status: PUBLISHED 2026-12-25.** Release commit
  `02aab23205e2bc2df641edf11575d5e93772974d`, annotated SSH-signed tag
  `v0.10.6` (object `48f91a621bdb6ff4c0d56a7b2f029238605586df`), workflow run
  [51852955552](https://github.com/EQProxy/EQProxy/actions/runs/51852955552)
  completed **success**; CI [51842523472](https://github.com/EQProxy/EQProxy/actions/runs/51842523472)
  and the full-image preflight [51842522549](https://github.com/EQProxy/EQProxy/actions/runs/51842522549)
  both passed on the same commit before the tag was cut.

## 1. What this cut carries

### Accumulated from the prepared v0.10.5 (first published here)

- **O-01…O-10 “operate without restarting”**: bounded `--scale` (4 096
  combined sections), O-02 retired detail-series/state continuity, O-03
  operational state across apply with contradiction log/metric, O-04 hot
  server/client/CA rotation, O-05 hot map/list refresh without apply, O-06 no
  partial state on failed apply, O-07 SIGHUP/admin parity, O-08 bounded apply
  audit trail `GET /api/v1/audit/apply`, O-09 24 h soak + mimalloc `no_thp`
  RSS fix, O-10 HAProxy migration guide. Full detail and raw evidence:
  [evidence/v0105-operate-without-restart.md](evidence/v0105-operate-without-restart.md).
- **Finding 1 — input coverage:** seven new correction fuzz targets plus the
  three existing targets, committed seeds/workflow matrix; real Admin API,
  HTTP/2, HTTP/3/QUIC, TLS/mTLS and ACME bootstrap/local-CA tests;
  `parse_auth_url` control/space/port-zero rejection; ACME directory
  HTTPS-only validation; `parse_server_target` mixed-case `unix` scheme
  round-trip fix found by `config_values` fuzzing. Evidence:
  [evidence/v0105-input-coverage/README.md](evidence/v0105-input-coverage/README.md).
- **Finding 2 — importer alignment:** Caddy wildcard `*`, rejected-only exit
  2/report/no TOML, Traefik TLS entrypoint rejection and missing-reference
  errors, ingress `defaultBackend` translation and host-rule ordering,
  rejected-only report path substitution, CLI/README/SPEC/guides aligned with
  the tested scope; live traffic tests for converted subset and Traefik
  sticky failover against v3.8.0. Evidence:
  [evidence/v0105-importer-audit/README.md](evidence/v0105-importer-audit/README.md).
- **Finding 3 — workspace/internal versions:** all members and internal
  `path` constraints aligned (0.10.5 then 0.10.6), centralised under
  `[workspace.dependencies]`. Evidence:
  [evidence/v0105-workspace-versions/README.md](evidence/v0105-workspace-versions/README.md).

### Specific to v0.10.6

- **Docker Scout fix:** runtime base pin (and OCI `base.digest` label) in
  `docker/Dockerfile` is
  `sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc`
  (glibc 2.44-r39), replacing the old `sha256:2e22ccbd…` base that had 33
  HIGH findings. The corrected base was verified locally at 0C/0H/0M/0L on
  amd64 and arm64; the **full images** are the gate, scanned by preflight and
  by the tag workflow.
- **Pre-tag full-image preflight:** `release.yml` `workflow_dispatch` now
  runs the same guard, native Linux builds, full multi-arch candidate image
  build on netcup-bench/oracle-quasar, per-architecture Docker Scout scan on
  each manifest digest, native image journeys and admin ACL E2E, using
  commit-scoped candidate tags (`VERSION-candidate-SHA12`). It saves Scout
  version, build info, raw Markdown/CVEs and CycloneDX SBOM per architecture.
  Stable tags, `:latest`, GitHub Release and Docker Hub mirror remain tag-only.
  `native-build.sh build-image` accepts the candidate base to keep the
  preflight reference separate; the Dockerfile, context, target, build args,
  platforms and binary E2E paths are the same as the tag pipeline.
- **Docker Scout CLI** pinned to v1.30.0 (commit `871b9c1…`);
  **dependencies** reviewed and selectively updated (see §3 and
  [evidence/v0106-deps/README.md](evidence/v0106-deps/README.md)).
- **HTTP/3 test race** fixed on `main` (d4ea3f9): `e2e_http3_input` waits for
  the server-side TLS-failure counter before asserting.
- Workspace/crates/lockfiles/example at **0.10.6**; CHANGELOG and short release
  notes added.

## 2. Version and documentation state

- `Cargo.toml`: `version = "0.10.6"`; members inherit
  `version.workspace = true`; internal requirements `^0.10.6`.
- `Cargo.lock` and `fuzz/Cargo.lock` carry the 0.10.6 workspace versions;
  `eqproxy.toml.example` names v0.10.6.
- `CHANGELOG.md`: `## [v0.10.6] — 2026-12-25`; the historical
  `[v0.10.5]` section stays as the blocked-attempt record.
- `docs/release-notes/v0.10.6.md`: 11 non-empty prose lines, 219 words,
  5 highlights; `check-release-notes.py --version 0.10.6` → OK.
- New evidence: [evidence/v0106-deps/README.md](evidence/v0106-deps/README.md)
  and its raw logs; current-release links/README/docs/production verdict are
  refreshed in the post-publication documentation commit together with this
  record's publication section.

## 3. Dependency, base and build-tool review (summary)

`cargo update --dry-run` found 90 compatible package updates. The full
candidate was applied and built; updates kept are limited to non-measured
paths: clap/anstyle/anstream, brotli/brotli-decompressor/flate2/crc32fast/
zlib-rs, syn/anyhow/gimli/regalloc2/target-lexicon/postcard/build helpers,
wasm-bindgen/js-sys/jni/windows crates, xattr, android_system_properties and
the workspace version bump. `cargo audit` stays exit 0 with 0
vulnerabilities; `cargo deny check` passes; `cargo vet --locked` passes
with 317 exemptions after `cargo vet regenerate exemptions`. No new crate
dependency or license policy change.

**TLS update rejected after real test failure:** rustls 0.23.49/aws-lc-rs
1.20 changed key-exchange group selection to internal server ranking and
broke `client_offer_order_and_require_select_the_expected_group` and
`egress_policy_selects_the_documented_group_and_keeps_verification`
(X25519MLKEM768/secp384r1 selected where the documented client-order/fallback
behaviour expects X25519). The TLS stack was pinned back to rustls 0.23.46 /
aws-lc-rs 1.18.2 / rustls-pki-types 1.15.1 / rustls-webpki 0.103.16 /
hyper-rustls 0.27.10 and matching TLS support crates; the full suite passes
with the documented group semantics.

**O-09 measured runtime crates kept at their previous versions** (tokio
1.53.3, libc 0.2.190, mio 1.2.4, socket2 0.6.5, bytes 1.12.1, http 1.5.0,
httpdate 1.0.3, memchr 2.8.3, regex family, thiserror, tracing/log, smallvec/
hashbrown/indexmap, etc.) so the 24 h soak attribution remains valid.
Rust toolchain stays pinned at 1.100.0 (available 1.100.1/1.101.0 would
change the artifact and require revalidating the soak; no RustSec advisory
requires it). The complete rationale, versions and raw logs are in
[evidence/v0106-deps/README.md](evidence/v0106-deps/README.md).

## 4. O-09 and O-01 attribution

- **O-09 (netcup-bench amd64 only):** preserved exactly as in the v0.10.5
  record: historical PASS ``b2b4bc8c…``, earlier final-tree FAIL `47ec4aeb…`
  (+9.006 % RSS), final PASS `e316346d…` from source archive `7bd6ebd3…` with
  real `--scale` — 24 h, 1 440 samples, 288/288 applies, 432 001 requests,
  0 errors, RSS +2.014 % (limit 5 %), FDs growth −1, apply p95
  52.84→52.93 ms. Raw files remain in `docs/evidence/v0105-o09*`. No new
  24 h soak was required: the v0.10.6 diff changes no measured soak path
  (code changes are importer/auth/ACME/parser/report paths not used by the
  two-IPv4 soak config; workspace metadata, tests/docs and workflow/tooling;
  the measured runtime crates are pinned at their prior versions — `3).
  The PASS stays attributed to `e316346d…`, never to the v0.10.6 hash.
- **O-01 (amd64 + arm64): revalidated on the v0.10.6 final candidate.** The
  literal 800 listeners / 2 000 backends / 10 000 rules benchmark (`--scale`,
  1 007 697 bytes, 2 800 sections) ran from source archive
  `25fccef7…` (commit `02aab232…`) with 3 warm-up + 60 measured applies on the
  native hosts. Clean runs (host load averages 0.21/1.13/4.15 amd64 and
  1.02/2.91/5.60 arm64; an earlier run during the build settling was 60/60
  exit 0 but slower and is retained only locally):

  | Host/arch | Binary sha256 | wall p50/p95/p99 ms | handler p50/p95/p99 ms | swap p50/p95/p99 ms | RSS steady/peak MiB | result |
  |---|---|---:|---:|---:|---:|---|
  | netcup-bench x86_64 | `e78b1cc1e364f8ad78a330111e5a9eb281f10847d52affe81eb14a813875e0b2` | 225.1 / 242.0 / 244.6 | 172 / 189 / 192 | 7 / 10 / 14 | 106.0 / 127.5 | 60/60, 0 errors, exit 0 |
  | oracle-quasar aarch64 | `53f70da240375289246f1976e95a0342650ad712e24a27204e0ee8e6fab7e2fd` | 224.3 / 244.5 / 252.3 | 172 / 192 / 200 | 11 / 12 / 12 | 110.0 / 134.4 | 60/60, 0 errors, exit 0 |

  Both validated the effective topology 800 listeners/2 000 backends/2 000
  servers, revision `v1`, `mode = "scale"`, 4 096-section / 1 MiB / 256-rule
  limits. Raw JSON:
  `docs/evidence/v0106-release/o01/o01-final-netcup-amd64.json` and
  `…/o01-final-oracle-arm64.json`. Previous v0.10.5-candidate numbers
  (0e19aee2…/d00b7d51…) remain in `v0105-o01/candidate-final-*` as history.

## 5. Gates executed (candidate and tag)

| Gate | Command / evidence | Result |
|---|---|---|
| Format | `cargo fmt --all -- --check` | exit 0 |
| Locked metadata | `cargo metadata --locked --format-version 1 --no-deps` | exit 0; all four members 0.10.6, internal req `^0.10.6` |
| Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 (one dependency-only deprecation warning on vendored quinn-proto; no workspace error) |
| Workspace tests | `cargo test --workspace --locked` | exit 0: **1 253 passed, 0 failed, 8 ignored** (64 test-result groups; macOS arm64, Rust 1.100.0). A loaded-host run had three timing flakes; isolated reruns and the clean full rerun passed |
| Release build | `cargo build --workspace --release --locked` | exit 0; local binary reports `eqproxy 0.10.6` |
| Fuzz workspace | `cargo check --manifest-path fuzz/Cargo.toml --bins --locked` | exit 0 |
| Advisories/licenses | `cargo audit`; `cargo deny check` | exit 0 (0 vulnerabilities; advisories/bans/licenses/sources ok) |
| Vet | `cargo vet --locked` | exit 0, 317 exempted after regenerated exemptions |
| Semver | guard job of preflight/tag: `cargo semver-checks --baseline-rev v0.10.1 --release-type major` | success on commit 02aab23 in both workflow runs |
| Doc gates | secret self-test/normal/range, evidence citations self-test/normal, short health probes, Docker target, uid-skip self-test, release notes `--version 0.10.6` | all exit 0 locally and in the guard jobs |
| Veyra Proof | `/Users/toni/.veyra/.venv/bin/veyra audit . --profile standard` | **ACCEPTED**, exit 0, evidence `.veyra/evidence/20261225T204053Z/` (84.15 % llvm-cov total; cargo-geiger **INCONCLUSIVE**; all other tools OK, wall 658 s). First run `.veyra/evidence/20261225T202128Z/` was **REJECTED** by a load-related timeout in `pool_sizing_keeps_a_400_stream_burst_without_churn`; rerun after load settled is ACCEPTED (both runs retained) |
| Rust Audit gate | `.github/scripts/rust-audit-gate.sh` (Python 3.13, engine 0.2.9) | **PASS**, exit 0; 6 reviewed high findings exactly match baseline, 0 new/extra/stale; report `report/rust-audit-20261225-212249.md`; deep/supply-chain/online **NOT EXECUTED** |
| CI on candidate | [run 51842523472](https://github.com/EQProxy/EQProxy/actions/runs/51842523472) at 02aab23 | **success** (all jobs) |
| Preflight (workflow_dispatch) | [run 51842522549](https://github.com/EQProxy/EQProxy/actions/runs/51842522549) at 02aab23 | **success**: guard, native Linux, full multiarq image build, per-manifest Scout gate (0C/0H/0M/0L on 46 packages each), native image E2E, Admin ACL, release dry run |
| Tag workflow | [run 51852955552](https://github.com/EQProxy/EQProxy/actions/runs/51852955552) at 02aab23 / v0.10.6 | **success**: all jobs including Scout before promotion, GitHub Release, sync-main, Docker Hub page |

The tag's preparation copy did not claim preflight/run results before they
existed; this post-publication revision records the executed results above.

## 6. Publication record (executed 2026-12-25)

- **Commit:** `02aab23205e2bc2df641edf11575d5e93772974d`; remote `main` was at
  this commit when tagged. **Tag:** annotated, SSH-signed `v0.10.6`, object
  `48f91a621bdb6ff4c0d56a7b2f029238605586df`; signature verified as Good for
  Doken with ED25519 key SHA256:CcbIhBxYmPf71LtEYCrMzAVOX/PtTdwwnvCTiTmR+WA.
  The tag is not moved by the post-publication docs commit.
- **Workflow:** [run 51852955552](https://github.com/EQProxy/EQProxy/actions/runs/51852955552)
  completed **success** at 2026-12-25T22:06:35Z; all seven jobs (native
  preflight, guard, Linux binaries+SBOM, multiarch image, GitHub release,
  sync-main, Docker Hub page) succeeded.
- **GitHub Release:** https://github.com/EQProxy/EQProxy/releases/tag/v0.10.6
  — published 2026-12-25T22:06:35Z, marked **Latest**, ten assets; body is
  `docs/release-notes/v0.10.6.md` verbatim.
- **Checksums/downloads:** all ten assets downloaded; `SHA256SUMS.txt` verified
  **9/9 OK**; each downloaded asset SHA-256 equals its GitHub asset digest.
  Binary/asset SHA-256 values are in the table below.
- **Source tarball:** `eqproxy-0.10.6-src.tar.gz` SHA-256
  `1e0938c4e1e5c913a0865ea11b3b580de5b7a77445db0bd34f53147bd21bb23b`,
  9,304,414 bytes, 5,079 entries, byte-identical to
  `git archive refs/tags/v0.10.6` locally; no local-only paths; `Cargo.toml`
  in the tarball declares 0.10.6.
- **SBOMs:** four CycloneDX 1.3 files, component versions all **0.10.6**, no
  absolute `path+file:///` paths: cli 242 components, config 51, core 30,
  net 212.
- **Published image index (GHCR = Docker Hub):**
  `sha256:b721dab0756c574837b873cc8109546d845c72e89e18bed69502c81927bf1e99`.
  Verified `:0.10.6`, `:latest` and `:0.10.6-candidate` on GHCR, and
  `:0.10.6` and `:latest` on Docker Hub all resolve to that index.
  - linux/amd64 manifest:
    `sha256:96de30441041eea754f4112e878f27eb8b46c067c5746491f48709872726043b`
  - linux/arm64 manifest:
    `sha256:cca833d7c070dd7bdb1effee9340b3025c10962d947dbf4c2019161588ec9a2c`
  - attestation manifests: `sha256:e49687b1…`, `sha256:183f3d81…`.
  - Published Scout reports (attached assets) scan exactly those manifest
    digests and report **0C 0H 0M 0L** on both (copies:
    `docs/evidence/v0106-release/published/SCOUT-0.10.6-linux-{amd64,arm64}.md`).
  - The tag workflow rebuilt the images; this published index differs from the
    preflight index `sha256:4417142a…` (full-image preflight reports: 0C/0H in
    `docs/evidence/v0106-release/preflight/`). The tag rebuild was re-scanned
    and verified before promotion.
- **Verified delivered artifacts:** downloaded binaries executed on their
  native hosts print `eqproxy 0.10.6` (amd64 static-pie, arm64 static ELF);
  the arm64 image pulled from GHCR runs `eqproxy 0.10.6` locally; the workflow
  re-pulled and replayed both GHCR and Docker Hub images on both native hosts.
- **Release-main sync:** `sync-main` job success; `main` remained at the tagged
  commit; a post-publication documentation-only commit follows on `main` and
  does not move the tag or rewrite assets.
- **Raw copies:** downloaded assets live locally-only under
  `artifacts/evidence/release-0.10.6/published/`; Scout reports, checksums and
  release metadata are copied under `docs/evidence/v0106-release/published/`.

## 7. Limits

- **O-09 amd64-only; O-01 amd64+arm64.** No other architecture/platform is
  claimed. The final O-09 pass belongs to its tested binary, not the v0.10.6
  artifact hash.
- **ACME external staging is NOT EXECUTED** on this candidate (no authorized
  public name/DNS/CA access); local CA HTTP-01 test uses an in-process CA
  transport double, and historical v0.10.3 staging results remain historical.
- **crates.io publication is not part of this release**; crates are workspace/
  source distributed. `cargo package` succeeds for eqproxy-core and fails
  for dependents with unpublished internal path dependencies (expected).
- **Docker Scout is a package-vulnerability gate**, not a proof of absence of
  defects; Scout reports cover the images built by each run. The base is
  pinned by digest and must be kept current.
- Deep/supply-chain extra legs (`cargo --deep`, `cargo --supply-chain`,
  `cargo --miri`, `scan --online`) remain **NOT EXECUTED** if the tools do
  not run; `cargo-geiger` remains **INCONCLUSIVE** as reported by Veyra.
- No Darwin binary is published; HTTP/3 remains experimental; no production-ready
  declaration is made by this patch cut.
