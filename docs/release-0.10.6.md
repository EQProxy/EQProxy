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
- Branch/HEAD at preparation: `main` at `d4ea3f9…` plus the v0.10.6 working
  tree. The signed tag is cut only after this exact candidate commit passes the
  workflow_dispatch preflight (Scout on both full image digest) and CI.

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

- **O-09 (netcup-bench amd64 only):** historical PASS `b2b4bc8c…`; earlier
  final-tree FAIL `47ec4aeb…` (+9.006 % RSS); final PASS `e316346d…` from
  source archive `7bd6ebd3…` with real `--scale`: 24 h, 1 440 samples,
  288/288 applies, 432 001 requests, 0 errors, RSS +2.014 % (limit 5 %), FDs
  growth −1, apply p95 52.84→52.93 ms. Raw records are preserved separately in
  `docs/evidence/v0105-o09*`. The v0.10.6 diff does not change the measured
  soak path or its runtime crates (see §3): code changes since the soak
  archive are importer/auth/ACME/parser/report paths not used by the two-IPv4
  soak config, metadata, tests/docs and the v0.10.6 workflow/tooling change.
  A new 24 h soak was therefore not required or executed; the PASS remains
  attributed to `e316346d…` and is not claimed as a soak of the final
  candidate hash.
- **O-01 (amd64 + arm64):** the v0.10.5 candidate final revalidation produced
  60/60 applies with exit 0 on both native hosts: amd64 `0e19aee2…` wall
  p50/p95/p99 229.2/253.2/265.2 ms; arm64 `d00b7d51…` 225.6/250.0/263.4 ms
  (literal 800 frontends / 2 000 backends / 10 000 rules, `--scale`, 1 MiB
  config, 2 800 sections, 10 000 rules). Those JSON files are
  `docs/evidence/v0105-o01/candidate-final-*`. The v0.10.6 diff changes no
  O-01-measured path: the apply/validate loop code and its runtime dependency
  versions are unchanged; only version metadata and crates outside the
  benchmark path changed (CLI parse, compression, build/proc-macro support),
  plus workflow/docs. The evidence therefore remains applicable to its
  measured binaries; no new O-01 run is claimed for v0.10.6.

## 5. Candidate gates before the tag

| Gate | Command / evidence | Result |
|---|---|---|
| Format | `cargo fmt --all -- --check` | exit 0 |
| Locked metadata | `cargo metadata --locked --format-version 1 --no-deps` | exit 0; four members 0.10.6 |
| Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 (one deprecation warning on the vendored quinn-proto dependency; no workspace error) |
| Workspace tests | `cargo test --workspace --locked` | exit 0: **1 253 passed, 0 failed, 8 ignored** (64 test-result groups, macOS arm64, Rust 1.100.0) |
| Release build | `cargo build --workspace --release --locked` | exit 0; `eqproxy 0.10.6` |
| Fuzz workspace | `cargo check --manifest-path fuzz/Cargo.toml --bins --locked` | exit 0 |
| Advisories / licenses | `cargo audit`; `cargo deny check` | exit 0 (0 vulnerabilities; advisories/bans/licenses/sources ok) |
| Vet | `cargo vet --locked` | exit 0, 317 exempted after regenerated exemptions |
| Semver | `cargo semver-checks --baseline-rev v0.10.1 --release-type major` | recorded in the post-publish record (run before tag) |
| Doc gates | `check-secrets.py` self-test/normal/range; `check-evidence-test-citations.py` self-test/normal; `check-short-health-probes.py` self-test/normal; `check-docker-build-target.py` self-test/normal; `check-uid-skips.py --self-test`; `check-release-notes.py --version 0.10.6` | recorded in the post-publish record (all required before tag) |
| Veyra Proof / Rust Audit | standard profile / `rust-audit-gate.sh` | recorded in the post-publish record before tag; geiger INCONCLUSIVE, deep/supply-chain NOT EXECUTED |
| **Preflight (workflow_dispatch)** | `release.yml` on the exact candidate commit: guard + native Linux + full multi-arch images + per-digest Scout + native E2E | **Required before tag; result and raw evidence recorded in the post-publication commit** |
| **Tag workflow** | signed `v0.10.6` push | **Required before any publication claim; recorded after it finishes** |

The tag's preparation copy intentionally does not claim preflight or tag-run
results that do not exist yet at the time it is committed; the follow-up on
`main` records the actual run ids, artifact digests, Scout reports and
checksums.

## 6. Preflight and publication record

To be completed in the post-publication documentation commit on `main`.
The required sequence is: push the candidate commit to `main`; run
`gh workflow run release.yml --ref main` and wait for the full preflight;
require CI green on the same commit; create and verify the signed `v0.10.6`
tag over that exact commit; wait for the tag workflow; verify GitHub Release
(with notes/assets/SHA256SUMS/SBOM/Scout), stable `0.10.6`/`latest` on GHCR
and Docker Hub, both architectures, tag signature and digests; only then
refresh current-state docs. If the pipeline fails after the tag push, preserve
the tag and visible artifacts and record the exact blocker.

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
