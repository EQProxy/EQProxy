# v0.10.4 — release record

Language: **English**.

**What this page answers:** what the `0.10.4` cut carries, which version and
documentation it contains, the gates and limits, and the executed publication
record (commit, tag, workflow run, GitHub Release, image digests, binaries,
SBOMs and verification). It records executed commands; anything not executed
is marked **NOT EXECUTED**, never counted as a pass.

- Version: **0.10.4**, from `[workspace.package] version` in `Cargo.toml`.
- Tag cut: **`v0.10.4`** — created, SSH-signed and pushed on 2026-12-18;
  object `6dc1d00b9830ea8715fa05d7351f55ceb1b052b6`, commit
  `cff9b9acb1eb4abc3dedab55e8b2898dabd82123`.
- Branch/HEAD at release: `main` at `cff9b9a`; publication run
  [50373367466](https://github.com/EQProxy/EQProxy/actions/runs/50373367466)
  attempt 1 completed **success**. The detail is in §7.
- Release type: patch (`0.10.3` → `0.10.4`), Roadmap 0.10.4 diagnostics
  (D-01…D-10).
- The tag carries the preparation copy of this record (the state before
  publication); this page on `main` is the updated publication record. The
  release notes link here on `main` and to the changelog pinned at `v0.10.4`.

## 1. What this cut carries

| Item | Change | Where |
|---|---|---|
| D-01 `config explain` | First-match report with failed predicates, winning rule/default location, action, backend/pool; shared `ResolvedListener::first_matching_route` and `Rule::evaluate`; real-proxy differential test on m1/m2/m3/m12 | `eqproxy-core/src/rules.rs`, `eqproxy-net/src/proxy.rs`, `eqproxy-cli/src/main.rs`, `eqproxy-cli/tests/explain_traffic_e2e.rs` |
| D-02/D-07/D-10 errors | `archivo:línea:columna`, field, stable codes, cause, example; resolution errors located; YAML block and nested-flow exact columns; import errors `input:line:column`; contract published; ten golden messages | `eqproxy-config/src/{error,validate,source}.rs`, `eqproxy-config/src/import/yaml.rs`, `eqproxy-config/src/import/{envoy,ingress,traefik}.rs`, `docs/config-errors.md`, tests |
| D-03 | Conservative unreachable-rule and split-weight-0 warnings with both rule lines; migration corpus has no false positives | `eqproxy-config/src/validate.rs` |
| D-04 | `config import --explain`: per-directive trace (`walked`, entries with severity/units/reason), text and JSON | `eqproxy-config/src/import/mod.rs`, `eqproxy-cli/src/main.rs` |
| D-05 | `eqproxy_config_apply_total{result}` and `GET /api/v1/status.config_apply` (`serving_previous`, last failure, totals); invalid/rejected keep serving; counters monotonic | `eqproxy-core/src/metrics.rs`, `eqproxy-net/src/apply_state.rs`, `eqproxy-net/src/admin.rs`, `eqproxy-cli/src/main.rs` |
| D-06/D-08 | Traffic-oriented `config diff --journey`; versioned `--json` for validate/explain/diff/import with published JSON Schema | `eqproxy-cli/src/main.rs`, `docs/config-{explain,json}.md`, `docs/config-json.schema.json` |
| D-09 | Static configuration failures detected before listener binds; bind/listen observation on macOS; Linux aarch64 and amd64 traces with the published `v0.10.4` binaries added in the 2026-12-19 follow-up | `eqproxy-cli/src/main.rs`, `eqproxy-cli/tests/static_gate_e2e.rs`, `docs/evidence/v0104-diagnostics/raw/bind-trace.txt`, `docs/evidence/v0104-diagnostics/raw/bind-trace-linux.txt`, `docs/evidence/v0104-diagnostics/raw/bind-trace-linux-amd64.txt` |
| Security dependency patch | `Cargo.lock` Wasmtime 50.0.4 → 50.0.5, Cranelift 0.137.4 → 0.137.5, Pulley 50.0.4 → 50.0.5 for RUSTSEC-2026-0691/0692/0693 | `Cargo.lock`, `supply-chain/config.toml` |
| Test-only stabilization | Health dead-server assertion waits up to 3 s for the transition; HTTP/1 test helper connect timeout 2 s → 5 s under coverage. No production change | `eqproxy-net/src/health.rs` (test module), `eqproxy-net/tests/e2e_http1.rs` |

Deliberate limits remain: D-02 keeps `location: null` for errors without a
real source position; YAML nested-flow parse errors covered by the import
tests report their original source columns. The D-09 `bind` trace was first
taken on macOS with an earlier debug binary; Linux aarch64 and amd64 traces
with the published `v0.10.4` binaries were added in the 2026-12-19 follow-up
(`docs/evidence/v0104-diagnostics/raw/bind-trace-linux.txt`,
`docs/evidence/v0104-diagnostics/raw/bind-trace-linux-amd64.txt`). `cargo-geiger` is
INCONCLUSIVE. The Wasmtime 50.0.5 update in the release commit is limited to
the root `Cargo.lock`; the independent `fuzz` workspace lock is refreshed to
Wasmtime 50.0.5 / Cranelift 0.137.5 / Pulley 50.0.5 in the 2026-12-19
follow-up (`docs/evidence/v0104-fuzz-lock.md`, working tree).

## 2. Version and documentation state

- `Cargo.toml`: `version = "0.10.4"`; `Cargo.lock` and `fuzz/Cargo.lock` carry
  the workspace crates at `0.10.4`; `eqproxy.toml.example` says v0.10.4.
- `CHANGELOG.md`: `## [v0.10.4] — 2026-12-18`.
- `docs/release-notes/v0.10.4.md`: 12 lines, 173 words, 6 highlights;
  `python3 .github/scripts/check-release-notes.py --version 0.10.4` →
  `release notes OK: v0.10.4 (12 lines, 173 words, 6 highlights)`. The
  changelog link in the notes is pinned to `v0.10.4`; the release-record link
  points at `main` because the copy inside the tag keeps the preparation state.
- `supply-chain/config.toml` carries the version exemptions for Cranelift
  0.137.5, Pulley 50.0.5 and Wasmtime 50.0.5: `cargo vet --locked` → `Vetting
  Succeeded (316 exempted)`.
- Current-state pages were aligned with **v0.10.4** in the release commit and
  refreshed after publication: `README.md`, `docs/README.md`, `SPEC.md`,
  `KNOWN_GAPS.md`, `repo.md`, `CONTRIBUTING.md`,
  `docs/package-transfer-eqproxy.md`, `docs/parity-and-evidence.md`,
  `docs/parity-matrix.md` and `docs/production-verdict.md` describe the
  published cut, its digests and its limits.
- The release commit/tag carries the preparation record; the follow-up
  documentation commit on `main` records the published digests and refreshes
  the current-state pages. The tag remains at `cff9b9a` and its assets are not
  rewritten; the source tarball carries the tag's documentation, while GitHub
  `main` carries this refreshed record.
- `docs/release-0.10.4.md` (this page) and `docs/release-notes/v0.10.4.md`
  are the release records for the new cut.

## 3. Release commit content (executed)

### Inclusion

All 0.10.4 code, schema, configuration example, tests, fixtures, diagnostic
documentation and evidence, release notes and this record. The complete
release-commit path list is
[`docs/evidence/v0104-release/proposed-inclusion.txt`](evidence/v0104-release/proposed-inclusion.txt).
`git diff --name-only 2fd7879..cff9b9a` returned the same 70 paths (sorted
diff empty); the base `2fd7879` is the v0.10.3 publication record commit and
the direct parent of `cff9b9a`. Existing tracked files were preserved; no
reset, clean, checkout or `git add -A` was used.

### Exclusion

The complete list is
[`docs/evidence/v0104-release/proposed-exclusion.txt`](evidence/v0104-release/proposed-exclusion.txt).
In particular:

- `artifacts/` (downloaded release assets, checksums, logs) and `.framework-r/`
  are local evidence/output, not committed to the release commit or the
  documentation refresh.
- Owner-local-only material keeps its policy: `ROADMAP EQPROXY/`,
  `SERVIDORES.md`, `AGENTS.md`, `scripts/`, `report/`, `.veyra/`,
  `.dockerignore`, `.gitignore`, `.cursor/`, `wizard-*.sh`,
  `USER_PAIN_POINTS.md`, `PARITY_MATRIX.md`, `target/`, `dist*/`,
  `docker-out-*/`, ignored raw `*.log` transcripts, `.DS_Store`, `.agents/`,
  `.cloud-attachments/`, `.codegraph/`, `.codemap/`, `.evoforge/`,
  `.freebuff/`, `graphify-out/` and `mutants.out/`.
- No credentials or private keys are included: the release guard reported
  `self-test OK`, `no secrets in tracked files` and `no secrets added in
  origin/main..HEAD` on the tagged tree. The image build context is the named
  source tree only (no `.git`, no local docs).

### Commit message (published)

```text
feat(release): v0.10.4 con diagnóstico de decisiones y errores accionables

- config explain/diff --journey/import --explain, JSON versionado y contrato de errores
- apply observable: métrica, último fallo y serving_previous en la API
- gate estático antes de sockets; YAML de flujo anidado con columna exacta
- Wasmtime 50.0.5 (RUSTSEC-2026-0691/0692/0693) y estabilización de tests
- versión 0.10.4, CHANGELOG, notas y registro de release
```

No AI/bot attribution trailers: the commit body was checked with
`git show -s --format=%B HEAD | grep -iE '^(co-authored-by:|generated with)'`
(no match). The reviewed paths were committed as
`cff9b9acb1eb4abc3dedab55e8b2898dabd82123`, pushed to `main`, and tagged
`v0.10.4`; the post-publication documentation commit on `main` does not move
the tag.

## 4. Release workflow artifacts (executed 2026-12-18)

The tag workflow built from commit `cff9b9a` natively: amd64 on `netcup-bench`
and arm64 on `oracle-quasar`, with no QEMU. The release job produced ten
assets; every hash below was re-computed from the downloaded asset and matched
both `SHA256SUMS.txt` and the GitHub asset digest.

| Asset | SHA-256 | Size (bytes) |
|---|---|---|
| `eqproxy-linux-amd64` | `f33fa9245acba5b56efae7f359e4348e4efe64849848dbff17d68e597d10ecd8` | 43,867,528 |
| `eqproxy-linux-arm64` | `8e63cabc182b4998d9937430440f37b2c78279aa51ca3cbb6da920b7c0de7e7d` | 38,234,184 |
| `eqproxy-0.10.4-src.tar.gz` | `e7a150dca7583e994a6b6f64e7a712255d3ce30f30884a2e43f9c7792a2b5935` | 8,278,661 |
| `eqproxy-cli.cdx.json` | `fd72d3bec04348a3c83d6fdae927bc7fde4d1d677149d7c5581bcf0c2866a900` | 297,375 |
| `eqproxy-config.cdx.json` | `905c90b79d61f5785c339354f46eb26e3b12ded4bc4d36d0d26601d96a9e5683` | 59,588 |
| `eqproxy-core.cdx.json` | `529fbf38347bc5c9013c883789e767caa4fb7f1e0d07c34a22b9617dbaf34c61` | 36,567 |
| `eqproxy-net.cdx.json` | `4b8e8b55b47c0e28c79f526697b532e8efcc0674607119e9379bd6577e03af3f` | 264,459 |
| `SCOUT-0.10.4-linux-amd64.md` | `72cb145cc54067357fbe18e6dbdf9bc1597329758030ac251ea909d5756550ce` | 1,178 |
| `SCOUT-0.10.4-linux-arm64.md` | `323bb880a00972abfb31f760a37fa0362470af7bffec046b7111555eb8e78c57` | 1,178 |
| `SHA256SUMS.txt` | `ab2ccf25a9e45fbb7f8e569fcef7fd2e6950b87d52282f16264a3e29d8851460` | 804 |

`SHA256SUMS.txt` has nine lines (the two binaries, the source tarball, four
SBOMs and two Scout reports) and verifies **9/9 OK** after downloading all ten
assets; the checksum file is not listed in itself. The source tarball extracts
to 4,210 files, and both its file list and its content are identical to
`git archive v0.10.4` (`diff -r` empty).

The four CycloneDX SBOMs parse as CycloneDX 1.3 and name version `0.10.4`:
`eqproxy-cli` 242 components, `eqproxy-config` 51, `eqproxy-core` 30 and
`eqproxy-net` 212. The two Scout reports are release assets that describe the
candidate index `sha256:4d312a57…`; their findings are recorded in §7.

Binary verification during the workflow: on the native servers the built
binaries were run (`==> version: OK`, `==> validate: OK`, `==> live traffic:
HTTP 200 with the origin body`): amd64 `eqproxy 0.10.4`, sha256
`f33fa924…`, static-pie ELF x86-64; arm64 `eqproxy 0.10.4`, sha256
`8e63cabc…`, statically linked ELF aarch64. Both hashes equal the published
assets. Re-running the downloaded release binaries on the native hosts from
this session is **NOT EXECUTED**: the maintainer SSH identity directory
(`/Volumes/GITHUB_KEYS`) is not mounted, so the local `ssh`/`scp` returned
`No such file or directory` for the key. The workflow's native execution is
the executed evidence for those binaries.

## 5. Gates and limits (executed)

### Preparation tree (2026-12-18, before the release commit)

- `cargo fmt --all -- --check`: **exit 0**.
- `cargo clippy --workspace --all-targets -- -D warnings`: **exit 0**.
- `cargo build --workspace --release`: **exit 0**.
- `cargo test --workspace --no-fail-fast`: **55 targets, 1191 passed, 0
  failed, 8 ignored** on the macOS workspace; nextest 1191 run / 1191 passed /
  8 skipped. The 8 ignored are declared Docker/performance harnesses.
- Veyra Proof: **ACCEPTED** (exit 0), evidence
  `.veyra/evidence/20261218T170629Z/`; coverage 83.69%; `cargo-geiger`
  **INCONCLUSIVE** (not a pass).
- Rust Audit gate: **PASS** (exit 0), 6 high findings exactly match the
  reviewed baseline (0 new), report `report/rust-audit-20261218-185049.md`
  (local-only); details in
  [`docs/evidence/v0104-diagnostics.md`](evidence/v0104-diagnostics.md).
- `cargo audit`: exit 0 and `cargo deny check`: `advisories ok, bans ok,
  licenses ok, sources ok` after the Wasmtime 50.0.5 patch.
- D-09 bind trace: macOS Mach-O interposer, 4 events for the valid control and
  0 for the five static failures; taken with an earlier debug binary; no Linux
  trace at that time.
- Follow-up 2026-12-19 (working tree): Linux D-09 traces under `strace 6.8`
  on `oracle-quasar` (aarch64) with the published `eqproxy-linux-arm64`
  (SHA-256 `8e63cabc…`) and on `netcup-bench` (amd64) with the published
  `eqproxy-linux-amd64` (SHA-256 `f33fa924…`). In both: valid control exit 0
  with 4 bind/listen syscalls; the five static failures exit 1 with 0
  bind/listen syscalls and the port bindable. Raw:
  `docs/evidence/v0104-diagnostics/raw/bind-trace-linux.txt` and
  `docs/evidence/v0104-diagnostics/raw/bind-trace-linux-amd64.txt`.
- Follow-up 2026-12-19 (working tree): `fuzz/Cargo.lock` refreshed to Wasmtime
  50.0.5 / Cranelift 0.137.5 / Pulley 50.0.5 (plus the advisory-driven lock
  updates) with `cargo metadata --locked`, `cargo check --bins --locked`, the
  three `cargo +nightly fuzz build` targets and `cargo audit --file
  fuzz/Cargo.lock` passing; see `docs/evidence/v0104-fuzz-lock.md`.
- Local `cargo vet --locked` on the release commit: **exit 0**, `Vetting
  Succeeded (316 exempted)`; `git diff --check 2fd7879..HEAD`: exit 0;
  `check-release-notes.py --version 0.10.4`: OK.

### Release tree `cff9b9a` (guard and linux jobs, executed in run 50373367466)

- Secret gates: `self-test OK`, `no secrets in tracked files`, `no secrets
  added in origin/main..HEAD`.
- Detector self-tests and line gates (citations, short health probes, Docker
  build target, uid-skip, secret range) passed before any build.
- Tests as an unprivileged user and as root: each run reports **55 targets,
  1192 passed, 0 failed, 8 ignored** on the tagged Linux tree (the macOS
  preparation tree reported 1,191; the one-test difference was not
  investigated); uid-gated skips are declared and the uid-skip detector
  accepted both logs. The linux job's own `cargo test --workspace`: 1,192
  passed, 0 failed, 8 ignored.
- `cargo deny check`: `advisories ok, bans ok, licenses ok, sources ok`.
- `cargo vet --locked`: `Vetting Succeeded (316 exempted)`.
- `cargo semver-checks --baseline-rev v0.10.1 --release-type major`: baseline
  read from `veyra.toml` (`v0.10.1`); `no semver update required` per crate
  (0 checks, 254 skipped as non-breaking under the major release type).
- Version pin: `tag=v0.10.4 workspace version=0.10.4`.
- Release notes gate: `release notes OK: v0.10.4 (12 lines, 173 words, 6
  highlights)`.

### Limits not claimed

- **NOT claimed:** production readiness. `cargo-geiger` is INCONCLUSIVE; the
  macOS bind trace used an earlier debug binary, and the Linux aarch64 and
  amd64 traces with the published binaries were added in the 2026-12-19
  follow-up.
- The Wasmtime 50.0.5 update in the release commit covers the root `Cargo.lock`;
  the independent `fuzz` workspace lock pinned Wasmtime 50.0.1 / Cranelift
  0.137.1 / Pulley 50.0.1 at the tag and is refreshed to the 50.0.5 set in the
  2026-12-19 follow-up (working tree, not in the tag).
- The release workflow's image and binary journeys ran on both native hosts;
  the local post-publication checks in §7 and §8 are additional, not a
  substitute.

## 6. Publication procedure (executed 2026-12-18)

1. Owner authorized publication of `v0.10.4` and the `latest` update in GHCR
   and Docker Hub; the base `2fd7879` and the patch (`SHA-256
   d4e0aaa47e3f3f3a86018187b8a8a3ef3aa0e114914456d84d9e2e2d3fea390b`) were
   confirmed before applying.
2. The reviewed paths were committed on `main` as `cff9b9a` (human author, no
   AI/bot trailers) and the annotated, SSH-signed tag `v0.10.4` (object
   `6dc1d00…`) was pushed with the commit.
3. The tag run [50373367466](https://github.com/EQProxy/EQProxy/actions/runs/50373367466)
   attempt 1 completed **success**:
   - `guard` (line gates) success, `native-preflight` success;
   - `linux` (native binaries + E2E verify + SBOM) success;
   - `image` (multiarch build, Scout both archs, candidate E2E, admin ACL E2E,
     promote by digest, mirror, tag-digest verification, re-pull/replay)
     success;
   - `release` (GitHub Release + assets) success;
   - `sync-main` success and `dockerhub_page` success.
   No job failed and no rerun was needed.
4. The posting of `main` (`cff9b9a`) ran CI
   [50373363028](https://github.com/EQProxy/EQProxy/actions/runs/50373363028)
   **success** and CodeQL
   [50373360791](https://github.com/EQProxy/EQProxy/actions/runs/50373360791)
   **success**.
5. Post-publication: every asset was downloaded and verified (§8), the image
   tags were checked in both registries (§7), and this record plus the
   current-state pages were refreshed in a follow-up documentation commit on
   `main`; the tag and release assets are immutable.

### Pre-tag checks executed on the candidate

```bash
cd /Volumes/Lexar/Cursor/EQProxy
git rev-parse HEAD^                    # 2fd78793af305238732df4bf541fbe9ab80e7a11
shasum -a 256 /Users/toni/Downloads/eqproxy-v0.10.4-release-proposal.patch
git diff --name-only 2fd7879..HEAD     # 70 paths, equal to proposed-inclusion.txt
git show -s --format=%B HEAD | grep -iE '^(co-authored-by:|generated with)'
cargo vet --locked                     # exit 0, Vetting Succeeded (316 exempted)
python3 .github/scripts/check-release-notes.py --version 0.10.4
git diff --check 2fd7879..HEAD         # exit 0
```

The workflow repeated the release gates on the tagged tree; see §5.

## 7. Image publication and verification (executed 2026-12-18)

Built natively on `netcup-bench` (amd64) and `oracle-quasar` (arm64), no QEMU.
The candidate index was pushed to GHCR as
`ghcr.io/eqproxy/eqproxy:0.10.4-candidate` and scanned by Docker Scout on both
platforms; it was then promoted by digest and mirrored to Docker Hub.

- **Published image index (GHCR and Docker Hub, identical):**
  `sha256:4d312a571c78fe271ed5b26562a09a391cff7c7bc0197c8ea5207ff575e1c99c`.
  Tags: `ghcr.io/eqproxy/eqproxy:0.10.4`, `:latest` and the published candidate
  tag; `docker.io/exyonq/eqproxy:0.10.4` and `:latest`.
  - linux/amd64 manifest:
    `sha256:68731e38564410d3b57214108bb4c55a37d6ca92170ed75aab1721fc60ea5893`
  - linux/arm64 manifest:
    `sha256:1d9c6fb35b5cab1dd59f93900f20e669ff6c2a1f0511570de5a4b3bbc107970d`
  - attestation manifests: `sha256:9b71f2bd…` (amd64, referencing
    `68731e38…`) and `sha256:4a84eacc…` (arm64, referencing `1d9c6fb3…`);
    provenance attestation
    <https://github.com/EQProxy/EQProxy/attestations/83669822>.
- **Candidate build log values:** `DIGEST amd64
  sha256:c09ef41c…` and `DIGEST arm64 sha256:27cb6519…`; candidate index
  `sha256:4d312a57…` recorded at 2026-12-18T20:37:02Z.
- **Docker Scout (candidate index, both platforms):**
  `scout: no critical or high vulnerability on linux/amd64` and
  `scout: no critical or high vulnerability on linux/arm64`. The embedded
  release reports show **0 critical / 0 high / 0 medium / 0 low** on each
  platform (70 packages; amd64 image digest `sha256:68731e38…`, size 23 MB;
  arm64 image digest `sha256:1d9c6fb3…`, size 21 MB).
- **Candidate and admin-ACL E2E (native hosts):** candidate image `--version`
  → `eqproxy 0.10.4`, `validate: OK`, `image live traffic: HTTP 200` on both
  architectures. The admin socket ACL E2E ran on x86_64 and aarch64 with the
  release binary: version `eqproxy 0.10.4`, mode/owner `660 1000 2000 socket`,
  ACL admits uid 2001; both passed.
- **Promotion and mirror:** the scanned digest was pushed to `:0.10.4` and
  `:latest` on GHCR and Docker Hub (log: `pushing sha256:4d312a57… to
  ghcr.io/eqproxy/eqproxy:0.10.4`, `…:latest`, `docker.io/exyonq/eqproxy:0.10.4`,
  `…:latest`); the published-tag check listed the index manifests and both
  architecture digests, matching the scanned values.
- **Re-pull and replay of the published image on both native servers:**
  for `ghcr.io/eqproxy/eqproxy:0.10.4` and `exyonq/eqproxy:0.10.4` on x86_64
  and aarch64: `published image --version: eqproxy 0.10.4`, `validate alpn h2:
  OK`, `rejects alpn h3 on the TCP table: OK`, `config apply: OK`, `image
  validate: OK`, `image live traffic: HTTP 200`.
- **Independent registry check after publication:**
  `docker buildx imagetools inspect` on `ghcr.io/eqproxy/eqproxy:0.10.4`,
  `ghcr.io/eqproxy/eqproxy:latest`, `exyonq/eqproxy:0.10.4` and
  `exyonq/eqproxy:latest` resolved to index `sha256:4d312a57…` with the same
  amd64/arm64 manifests and attestations. On this arm64 Mac, pulling and
  running the published image from both registries printed `eqproxy 0.10.4`
  and the local image digest was `sha256:4d312a57…`.

## 8. Release assets and checksum verification (executed 2026-12-18)

- GitHub Release: <https://github.com/EQProxy/EQProxy/releases/tag/v0.10.4>,
  published `2026-12-18T20:39:12Z`, **10 assets**; workflow run
  [50373367466](https://github.com/EQProxy/EQProxy/actions/runs/50373367466)
  attempt 1 completed **success**; all seven jobs succeeded.
- All ten assets were downloaded with `gh release download v0.10.4`;
  `shasum -a 256 -c SHA256SUMS.txt` reported **9/9 OK**; every locally computed
  SHA-256 equals the GitHub asset `digest` in the release metadata.
- Release asset identities and sizes are in §4; the two Scout reports are
  release assets and the SBOMs parse as CycloneDX 1.3.
- The source tarball content `diff -r` against `git archive v0.10.4` is empty
  (4,210 files both sides); one `Cargo.toml` declares `version = "0.10.4"`.
- Local logs and the downloaded assets live under
  `artifacts/evidence/release-0.10.4/published/` (excluded from git).

## 9. Post-publication documentation refresh

The code, tag and published artifacts are immutable at `cff9b9a` / `v0.10.4`.
The follow-up documentation-only commit on `main` recorded the publication in
this page, added `docs/evidence/v0104-release/{README.md,gates.txt,publication.txt}`
and refreshed `README.md`, `docs/README.md`, `SPEC.md`, `KNOWN_GAPS.md`,
`repo.md`, `CONTRIBUTING.md`, `docs/package-transfer-eqproxy.md`,
`docs/parity-and-evidence.md`, `docs/parity-matrix.md` and
`docs/production-verdict.md`, and left `artifacts/` local. GitHub `main` now
describes the published 0.10.4 artifact; the tag's source tree and release
assets remain as cut.

### Follow-up 2026-12-19 (working tree, not committed)

- The obsolete D-02 sentence was corrected in this page and in
  `docs/production-verdict.md`: YAML nested-flow parse errors covered by the
  import tests report their original source columns (test
  `yaml_nested_flow_errors_report_original_columns`, run on the tag code: 1
  passed; released-binary probes report `1:24` and `1:20`). `location: null`
  remains for errors without a real source position.
- Linux D-09 traces added: aarch64 on `oracle-quasar` with the published
  `eqproxy-linux-arm64` (SHA-256 `8e63cabc…`, raw
  `docs/evidence/v0104-diagnostics/raw/bind-trace-linux.txt`) and amd64 on
  `netcup-bench` with the published `eqproxy-linux-amd64` (SHA-256
  `f33fa924…`, raw
  `docs/evidence/v0104-diagnostics/raw/bind-trace-linux-amd64.txt`): in both,
  valid control 4 bind/listen syscalls, five static failures 0.
- `fuzz/Cargo.lock` refreshed to Wasmtime 50.0.5 / Cranelift 0.137.5 / Pulley
  50.0.5 (and the advisory-driven updates) with the workspace checks in
  `docs/evidence/v0104-fuzz-lock.md`; root `Cargo.lock` and manifests were not
  changed.
