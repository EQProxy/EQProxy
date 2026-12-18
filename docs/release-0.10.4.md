# v0.10.4 — release record

Language: **English**.

**What this page answers:** what the 0.10.4 cut carries, which version and
documentation it contains, the proposed release commit, the artifacts the
release workflow will generate, the gates already executed on the preparation
tree, and the publication steps that remain pending owner authorization. Any
step not executed is marked **NOT EXECUTED**, never counted as a pass.

- Version: **0.10.4**, from `[workspace.package] version` in `Cargo.toml`
  (proposed patch below; the preparation working tree still declares 0.10.3).
- Tag cut: **NOT EXECUTED** — pending owner authorization. Proposed tag:
  annotated, SSH-signed `v0.10.4` over the release commit.
- Branch/HEAD at preparation: `main` at `2fd7879` plus the uncommitted 0.10.4
  working tree.
- Release type: patch (`0.10.3` → `0.10.4`), Roadmap 0.10.4 diagnostics
  (D-01…D-10).

## 1. What this cut carries

| Item | Change | Where |
|---|---|---|
| D-01 `config explain` | First-match report with failed predicates, winning rule/default location, action, backend/pool; shared `ResolvedListener::first_matching_route` and `Rule::evaluate`; real-proxy differential test on m1/m2/m3/m12 | `eqproxy-core/src/rules.rs`, `eqproxy-net/src/proxy.rs`, `eqproxy-cli/src/main.rs`, `eqproxy-cli/tests/explain_traffic_e2e.rs` |
| D-02/D-07/D-10 errors | `archivo:línea:columna`, field, stable codes, cause, example; resolution errors located; YAML block and nested-flow exact columns; import errors `input:line:column`; contract published; ten golden messages | `eqproxy-config/src/{error,validate,source}.rs`, `eqproxy-config/src/import/yaml.rs`, `eqproxy-config/src/import/{envoy,ingress,traefik}.rs`, `docs/config-errors.md`, tests |
| D-03 | Conservative unreachable-rule and split-weight-0 warnings with both rule lines; migration corpus has no false positives | `eqproxy-config/src/validate.rs` |
| D-04 | `config import --explain`: per-directive trace (`walked`, entries with severity/units/reason), text and JSON | `eqproxy-config/src/import/mod.rs`, `eqproxy-cli/src/main.rs` |
| D-05 | `eqproxy_config_apply_total{result}` and `GET /api/v1/status.config_apply` (`serving_previous`, last failure, totals); invalid/rejected keep serving; counters monotonic | `eqproxy-core/src/metrics.rs`, `eqproxy-net/src/apply_state.rs`, `eqproxy-net/src/admin.rs`, `eqproxy-cli/src/main.rs` |
| D-06/D-08 | Traffic-oriented `config diff --journey`; versioned `--json` for validate/explain/diff/import with published JSON Schema | `eqproxy-cli/src/main.rs`, `docs/config-{explain,json}.md`, `docs/config-json.schema.json` |
| D-09 | Static configuration failures detected before listener binds; bind/listen observation on macOS (no Linux trace) | `eqproxy-cli/src/main.rs`, `eqproxy-cli/tests/static_gate_e2e.rs`, `docs/evidence/v0104-diagnostics/raw/bind-trace.txt` |
| Security dependency patch | `Cargo.lock` Wasmtime 50.0.4 → 50.0.5, Cranelift 0.137.4 → 0.137.5, Pulley 50.0.4 → 50.0.5 for RUSTSEC-2026-0691/0692/0693 | `Cargo.lock`, `supply-chain/config.toml` (proposed) |
| Test-only stabilization | Health dead-server assertion waits up to 3 s for the transition; HTTP/1 test helper connect timeout 2 s → 5 s under coverage. No production change | `eqproxy-net/src/health.rs` (test module), `eqproxy-net/tests/e2e_http1.rs` |

Deliberate limits remain: no Docker/Scout/publication verification yet; D-02
keeps `location: null` for errors without a real source position; the D-09
`bind` trace is macOS-only and was taken with an earlier debug binary;
`cargo-geiger` is INCONCLUSIVE.

## 2. Version and documentation state

Proposed patch (unapplied): `Cargo.toml` version 0.10.4; the four workspace
crates in `Cargo.lock` 0.10.4; `fuzz/Cargo.lock` workspace crates 0.10.4;
`eqproxy.toml.example` header v0.10.4; `CHANGELOG.md` heading
`## [v0.10.4] — 2026-12-18`; new `docs/release-notes/v0.10.4.md` (validated
by `check-release-notes.py`); new `docs/release-0.10.4.md` (this record); `docs/evidence/v0104-release/` with
the proposed inclusion/exclusion lists;
`supply-chain/config.toml` exemptions for Cranelift 0.137.5, Pulley 50.0.5 and
Wasmtime 50.0.5 (without this, `cargo vet --locked` fails with 25 unvetted
dependencies; verified fixed in a temporary store with
`Vetting Succeeded (316 exempted)`). The release notes pass the real gate:
`check-release-notes.py` → `v0.10.4 (12 lines, 173 words, 6 highlights)`.
The full `*.log` transcripts stay local-only (ignored by the maintainer's
global gitignore); `docs/evidence/v0104-diagnostics.md` cites them as
local-only paths and links the tracked summaries/report copies instead.

Current-state pages (`README.md`, `CONTRIBUTING.md`, `docs/README.md`,
`SPEC.md`, `KNOWN_GAPS.md`, `repo.md`, `docs/production-verdict.md`,
`docs/package-transfer-eqproxy.md`, `docs/parity-and-evidence.md` and the
`docs/parity-matrix.md` lineage note) still describe v0.10.3 and remain to be
refreshed after publication with the actual run id, digests and checksums,
following the v0.10.3 post-publication commit pattern. `docs/ingress-nginx-snippets.md`
mentions 0.10.3 only as its historical introduction and needs no change.

Note: `fuzz/Cargo.lock` still pins Wasmtime 50.0.1 / Cranelift 0.137.1 (and
Pulley 50.0.1) independently of the root lock; the proposed patch only bumps
its eqproxy crate versions (the release guard does not build the fuzz
workspace). A separate fuzz-lock refresh for the same advisories is flagged as
pending, not silently included.

## 3. Proposed release commit (NOT EXECUTED)

Include all 0.10.4 code, tests, documentation, evidence and release files from
the current working tree plus this patch. The reviewed file lists are
`docs/evidence/v0104-release/proposed-inclusion.txt` and
`docs/evidence/v0104-release/proposed-exclusion.txt`. Excluded: local-only
and build artifacts — `ROADMAP EQPROXY/`, `SERVIDORES.md`, `.dockerignore`,
`scripts/`, `AGENTS.md`, `USER_PAIN_POINTS.md`, `PARITY_MATRIX.md`,
`.gitignore`, `.cursor/`, `wizard-*.sh`, `report/`, `.veyra/`, `target/`,
`dist*/`, `docker-out-*/`, `artifacts/`, `.framework-r/` and the `*.log`
transcripts (local-only; tracked summaries/report copies are cited instead).
No private keys or secrets.

Proposed subject (owner commits and signs as the human author; no AI/bot
trailers):

```text
feat(release): v0.10.4 con diagnóstico de decisiones y errores accionables

- config explain/diff --journey/import --explain, JSON versionado y contrato de errores
- apply observable: métrica, último fallo y serving_previous en la API
- gate estático antes de sockets; YAML de flujo anidado con columna exacta
- Wasmtime 50.0.5 (RUSTSEC-2026-0691/0692/0693) y estabilización de tests
- versión 0.10.4, CHANGELOG, notas y registro de release
```

## 4. Candidate artifacts (to be generated; NOT EXECUTED)

The tag workflow will produce ten release assets: `eqproxy-linux-amd64`,
`eqproxy-linux-arm64`, `eqproxy-0.10.4-src.tar.gz`, the four CycloneDX SBOMs
(`eqproxy-{core,config,net,cli}.cdx.json`), `SCOUT-0.10.4-linux-amd64.md`,
`SCOUT-0.10.4-linux-arm64.md` and `SHA256SUMS.txt` (nine checksummed lines;
the checksum file is not listed in itself). The image will be an OCI index for
`ghcr.io/eqproxy/eqproxy:0.10.4`/`:latest` and `exyonq/eqproxy:0.10.4`/`:latest`,
built natively on netcup-bench (amd64) and oracle-quasar (arm64), with no QEMU.
None of these has been generated or published; Docker image build, multi-arch
journeys and Docker Scout are **NOT EXECUTED**.

## 5. Gates executed on the preparation tree (2026-12-18)

- Tests: `cargo test --locked --workspace` — 55 targets, **1191 passed, 0
  failed, 8 ignored** (declared Docker/performance harnesses); nextest 1191
  run / 1191 passed / 8 skipped; `e2e_http1` 31/31; `config_diagnostics_e2e`
  14/14; `import_error_location` 8/8.
- Veyra Proof: `ACCEPTED` (exit 0), evidence
  `.veyra/evidence/20261218T170629Z/`; coverage 83.69%; **cargo-geiger
  INCONCLUSIVE** (not a pass).
- Rust Audit: `PASS` (exit 0), 6 high findings exactly match the reviewed
  baseline (0 new), report `report/rust-audit-20261218-185049.md` (local-only);
  details in `docs/evidence/v0104-diagnostics.md`.
- `cargo audit` exit 0 and `cargo deny check` ok after the Wasmtime 50.0.5
  patch; `cargo vet --locked` currently **fails** (25 unvetted changed crates)
  until the proposed `supply-chain/config.toml` exemption update is applied;
  the proposed update was verified in a temporary store.
- D-09 bind trace: macOS Mach-O interposer, 4 events for the valid control and
  0 for the five static failures; taken with an earlier debug binary; no Linux
  trace.

## 6. Publication procedure and required candidate checks (planned, NOT EXECUTED)

1. Owner authorizes; apply this patch on the 0.10.4 working tree and commit the
   release commit on `main` (human author, no AI trailers).
2. Pre-tag checks on that exact commit: `cargo fmt --all -- --check`,
   `cargo clippy --workspace --all-targets -- -D warnings`,
   `cargo test --workspace`, `cargo build --workspace --release`,
   `cargo vet --locked` (with the proposed exemptions), `python3
   .github/scripts/check-release-notes.py --version 0.10.4`, citations,
   health-probe, uid-skip, docker-target and secret gates; verify tag/version
   match and `v$0.10.4` tag policy.
3. Create annotated, SSH-signed tag `v0.10.4` and push the commit and tag.
   Pushing the tag runs `.github/workflows/release.yml`:
   - `guard` job: secret scans, citation/health/docker-target/uid gates,
     unprivileged and root tests, `cargo deny`, `cargo vet`, semver checks
     against the published baseline (`veyra.toml`), version pin, release-notes
     check. It runs before any build or publication.
   - `linux` job: tests, native binary builds on netcup-bench (amd64) and
     oracle-quasar (arm64), version check, SBOM generation, upload artifacts.
   - `image` job (needs `linux`): builds the two candidate manifests natively,
     creates the candidate index, attests it, runs **Docker Scout on both
     `linux/amd64` and `linux/arm64` with critical/high = 0**, runs native
     image and admin-ACL E2E journeys on both hosts, then promotes the scanned
     digest to `:0.10.4` and `:latest` on GHCR and Docker Hub, mirrors it,
     verifies both registries point at the scanned digest and re-pulls/replays
     the published image on both native servers.
   - `release` job (needs `linux` and `image`): assembles the ten assets,
     exports and verifies the source tarball of the released commit, writes
     `SHA256SUMS.txt`, extracts/validates the release notes and creates the
     GitHub Release.
   - `dockerhub_page` (needs `release`) updates the Docker Hub page; `sync-main`
     (needs `release` and `image`) merges the release line into `main` and
     dispatches CI.
4. Post-publication: download every asset, verify `SHA256SUMS.txt` (9/9) and
   record tag object, workflow run URL/attempt, image index/platform digests,
   Scout results and published tags; refresh current-state pages and this
   record in a follow-up commit (as done for v0.10.3).

## 7. Publication record (NOT EXECUTED)

Pending owner authorization. Tag, workflow run, GitHub Release, image digests,
Scout reports, checksum verification and post-publication documentation refresh
are **NOT EXECUTED** at the time of this proposal.
