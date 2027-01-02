# v0.10.7 — release record

Language: **English**.

**What this page answers:** what the 0.10.7 cut carries, its version and
documentation state, the local gates executed on the versioned candidate, and
what remains pending before publication. Anything not executed is marked
**NOT EXECUTED**, never counted as a pass. The copy in the tag is the
preparation record; a follow-up documentation commit on `main` records the
executed preflight, Scout, tag and publication results without moving the tag.

- Version: **0.10.7**, from `[workspace.package] version` in `Cargo.toml`.
- Release type: patch (0.10.6 → 0.10.7), carrying Roadmap 0.10.7 (S-01…S-09)
  and the gRPC/tunnel `100 Continue` E2E extension.
- Last published release before this cut: **v0.10.6** (2026-12-25).
- **Status: LOCAL RELEASE CANDIDATE PREPARED; NOT PUBLISHED.** Remote
  preflight, Docker Scout, the annotated tag, GitHub Release, registry
  publication and `sync-main` are **NOT EXECUTED** as part of this preparation
  commit.

## 1. What this cut carries

- **Exact `map` semantics (S-01, S-02).** `hostnames` supports exact names,
  suffix matching, wildcards and `default`; `volatile` recomputes on each use.
  Evaluation order and the volatile difference are documented and tested.
- **Raw error pages (S-03).** `error_pages format="raw"` preserves valid
  end-to-end headers, recalculates `Content-Length` and filters hop-by-hop or
  proxy-owned fields through an explicit list. HAProxy `errorfile` imports as
  a raw page.
- **Origin `Date` policy (S-04).** The origin's valid `Date` is relayed by
  default; ADR-0062 records the cache-freshness effect and the optional
  proxy-generated `Date` policy.
- **Configurable `100 Continue` fields (S-05).** HTTP/1.1 emits configured
  fields in the proxy-generated interim. H2 remains status-only, H3 omits the
  interim, and gRPC, upgrade and CONNECT tunnels never receive the configured
  fields. Real-binary E2E tests cover H2, H3, gRPC, upgrade and CONNECT.
- **Importers and documentation (S-06…S-09).** Supported importers convert
  equivalent constructs and stop emitting the four former review findings.
  `KNOWN_GAPS.md` removes the four closed entries, and the semantics matrix
  links each behavior to permanent tests.
- **Importer limitation.** The supported source formats expose no directive
  for configuring fields of the generated `100 Continue`; no importer invents
  or infers those fields from generic headers.

## 2. Version and documentation state

- `Cargo.toml`: `version = "0.10.7"`; members inherit
  `version.workspace = true`; internal requirements `^0.10.7`.
- `Cargo.lock` and `fuzz/Cargo.lock` carry the 0.10.7 workspace package
  versions; `eqproxy.toml.example` names v0.10.7. The external `md-5` package,
  whose own version happens to be 0.10.6, is unchanged.
- `CHANGELOG.md`: new `## [v0.10.7] — 2027-01-02` entry above the preserved
  v0.10.6 history.
- `docs/release-notes/v0.10.7.md`: short release body, validated by
  `check-release-notes.py --version 0.10.7`.
- Candidate base before the release edits:
  `f772f46c90051532894096d1b7c2d67097a3a7f6` plus the four validated local
  files (`KNOWN_GAPS.md`, ADR-0063, `docs/v0107-semantics-matrix.md` and
  `eqproxy-cli/tests/e2e_continue_headers.rs`). The versioned candidate is the
  tree recorded by this release commit; no local-only path is included.

## 3. Local candidate gates

All results in this table belong to the versioned candidate tree. Commands
were run from `/tmp/eqproxy-v0107-s01-wt`, with the pinned Rust 1.100.0
toolchain. The user/root UID runs used the required `--nocapture` logs.

| Gate | Command / evidence | Result |
|---|---|---|
| Format | `cargo fmt --all -- --check` | exit 0 |
| Locked metadata | `cargo metadata --locked --format-version 1 --no-deps` | exit 0; all four members `0.10.7`; internal requirements `^0.10.7` |
| Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 |
| Workspace tests (unprivileged) | `cargo test --workspace --locked -- --nocapture` on macOS arm64, Rust 1.100.0; user log | exit 0: **68 groups, 1295 passed, 0 failed, 8 ignored** |
| Workspace tests (root) | `cargo test --workspace --locked -- --nocapture` on Linux x86_64 `netcup-bench`, Rust 1.100.0; root log | exit 0: **68 groups, 1296 passed, 0 failed, 8 ignored** |
| UID-skip gate | `check-uid-skips.py --user-log …` and `--root-log …` | exit 0: user log clean; root log 2 printed, 2 declared |
| Release build | `cargo build --workspace --release --locked`; `eqproxy --version` | exit 0; binary SHA-256 `33abae31557e5d1b72eff4ffaa5bdf2974cc4c24850ebd6890a620d638c6c6d4`; reports `eqproxy 0.10.7` |
| Fuzz workspace | `cargo check --manifest-path fuzz/Cargo.toml --bins --locked` | exit 0; two warnings in `eqproxy-net` |
| Advisories/licenses/bans/sources | `cargo audit`; `cargo deny check` | exit 0; 322 dependencies scanned; advisories, bans, licenses and sources ok |
| Vet | `cargo vet --locked` | exit 0; Vetting Succeeded (317 exempted) |
| Semver | `cargo semver-checks --baseline-rev v0.10.1 --release-type major` | exit 0; 0 checks, 254 skip; no semver update required |
| Documentation guards | secret self-test/normal, evidence citations, short health probes, Docker target, Markdown links | all exit 0; links 376 files/1842 links/23 anchors; health 19 probes with 2 declared; one runtime image target; no tracked secrets |
| Release notes | `check-release-notes.py --version 0.10.7` and `--notes docs/release-notes/v0.10.7.md` | exit 0; 11 lines, 171 words, 5 highlights |
| Whitespace | `git diff --check` and staged `git diff --cached --check` | exit 0 |
| Veyra Proof | `veyra audit . --profile standard` on the versioned candidate | **ACCEPTED**, `20270102T115250Z`, exit 0, macOS arm64, Rust 1.100.0; `cargo-test` and `nextest` 1295 passed/8 skipped; `llvm-cov` OK; `cargo-geiger` INCONCLUSIVE; evidence `.veyra/evidence/20270102T115250Z/` |
| Rust Audit gate | `.github/scripts/rust-audit-gate.sh` | **PASS**, exit 0; 6 reviewed high findings exactly match baseline, 0 new/extra/stale; report `report/rust-audit-20270102-134052.md`; deep/online legs **NOT EXECUTED** |
| Secret range | `check-secrets.py --range <release-commit>^..<release-commit>` | NOT EXECUTED in this pre-commit copy; recorded in the post-commit report |

The gate results above were produced on the versioned candidate before their
rows were transcribed here. Transcribing these rows is the only subsequent
change to the tree; no code, manifest or lockfile changed afterward.

## 4. Preflight, tag and publication — NOT EXECUTED

The following stages require separate owner authorization and are not part of
the local preparation commit:

1. Run the `workflow_dispatch` preflight of `.github/workflows/release.yml` on
   this exact release commit. Require native-preflight, guard, Linux binaries,
   SBOM, multi-arch candidate images, Docker Scout `0C/0H` on both
   architectures, and native image/E2E journeys to pass.
2. Create and push the annotated, signed tag `v0.10.7` on that exact commit
   only after the preflight passes.
3. Require the tag workflow to rebuild, scan and verify its own candidate
   digests before promotion. Publish the GitHub Release and assets,
   `SHA256SUMS.txt`, SBOMs, GHCR and Docker Hub images, and run `sync-main`
   with the Docker Hub page.
4. After publication, verify the downloaded assets, source tarball, SBOM
   component versions, published image digests and Scout reports, then record
   the executed results in a follow-up documentation commit without moving the
   tag.

## 5. Limits

- This preparation commit does not publish binaries, images, a GitHub Release
  or a tag. The existing macOS/Linux release binaries from the preceding
  candidate reported `eqproxy 0.10.6` and are not 0.10.7 artifacts.
- The earlier Veyra `ACCEPTED` run `20270101T004225Z` belongs to the
  pre-version candidate that still reported 0.10.6; it is not cited as a gate
  for this versioned candidate.
- No performance measurement or benchmark was executed; Roadmap 0.10.8 R-01
  remains open until v0.10.7 is actually published.
- Docker Scout is a package-vulnerability gate, not proof of absence of
  defects. HTTP/3 remains experimental. No Darwin binary is published.
