# Production verdict — EQProxy v0.10.4

**Verdict: NOT PRODUCTION READY.**

This page is the production verdict for the v0.10.4 tree and the published
v0.10.4 artifact. It separates what has actually been executed from what is
still a hypothesis, a local-only result or a known open gap. A green build,
tag or release is not a production declaration.

## Revision and artifact

| Item | State |
|---|---|
| Branch | `main`; release commit `cff9b9acb1eb4abc3dedab55e8b2898dabd82123` (tag `v0.10.4`, SSH-signed, object `6dc1d00b9830ea8715fa05d7351f55ceb1b052b6`) |
| Version | `0.10.4` in `Cargo.toml`; `CHANGELOG.md` has `## [v0.10.4] — 2026-12-18` |
| Release record | [release-0.10.4.md](release-0.10.4.md) |
| Published artifact | GitHub release [v0.10.4](https://github.com/EQProxy/EQProxy/releases/tag/v0.10.4), 2026-12-18T20:39:12Z, run [50373367466](https://github.com/EQProxy/EQProxy/actions/runs/50373367466) attempt 1 `success`; ten assets, `SHA256SUMS.txt` verified 9/9 after download |
| Image | OCI index `sha256:4d312a571c78fe271ed5b26562a09a391cff7c7bc0197c8ea5207ff575e1c99c` on GHCR and Docker Hub (`:0.10.4`, `:latest`); amd64 `sha256:68731e38…`, arm64 `sha256:1d9c6fb3…`; Scout **0C 0H 0M 0L** on both |
| Binaries | amd64 `f33fa9245acba5b56efae7f359e4348e4efe64849848dbff17d68e597d10ecd8`; arm64 `8e63cabc182b4998d9937430440f37b2c78279aa51ca3cbb6da920b7c0de7e7d`; built and verified on their native hosts by the release workflow as `eqproxy 0.10.4` |

## What the evidence shows

- **Release workflow:** run `50373367466` attempt 1 completed **success**:
  line gates (secret scans, citations/health/docker-target/uid checks, tests as
  unprivileged user and root, `cargo deny`, `cargo vet`, semver against
  `v0.10.1`, version pin and release-notes checks), native Linux builds plus
  SBOMs, multiarch image builds, Docker Scout on both architectures, candidate
  image E2E, admin ACL E2E on amd64 and arm64, promotion by digest, mirror to
  Docker Hub, published-tag digest verification, re-pull/replay on both native
  hosts, GitHub Release, `sync-main` and the Docker Hub page.
- **Local audits:** Veyra **ACCEPTED** (`.veyra/evidence/20261218T170629Z/`);
  Rust Audit **PASS** (6 reviewed baseline highs, 0 new,
  `report/rust-audit-20261218-185049.md`). `geiger` remains **INCONCLUSIVE**.
- **Supply chain:** `cargo deny` passed; `cargo vet --locked` passed with 316
  exempted crates (the version exemptions for Cranelift 0.137.5, Pulley 50.0.5
  and Wasmtime 50.0.5 included). Those are **exemptions, not audits**; no new
  audit claims are made. The release commit updates the root `Cargo.lock` to
  Wasmtime 50.0.5 for RUSTSEC-2026-0691/0692/0693; the 2026-12-19 follow-up
  refreshes the independent `fuzz` workspace lock to the same set (plus the
  advisory-driven lock updates) and `cargo audit --file fuzz/Cargo.lock` exits
  0. See [evidence/v0104-fuzz-lock.md](evidence/v0104-fuzz-lock.md).
- **Images:** built natively on `netcup-bench` (amd64) and `oracle-quasar`
  (arm64), promoted by digest, re-pulled from GHCR and Docker Hub on both
  architectures and replayed with real validation, config apply and live HTTP
  200 traffic. Scout reports 0C/0H/0M/0L on both.
- **Diagnostics:** `config explain` names the winning rule/default and failed
  predicates from the same evaluation the proxy uses; `config diff --journey`
  classifies traffic changes; `config import --explain` traces each walked
  directive; errors carry `archivo:línea:columna`, field, stable `E_*` code,
  cause and example; `validate`/`explain`/`diff`/`import` emit versioned JSON;
  failed applies leave `eqproxy_config_apply_total{result}` and
  `/api/v1/status.config_apply` with `serving_previous`; static configuration
  failures are detected before listener sockets.
- **Limits under test:** D-02 keeps `location: null` for errors without a real
  source position; YAML nested-flow parse errors covered by the import tests
  report their original source columns; D-03 unreachable-rule warnings stay
  conservative; D-09's macOS bind trace used an earlier debug binary, and
  Linux aarch64 and amd64 traces with the published `v0.10.4` binaries were
  added in the 2026-12-19 follow-up (valid control 4 bind/listen syscalls,
  five static failures 0 in both;
  [evidence/v0104-diagnostics/raw/bind-trace-linux.txt](evidence/v0104-diagnostics/raw/bind-trace-linux.txt),
  [evidence/v0104-diagnostics/raw/bind-trace-linux-amd64.txt](evidence/v0104-diagnostics/raw/bind-trace-linux-amd64.txt)).
- **Tests:** on the macOS preparation tree `cargo test --workspace` reported
  1,191 passed, 0 failed, 8 ignored; on the tagged Linux tree the guard's
  unprivileged and root runs and the linux job each reported 1,192 passed, 0
  failed, 8 ignored (declared harnesses).

## What remains unproven

- **No users outside the author.** This is the main reason the project is not
  declared production ready; the Phase 9 hardening gate is still pending.
- **HTTP/3 is experimental for production:** browsers and `curl` over h3 are
  not part of the acceptance journeys, and the QUIC adversarial T19 tests are
  not executed. It is never enabled implicitly (`quic = true` required).
- **No Darwin binary is published:** macOS builds from source; only Linux
  amd64/arm64 artifacts are verified.
- **Importer compatibility is not equivalence.** Unsupported directives are
  named as `revisar`/`rechazada`; Envoy is not fully converted, and
  Caddy/Traefik limits remain in their guides and ADRs.
- **Performance claims remain scoped:** the published benchmark matrix has
  measured losses and unmeasured scenarios; nothing here is a capacity
  guarantee.
- **The source tarball is not rebuilt in CI as a separate artifact**; its
  checksum is published and verified, not a reproducibility proof.
- **geiger is INCONCLUSIVE**, so unsafe-count coverage is a lower bound; the
  cargo-vet exemptions are not audits.
- **The fuzz workspace lock** pinned Wasmtime 50.0.1 in the released tag; the
  2026-12-19 follow-up refreshes `fuzz/Cargo.lock` to Wasmtime 50.0.5 /
  Cranelift 0.137.5 / Pulley 50.0.5 (and advisory fixes) in the working tree,
  pending commit. The fuzz crate remains local tooling, not a shipped artifact.

## Release gates that did run

| Gate | Host | Result |
|---|---|---|
| `cargo fmt --all -- --check` | macOS workspace | exit 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | macOS workspace | exit 0 |
| `cargo build --workspace --release` | macOS workspace | exit 0 |
| Release workflow line gates (tests unprivileged + root, deny, vet, semver, pin, notes) | GitHub + native hosts | success |
| `cargo build --workspace --release` and binary E2E | amd64 + arm64 | success |
| Veyra `audit . --profile standard` | macOS workspace | ACCEPTED |
| Rust Audit gate | macOS workspace | PASS |
| Admin socket ACL E2E | native amd64 + arm64 | success |
| D-09 bind/listen trace | macOS (earlier debug) + Linux aarch64 `oracle-quasar` and amd64 `netcup-bench` with published binaries | 4 events valid / 0 events five failures; OK on both architectures |
| Fuzz workspace lock and targets (2026-12-19 follow-up) | macOS workspace | `cargo audit` exit 0; three targets build |
| Docker Scout both architectures | published candidate index | 0 critical / 0 high / 0 medium / 0 low |
| Release workflow `50373367466` attempt 1 | native hosts + GitHub | success |

See [KNOWN_GAPS](../KNOWN_GAPS.md) for the full open list and
[release-0.10.4.md](release-0.10.4.md) for the cut record.
