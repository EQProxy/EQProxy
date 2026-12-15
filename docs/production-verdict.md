# Production verdict — EQProxy v0.10.2 (last published)

**Verdict: NOT PRODUCTION READY.**

**Scope note (2026-12-15):** this page records the last published verdict, for
v0.10.2. The v0.10.3 release is **NOT PRODUCTION READY**; its gates and
limitations are in [release-0.10.3.md](release-0.10.3.md), and this verdict page
is refreshed after the v0.10.3 publication record is complete.

This page is the production verdict for the v0.10.2 tree. It separates what has
actually been executed from what is still a hypothesis, a local-only result or
a known open gap. A green build is not a production declaration.

## Revision and artifact

| Item | State |
|---|---|
| Branch | `main`; release commit `3fc17b5` (tag `v0.10.2`, signed, object `a1f840b`) |
| Version | `0.10.2` in `Cargo.toml`; `CHANGELOG.md` has `## [v0.10.2] — 2026-12-05` |
| Release record | [release-0.10.2.md](release-0.10.2.md) |
| Published artifact | GitHub release [v0.10.2](https://github.com/EQProxy/EQProxy/releases/tag/v0.10.2), 2026-12-06T00:44:00Z, run [47587909323](https://github.com/EQProxy/EQProxy/actions/runs/47587909323) `success`; ten assets, `SHA256SUMS.txt` verified 9/9 |
| Image | OCI index `sha256:d329338ede6aaa066bd583b63a8b7d95078aaa8e25a2be25f7191a803bc871a0` on GHCR and Docker Hub (`:0.10.2`, `:latest`); amd64 `sha256:c2cdfccf…`, arm64 `sha256:7f866577…`; Scout **0C 0H 0M 0L** on both |
| Binaries | amd64 `4ed22dd1f5395aef7542560a94336fffcc3334639fd9894c3f1e5f64e06e92ba`; arm64 `ab4d1b72e0607e2791884ae4101190bf2149217074f24add55f4945124674175` |

## What the evidence shows

- **Workspace suite:** `cargo test --workspace --no-fail-fast` → **1024
  passed, 0 failed** on native Netcup/amd64 and Oracle/arm64. `nextest`
  0.9.104 reports 1024 passed and 8 declared skips. The final tree included the
  test-origin fix for the intermittent HTTP/3 reset (the origin closed the TCP
  connection without draining a chunked request body; the dataplane had
  correctly reported the truncated/reset response). No runtime change was
  needed for that flake.
- **Native build:** `cargo build --workspace --release` on both hosts; static
  musl release binaries attached.
- **Audits:** Veyra **ACCEPTED** (`.veyra/evidence/20261205T223418Z`); Rust
  Audit **PASS** (6/6 reviewed highs, 0 new,
  `report/rust-audit-20261205-235416.md`).
- **Images:** built natively from the same source on each architecture, run
  (`eqproxy 0.10.2`), scanned with Docker Scout 1.29.0, promoted by digest and
  re-pulled/replayed by the release workflow.
- **Importers:** Caddy and Traefik join nginx, HAProxy, ingress-nginx and
  Envoy. Caddy and Traefik have their own corpora and differentials; the six
  importers share the reject/review/degraded contract. Envoy remains
  detection/partial conversion.
- **HTTP/3:** maintained and covered by real QUIC/h3 E2E journeys, including
  the concurrent-handshake attribution test that reproduced and closed the
  test-harness flake.

## What remains unproven

- **No users outside the author.** This is the main reason the project is not
  declared production ready; the Phase 9 hardening gate is still pending.
- **HTTP/3 is experimental for production:** browsers and `curl` over h3 are
  not part of the acceptance journeys, and the QUIC adversarial T19 tests are
  not executed. It is never enabled implicitly (`quic = true` required).
- **No Darwin binary is published:** macOS builds from source; only Linux
  amd64/arm64 artifacts are verified.
- **Importer compatibility is not equivalence.** Unsupported directives are
  named as `revisar`/`rechazado` (see [KNOWN_GAPS](../KNOWN_GAPS.md)); Envoy is
  not fully converted, and Caddy/Traefik limits are in ADR-0056/ADR-0061.
- **Performance claims remain scoped:** the published benchmark matrix has
  measured losses and unmeasured scenarios; nothing here is a capacity
  guarantee.
- **The source tarball is not rebuilt in CI as a separate artifact**; its
  checksum is published and verified, not a reproducibility proof.

## Release gates that did run

| Gate | Host | Result |
|---|---|---|
| `cargo fmt --all -- --check` | amd64 + arm64 | exit 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | amd64 + arm64 | exit 0 |
| `cargo test --workspace --no-fail-fast` | amd64 + arm64 | 1024/0 each |
| `cargo build --workspace --release` | amd64 + arm64 | exit 0 |
| Veyra `audit . --profile standard` | macOS workspace | ACCEPTED |
| Rust Audit gate | macOS workspace | PASS |
| Docker Scout both architectures | published image | 0 critical / 0 high / 0 medium / 0 low |
| Release workflow `47587909323` | native hosts + GitHub | success |

See [KNOWN_GAPS](../KNOWN_GAPS.md) for the full open list and
[release-0.10.2.md](release-0.10.2.md) for the cut record.
