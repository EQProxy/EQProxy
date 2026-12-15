# Production verdict — EQProxy v0.10.3

**Verdict: NOT PRODUCTION READY.**

This page is the production verdict for the v0.10.3 tree and the published
v0.10.3 artifact. It separates what has actually been executed from what is
still a hypothesis, a local-only result or a known open gap. A green build,
tag or release is not a production declaration.

## Revision and artifact

| Item | State |
|---|---|
| Branch | `main`; release commit `23de6430873681076d413b3099e399b783d3feb4` (tag `v0.10.3`, SSH-signed, object `8983a4569d889382c26dd24a15f19df36ca1a0f0`) |
| Version | `0.10.3` in `Cargo.toml`; `CHANGELOG.md` has `## [v0.10.3] — 2026-12-15` |
| Release record | [release-0.10.3.md](release-0.10.3.md) |
| Published artifact | GitHub release [v0.10.3](https://github.com/EQProxy/EQProxy/releases/tag/v0.10.3), 2026-12-15T21:36:45Z, run [49635261620](https://github.com/EQProxy/EQProxy/actions/runs/49635261620) attempt 2 `success`; ten assets, `SHA256SUMS.txt` verified 9/9 after download |
| Image | OCI index `sha256:bbbffefa391e9bfdd84d5106bfbbcde9676df6279e0974f8f0c85c377dab5d52` on GHCR and Docker Hub (`:0.10.3`, `:latest`); amd64 `sha256:3ec14365…`, arm64 `sha256:0d9450dd…`; Scout **0C 0H 0M 0L** on both |
| Binaries | amd64 `28e68cd95c42e25fd8cabdb755942c401b086104185b180b1cddc24d0988201e`; arm64 `8a682db06681e4026b4ec55b393299b1035da6aca11ab1690730dabd2f7d4db1`; both downloaded, executed on their native hosts as `eqproxy 0.10.3` |

## What the evidence shows

- **Release workflow:** run `49635261620` attempt 2 completed **success**:
  line gates (tests as unprivileged user and root, `cargo deny`, `cargo vet`,
  semver, version and release-notes checks), native Linux builds plus SBOMs,
  multiarch image builds, Docker Scout on both architectures, candidate image
  E2E, admin ACL E2E on amd64 and arm64, promotion by digest, mirror to Docker
  Hub, published-tag digest verification, re-pull/replay on both native hosts,
  GitHub Release, `sync-main` and the Docker Hub page.
- **Local audits:** Veyra **ACCEPTED** (`.veyra/evidence/20261215T183940Z/`);
  Rust Audit **PASS** (6 reviewed baseline highs, 0 new,
  `report/rust-audit-20261215-194231.md`). `geiger` remains **INCONCLUSIVE**.
- **Supply chain:** `cargo deny` passed; `cargo vet --locked` passed with 65
  newly exempted crates (32 obsolete exemptions removed; 316 exempted). Those
  are **exemptions, not audits**; no new audit claims are made.
- **Images:** built natively on `netcup-bench` (amd64) and `oracle-quasar`
  (arm64), promoted by digest, re-pulled from GHCR and Docker Hub on both
  architectures and replayed with real validation, config apply and live HTTP
  200 traffic. Scout reports 0C/0H/0M/0L on both.
- **Importers:** ingress-nginx joins nginx, HAProxy, Envoy, Caddy and Traefik.
  The ingress-nginx surface classifies 117 annotations and 192 ConfigMap
  options and was exercised with a real `kind` + ingress-nginx journey;
  unsupported cases remain explicit `revisar`/`rechazada`. Envoy remains
  detection/partial conversion.
- **ACME:** integrated HTTP-01, TLS-ALPN-01 and DNS-01 issuance/renewal with
  persistent state and hot rotation; the release includes the ACME work
  already in the tree.
- **Limits under test:** per-route connect/read/send/response-head limits apply
  to H1/H2/H3. Send under backpressure was observed as a stream reset, not a
  readable 504; the healthy stream completed.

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

## Release gates that did run

| Gate | Host | Result |
|---|---|---|
| `cargo fmt --all -- --check` | macOS workspace | exit 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | macOS workspace | exit 0 |
| Release workflow line gates (tests unprivileged + root, deny, vet, semver, notes) | GitHub + native hosts | success |
| `cargo build --workspace --release` and binary E2E | amd64 + arm64 | success |
| Veyra `audit . --profile standard` | macOS workspace | ACCEPTED |
| Rust Audit gate | macOS workspace | PASS |
| Admin socket ACL E2E | native amd64 + arm64 | success |
| Docker Scout both architectures | published candidate index | 0 critical / 0 high / 0 medium / 0 low |
| Release workflow `49635261620` attempt 2 | native hosts + GitHub | success |

See [KNOWN_GAPS](../KNOWN_GAPS.md) for the full open list and
[release-0.10.3.md](release-0.10.3.md) for the cut record.
