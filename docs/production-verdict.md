# Production verdict — EQProxy v0.10.6

**Verdict: NOT PRODUCTION READY.**

This page is the production verdict for the v0.10.6 tree and the published
v0.10.6 artifact. It separates what has actually been executed from what is
still a hypothesis, a local-only result or a known open gap. A green build,
tag or release is not a production declaration.

## Revision and artifact

| Item | State |
|---|---|
| Branch | `main`; release commit `02aab23205e2bc2df641edf11575d5e93772974d` (annotated SSH-signed tag `v0.10.6`, object `48f91a621bdb6ff4c0d56a7b2f029238605586df`) |
| Version | `0.10.6` in `Cargo.toml`; `CHANGELOG.md` has `## [v0.10.6] — 2026-12-25` |
| Release record | [release-0.10.6.md](release-0.10.6.md) |
| Published artifact | GitHub release [v0.10.6](https://github.com/EQProxy/EQProxy/releases/tag/v0.10.6), 2026-12-25T22:06:35Z, **Latest**, run [51852955552](https://github.com/EQProxy/EQProxy/actions/runs/51852955552) attempt 1 `success`; ten assets, `SHA256SUMS.txt` verified 9/9 after download |
| Images | OCI index `sha256:b721dab0756c574837b873cc8109546d845c72e89e18bed69502c81927bf1e99` on GHCR and Docker Hub (`:0.10.6`, `:latest`, and GHCR `:0.10.6-candidate`); amd64 `sha256:96de3044…`, arm64 `sha256:cca833d7…`; Scout **0C 0H 0M 0L** on both |
| Binaries | amd64 `6e01c7f0164e8af9aa176a01f4412469c7a9171b387a95978b214678cb658830`; arm64 `c666bafe624deee3a0d276fa68db89f2078afcf8b4ed27bc3bd0f20a8824ba75`; built and verified natively as `eqproxy 0.10.6` |
| Historical v0.10.5 tag | preserved at `dd088c3…` / tag object `223a0820…`; its run 51784455787 failed at Scout (0C/33H, old Wolfi base) and published no release or stable image. v0.10.6 is the first stable publication with its prepared changes |

## What the evidence shows

- **Two green runs on the exact tagged commit before the tag.** CI
  [51842523472](https://github.com/EQProxy/EQProxy/actions/runs/51842523472)
  and the workflow_dispatch full-image preflight
  [51842522549](https://github.com/EQProxy/EQProxy/actions/runs/51842522549)
  both succeeded on `02aab232…`. The preflight ran the same guard, native
  Linux builds, multi-arch image build, per-manifest Docker Scout gate
  (amd64 `sha256:df28f529…`, arm64 `sha256:ac2519fb…`, both 0C/0H/0M/0L on 46
  packages), native image E2E and Admin ACL E2E without promoting anything.
- **Tag workflow:** run [51852955552](https://github.com/EQProxy/EQProxy/actions/runs/51852955552)
  completed `success` — guard, native Linux binaries + SBOM, multi-arch image
  rebuilt and re-scanned on both manifest digests before promotion, GitHub
  release, sync-main and Docker Hub page.
- **Published images:** full-image Docker Scout (v1.30.0) reports 0 critical /
  0 high / 0 medium / 0 low on both architectures for the published manifests
  `96de3044…` and `cca833d7…`; the reports, checksums and release metadata are
  in [evidence/v0106-release/](evidence/v0106-release/README.md).
- **Local candidate gates:** `cargo fmt --all -- --check` exit 0;
  `cargo metadata --locked` OK; `cargo clippy --workspace --all-targets
  --locked -- -D warnings` exit 0; `cargo test --workspace --locked` **1 253
  passed, 0 failed, 8 ignored**; `cargo build --workspace --release --locked`
  exit 0; `cargo audit` 0 vulnerabilities, `cargo deny check` and `cargo vet
  --locked` (317 exempted) exit 0; semver baselines v0.10.1 passed in guard.
- **Audits:** Veyra Proof **ACCEPTED** (exit 0,
  `.veyra/evidence/20261225T204053Z/`; coverage 84.15 %; a first run rejected
  by a load-related timeout was rerun cleanly; both retained); Rust Audit gate
  **PASS** (6 reviewed highs exactly baseline, 0 new/extra/stale,
  `report/rust-audit-20261225-212249.md`); `cargo-geiger` **INCONCLUSIVE**;
  deep/supply-chain extra legs **NOT EXECUTED**.
- **Dependencies/base:** Wolfi base `sha256:0832f444…`; compatible updates
  applied outside the measured path while the TLS stack (rustls 0.23.46 /
  aws-lc-rs 1.18.2) and runtime soak crates were kept at tested versions after
  review; see [evidence/v0106-deps/README.md](evidence/v0106-deps/README.md).
- **O-01** revalidated on the v0.10.6 candidate on native amd64/arm64
  (60/60 applies, exit 0); **O-09** 24 h PASS remains attributed to
  `e316346d…`/archive `7bd6ebd3…` with amd64 scope; historical PASS and FAIL
  stay separately recorded. No new 24 h soak was required because the measured
  path is unchanged.

## What remains unproven

- **No users outside the author.** The Phase 9 hardening gate is still
  pending, so v0.10.6 is not declared production ready.
- **HTTP/3 is experimental for production:** browsers/curl over h3 are not
  acceptance journeys, T19 QUIC adversarial tests are not executed; it is
  never enabled implicitly (`quic = true` required).
- **No Darwin binary is published:** macOS builds from source; Linux
  amd64/arm64 are the published artifacts.
- **ACME external staging is NOT EXECUTED** on this candidate (no authorized
  public name/DNS/CA access); local CA HTTP-01 uses an in-process CA transport
  test double; historical v0.10.3 staging evidence remains historical.
- **Importer compatibility is not equivalence.** Envoy is partial
  (static subset; regex routes/xDS rejected), Caddy/Traefik limits stay in
  their guides; ingress-nginx is a file importer, not a Kubernetes controller.
- **Docker Scout is a package-vulnerability gate**, not proof of absence of
  defects; the base is pinned by digest and must be kept current.
- **Performance claims remain scoped:** published losses and unmeasured
  scenarios are not capacity guarantees.
- **geiger INCONCLUSIVE**, deep/supply-chain NOT EXECUTED; cargo-vet
  exemptions (317) are not audits; no crates.io publication.

See [KNOWN_GAPS.md](../KNOWN_GAPS.md) and [release-0.10.6.md](release-0.10.6.md).
