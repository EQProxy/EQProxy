# v0.10.3 — release preparation, candidate artifacts and publication proposal

Language: **English**.

**What this page answers:** what the `0.10.3` cut carries, which version,
documentation and candidate artifacts were prepared, the gates and limits on
the working tree, and the exact publication steps proposed for owner review.
It records executed commands; anything not executed is marked **NOT EXECUTED**,
never counted as a pass.

- Version: **0.10.3**, from `[workspace.package] version` in `Cargo.toml`.
- Tag to cut: **`v0.10.3`** — **not created** locally or on the remote
  (`git ls-remote --tags origin refs/tags/v0.10.3*` empty).
- Branch/HEAD at preparation: `main`, `b02c7b5` plus the uncommitted 0.10.3
  tree. Nothing was committed, pushed, tagged, released, pushed to a registry
  or deployed.
- Release type: **patch** by project decision; the cut carries the ingress-nginx
  migration roadmap (I-01…I-12) and the integrated ACME work already in the
  tree.
- Working-tree source manifests: build-time `c42c80b8ec895e7a6097a2b97e6f5cf25812dc64e92e2376a3c166c7a9fab789`
  (candidate image `VCS_REF`); final `fb18a38cf60b5a5b132eca1a90bd83c45270a12ee633a8b770a6b580f641bb45`.
  They differ in release documentation/metadata (`CHANGELOG.md`, `README.md`, `KNOWN_GAPS.md`, `SPEC.md`, `CONTRIBUTING.md`, `repo.md`, `supply-chain/config.toml`); none of those files is copied into the image.
  The image label therefore reads `worktree-c42c80…`; this is not a commit SHA.

## 1. What this cut carries

| Item | Change | Where |
|---|---|---|
| ingress-nginx importer and migration surface (I-01…I-12) | 117 official annotations and 192 ConfigMap options classified; reference tables, migration guide, Kubernetes boundary, snippet/reload notes; types and ssl-passthrough/UDP verdicts; real `kind` + ingress-nginx 1.13.3 journey; adoption metrics and fuzz target | `eqproxy-config/src/import/ingress.rs`, `ingress_inventory.rs`, `configmap_inventory.rs`, `docs/ingress-nginx-*.md`, `docs/evidence/v0103-*`, fixtures and tests |
| Integrated ACME | HTTP-01, TLS-ALPN-01 and DNS-01 (Cloudflare, acme-dns, hook); persistent state, ARI/lifetime renewal, hot rotation; self-signed bootstrap; `SIGUSR1` renewal; certificate files remain | `eqproxy-config/src/validate_acme.rs`, `eqproxy-net/src/tls.rs`, `docs/acme.md`, `docs/evidence/v010-acme*` |
| Per-route limits and H2/H3 relay fixes (I-04/H3) | per-rule connect/read/send/response-head; H2/H3 no longer re-impose request/global limits on an accepted response; chunked send uses route send timeout; H3 body loop cannot preempt it | `eqproxy-net/src/http1.rs`, `http2.rs`, `http3.rs`, `proxy.rs`; regressions in `e2e_http2`, `e2e_http3`, `e2e_limits`, `e2e_upstream_timeouts` |
| Importer report and parity documentation | occurrence counts and report duration; 117-row annotation and 192-row ConfigMap tables; parity rows and migration docs | `eqproxy-cli/src/main.rs`, `eqproxy-config/src/import/report.rs`, `docs/parity-matrix.md`, `docs/converters.md` |
| Fuzz coverage | `config_import` target and hostile corpus; 32,850 executions in 61 s on amd64, no crash; 64 KiB cap (oversized seed replayed complete separately) | `fuzz/`, `eqproxy-config/tests/ingress_fuzz_corpus.rs`, `docs/evidence/v0103-i11/`, `v0103-i12/` |

Deliberate limits remain: EQProxy is **not** a Kubernetes controller/watcher
and does not reconcile Ingress; regeneration is export → import → report →
validate → reload. Envoy remains detection/partial conversion. Some ingress-nginx
annotations/ConfigMap keys are `revisar` or `rechazada` as the generated tables
state. Send under backpressure produced a stream reset, not a readable 504.

## 2. Version and documentation state

- `Cargo.toml`: `version = "0.10.3"`; `Cargo.lock` and `fuzz/Cargo.lock` carry
  the workspace crates at `0.10.3`; `eqproxy.toml.example` says v0.10.3.
- `CHANGELOG.md`: new `## [v0.10.3] — 2026-12-15` entry.
- `docs/release-notes/v0.10.3.md`: 11 lines, 179 words, 5 highlights;
  `check-release-notes.py --version 0.10.3` → `release notes OK`.
- Current-state pages included in the tag are aligned with **v0.10.3**:
  `README.md`, `docs/README.md`, `SPEC.md`, `KNOWN_GAPS.md`, `repo.md`,
  `CONTRIBUTING.md`, `docs/package-transfer-eqproxy.md`,
  `docs/parity-and-evidence.md` and `docs/parity-matrix.md` point at the
  v0.10.3 record/notes. `docs/production-verdict.md` is explicitly marked as
  the **last published verdict (v0.10.2)** and states that v0.10.3 is NOT
  PRODUCTION READY; it is refreshed after publication.
- The exact tag commit, workflow run, published image index/per-arch digests,
  binary checksums and Scout hashes are recorded in this page's publication
  record after the tag workflow; the tag carries the preparation evidence and
  the proposed procedure, not a fabricated digest. The post-publication refresh
  follows the v0.10.2 pattern.
- `docs/release-0.10.3.md` (this page) and `docs/release-notes/v0.10.3.md`
  are the preparation records for the new cut.

## 3. Proposed commit content

### Inclusion

All 0.10.3 code, schema, configuration example, tests, fixtures, fuzz corpus,
documentation, evidence, release notes and this record. The complete proposed
path list is [`docs/evidence/v0103-release/proposed-inclusion.txt`](evidence/v0103-release/proposed-inclusion.txt).
It includes the modified tracked files and the new untracked 0.10.3 files
(ingress inventory code and TSV registries, fixtures, evidence pages,
`e2e_upstream_timeouts.rs`, release notes/record). Existing tracked files are
preserved; no reset, clean, checkout or `git add -A` is used.

### Exclusion

The complete list is
[`docs/evidence/v0103-release/proposed-exclusion.txt`](evidence/v0103-release/proposed-exclusion.txt).
In particular:

- `artifacts/` (candidate binaries, image tarballs, local checksums) and
  `.framework-r/` are local build/evidence outputs, not committed.
- Owner-local-only material keeps its policy: `ROADMAP EQPROXY/`,
  `SERVIDORES.md`, `AGENTS.md`, `scripts/`, `report/`, `.veyra/`,
  `.dockerignore`, `.gitignore`, `.cursor/`, `wizard-*.sh`, `target/`,
  `dist*/`, `docker-out-*/` and ignored raw logs.
- No credentials or private keys are included. `check-secrets.py` reports
  **no secrets in tracked files**; each candidate image contains only the
  binary, Wolfi runtime packages and `ca-certificates`, and the build context
  is the named source tree (no `.git`, no local docs).

### Proposed commit message

```text
feat(release): v0.10.3 con migración de ingress-nginx y ACME integrado

- importador ingress-nginx: 117 anotaciones, 192 claves ConfigMap, guía,
  journey real y límites explícitos
- ACME integrado: HTTP-01, TLS-ALPN-01, DNS-01, persistencia y rotación
  en caliente
- límites por ruta en H1/H2/H3 y correcciones del relay
- versión 0.10.3, CHANGELOG, notas y registro de release
```

No AI/bot attribution trailers. A single commit is proposed; the working tree
has not been staged or committed. `git diff --check` is clean.

## 4. Candidate artifacts and checksums

Built natively from the final working tree, without QEMU and without pushing:
amd64 on `netcup-bench` (Docker 29.6.1, buildx 0.35.0), arm64 on
`oracle-quasar` (Docker 29.1.3, buildx 0.23.0).

| Artifact | linux/amd64 | linux/arm64 |
|---|---|---|
| Image tag (local only) | `exyonq/eqproxy:0.10.3-candidate-amd64` | `exyonq/eqproxy:0.10.3-candidate-arm64` |
| Local image ID (config digest) | `sha256:bf75b77c4e8e8d275f61bb1b628170e6a3549e83beb6547faa5ceda2fecf052a` | `sha256:6aefdb1929a4396f3364c7824ca2e6123371d8add8372655f17ab6b944546fc4` |
| Image size | 22,800,433 B | 20,641,908 B |
| Candidate image binary SHA-256 | `8ea26c91453900540bd89b3f55d52b3229e25cfcf7ca15149a2e9d25257036d1` | `a770555dce6c6dc169c58b8e7afc62d17549973c0a7ff815189e757b97aaac5d` |
| Binary `--version` | `eqproxy 0.10.3` | `eqproxy 0.10.3` |
| Image tar SHA-256 | `b0fe79288ad3e9fed436cfc73c9f44578dc9dfb3e58a47badaf9a4ad3b122f5d` | `c19a20be9b0d60bd73a51406f1454f3cb5710cf75b8745e6f7969d67d836a3fa` |
| Per-arch manifest digest (local registry) | `sha256:34dc4155f5eb98bdc317160609ff50a535db01975e957c71d78cb719cf4df363` | `sha256:5df616ebb0f93012ac96d93e688e1b50753fdb4d3ecf68553d3ea90ada950038` |

A local multiarch OCI index was created from those two per-arch manifests in a
local-only registry (`localhost:5001/exyonq/eqproxy:0.10.3-candidate`):

- **Candidate index digest:** `sha256:ecbd119db862593543a906825a7d80005a73808f4652240a4c2f52834a647be9`
  (platforms `linux/amd64`, `linux/arm64`). **Not published.**
- Local files: `artifacts/evidence/release-0.10.3/eqproxy-linux-{amd64,arm64}`,
  `artifacts/evidence/release-0.10.3/eqproxy-0.10.3-{amd64,arm64}.tar.gz`,
  checksums `artifacts/evidence/release-0.10.3/SHA256SUMS.txt` (4/4 OK).
- Metadata and labels: [`docs/evidence/v0103-release/image-candidates.txt`](evidence/v0103-release/image-candidates.txt).
  Both images label `org.opencontainers.image.version=0.10.3`, base Wolfi
  digest `sha256:2e22ccbd…`, and revision `worktree-c42c80…`.

These candidate binaries are the binaries extracted from the candidate images
(static musl). The release workflow rebuilds both binaries and images from the
tag commit; candidate hashes are pre-tag evidence, not a reproducibility claim
and not the eventual published digests. The local index digest is a candidate
reference; the published index digest will be computed from the tag workflow
and verified per §7.

## 5. Native image E2E

On each server the real candidate image ran with `--network host`; config was
**imported and validated inside the image** from the `i04-h2h3.yaml` fixture
(15 converted, 0 degraded, 0 with notes, 0 rejected; `config OK`), then H2 and
H3 clients and real HTTP backends exercised buffer and send. Streams shared one
client connection; `/ok` was the healthy control. Full JSON:
[`docs/evidence/v0103-release/amd64/`](evidence/v0103-release/amd64/) and
[`docs/evidence/v0103-release/arm64/`](evidence/v0103-release/arm64/).

| Image | Protocol | Buffer (`/buf-small`, `/buf-large`, `/ok`) | Send resets (`/send-fast`, `/send-slow`) | Healthy `/ok` |
|---|---|---|---|---|
| amd64 | H2 | 502 / 200 `ok` / 200 `ok` (4–5 ms) | 1010 ms / 4014 ms (`RST_STREAM(2)`) | 200 at 3 ms |
| amd64 | H3 | 502 / 200 `ok` / 200 `ok` (17–19 ms) | 1341 ms / 3341 ms (`H3_INTERNAL_ERROR(258)`) | 200 at 12 ms |
| arm64 | H2 | 502 / 200 `ok` / 200 `ok` (3–5 ms) | 1344 ms / 3396 ms (`RST_STREAM(2)`) | 200 at 1 ms |
| arm64 | H3 | 502 / 200 `ok` / 200 `ok` (26–27 ms) | 1557 ms / 3560 ms (`H3_INTERNAL_ERROR(258)`) | 200 at 11 ms |

No readable 504 was observed in send; the client saw a stream reset and the
healthy stream completed. Buffer was tested with `max_head_bytes` at its
default and the route `response_head_bytes` overrides; the separate
request-1024/response-4096 independence probe is recorded in
`docs/evidence/v0103-i04-h2h3/`.

### Image vulnerability analysis

Docker Scout v1.29.0 on each native candidate image:

| Architecture | Command result | Report |
|---|---|---|
| linux/amd64 | exit 0, `No vulnerable packages detected`; report `0C 0H 0M 0L` | [`scout-amd64.md`](evidence/v0103-release/amd64/scout-amd64.md) |
| linux/arm64 | exit 0, `No vulnerable packages detected`; report `0C 0H 0M 0L` | [`scout-arm64.md`](evidence/v0103-release/arm64/scout-arm64.md) |

Commands: `docker scout cves --format markdown --platform linux/<arch> local://<candidate>`
and the gate `docker scout cves --only-severity critical,high --exit-code --platform linux/<arch> local://<candidate>`
(exit 0 both). Scout was run against the local candidate images, not a registry
reference; the release workflow repeats it on the pushed candidate index.

## 6. Gates and limits

- `cargo fmt --all -- --check`: **exit 0**.
- `cargo clippy --workspace --all-targets -- -D warnings`: **exit 0**.
- `Rust Audit` gate: **PASS**, exit 0, 6 reviewed highs / 0 new / 0 extra / 0
  stale; report `report/rust-audit-20261215-194231.md`.
- `cargo deny check`: **exit 0** (advisories, bans, licenses, sources OK).
- `cargo vet --locked`: **exit 0** after regenerating exemptions for the
  current lock (`supply-chain/config.toml`: 65 current exemptions added,
  32 obsolete removed; **316 exempted**). This is a supply-chain review item:
  the additions cover the ACME/hyper/rcgen chain and updated dependency
  versions; no new imported audits or audit claims are introduced.
- `cargo semver-checks --baseline-rev v0.10.1 --release-type major`: **exit 0**.
- `Veyra`: **ACCEPTED, exit 0**, `.veyra/evidence/20261215T183940Z/`
  (949.84 s of tools; `cargo-test`, `nextest`, `llvm-cov`, `veyra-e2e`,
  `semver-checks` and `dylint` OK). `geiger` remains **INCONCLUSIVE**, not a
  PASS.
- Release guard scripts on the final tree: `check-release-notes.py` OK,
  `check-secrets.py` OK, `check-evidence-test-citations.py` OK after correcting
  the stale regex test citation in I-02, `check-short-health-probes.py` OK,
  `check-docker-build-target.py` OK. The release workflow's root/unprivileged
  uid-skip runs and its tag-gated steps are **NOT EXECUTED** locally; they run
  on the authorized tag run.
- `git diff --check`: exit 0.
- **NOT EXECUTED here:** the full GitHub Actions tag workflow, GitHub Release,
  registry push, external re-pull/replay, and Docker Hub page. Those run only
  after authorization and the signed tag.
- **NOT claimed:** production readiness. geiger is INCONCLUSIVE; fuzz scope is
  the 64 KiB cap (the oversized seed's tail is not claimed fuzzed); send under
  backpressure ends in a stream reset, not a readable 504; the matrix and
  candidate evidence are not a substitute for the tag workflow's own gates.
- **Evidence hygiene:** the H2 independence raw log and its extracted clean
  JSON are documented in `docs/evidence/v0103-i04-h2h3/`; the candidate image
  evidence is in `docs/evidence/v0103-release/`.

## 7. Proposed publication procedure (not executed)

1. Owner reviews the inclusion/exclusion lists, diff, commit message, release
   notes and this record. Authorize commit/push/tag.
2. Create the single commit from the reviewed paths; push `main`; create a
   signed annotated tag `v0.10.3` over that commit (no `v0.10.3` exists today).
3. Pushing `v*` runs `.github/workflows/release.yml` automatically:
   `native-preflight` → `guard` (secret/citation/health/probe/image-target
   gates, tests, supply-chain, semver) → `linux` (native builds + binary E2E +
   SBOM) → `image` (native candidate images, signed provenance, Scout
   critical/high gate on both architectures, candidate E2E, admin ACL, promote
   by digest to `:0.10.3` and `:latest`, mirror to Docker Hub, re-pull/replay)
   → `release` (GitHub release assets, source tarball, SHA256SUMS, SBOMs,
   Scout reports) → `sync-main` and `dockerhub_page`. A `workflow_dispatch`
   does **not** publish (registry/release steps are tag-gated).
4. After the tag run, record the published index digest, per-arch manifest
   digests, binary hashes, SHA256SUMS verification and Scout result in this
   record; verify all tags (`:0.10.3`, `:latest`, GHCR and Docker Hub) point at
   the scanned index and that the released binaries match the attached
   `SHA256SUMS.txt`.
5. Refresh the current-state documentation pages and `CONTRIBUTING.md` release
   table in a follow-up documentation commit, as in the v0.10.2 post-publication
   refresh. Do not rewrite the tag or release assets.
6. Keep `artifacts/` local; upload only the workflow's `dist/` assets. Do not
   push the local candidate tags or local index digest.

### Exact pre-tag checks expected

```bash
cd /Volumes/Lexar/Cursor/EQProxy
git diff --check
python3 .github/scripts/check-release-notes.py --version 0.10.3
python3 .github/scripts/check-secrets.py
python3 .github/scripts/check-evidence-test-citations.py
python3 .github/scripts/check-short-health-probes.py
python3 .github/scripts/check-docker-build-target.py
git rev-parse HEAD
git ls-remote --tags origin refs/tags/v0.10.3*
```

No commit, push, tag, release, external registry push or deployment has been
performed for this preparation.
