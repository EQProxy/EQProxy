# v0.10.3 — release record

Language: **English**.

**What this page answers:** what the `0.10.3` cut carries, which version and
documentation it contains, the candidate artifacts, the gates and limits, and
the executed publication record (commit, tag, workflow run, GitHub Release,
image digests, binaries, SBOMs and verification). It records executed commands;
anything not executed is marked **NOT EXECUTED**, never counted as a pass.

- Version: **0.10.3**, from `[workspace.package] version` in `Cargo.toml`.
- Tag cut: **`v0.10.3`** — created, SSH-signed and pushed on 2026-12-15;
  object `8983a4569d889382c26dd24a15f19df36ca1a0f0`, commit
  `23de6430873681076d413b3099e399b783d3feb4`.
- Branch/HEAD at release: `main` at `23de643`; publication run
  [49635261620](https://github.com/EQProxy/EQProxy/actions/runs/49635261620)
  attempt 2 completed **success**. The detail is in §8.
- Release type: **patch** by project decision; the cut carries the ingress-nginx
  migration roadmap (I-01…I-12) and the integrated ACME work already in the
  tree.
- Candidate source manifests: build-time
  `c42c80b8ec895e7a6097a2b97e6f5cf25812dc64e92e2376a3c166c7a9fab789` (candidate
  image `VCS_REF`); pre-commit preparation snapshot
  `fb18a38cf60b5a5b132eca1a90bd83c45270a12ee633a8b770a6b580f641bb45`.
  They differ in release documentation/metadata (`CHANGELOG.md`, `README.md`,
  `KNOWN_GAPS.md`, `SPEC.md`, `CONTRIBUTING.md`, `repo.md`,
  `supply-chain/config.toml`); none of those files is copied into the image.
  The candidate image label therefore reads `worktree-c42c80…`; it is not a
  commit SHA. The published image was rebuilt by the workflow from commit
  `23de643` and is recorded in §8.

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
- Current-state pages were aligned with **v0.10.3** in the release commit and
  refreshed after publication: `README.md`, `docs/README.md`, `SPEC.md`,
  `KNOWN_GAPS.md`, `repo.md`, `CONTRIBUTING.md`,
  `docs/package-transfer-eqproxy.md`, `docs/parity-and-evidence.md`,
  `docs/parity-matrix.md` and `docs/production-verdict.md` describe the
  published cut, its digests and its limits.
- The release commit/tag carries the preparation record; the follow-up
  documentation commit on `main` records the published digests and refreshes
  the current-state pages. The tag remains at `23de643` and its assets are not
  rewritten; the source tarball carries the tag's documentation, while GitHub
  `main` carries this refreshed record.
- `docs/release-0.10.3.md` (this page) and `docs/release-notes/v0.10.3.md`
  are the release records for the new cut.

## 3. Release commit content (executed)

### Inclusion

All 0.10.3 code, schema, configuration example, tests, fixtures, fuzz corpus,
documentation, evidence, release notes and this record. The complete
release-commit path list (prepared as `proposed-inclusion.txt`) is
[`docs/evidence/v0103-release/proposed-inclusion.txt`](evidence/v0103-release/proposed-inclusion.txt).
It includes the modified tracked files and the new untracked 0.10.3 files
(ingress inventory code and TSV registries, fixtures, evidence pages,
`e2e_upstream_timeouts.rs`, release notes/record). Existing tracked files are
preserved; no reset, clean, checkout or `git add -A` is used.

### Exclusion

The complete list is
[`docs/evidence/v0103-release/proposed-exclusion.txt`](evidence/v0103-release/proposed-exclusion.txt).
In particular:

- `artifacts/` (candidate binaries, image tarballs, local checksums) and
  `.framework-r/` are local build/evidence outputs, not committed to the
  release commit or the documentation refresh.
- Owner-local-only material keeps its policy: `ROADMAP EQPROXY/`,
  `SERVIDORES.md`, `AGENTS.md`, `scripts/`, `report/`, `.veyra/`,
  `.dockerignore`, `.gitignore`, `.cursor/`, `wizard-*.sh`, `target/`,
  `dist*/`, `docker-out-*/` and ignored raw logs.
- No credentials or private keys are included. `check-secrets.py` reports
  **no secrets in tracked files**; each candidate image contains only the
  binary, Wolfi runtime packages and `ca-certificates`, and the build context
  is the named source tree (no `.git`, no local docs).

### Commit message (published)

```text
feat(release): v0.10.3 con migración de ingress-nginx y ACME integrado

- importador ingress-nginx: 117 anotaciones, 192 claves ConfigMap, guía,
  journey real y límites explícitos
- ACME integrado: HTTP-01, TLS-ALPN-01, DNS-01, persistencia y rotación
  en caliente
- límites por ruta en H1/H2/H3 y correcciones del relay
- versión 0.10.3, CHANGELOG, notas y registro de release
```

No AI/bot attribution trailers. The reviewed paths were committed as
`23de6430873681076d413b3099e399b783d3feb4`, pushed to `main`, and tagged
`v0.10.3`; the tag was not moved by the post-publication documentation commit.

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
(static musl). The release workflow rebuilt both binaries and images from the
tag commit; candidate hashes are pre-tag evidence, not a reproducibility claim
and not the published digests. The local candidate index (`ecbd119d…`) was
never pushed; the workflow-built candidate and published index
(`bbbffefa…`) are recorded in §8.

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
(exit 0 both). Scout was run against the local candidate images; the release
workflow repeated it on the pushed candidate index, with the same result
(§8).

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
  `check-docker-build-target.py` OK.
- `git diff --check`: exit 0 (raw evidence whitespace exempted locally because
  it is preserved as captured).
- **Tag workflow:** run `49635261620` attempt 2 completed **success**: line
  gates (unprivileged and root tests, cargo deny, cargo vet, semver, version
  and notes), native Linux binaries + SBOM, multiarch image build/Scout,
  candidate E2E, admin ACL E2E on both architectures, promotion, mirror,
  tag-digest verification, re-pull/replay on both native hosts, GitHub Release,
  `sync-main` and Docker Hub page. The first attempt failed at the admin ACL
  E2E because the Netcup `dpkg` lock was held by `unattended-upgr`; that is
  recorded in §8.
- **NOT claimed:** production readiness. geiger is INCONCLUSIVE; fuzz scope is
  the 64 KiB cap (the oversized seed's tail is not claimed fuzzed); send under
  backpressure ends in a stream reset, not a readable 504.
- **Evidence hygiene:** the H2 independence raw log and its extracted clean
  JSON are documented in `docs/evidence/v0103-i04-h2h3/`; the candidate image
  evidence is in `docs/evidence/v0103-release/`.

## 7. Publication procedure (executed 2026-12-15)

1. Owner reviewed the inclusion/exclusion lists, diff, commit message, release
   notes and this record and authorized publication.
2. The reviewed paths were committed as `23de643…`, `main` was pushed, and the
   signed tag `v0.10.3` over that commit was pushed.
3. The tag run `49635261620` attempt 1 reached the image job and failed at the
   admin ACL E2E because Netcup's `dpkg` lock was held by `unattended-upgr`
   (the Redis `stop-sigterm` hang described in §8). No promotion, mirror or
   release ran.
4. With owner authorization, the Redis lock was diagnosed and released with an
   orderly `SHUTDOWN` after an RDB backup (no `SIGKILL`, `NOSAVE` or `FORCE`),
   and the existing run was retried with `gh run rerun 49635261620 --failed`.
   Attempt 2 completed **success**; the admin ACL E2E passed on amd64 and
   arm64.
5. The published index, tags, assets, checksums, binaries, SBOMs and Scout
   reports were verified independently (§8). A follow-up documentation commit
   on `main` refreshes these pages; the tag and release assets are immutable.
6. `artifacts/` remains local; the local candidate index was not pushed.

### Pre-tag checks executed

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

The checks above were executed before the commit/tag; the workflow repeated
the release gates on the tag commit as recorded in §8.

## 8. Publication record (executed 2026-12-15)

- Commit: `23de6430873681076d413b3099e399b783d3feb4`; SSH-signed tag:
  `v0.10.3` (object `8983a4569d889382c26dd24a15f19df36ca1a0f0`); `main` and
  the tag target the release commit. The post-publication documentation refresh
  is a separate commit on `main`; the tag is not moved.
- GitHub Release: <https://github.com/EQProxy/EQProxy/releases/tag/v0.10.3>,
  published `2026-12-15T21:36:45Z`, **10 assets**. Release workflow run
  [49635261620](https://github.com/EQProxy/EQProxy/actions/runs/49635261620)
  **attempt 2** completed **success**; all jobs (line gates, native binaries +
  SBOM, image, release, `sync-main`, Docker Hub page) succeeded.
- Published image index (GHCR and Docker Hub, identical):
  `sha256:bbbffefa391e9bfdd84d5106bfbbcde9676df6279e0974f8f0c85c377dab5d52`;
  `:0.10.3` and `:latest` on both registries, and the published candidate tag,
  all resolve to this index.
  - amd64 manifest: `sha256:3ec14365d75c2169bbc14474eb83415ca0dbef46063387f459f08b08a4b01b27`
  - arm64 manifest: `sha256:0d9450dd9d42a6adbdf692cd84dbdaad1aabb6b8144e486d4c1a8d977b717dfd`
  - attestation manifests: `sha256:bb25c130…` (amd64), `sha256:9333ab04…` (arm64).
  - Scout: **0 critical / 0 high / 0 medium / 0 low** on both architectures.
  - This workflow-built index differs from the local candidate index
    (`ecbd119d…`); the local candidate was never published.
- Published binaries:
  - `eqproxy-linux-amd64` = `28e68cd95c42e25fd8cabdb755942c401b086104185b180b1cddc24d0988201e`
  - `eqproxy-linux-arm64` = `8a682db06681e4026b4ec55b393299b1035da6aca11ab1690730dabd2f7d4db1`
  - Both were downloaded from the release, executed on their native hosts and
    printed `eqproxy 0.10.3`; each matched `SHA256SUMS.txt`.
- Release assets: the two Linux binaries, `eqproxy-0.10.3-src.tar.gz`
  (`3ee48b08…`), four CycloneDX 1.3 SBOMs (`eqproxy-cli.cdx.json` `da912f20…`,
  `eqproxy-config.cdx.json` `a4e46820…`, `eqproxy-core.cdx.json` `6e329e8e…`,
  `eqproxy-net.cdx.json` `ade53ec9…`), two Scout reports
  (`SCOUT-0.10.3-linux-amd64.md` `18f9694c…`,
  `SCOUT-0.10.3-linux-arm64.md` `3c88f943…`) and `SHA256SUMS.txt`
  (`258a2db3…`). All ten were downloaded; `SHA256SUMS.txt` verified **9/9 OK**
  and each GitHub asset digest matched the local SHA-256. The SBOMs parse as
  CycloneDX 1.3 and name version `0.10.3` with 242/51/30/212 components.
- Image verification: the workflow re-pulled and replayed the published image
  from **both** GHCR and Docker Hub on **both** native hosts: `--version`
  (`eqproxy 0.10.3`), ALPN `h2` accepted, ALPN `h3` rejected on the TCP table
  with its cause, `config apply`, and live traffic HTTP 200 all passed.
- **First attempt and unblock:** attempt 1 (2026-12-15T21:03:54Z) failed at the
  admin ACL E2E on Netcup. The host's `/var/lib/dpkg/lock-frontend` was held by
  `unattended-upgrade` (PID `2185392`), which had been stuck since
  `2026-12-13 06:51:23 CET` while `needrestart` waited for
  `redis-server.service` to stop (`stop-sigterm`, status `Error trying to save
  the DB, can't exit.`, `TimeoutStopUSec=infinity`). Redis was empty (0 keys,
  one client, AOF off, valid 0-key RDB); its RDB was backed up to
  `/var/backups/eqproxy-v0103/dump.rdb.20261215T2234Z`, then an orderly
  `redis-cli SHUTDOWN` (default save; no `SIGKILL`, `NOSAVE` or `FORCE`) let
  Redis restart, `unattended-upgrades` finish and the lock free. No lock file,
  RDB/AOF file or persistence setting was removed or disabled. `gh run rerun
  49635261620 --failed` then ran attempt 2, which passed the ACL E2E on both
  architectures. Operational note: `mariadb.service` on Netcup was already
  failed from the same 2026-12-13 event and was not touched by this work.

## 9. Post-publication documentation refresh

The code, tag and published artifacts are immutable at `23de643` / `v0.10.3`.
The follow-up documentation-only commit on `main` updated this page with the
publication record, refreshed `README.md`, `docs/README.md`, `SPEC.md`,
`KNOWN_GAPS.md`, `repo.md`, `CONTRIBUTING.md`, the production verdict and the
release evidence index, and left `artifacts/` local. GitHub `main` now describes
the published 0.10.3 artifact; the tag's source tree and release assets remain
as cut.
