# v0.10.6 — pre-tag Scout preflight and final candidate validation

Language: **English**.

**What this page answers:** the candidate commit, the full-image Docker Scout
preflight executed before the tag on both Linux architectures, the failed
v0.10.5 background, the dependency review pointer, and the final O-01
re-measurement. Publication details are in the
[v0.10.6 release record](../../release-0.10.6.md).

## Candidate frozen before the tag

- Commit: `02aab23205e2bc2df641edf11575d5e93772974d` (pushed to `main`).
- Annotated SSH-signed tag: `v0.10.6` — tag object
  `48f91a621bdb6ff4c0d56a7b2f029238605586df` over that commit; tagger Doken
  <Doken-Tokuyama@users.noreply.github.com>; signature verified with the
  ED25519 key SHA256:CcbIhBxYmPf71LtEYCrMzAVOX/PtTdwwnvCTiTmR+WA.
- Background: the signed `v0.10.5` tag (commit `dd088c3…`, object
  `223a0820…`) is preserved; its run 51784455787 failed at Docker Scout
  (0 critical / 33 high on the old Wolfi base) and created no release or
  stable image. See [../v0105-release/README.md](../v0105-release/README.md).
- CI on the same candidate commit: [run 51842523472](https://github.com/EQProxy/EQProxy/actions/runs/51842523472)
  completed **success** (all jobs: Linux tier-1, root suite/uid skips, supply
  chain, Rust Audit gate, evidence citations, migration matrix, admin ACL
  E2E on both native architectures).

## Preflight run (workflow_dispatch, before tag)

[Run 51842522549](https://github.com/EQProxy/EQProxy/actions/runs/51842522549)
on `main` at `02aab232…`: **completed / success**.

The workflow's `workflow_dispatch` path now runs the same guard, native
Linux binaries, multi-arch image build, per-architecture Docker Scout gate,
native image journeys, Admin ACL E2E and release dry-run as a tag run, but
only pushes commit-scoped candidate tags and never promotes stable tags,
creates a GitHub Release or mirrors to Docker Hub.

| Job | Result |
|---|---|
| Native build servers reachable | success |
| Line gates pass before any build (tests unprivileged+root, deny, vet, semver, uid/citation/probe/secret gates) | success |
| Binaries linux (build + E2E verify) + SBOM | success |
| Multi-arch image (build + Scout both archs + E2E) | success |
| GitHub release (dry run: assembly + source tarball + checksums, no publish) | success |
| Sync main / Docker Hub page | skipped (tag-only by design) |

### Candidate images and Scout result

- Candidate index ref:
  `ghcr.io/eqproxy/eqproxy:0.10.6-candidate-02aab23205e2`
  (commit-scoped; earlier `v0.10.5` candidate tags untouched).
- Index digest: `sha256:4417142a2e616bb97c325003e0fac68b288aa016b2f199c6d8777bb66802681d`.
- linux/amd64 manifest:
  `sha256:df28f5295807e53a15e561e62213e5b67a1b881ed12f429294c5006b17304c87`.
- linux/arm64 manifest:
  `sha256:ac2519fbe5feb1f82917ce9960dba99ad1ffeab325fde99b37f249033c631548`.
- Runtime base in the image:
  `cgr.dev/chainguard/wolfi-base:latest@sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc`
  (glibc 2.44-r39; the same digest as the Dockerfile pin and OCI label).
- Docker Scout CLI: **v1.30.0** (installer commit `871b9c1…`), recorded in
  [preflight/SCOUT-VERSION.txt](preflight/SCOUT-VERSION.txt).
- **Scout result on each full image manifest digest:**
  - linux/amd64: **0 critical / 0 high / 0 medium / 0 low**, 46 packages
    ([preflight/SCOUT-0.10.6-linux-amd64.md](preflight/SCOUT-0.10.6-linux-amd64.md)).
  - linux/arm64: **0 critical / 0 high / 0 medium / 0 low**, 46 packages
    ([preflight/SCOUT-0.10.6-linux-arm64.md](preflight/SCOUT-0.10.6-linux-arm64.md)).
- Raw CycloneDX SBOMs and build metadata are stored next to the reports:
  [preflight/build-info.txt](preflight/build-info.txt),
  [preflight/SBOM-0.10.6-linux-amd64.cdx.json](preflight/SBOM-0.10.6-linux-amd64.cdx.json),
  [preflight/SBOM-0.10.6-linux-arm64.cdx.json](preflight/SBOM-0.10.6-linux-arm64.cdx.json).
- Native image verification in the same workflow: both architectures printed
  `eqproxy 0.10.6`, accepted the valid config and served live HTTP 200
  through the candidate image; Admin socket ACL E2E passed on both hosts.
  (The old base-only scan is not used as the gate: this is a full-image,
  per-architecture manifest digest PASS.)

## O-01 revalidation on the v0.10.6 candidate

Because the release cut changes version metadata and non-path dependencies,
the literal O-01 case was re-run on the final candidate binaries built from
source archive `sha256:25fccef763017d336a5dec8b790c9af904f2eb8f47542fb610e7e2506bf0af48`
(commit `02aab232…`) on the native hosts, 3 warm-up + 60 measured applies,
`--scale`, 800 listeners / 2 000 backends / 10 000 rules (1 007 697 bytes,
2 800 sections):

| Host / arch | Binary sha256 | wall p50/p95/p99 (ms) | handler p50/p95/p99 (ms) | swap p50/p95/p99 (ms) | RSS steady / peak MiB | Applies/errors |
|---|---|---|---:|---:|---:|---:|---|
| netcup-bench x86_64 | `e78b1cc1e364f8ad78a330111e5a9eb281f10847d52affe81eb14a813875e0b2` | 225.1 / 242.0 / 244.6 | 172 / 189 / 192 | 7 / 10 / 14 | 106.0 / 127.5 | 60/60, 0 |
| oracle-quasar aarch64 | `53f70da240375289246f1976e95a0342650ad712e24a27204e0ee8e6fab7e2fd` | 224.3 / 244.5 / 252.3 | 172 / 192 / 200 | 11 / 12 / 12 | 110.0 / 134.4 | 60/60, 0 |

Both exit 0, effective topology 800 listeners/2 000 backends/2 000 servers
revision `v1`, `mode = "scale"` limits 4 096 sections / 1 MiB / 256 rules.
Host load averages at measurement: amd64 0.21/1.13/4.15, arm64
1.02/2.91/5.60. Raw JSON:
[o01/o01-final-netcup-amd64.json](o01/o01-final-netcup-amd64.json),
[o01/o01-final-oracle-arm64.json](o01/o01-final-oracle-arm64.json).
An earlier measurement on the same binaries while the host build was still
settling (loadavg 17.5/6.2) was also 60/60 exit 0 but slower; it is retained
locally in `artifacts/` and not used as the headline numbers.

**O-09** is unchanged: its 24 h amd64 `--scale` PASS belongs to
`e316346d…`/archive `7bd6ebd3…` and its measured runtime crates are kept
at their previous versions (see [../v0106-deps/README.md](../v0106-deps/README.md));
no new 24 h soak was required or executed. Historical PASS `b2b4bc8c…` and
FAIL `47ec4aeb…` stay separately preserved.

## Publication result (tag workflow)

- Tag pipeline: [run 51852955552](https://github.com/EQProxy/EQProxy/actions/runs/51852955552)
  — **success**, all seven jobs (native preflight, guard, Linux binaries+SBOM,
  multiarch image, GitHub release, sync-main, Docker Hub page) at commit
  `02aab232…` / tag `v0.10.6`.
- GitHub Release: [v0.10.6](https://github.com/EQProxy/EQProxy/releases/tag/v0.10.6),
  published 2026-12-25T22:06:35Z, **Latest**, ten assets; all downloaded and
  `SHA256SUMS.txt` verified **9/9 OK**, every asset SHA-256 equals its GitHub
  digest. Source tarball `1e0938c4…` is byte-identical to a local
  `git archive refs/tags/v0.10.6` (5 079 entries, no local-only paths);
  four SBOMs name 0.10.6 (242/51/30/212 components, no absolute paths).
- The tag run rebuilt the images and scanned the **new** published index: the
  published index is `sha256:b721dab0756c574837b873cc8109546d845c72e89e18bed69502c81927bf1e99`
  (amd64 manifest `96de3044…`, arm64 `cca833d7…`), not the preflight index
  `4417142a…`. Attached Scout reports scan those exact manifests and report
  **0C/0H/0M/0L** on both; `0.10.6`, `latest` and `0.10.6-candidate` on GHCR
  and `0.10.6`/`latest` on Docker Hub all resolve to this index.
- Downloaded binaries run on their native hosts as `eqproxy 0.10.6`; the
  published arm64 image pulled from GHCR also runs `eqproxy 0.10.6`; the
  workflow re-pulled and replayed both registries on both native hosts and
  `sync-main`/Docker Hub page succeeded. Copies of the attached Scout reports,
  checksums and release metadata are in [published/](published/).
