# v0.10.5 — failed publication attempt and recovery state

> **Superseded as a publication:** the fix was published as v0.10.6; see
> [../v0106-release/README.md](../v0106-release/README.md) and
> [../../release-0.10.6.md](../../release-0.10.6.md). This page remains the
> preserved record of the v0.10.5 blocked tag.

Language: **English**.

**What this page answers:** why the v0.10.5 tag run did not publish a GitHub
release, what is visible in the repository and registries after the failure,
the root cause (an outdated pinned Wolfi runtime base whose packages now have
Docker Scout high findings), and the base-pin correction prepared on `main`
without moving the signed tag.

## Executed release attempt

- Release commit: `dd088c3e6df55fdc1852154648ace122e8b421b5` (pushed to `main`).
- Signed tag: `v0.10.5` — tag object
  `223a08202a7abc5d2c185ae7554dee3198ee9afa`, annotated and SSH-signed by
  Doken <Doken-Tokuyama@users.noreply.github.com>, verified with
  `git -c gpg.ssh.allowedSignersFile=... tag -v v0.10.5` (ED25519 key
  SHA256:CcbIhBxYmPf71LtEYCrMzAVOX/PtTdwwnvCTiTmR+WA). Raw:
  [`raw/tag-object.txt`](raw/tag-object.txt),
  [`raw/tag-verify.txt`](raw/tag-verify.txt).
- Workflow run: [51784455787](https://github.com/EQProxy/EQProxy/actions/runs/51784455787)
  — **completed / failure**. Raw:
  [`raw/workflow-run.json`](raw/workflow-run.json),
  [`raw/workflow-failed-scout.log`](raw/workflow-failed-scout.log).

### Jobs observed

| Job | Result |
|---|---|
| Native build servers reachable | success |
| Line gates pass before any build | success (unprivileged + root tests, uid skip gate, deny, vet, semver, version pin, release-notes check) |
| Binaries linux (build + E2E verify) + SBOM | success |
| Multi-arch image (build + Scout both archs + E2E + promote) | **failure** at step **Docker Scout gate (linux/amd64 and linux/arm64, critical/high = 0)**, 2026-12-25T13:24:20Z |
| GitHub release (binaries + source tarball + SHA256SUMS + SBOM + Scout) | skipped |
| Sync main with the release line | skipped |
| Docker Hub page (rendered, published and read back) | skipped |

Failure excerpt from the step log:

`@text
✗ Detected 11 vulnerable packages with a total of 33 vulnerabilities
CRITICAL  0
HIGH      33
MEDIUM    0
LOW       0
##[error]Process completed with exit code 2.
`@

The gate failed on the **old pinned Wolfi base digest**
`sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54`
(glibc `2.44-r31` in the image; the CVE's fixed version is `2.44-r38`).
The same candidate index scanned locally with Docker Scout v1.28.0 gives
**0 critical / 33 high** on `linux/arm64`
([`raw/scout-candidate-arm64.md`](raw/scout-candidate-arm64.md)).
Full logs are local-only copies under
`artifacts/evidence/release-0.10.5/`.

## What remained visible after the failure (nothing deleted or moved)

Raw capture: [`raw/visible-state.txt`](raw/visible-state.txt).

- Remote refs: `main` = `dd088c3e6df55fdc1852154648ace122e8b421b5`; tag
  `v0.10.5` = tag object `223a08202a7abc5d2c185ae7554dee3198ee9afa`
  (peeled commit `dd088c3…`); both preserved.
- **No GitHub Release for v0.10.5** — `gh release list` still shows
  `v0.10.4` as Latest; `GET releases/tags/v0.10.5` returns 404. The
  release job and Docker Hub page job were skipped.
- **GHCR candidate artifacts** were pushed by the image job before the gate:
  index `ghcr.io/eqproxy/eqproxy:0.10.5-candidate` digest
  `sha256:7db7035a72957b881aa4c97984476b47b2b1f8cf7acab475e3714abdb67522fc`,
  linux/amd64 manifest `sha256:80ef0c3f8c33a3a5ba6d46f677bf4cd922ce71bf41d5c1a2c653da41dda1d0ce`,
  linux/arm64 manifest `sha256:0fdf0033b3a185f4da62e4401e60d41142481ce590fc14ca534b4c65e3d719e7`,
  with attestation manifests `sha256:3a3441d4…` and `sha256:22995984…`.
  These candidate tags and their attestations are preserved, not promoted.
- **Stable tags were not promoted:** `ghcr.io/eqproxy/eqproxy:0.10.5` and
  `docker.io/exyonq/eqproxy:0.10.5` do not exist; `latest` on GHCR and
  Docker Hub still resolves to the published 0.10.4 index
  `sha256:4d312a571c78fe271ed5b26562a09a391cff7c7bc0197c8ea5207ff575e1c99c`.
  Docker Hub was not mutated by this run.
- The release workflow's temporary binary/SBOM artifacts were not attached to
  any GitHub Release.

## Root cause and corrected base pin (main only; tag untouched)

The runtime base was pinned to a digest built before the Wolfi glibc
advisor update. The current `cgr.dev/chainguard/wolfi-base:latest` index
digest is
`sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc`
(platform manifests `sha256:f3f22dd3…` amd64 and `sha256:25de3aff…` arm64);
its content has `glibc-2.44-r39` and `wolfi-base-1-r8`. Docker Scout v1.28.0
on that base reports **0 critical / 0 high / 0 medium / 0 low** on both
`linux/amd64` and `linux/arm64` (raw:
[`raw/scout-old-vs-updated-base.txt`](raw/scout-old-vs-updated-base.txt)).

The follow-up commit on `main` updates `docker/Dockerfile`'s runtime
`FROM` pin and `org.opencontainers.image.base.digest` label to that index
digest. It does **not** move, delete or re-sign the `v0.10.5` tag: the tag
identity is preserved at `dd088c3…` as required. Therefore v0.10.5 remains
**unpublished**; the corrected base needs either an owner-authorized new
release/tag (for example a new patch version cut from `main`) or an explicit
decision to retire the failed v0.10.5 tag, which this run did not take.
