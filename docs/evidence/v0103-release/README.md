# v0.10.3 release evidence

Evidence for the v0.10.3 cut, now published on 2026-12-15. The authoritative
narrative, publication record and verification are in
[`docs/release-0.10.3.md`](../../release-0.10.3.md) and
[`publication.txt`](publication.txt).

| Path | Contents |
|---|---|
| `image-candidates.txt` | historical local candidate image IDs, sizes, per-arch manifest digests, local index digest, labels |
| `publication.txt` | published commit/tag/run, image index and per-arch digests, release asset hashes, binary/SBOM verification, first-attempt unblock |
| `source-manifest-build.sha256` | 1298-file working-tree manifest at candidate build time (`c42c80b8…`) |
| `source-manifest-final.sha256` | pre-publication working-tree snapshot (`fb18a38c…`); later documentation refresh changes root docs; none is an image input |
| `amd64/`, `arm64/` | native image E2E JSON (H2/H3 buffer and send) and Docker Scout reports |
| `gates.txt` | final gates and their exit codes |
| `proposed-inclusion.txt`, `proposed-exclusion.txt` | owner-review commit paths |

Local candidate binaries and image tarballs stay local under
`artifacts/evidence/release-0.10.3/` (excluded from commit), with
`SHA256SUMS.txt` (4/4 OK). The local candidate index
`sha256:ecbd119d…` was never published. The release workflow rebuilt from the
tag commit `23de643`; its published index
`sha256:bbbffefa391e9bfdd84d5106bfbbcde9676df6279e0974f8f0c85c377dab5d52`
is recorded in `publication.txt`. The candidate image labels identify the
build-time worktree manifest (`worktree-c42c80…`), not a commit.
