# v0.10.3 release evidence

Preparation evidence for the proposed v0.10.3 cut. Nothing here is published;
the authoritative narrative and publication procedure are in
[`docs/release-0.10.3.md`](../../release-0.10.3.md).

| Path | Contents |
|---|---|
| `image-candidates.txt` | local image IDs, sizes, per-arch manifest digests, local index digest, labels |
| `source-manifest-build.sha256` | 1298-file working-tree manifest at candidate build time (`c42c80b8…`) |
| `source-manifest-final.sha256` | final working-tree manifest (`fb18a38c…`); differs in release documentation/metadata (`CHANGELOG.md`, `README.md`, `KNOWN_GAPS.md`, `SPEC.md`, `CONTRIBUTING.md`, `repo.md`, `supply-chain/config.toml`); none is an image input |
| `amd64/`, `arm64/` | native image E2E JSON (H2/H3 buffer and send) and Docker Scout reports |
| `gates.txt` | final gates and their exit codes |
| `proposed-inclusion.txt`, `proposed-exclusion.txt` | owner-review commit paths |

Candidate binaries and image tarballs stay local under
`artifacts/evidence/release-0.10.3/` (excluded from commit), with
`SHA256SUMS.txt` (4/4 OK). The candidate index
`sha256:ecbd119db862593543a906825a7d80005a73808f4652240a4c2f52834a647be9`
is in a local-only registry and is **not** the eventual published digest.

The release workflow rebuilds from the tag commit; local candidate digests are
pre-tag evidence. The image labels identify the build-time worktree manifest
(`worktree-c42c80…`), not a commit.
