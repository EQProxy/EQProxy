# v0.10.4 release evidence

Evidence for the v0.10.4 cut, published on 2026-12-18. The authoritative
narrative and publication record are in
[`docs/release-0.10.4.md`](../../release-0.10.4.md) and
[`publication.txt`](publication.txt).

| Path | Contents |
|---|---|
| `publication.txt` | published commit/tag/run, image index and per-arch digests, release asset hashes, binary/SBOM verification, registry and local checks |
| `gates.txt` | preparation-tree and release-workflow gates with their results |
| `proposed-inclusion.txt`, `proposed-exclusion.txt` | owner-review commit paths |
| `../v0104-diagnostics.md` | diagnostic evidence for D-01…D-10, Veyra and Rust Audit |

Downloaded release assets, the workflow job logs and release metadata stay
local under `artifacts/evidence/release-0.10.4/published/` (excluded from
commit). The tag carries the preparation copy of the release record; this
directory on `main` records the executed publication.