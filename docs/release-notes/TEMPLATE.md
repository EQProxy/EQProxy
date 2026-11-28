# Release notes template

The GitHub release body is this file copied verbatim by `release.yml`: the
short, scannable version of the release (nginx's `CHANGES` style, OpenLiteSpeed's
GitHub-style bullets). `CHANGELOG.md` keeps the full record; this file is what a
user reads on the Releases page.

Create `docs/release-notes/vX.Y.Z.md` during the release preparation, before
the tag. `release.yml` fails the tag when it is missing, when it does not match
the workspace version, or when it breaks the rules below; CI runs the same gate
(`python3 .github/scripts/check-release-notes.py`).

Rules:

- Heading `## EQProxy vX.Y.Z — YYYY-MM-DD` (same date as the CHANGELOG section).
- One summary paragraph, then `### Highlights` with **3 to 6** bullets.
- Every bullet is **one physical line** and starts with a bold category:
  `**Security:**`, `**Bugfix:**`, `**Feature:**`, `**Change:**` or
  `**Performance:**`. Never wrap a bullet: the reader scans, not reads.
- `### Upgrade` with the `docker pull` line and one line for artifacts,
  verification and the image digest.
- Link the full `CHANGELOG.md` and `docs/release-X.Y.Z.md` at the tag, not at
  `main`, so the notes keep pointing at the code they describe.
- At most 30 non-empty lines and 320 words. If it needs more, it belongs in the
  CHANGELOG or the release record, not here.

```markdown
## EQProxy vX.Y.Z — YYYY-MM-DD

One sentence: what this release is and who should upgrade.

### Highlights

- **Security:** the risk that was closed and how it now behaves (ADR link if there is one).
- **Bugfix:** the defect, its visible effect, and the regression that proves the fix.
- **Feature:** what is new, in one line.
- **Change:** the behaviour change an operator must know about, in one line.

### Upgrade

```bash
docker pull ghcr.io/eqproxy/eqproxy:X.Y.Z   # or exyonq/eqproxy:X.Y.Z
```

Artifacts and `SHA256SUMS.txt` (N/N OK) are attached; image index `sha256:…`,
Scout `0C 0H`. Verified with N tests on … .

Full changelog: [CHANGELOG.md](https://github.com/EQProxy/EQProxy/blob/vX.Y.Z/CHANGELOG.md) · release record: [docs/release-X.Y.Z.md](https://github.com/EQProxy/EQProxy/blob/vX.Y.Z/docs/release-X.Y.Z.md)
```
