#!/usr/bin/env python3
"""Gate for the GitHub release body: short, scannable, nginx-style.

The release page is not the changelog. nginx publishes a terse `CHANGES` entry
per version (category prefix plus one or two lines) and OpenLiteSpeed publishes
a themed title with a handful of one-line bullets. This repository follows the
same shape: `docs/release-notes/vX.Y.Z.md` is copied verbatim into the GitHub
release, while `CHANGELOG.md` keeps the full record.

Usage:
    python3 .github/scripts/check-release-notes.py
    python3 .github/scripts/check-release-notes.py --notes docs/release-notes/v0.10.1.md
    python3 .github/scripts/check-release-notes.py --self-test
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAX_NONEMPTY_LINES = 30
MAX_WORDS = 320
MIN_BULLETS = 3
MAX_BULLETS = 6
MAX_BULLET_WORDS = 35
MAX_SUMMARY_WORDS = 60
CATEGORIES = ("Security", "Bugfix", "Feature", "Change", "Performance")

HEADING = re.compile(
    r"^##\s+EQProxy\s+v(?P<version>\d+\.\d+\.\d+)\s*[\u2014-]\s*(?P<date>\d{4}-\d{2}-\d{2})\s*$"
)
BULLET = re.compile(r"^-\s+\*\*(?P<category>[A-Za-z]+):\*\*\s+(?P<text>\S.*)$")
CHANGELOG_HEADING = re.compile(
    r"^##\s+\[?v?(?P<version>\d+\.\d+\.\d+)\]?\s*[\u2014-]\s*(?P<date>\d{4}-\d{2}-\d{2})\s*$"
)


def strip_fences(text: str) -> list[str]:
    """Lines outside ``` fences: a shell block is not prose for the limits."""
    out: list[str] = []
    fenced = False
    for line in text.splitlines():
        if line.strip().startswith("```"):
            fenced = not fenced
            continue
        if not fenced:
            out.append(line)
    return out


def section(lines: list[str], name: str) -> list[str]:
    start = None
    for index, line in enumerate(lines):
        if line.strip().lower() == f"### {name}".lower():
            start = index + 1
            break
    if start is None:
        return []
    body: list[str] = []
    for line in lines[start:]:
        if line.startswith("### "):
            break
        body.append(line)
    return body


def changelog_date(version: str) -> str | None:
    changelog = ROOT / "CHANGELOG.md"
    if not changelog.is_file():
        return None
    for line in changelog.read_text(encoding="utf-8").splitlines():
        match = CHANGELOG_HEADING.match(line)
        if match and match.group("version") == version:
            return match.group("date")
    return None


def validate(text: str, expected_version: str) -> list[str]:
    errors: list[str] = []
    lines = text.splitlines()
    first = next((line for line in lines if line.strip()), "")
    match = HEADING.match(first)
    if not match:
        return [
            "first line must be '## EQProxy vX.Y.Z — YYYY-MM-DD', "
            f"got {first!r}"
        ]
    version, date = match.group("version"), match.group("date")
    if expected_version and version != expected_version:
        errors.append(f"heading says v{version}, the workspace version is v{expected_version}")
    recorded = changelog_date(version)
    if recorded and recorded != date:
        errors.append(f"heading date {date} does not match CHANGELOG date {recorded}")

    prose = strip_fences(text)
    nonempty = [line for line in prose if line.strip()]
    words = sum(len(line.split()) for line in nonempty)
    if len(nonempty) > MAX_NONEMPTY_LINES:
        errors.append(f"{len(nonempty)} non-empty lines, limit {MAX_NONEMPTY_LINES}")
    if words > MAX_WORDS:
        errors.append(f"{words} words, limit {MAX_WORDS}")

    # Text between the heading and the first "###": the one-sentence summary.
    head_body: list[str] = []
    for line in lines[lines.index(first) + 1 :]:
        if line.startswith("### "):
            break
        if line.strip():
            head_body.append(line.strip())
    summary_words = sum(len(line.split()) for line in head_body)
    if not head_body:
        errors.append("missing the one-sentence summary between the heading and Highlights")
    elif summary_words > MAX_SUMMARY_WORDS:
        errors.append(f"summary has {summary_words} words, limit {MAX_SUMMARY_WORDS}")

    highlights = section(lines, "Highlights")
    if not highlights:
        errors.append("missing '### Highlights'")
    bullets = [line for line in highlights if line.startswith("- ")]
    if not (MIN_BULLETS <= len(bullets) <= MAX_BULLETS):
        errors.append(
            f"{len(bullets)} highlights bullets, expected {MIN_BULLETS}..{MAX_BULLETS}"
        )
    for line in highlights:
        if not line.strip():
            continue
        if not line.startswith("- "):
            errors.append(f"wrapped or stray line in Highlights: {line.strip()[:60]!r}")
            continue
        bullet = BULLET.match(line)
        if not bullet:
            errors.append(
                "bullet must start with one of "
                + ", ".join(f"**{category}:**" for category in CATEGORIES)
                + f": {line.strip()[:60]!r}"
            )
            continue
        if bullet.group("category") not in CATEGORIES:
            errors.append(f"unknown category {bullet.group('category')!r} in {line.strip()[:60]!r}")
        if len(bullet.group("text").split()) > MAX_BULLET_WORDS:
            errors.append(
                f"bullet over {MAX_BULLET_WORDS} words: {bullet.group('text')[:60]!r}"
            )

    upgrade = section(lines, "Upgrade")
    if not upgrade:
        errors.append("missing '### Upgrade'")
    else:
        body = "\n".join(upgrade)
        for needle in (
            "docker pull ghcr.io/eqproxy/eqproxy:",
            "SHA256SUMS.txt",
            "Scout",
        ):
            if needle not in body:
                errors.append(f"'### Upgrade' does not mention {needle!r}")

    if "CHANGELOG.md" not in text:
        errors.append("no link to CHANGELOG.md for the full record")
    if f"docs/release-{version}.md" not in text:
        errors.append(f"no link to docs/release-{version}.md")
    for marker in ("TODO", "FIXME", "<version>", "X.Y.Z"):
        if marker in text:
            errors.append(f"placeholder {marker!r} left in the notes")
    return errors


GOOD = """## EQProxy v9.9.9 — 2026-01-02

One-sentence summary of the release.

### Highlights

- **Security:** a risk is closed and here is how it behaves now.
- **Bugfix:** the defect, its effect, and the regression.
- **Change:** what an operator must know.

### Upgrade

```bash
docker pull ghcr.io/eqproxy/eqproxy:9.9.9
```

Artifacts and `SHA256SUMS.txt` (9/9 OK) are attached; Scout `0C 0H`.

Full changelog: [CHANGELOG.md](https://example/CHANGELOG.md) · release record: [docs/release-9.9.9.md](https://example/docs/release-9.9.9.md)
"""


def self_test() -> int:
    failures = 0

    def check(label: str, text: str, expect_error: bool) -> None:
        nonlocal failures
        errors = validate(text, "9.9.9")
        ok = bool(errors) == expect_error
        print(f"{'PASS' if ok else 'FAIL'} {label}: {errors[:2] if errors else 'clean'}")
        if not ok:
            failures += 1

    check("good sample", GOOD, False)
    check("too many lines", GOOD.replace("One-sentence summary", "\n".join(["line"] * 40)), True)
    check("wrapped bullet", GOOD.replace("the regression.", "the\n  regression."), True)
    check(
        "unknown category",
        GOOD.replace("**Bugfix:**", "**Misc:**"),
        True,
    )
    check(
        "missing release record link",
        GOOD.replace(" · release record: [docs/release-9.9.9.md](https://example/docs/release-9.9.9.md)", ""),
        True,
    )
    check(
        "too few bullets",
        GOOD.replace("- **Change:** what an operator must know.\n", "").replace(
            "- **Bugfix:** the defect, its effect, and the regression.\n", ""
        ),
        True,
    )
    check("wrong version", GOOD.replace("v9.9.9", "v9.9.8"), True)
    check(
        "overlong bullet",
        GOOD.replace(
            "**Change:** what an operator must know.",
            "**Change:** " + " ".join(["word"] * 40),
        ),
        True,
    )
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        (directory / "CHANGELOG.md").write_text(
            "## [v9.9.9] — 2026-01-02\n", encoding="utf-8"
        )
        (directory / "docs" / "release-notes").mkdir(parents=True)
        notes = directory / "docs" / "release-notes" / "v9.9.9.md"
        notes.write_text(GOOD, encoding="utf-8")
        errors = validate(notes.read_text(encoding="utf-8"), "9.9.9")
        if errors:
            print(f"FAIL temp-file validation: {errors}")
            failures += 1
        else:
            print("PASS temp-file validation: clean")
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--notes", type=Path, help="notes file (default: docs/release-notes/v<version>.md)")
    parser.add_argument("--version", help="expected version (default: Cargo.toml)")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    version = args.version
    if not version:
        cargo = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        match = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.MULTILINE)
        if not match:
            print("cannot read the workspace version from Cargo.toml", file=sys.stderr)
            return 2
        version = match.group(1)
    notes = args.notes or ROOT / "docs" / "release-notes" / f"v{version}.md"
    if not notes.is_file():
        print(f"missing release notes: {notes}", file=sys.stderr)
        return 2
    text = notes.read_text(encoding="utf-8")
    errors = validate(text, version)
    if errors:
        print(f"release notes for v{version} are not publishable:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    prose = [line for line in strip_fences(text) if line.strip()]
    words = sum(len(line.split()) for line in prose)
    bullets = len([line for line in section(text.splitlines(), "Highlights") if line.startswith("- ")])
    print(
        f"release notes OK: v{version} ({len(prose)} lines, {words} words, "
        f"{bullets} highlights) — {notes}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
