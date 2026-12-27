#!/usr/bin/env python3
"""Refuse broken links and anchors in the tracked Markdown docs.

The documentation cites evidence, release records and ADRs by relative
links. A link that does not resolve, or an anchor whose heading was renamed,
turns a reproducible pointer into a dead end — and the CI suite does not
otherwise notice it. This gate reads every tracked ``*.md`` file, resolves
each inline, reference-style and HTML ``href`` target against the repository,
and checks plain heading anchors with GitHub's slug rules.

What is scanned
---------------
* Markdown inline links and images, reference-style uses (full, collapsed
  and shortcut), their definitions and HTML ``href`` attributes (including
  tags spanning lines) outside fenced code blocks and inline code spans.
  ``<https://...>`` autolinks are collected too.
* Relative file targets: they must exist **and be tracked**. A link to a
  file that only exists in the maintainer's checkout is broken for every
  clone, so it is refused even when `Path.exists` would say yes. Absolute
  and fragment-only links follow the same rules; percentage-encoded paths
  are decoded.
* A ``#fragment`` on a Markdown target must match a heading anchor. GitHub's
  generated anchors are lowercased, punctuation-stripped, space-separated
  with hyphens, and repeated headings receive ``-1``, ``-2``, ... suffixes.
  ``#Lnn`` line anchors on source files are not heading anchors and are left
  to GitHub.
* **Optional external requests** with ``--check-external`` (default off):
  every HTTP(S) destination from those forms is requested, once per unique
  URL, with a timeout. The CI invocation does not pass this flag: the gate
  stays offline and deterministic by default. ``--timeout`` and ``--jobs``
  tune those requests. URLs that contain a ``{...}`` template placeholder
  are not concrete and are not requested.

What this gate does not prove
------------------------------
It does not validate anchors that a page generator adds, HTML attributes
other than ``href``, or the content behind an external URL.
External requests only report the HTTP status or the transport error. It
proves that the published pointers resolve to a path and, for Markdown
targets, to a heading slug; it does not prove that the linked page still
says what the text claims.

Usage
-----
    python3 .github/scripts/check-markdown-links.py
    python3 .github/scripts/check-markdown-links.py --self-test
    python3 .github/scripts/check-markdown-links.py --check-external

Exit status is 0 when every checked link resolves, and 1 otherwise.
"""

from __future__ import annotations

import argparse
import html
import re
import subprocess
import sys
import tempfile
import threading
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urldefrag
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]

LINK_START = re.compile(r"\]\(")
HEADING = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)[ \t]*#*[ \t]*$")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
REFERENCE_DEF = re.compile(
    r"^ {0,3}\[([^\[\]\n]+)\]:[ \t]*(?:<([^>\n]+)>|(\S+))"
    r'(?:[ \t]+(?:"[^"\n]*"|\'[^\'\n]*\'|\([^()\n]*\)))?[ \t]*$'
)
REFERENCE_USE = re.compile(r"(!?)\[([^\[\]\n]*)\](?:\[([^\[\]\n]*)\])?")
HTML_TAG = re.compile(r"<[A-Za-z][^<>]*>", re.DOTALL)
HTML_HREF = re.compile(
    r"""\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))""",
    re.IGNORECASE,
)
AUTOLINK = re.compile(r"<((?:https?://)[^<>\s]+)>", re.IGNORECASE)
HTML_ANCHOR = re.compile(
    r"""<a\s[^>]*\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE
)
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
LINE_ANCHOR = re.compile(r"^L\d+(?:-L\d+)?$")
USER_AGENT = "EQProxy-markdown-link-check/1.0 (+https://github.com/EQProxy/EQProxy)"


def github_slug(text: str) -> str:
    """The heading slug that GitHub derives from its visible text."""
    text = re.sub(r"<[^>]*>", "", text)
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.replace("`", "").strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def _fence(line: str) -> tuple[str, int] | None:
    match = FENCE.match(line)
    if not match:
        return None
    marker = match.group(1)
    return marker[0], len(marker)


def _unfenced_lines(text: str):
    """Yield ``(line number, line)`` outside fenced code blocks."""
    fence: tuple[str, int] | None = None
    for number, line in enumerate(text.splitlines(), 1):
        marker = _fence(line)
        if marker:
            if fence is None:
                fence = marker
            elif marker[0] == fence[0] and marker[1] >= fence[1]:
                fence = None
            continue
        if fence is not None:
            continue
        yield number, line


def heading_anchors(text: str) -> set[str]:
    """Anchors GitHub exposes for the headings (and explicit HTML ids)."""
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    for _, line in _unfenced_lines(text):
        anchors.update(HTML_ANCHOR.findall(_mask_inline_code(line)))
        match = HEADING.match(line)
        if not match:
            continue
        base = github_slug(match.group(2))
        seen = counts.get(base, 0)
        anchors.add(base if seen == 0 else f"{base}-{seen}")
        counts[base] = seen + 1
    return anchors


def _mask_inline_code(line: str) -> str:
    """Replace inline code spans by spaces, keeping the column positions."""
    out: list[str] = []
    i = 0
    while i < len(line):
        if line[i] != "`":
            out.append(line[i])
            i += 1
            continue
        end = i
        while end < len(line) and line[end] == "`":
            end += 1
        ticks = line[i:end]
        close = line.find(ticks, end)
        if close == -1:
            out.append(ticks)
            i = end
            continue
        out.append(" " * (close + len(ticks) - i))
        i = close + len(ticks)
    return "".join(out)


def _masked_document(text: str) -> tuple[str, list[int]]:
    """Mask fenced blocks and inline code, with the start offset of each line."""
    lines = [""] * len(text.splitlines())
    for number, line in _unfenced_lines(text):
        lines[number - 1] = _mask_inline_code(line)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line) + 1)
    return "\n".join(lines), starts


def _destination(line: str, start: int) -> str | None:
    """Read the link destination after the ``](`` at ``start - 2``."""
    i = start
    while i < len(line) and line[i] in " \t":
        i += 1
    if i >= len(line):
        return None
    if line[i] == "<":
        close = line.find(">", i + 1)
        return None if close == -1 else line[i + 1 : close]
    depth = 0
    while i < len(line):
        char = line[i]
        if char == "\\":
            i += 2
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                return line[start:i].strip()
            depth -= 1
        elif char in " \t" and depth == 0:
            return line[start:i].strip()
        i += 1
    return None


def _normalise_reference(label: str) -> str:
    return " ".join(label.split()).casefold()


def reference_definitions(text: str) -> tuple[dict[str, str], dict[int, str]]:
    """Return ``label -> target`` and ``line number -> target`` for definitions."""
    definitions: dict[str, str] = {}
    by_line: dict[int, str] = {}
    for number, line in _unfenced_lines(text):
        match = REFERENCE_DEF.match(line)
        if not match:
            continue
        target = html.unescape(match.group(2) or match.group(3)).strip()
        definitions.setdefault(_normalise_reference(match.group(1)), target)
        by_line[number] = target
    return definitions, by_line


def undefined_references(text: str) -> list[tuple[int, str]]:
    """Return full/collapsed reference uses whose label has no definition."""
    definitions, definition_lines = reference_definitions(text)
    missing: list[tuple[int, str]] = []
    for number, line in _unfenced_lines(text):
        if number in definition_lines:
            continue
        masked = _mask_inline_code(line)
        for match in REFERENCE_USE.finditer(masked):
            if match.end() < len(masked) and masked[match.end()] == "(":
                continue
            if match.group(3) is None:
                continue
            label = match.group(3) or match.group(2)
            if _normalise_reference(label) not in definitions:
                missing.append((number, label))
    return missing


def links(text: str) -> list[tuple[int, str]]:
    """Return ``(line number, destination)`` for every supported link form."""
    definitions, definition_lines = reference_definitions(text)
    found: list[tuple[int, str]] = []
    for number, line in _unfenced_lines(text):
        if number in definition_lines:
            continue
        masked = _mask_inline_code(line)
        for match in LINK_START.finditer(masked):
            destination = _destination(masked, match.end())
            if destination is not None:
                found.append((number, destination.strip()))
        for match in REFERENCE_USE.finditer(masked):
            if match.end() < len(masked) and masked[match.end()] == "(":
                continue
            if match.group(3) is None:
                label = match.group(2)
            else:
                label = match.group(3) or match.group(2)
            target = definitions.get(_normalise_reference(label))
            if target is not None:
                found.append((number, target))
        for match in AUTOLINK.finditer(masked):
            found.append((number, match.group(1)))
    masked_document, line_starts = _masked_document(text)
    for tag in HTML_TAG.finditer(masked_document):
        for attribute in HTML_HREF.finditer(tag.group(0)):
            value = next(group for group in attribute.groups() if group is not None)
            found.append(
                (
                    bisect_right(line_starts, tag.start()),
                    html.unescape(value).strip(),
                )
            )
    for number in sorted(definition_lines):
        found.append((number, definition_lines[number]))
    return found


def check_files(
    root: Path, files: list[str], tracked: set[str] | None = None
) -> tuple[list[str], int, int, list[tuple[str, int, str]]]:
    """Return ``(problems, relative links, anchors, external links)``."""
    problems: list[str] = []
    link_count = 0
    anchor_count = 0
    external: list[tuple[str, int, str]] = []
    anchor_cache: dict[Path, set[str]] = {}
    resolved_root = root.resolve()
    tracked_dirs: set[str] = set()
    if tracked is not None:
        for path in tracked:
            parts = path.split("/")
            for index in range(1, len(parts)):
                tracked_dirs.add("/".join(parts[:index]))

    for relative in files:
        source = root / relative
        if not source.is_file():
            problems.append(f"{relative}: tracked Markdown file is missing")
            continue
        text = source.read_text(encoding="utf-8")
        for line_number, label in undefined_references(text):
            problems.append(
                f"{relative}:{line_number}: "
                f"reference link [{label}] has no definition"
            )
        for line_number, target in links(text):
            if SCHEME.match(target):
                if target.lower().startswith(
                    ("http://", "https://")
                ) and "{" not in target and "}" not in target:
                    external.append((relative, line_number, target))
                continue
            path_part, separator, fragment = target.partition("#")
            path_part = unquote(path_part)
            if not path_part:
                destination = source
            elif path_part.startswith("/"):
                destination = root / path_part.lstrip("/")
            else:
                destination = source.parent / path_part
            destination = destination.resolve()
            location = f"{relative}:{line_number}: {target}"
            try:
                destination.relative_to(resolved_root)
            except ValueError:
                problems.append(f"{location}: target escapes the repository")
                continue
            link_count += 1
            if not destination.exists():
                problems.append(f"{location}: target does not exist")
                continue
            if tracked is not None:
                tracked_relative = destination.relative_to(resolved_root).as_posix()
                if destination.is_dir():
                    present = tracked_relative in tracked_dirs
                else:
                    present = tracked_relative in tracked
                if not present:
                    problems.append(
                        f"{location}: target exists locally but is not tracked"
                    )
                    continue
            if not separator or not fragment:
                continue
            if destination.is_dir() or destination.suffix.lower() != ".md":
                continue
            if LINE_ANCHOR.match(fragment):
                continue
            anchor_count += 1
            anchors = anchor_cache.get(destination)
            if anchors is None:
                anchors = heading_anchors(destination.read_text(encoding="utf-8"))
                anchor_cache[destination] = anchors
            if unquote(fragment) not in anchors:
                problems.append(f"{location}: anchor has no matching heading")

    return problems, link_count, anchor_count, external


def _probe_external(url: str, timeout: float) -> tuple[bool, str]:
    """Request one external URL and describe the outcome."""
    try:
        request = Request(
            urldefrag(url).url,
            method="GET",
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "*/*",
            },
        )
        with urlopen(request, timeout=timeout) as response:
            status = getattr(response, "status", None) or response.getcode()
            return 200 <= status < 400, f"HTTP {status}"
    except HTTPError as error:
        code = error.code
        error.close()
        return False, f"HTTP {code}"
    except (URLError, TimeoutError, OSError, ValueError, HTTPException) as error:
        return False, f"request failed: {getattr(error, 'reason', error)}"


def check_external_links(
    external: list[tuple[str, int, str]],
    timeout: float = 10.0,
    jobs: int = 8,
) -> tuple[list[str], int]:
    """Check unique HTTP(S) URLs and return ``(problems, unique count)``."""
    by_url: dict[str, list[tuple[str, int]]] = {}
    for relative, line_number, url in external:
        by_url.setdefault(urldefrag(url).url, []).append((relative, line_number))
    if not by_url:
        return [], 0

    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        results = list(pool.map(lambda url: _probe_external(url, timeout), by_url))

    problems: list[str] = []
    for (url, locations), (ok, detail) in zip(by_url.items(), results):
        if ok:
            continue
        for relative, line_number in locations:
            problems.append(f"{relative}:{line_number}: external URL {url}: {detail}")
    return problems, len(by_url)


def tracked_paths(root: Path) -> set[str]:
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        check=True,
        capture_output=True,
    )
    return {
        item.decode("utf-8", "surrogateescape")
        for item in result.stdout.split(b"\0")
        if item
    }


def self_test() -> int:
    failures: list[str] = []
    heading = "O-01 — apply latency at scale (CERRADO por modo de escala explícito)"
    expected = "o-01--apply-latency-at-scale-cerrado-por-modo-de-escala-explícito"
    if github_slug(heading) != expected:
        failures.append(f"GitHub anchor slug changed: {github_slug(heading)!r}")
    if heading_anchors("## One\n## One\n### `code` title\n") != {
        "one",
        "one-1",
        "code-title",
    }:
        failures.append("heading anchors or duplicate suffixes are wrong")
    extracted = links(
        "[visible](docs/a.md#one)\n![alt](img.png)\n`[x](not-a-link.md)`\n"
        "```\n[y](fenced-out.md)\n```\n[![Releases](https://example.test/x)](docs/a.md)\n"
    )
    if [target for _, target in extracted] != [
        "docs/a.md#one",
        "img.png",
        "https://example.test/x",
        "docs/a.md",
    ]:
        failures.append(f"link extraction is wrong: {extracted!r}")

    reference_doc = "\n".join(
        [
            "# Reference",
            "[full][page] [page][] [page] ![img][picture]",
            '[page]: docs/a.md#one "The page"',
            "[picture]: img.png",
            "[broken][absent]",
            "`[ignored][absent]`",
            "```",
            "[fenced][absent]",
            "```",
        ]
    )
    expected_references = sorted(
        ["docs/a.md#one"] * 4 + ["img.png"] * 2
    )
    if sorted(target for _, target in links(reference_doc)) != expected_references:
        failures.append("reference-style links were not resolved")
    if undefined_references(reference_doc) != [(5, "absent")]:
        failures.append(
            f"undefined reference detection is wrong: {undefined_references(reference_doc)!r}"
        )
    angle_defs, _ = reference_definitions("[x]: <docs/a b.md>\n")
    if angle_defs.get("x") != "docs/a b.md":
        failures.append(f"an angle-bracket definition was not parsed: {angle_defs!r}")

    html_doc = "\n".join(
        [
            '<a href="docs/a.md#one">a</a>',
            "<a href='docs/b.md'>b</a>",
            "<a href=docs/c.md>c</a>",
            '<a\n  href="docs/d.md">d</a>',
            '`<a href="ignored.md">i</a>`',
            "```",
            '<a href="fenced.md">f</a>',
            "```",
            '<img src="not-href.png" alt="no href">',
        ]
    )
    if {target for _, target in links(html_doc)} != {
        "docs/a.md#one",
        "docs/b.md",
        "docs/c.md",
        "docs/d.md",
    }:
        failures.append(f"HTML href extraction is wrong: {links(html_doc)!r}")

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "docs").mkdir()
        (root / "docs" / "ok.md").write_text(
            "# Title\n## Same\n## Same\n[ok](../index.md#title)\n"
            "[repeat](../index.md#same-1)\n",
            encoding="utf-8",
        )
        (root / "index.md").write_text("# Title\n## Same\n## Same\n", encoding="utf-8")
        clean, links_checked, anchors_checked, external = check_files(
            root, ["docs/ok.md"], {"docs/ok.md", "index.md"}
        )
        if clean or links_checked != 2 or anchors_checked != 2 or external:
            failures.append(f"valid links were rejected: {clean!r}")
        (root / "docs" / "bad.md").write_text(
            "[gone](../missing.md)\n[anchor](../index.md#no-such-heading)\n",
            encoding="utf-8",
        )
        broken, _, _, _ = check_files(
            root, ["docs/bad.md"], {"docs/bad.md", "index.md"}
        )
        if len(broken) != 2:
            failures.append(f"broken links were not both reported: {broken!r}")
        (root / "local-only.md").write_text("# Local\n", encoding="utf-8")
        (root / "docs" / "untracked.md").write_text(
            "[local](../local-only.md)\n", encoding="utf-8"
        )
        untracked, _, _, _ = check_files(
            root, ["docs/untracked.md"], {"docs/untracked.md"}
        )
        if not any("not tracked" in problem for problem in untracked):
            failures.append(f"a link to an untracked file was accepted: {untracked!r}")
        (root / "docs" / "ref-broken.md").write_text(
            "[broken][absent]\n", encoding="utf-8"
        )
        ref_problems, _, _, _ = check_files(
            root, ["docs/ref-broken.md"], {"docs/ref-broken.md"}
        )
        if not any("has no definition" in problem for problem in ref_problems):
            failures.append(
                f"an undefined reference link was accepted: {ref_problems!r}"
            )
        (root / "docs" / "html.md").write_text(
            '<a href="../missing.md">missing</a>\n'
            '<a href="../index.md#title">ok</a>\n',
            encoding="utf-8",
        )
        html_problems, _, _, _ = check_files(
            root, ["docs/html.md"], {"docs/html.md", "index.md"}
        )
        if len(html_problems) != 1 or "missing.md" not in html_problems[0]:
            failures.append(f"HTML href validation is wrong: {html_problems!r}")
        (root / "docs" / "external.md").write_text(
            "[ext](https://example.invalid/x)\n"
            '<a href="https://example.invalid/y">y</a>\n'
            "[ref][e]\n\n[e]: https://example.invalid/z\n"
            "[template](https://example.invalid/{{version}}/x)\n",
            encoding="utf-8",
        )
        ext_problems, _, _, external = check_files(
            root, ["docs/external.md"], {"docs/external.md"}
        )
        if ext_problems or {url for _, _, url in external} != {
            "https://example.invalid/x",
            "https://example.invalid/y",
            "https://example.invalid/z",
        }:
            failures.append(
                f"external targets were not collected: {ext_problems!r} {external!r}"
            )

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status = 200 if self.path == "/ok" else 404
            self.send_response(status)
            self.end_headers()
            self.wfile.write(b"ok" if status == 200 else b"missing")

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        external_problems, checked = check_external_links(
            [
                ("docs/external.md", 1, base + "/ok"),
                ("docs/external.md", 2, base + "/ok#fragment"),
                ("docs/external.md", 3, base + "/missing"),
            ],
            timeout=3.0,
            jobs=2,
        )
        if checked != 2 or len(external_problems) != 1:
            failures.append(
                f"external URL checking is wrong: {external_problems!r}, {checked}"
            )
        elif "HTTP 404" not in external_problems[0]:
            failures.append(f"external URL status was not reported: {external_problems!r}")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    if failures:
        for failure in failures:
            print(f"self-test FAILED: {failure}")
        return 1
    print(
        "self-test ok: inline, reference, HTML href, external URL, "
        "untracked-target and anchor checks are detected"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="exercise the detector against synthetic input and exit",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="repository root (defaults to the checkout containing this script)",
    )
    parser.add_argument(
        "--check-external",
        action="store_true",
        help="also request every unique HTTP(S) link (network; default off)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="seconds per external request with --check-external (default: 10)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=8,
        help="parallel external requests with --check-external (default: 8)",
    )
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")
    if args.jobs < 1:
        parser.error("--jobs must be at least 1")
    tracked = tracked_paths(args.root)
    files = sorted(path for path in tracked if path.endswith(".md"))
    problems, link_count, anchor_count, external = check_files(
        args.root, files, tracked
    )
    external_checked: int | None = None
    if args.check_external:
        external_problems, external_checked = check_external_links(
            external, timeout=args.timeout, jobs=args.jobs
        )
        problems.extend(external_problems)
    if problems:
        for problem in problems:
            print(f"::error::{problem}")
        print(f"error: {len(problems)} broken link(s), anchor(s) or external URL(s)")
        return 1
    print(
        f"ok: {len(files)} Markdown files, {link_count} relative links, "
        f"{anchor_count} anchors checked"
    )
    if external_checked is not None:
        print(f"ok: {external_checked} unique external URL(s) checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
