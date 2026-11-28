# v0.10.2-a Caddy importer — first slice evidence

Language: **English**. Evidence for `C-01…C-03` and the core of `C-04`
(roadmap v0.10.2 batch `a`), 2026-11-28. Commands ran on macOS arm64 with the
pinned toolchain (1.100.0) and the debug binary built from this tree.

## 1. Scope and refusals

- ADR: [`docs/adr/0056-caddy-importer-scope.md`](../adr/0056-caddy-importer-scope.md).
- Contract unchanged: every walked directive is classified; an unclassified
  one fails the import (`Conv::touch`).
- Refusals in this slice, with the report naming the reason: `file_server`,
  `root`, `try_files` to files, `dynamic a|srv|multi`, ACME/`tls internal`,
  matchers (`@name`, inline path), and directives scheduled for
  `C-07…C-12`.

## 2. Tests

```console
$ cargo test -p eqproxy-config --lib import::caddy
running 8 tests
test import::caddy::tests::converts_a_site_level_reverse_proxy ... ok
test import::caddy::tests::detection_recognises_caddy_and_keeps_the_others ... ok
test import::caddy::tests::dynamic_upstream_and_matchers_are_refused ... ok
test import::caddy::tests::file_server_and_acme_are_refused_not_approximated ... ok
test import::caddy::tests::https_site_is_emitted_cleartext_with_a_review ... ok
test import::caddy::tests::least_conn_maps_and_random_is_reviewed ... ok
test import::caddy::tests::lexer_keeps_quotes_placeholders_and_comments ... ok
test import::caddy::tests::parser_nests_blocks_and_keeps_lines ... ok
test result: ok. 8 passed; 0 failed
```

Detection corpus (`eqproxy-config/tests/import_corpus.rs`) now covers the five
dialects plus the Caddy JSON shape; the fixture
`eqproxy-config/tests/fixtures/caddy-basic/` is converted and its report
checked. Full crate: `cargo test -p eqproxy-config` → 173 + 12 + 4 + 1 passed,
0 failed.

## 3. End-to-end with the real binary

```console
$ cat /tmp/caddy-e2e/Caddyfile
:18080 {
	encode gzip
	reverse_proxy 127.0.0.1:18090 {
		lb_policy least_conn
	}
}
$ ./target/debug/eqproxy config import --input /tmp/caddy-e2e/Caddyfile \
    --output /tmp/caddy-e2e/eqproxy.toml --report /tmp/caddy-e2e/report.md
import: … (caddy) → …: 4 converted, 0 degraded, 0 with notes, 0 rejected
$ ./target/debug/eqproxy config validate --config /tmp/caddy-e2e/eqproxy.toml
config OK: 1 listener(s), 1 backend(s)
```

Detection was exercised (no `--from`): the source was detected as `caddy`.
Live traffic through the generated configuration, with a real origin on
`127.0.0.1:18090` and the real binary:

```console
$ curl -s -o body -w '%{http_code}' http://127.0.0.1:18080/
200
$ cat body
caddy-import-live-ok
```

Refusal path: adding `file_server` to the same site exits **2**, writes a valid
TOML for the rest and the report names the directive:

```console
$ ./target/debug/eqproxy config import --input /tmp/caddy-e2e/reject.caddy ...
import: …: 2 converted, 0 degraded, 0 with notes, 1 rejected
exit code 2
```

## 4. Not executed in this slice

- The 20-real-Caddyfile corpus and the differential against Caddy (`C-13`).
- Matchers, `handle`/`route` ordering (`C-07`), `redir`/`rewrite`/`map`/
  `respond` (`C-08`/`C-09`), certificate forms of `tls` (`C-10`), native JSON
  conversion (`C-11`), globals beyond `auto_https off` and placeholders
  (`C-12`).
- These are declared in the report as refusals and in the roadmap as pending
  tasks, never presented as converted.

## 5. C-07: matchers, groups and effective order

Unit tests (`cargo test -p eqproxy-config --lib import::caddy`, 13 tests) cover
the named matcher (`host`/`path`/`method`/`header`) becoming a rule while a
catch-all `reverse_proxy` stays the listener default, `handle_path` stripping
the prefix, `route` keeping the written order, `handle` without a matcher and
an unknown `@reference` being refused, and a wildcard host being emitted as
`host_regex` with a review.

End-to-end with the real binary, two real origins and live traffic:

```console
$ cat /tmp/caddy-rules/Caddyfile
:18080 {
	@api path /api/*
	reverse_proxy @api 127.0.0.1:18091
	reverse_proxy 127.0.0.1:18092
}
$ ./target/debug/eqproxy config import --input …/Caddyfile --output … --report …
import: … (caddy) → …: 4 converted, 0 degraded, 0 with notes, 0 rejected
$ ./target/debug/eqproxy config validate --config …/eqproxy.toml
config OK: 1 listener(s), 2 backend(s)
$ curl -s http://127.0.0.1:18080/api/items     # → api-backend
$ curl -s http://127.0.0.1:18080/other         # → web-backend
```

`handle_path` keeps the request rooted, verified against an origin that echoes
the path it receives:

```console
$ curl -s http://127.0.0.1:18082/strip/hello
/hello
```

The generated rule is `path_prefix = "/strip/"` with
`rewrite = { path_prefix_rewrite = "/" }`; the first attempt used `""` and the
live origin showed `hello`, which is exactly the difference against Caddy that
this E2E exists to catch.

Not executed: the same routing compared against a real Caddy instance
(`C-13`), `path_regexp`/`query`/`expression`/`not` matchers (refused with
reason), `handle` groups containing directives other than `reverse_proxy`
(refused), and multi-address sites (refused).
