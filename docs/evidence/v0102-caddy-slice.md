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
- **C-03 closed (2026-11-29):** every token carries a 1-based `line:column`,
  the AST nodes (`Directive`, `Site`) carry both, and lexer/parser errors print
  `Caddyfile line L:C`. The heredoc path recomputes the line start after a
  multi-line token, which was the one place where the column drifted. The
  public corpus lives in
  [`docs/evidence/v0102-caddy-corpus/`](v0102-caddy-corpus/): 20 Caddyfile
  patterns with a README and a test that lexes/parses all of them and checks
  that every token points at a real `line:column` in its source.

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
  (`C-12`). **C-12 closed on 2026-12-05**: globals and placeholders are now
  classified from measured Caddy v2.11.9 behaviour; see
  [v0102-caddy-c12.md](v0102-caddy-c12.md).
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

## 4. C-03 closure — positions and 20-file corpus (2026-11-29)

```console
$ cargo test -p eqproxy-config --lib import::caddy
running 14 tests
test import::caddy::tests::the_public_corpus_parses_with_line_and_column ... ok
...
test result: ok. 14 passed; 0 failed; 0 ignored
```

The corpus covers static sites, `reverse_proxy`, `lb_policy`, health checks,
`handle`/`handle_path`/`route`, named and inline matchers, `rewrite`/`redir`,
placeholders, `encode`/`header`, the three `tls` forms, global options,
heredocs, quoted arguments and multi-site blocks. The test asserts 20 files,
non-empty tokens, a column inside the source line, and that a bare word token
starts at the column it claims. It does not assert conversion: several files
deliberately exercise directives scheduled for C-08…C-12, and the differential
against a real Caddy binary remains C-13 (NOT EXECUTED).

The corpus is written for this repository from the public Caddy documentation
(no third-party file copied verbatim); the README links the directive and
global-options pages.

## 5. C-03 E2E with the real binary (2026-11-29)

```console
$ ./target/debug/eqproxy config import --from caddy \
    --input docs/evidence/v0102-caddy-corpus/04-reverse-proxy-random.caddyfile \
    --output /tmp/eqrev/c03/eqproxy.toml --report /tmp/eqrev/c03/report.md
import: … (caddy) → …: 2 converted, 0 degraded, 1 with notes, 0 rejected
$ ./target/debug/eqproxy config validate --config /tmp/eqrev/c03/eqproxy.toml
config OK: 1 listener(s), 1 backend(s)
```

The report points at `site :8080 (línea 1:1)` and at
`pool de 2 upstream(s) del sitio (línea 2:2)`, so the position survives into
the operator-facing artifact. A malformed heredoc is refused with the column:

```console
$ ./target/debug/eqproxy config import --from caddy --input /tmp/eqrev/c03/bad.caddyfile …
error: … is not a convertible caddy configuration: Caddyfile line 2:11: unterminated heredoc <<HTML
```

## 6. C-04 / C-05 — `lb_policy`, weights and the default (2026-11-29)

Caddy's default is `random`; EQProxy's is round-robin. The importer now says so
instead of emitting round-robin silently, and each policy either maps to a
real EQProxy feature or is reviewed with the behaviour that changes:

| Caddy | Result | What changes |
|---|---|---|
| no `lb_policy` (default `random`) | `review` | EQProxy emits round-robin (SWRR); the split changes |
| `round_robin` | done | EQProxy default |
| `least_conn` | done | `balance = "leastconn"` |
| `weighted_round_robin 5 1` | done | server weights 5 and 1; `0` = drained |
| `ip_hash` / `client_ip_hash` | `review` + `affinity.mode = "source"` | EQProxy hashes the source IP, not Caddy's rendezvous hash; `client_ip_hash` depends on `trusted_proxies` |
| `uri_hash` | `review` | no URI affinity; round-robin emitted, the same URI may move |
| `first`, `random_choose`, `header`, `cookie`, `query` | `review` | no direct policy; round-robin emitted |
| invalid weights (all 0, too many, > 256) | rejected | no partial TOML |

```console
$ cargo test -p eqproxy-config --lib import::caddy
test import::caddy::tests::lb_policies_are_translated_or_reviewed_with_the_change ... ok
test import::caddy::tests::weighted_round_robin_rejects_invalid_weights_without_partial_toml ... ok
test result: ok. 16 passed; 0 failed

$ ./target/debug/eqproxy config import --from caddy --input weighted.caddyfile …
import: … 3 converted, 0 degraded, 0 with notes, 0 rejected
$ ./target/debug/eqproxy config validate --config weighted.toml
config OK: 1 listener(s), 1 backend(s)
$ grep servers weighted.toml
servers = [{ addr = "127.0.0.1:19000", weight = 5 }, { addr = "127.0.0.1:19001" }]
```

Real traffic through the generated config, two labeled origins and 12
requests: **A = 10, B = 2**, the 5:1 ratio. The same journey is pinned by the
CLI E2E `imported_caddy_weighted_round_robin_keeps_the_5_to_1_ratio`.

## 7. C-07 — effective order, specificity and overlap warnings (2026-11-30)

Caddy does not evaluate site directives in file order. For the directives this
slice understands, the importer now reproduces its documented order:

```
encode  →  handle  →  handle_path  →  route  →  reverse_proxy
```

Within the same directive name, a run of **single-path** matchers is sorted by
specificity: longer path first, exact before prefix at the same length, then
alphabetical. A named matcher with any other condition breaks the run and keeps
its written position; `route` always preserves the order written inside it.
A `handle` with `/api/v1/*` therefore wins over `/api/*` even when the Caddyfile
lists `/api/*` first, as Caddy does.

Two emitted rules that can match the same request and have **no path
specificity deciding between them** produce a `review` warning naming both
rules and saying that EQProxy applies the first in the TOML. This covers equal
paths and safe catch-all overlaps; a longer path (or exact over prefix) is not
warned because the winner is determined.

```console
$ cargo test -p eqproxy-config --lib import::caddy
test import::caddy::tests::handles_are_sorted_by_path_specificity_before_emitting ... ok
test import::caddy::tests::overlapping_rules_without_specificity_warn ... ok
test import::caddy::tests::route_keeps_the_written_order ... ok
test result: ok. 18 passed; 0 failed
```

Real traffic through the generated configuration, four labeled origins:

| Request | Winner | Origin |
|---|---|---|
| `/api/v1/x` | `handle /api/v1/*` | B |
| `/api/x` | `handle /api/*` | A |
| `/exact` | `route` → `reverse_proxy /exact` | C |
| `/route/x` | `route` → `handle /route/*` | D |

The same journey is pinned by the CLI E2E
`imported_caddy_mixed_handle_and_route_follows_caddy_order`.

## 8. C-08 — redirects, rewrites and the static-file limit (2026-12-03)

- **`redir`**: `redir [<matcher>] <to> [3xx|temporary|permanent]`, default
  302 and `permanent` = 301. A matcher emits a rule; no matcher (or `*`)
  becomes the listener's redirect fallback with no backend. `{uri}`, `{path}`,
  `{host}` and their `{http.request.*}` forms map to `$request_uri`, `$uri`
  and `$host`; any other placeholder, `html` and `401` are refused with the
  reason.
- **`rewrite`**: only an exact path to a literal target, applied to the
  site's catch-all `reverse_proxy`. EQProxy has no exact-path rewrite, so it
  is emitted as `path_prefix` **with a review** saying that paths starting
  with the same prefix are rewrites too. Placeholders, query strings, a
  catch-all rewrite or a rewrite beside other rules are refused.
- **Static files**: `file_server`, `root`, `try_files` and `php_fastcgi` are
  rejected with a specific reason and the import fails **without writing a
  partial TOML**.

```console
$ ./target/debug/eqproxy config import --from caddy --input redir.caddyfile …
import: … 5 converted, 0 degraded, 0 with notes, 0 rejected
$ ./target/debug/eqproxy config validate --config eqproxy.toml
config OK: 2 listener(s), 1 backend(s)
$ grep -A1 redirect eqproxy.toml
redirect = { status = 308, location = "/new" }
$ grep -A2 'listener.*18089.redirect' eqproxy.toml
status = 302
location = "https://example.com$request_uri"
```

Real traffic:

| Request | Response |
|---|---|
| `GET /old` (`redir /old /new 308`) | `308`, `Location: /new` |
| `GET /other` | `200` from the backend (A) |
| `GET /x?q=1` (catch-all `redir https://example.com{uri}`) | `302`, `Location: https://example.com/x?q=1` |
| `GET /old` (rewrite to `/new`) | origin saw `/new` |
| `GET /old/x` (same rewrite) | origin saw `/new/x` — the documented prefix broadening |

Static rejection:

```console
$ ./target/debug/eqproxy config import --from caddy --input static.caddyfile …
error: … file_server: EQProxy no sirve ficheros estáticos ni PHP; …
exit 1; no TOML written
```

Tests: `redir_emits_a_rule_or_a_listener_fallback`,
`rewrite_exact_is_applied_to_the_catch_all_proxy`,
`root_and_try_files_are_rejected_without_partial_toml`,
`an_embedded_placeholder_stays_in_its_argument`, and the CLI E2E
`imported_caddy_redir_keeps_the_status_and_location` /
`importing_a_static_caddy_site_fails_without_writing_toml`.

## 9. C-09 — `map` and the numeric-string failure (2026-12-04)

The importer reads Caddy's `map <source> <destination> { … }` and translates
it to `[maps.*]` **only when a rule consults it by string equality**:

```caddyfile
map {host} {tier} {
	vip.example.com vip
	default free
}
@vip expression {tier} == vip
reverse_proxy @vip 127.0.0.1:9001
reverse_proxy 127.0.0.1:9000
```

```toml
[maps.tier]
entries = { "vip.example.com" = "vip" }
default = "free"

[[listener.caddy_0_0_0_0_8080.rules]]
map = { name = "tier", key = "host", equals = "vip" }
use_backend = "caddy_127_0_0_1_9001"
```

Supported sources are `{host}`, `{path}`, `{method}`, `{remote_host}` and
`{http.request.header.X}`. A map may declare several destinations; each entry
then supplies one value per destination and each destination becomes its own
`[maps.*]`. An expression other than `{var} == "value"` is refused with the
reason.

### The numeric and URL cases

A map used in a `redir` status or `Location` is **expanded into one rule per
value**, with the map's source turned into a rule condition (host, path, method
or header) and the default last as a `/` catch-all:

```caddyfile
map {host} {code} {
	example.com 301
	default 302
}
redir https://example.com{uri} {code}
```

```toml
# two [[listener.*.rules]]: host = "example.com" -> 301,
# path_prefix = "/" -> 302; both with location = "https://example.com$request_uri"
```

The report says `map {code} expandido en 2 regla(s) de redirección`; the map
table itself is dropped because the rules use literals. A map in the `Location`
(`redir {dest}{uri}`) expands the same way, so URL substitution is real rather
than reviewed. Two different maps in one redir, or a map source that would need
to AND with an existing host/path condition, are reviewed instead of guessed.
### Real traffic

| Request | Host | Response |
|---|---|---|
| `GET /x` | `vip.example.com` | **B** (`map` → `tier=vip`, rule `@vip`) |
| `GET /x` | `other.example.com` | **A** (rule falls through to the catch-all proxy) |
| `GET /x` on the numeric-map site | `other.example.com` | **302** to `https://example.com/x` (the map default value) |
| `GET /x` with `header X-Color {color}` | `a.example` | response header **`X-Color: red`** |
| `GET /x` with the same header | `other.example` | response header **`X-Color: blue`** |

Tests: `map_expression_becomes_a_map_condition`,
`numeric_map_in_a_redir_becomes_one_rule_per_value`,
`map_in_a_redir_location_is_expanded_per_entry`,
`map_in_a_response_header_is_expanded_per_entry`,
`multiple_map_outputs_become_multiple_maps` and the CLI E2E
`imported_caddy_map_expression_routes_by_host`.

**Limits:** only `==` string equality; URL, status and a simple response header
are expanded per value, but two different maps in one directive are reviewed
instead of composed; a map source cannot AND with an existing host/path
matcher; `header` supports one `field value` per site (no delete/add/blocks).

## 10. C-10 — the three `tls` forms (2026-12-04)

| Caddy | Veredicto | Motivo |
|---|---|---|
| `tls internal` / `tls` (automatic HTTPS) | rejected | EQProxy does not issue or renew certificates |
| `tls { on_demand }` | rejected | the certificate is obtained during the handshake |
| `tls cert.pem key.pem` | review | the certificate paths are **never copied** into the TOML |

```console
$ cargo test -p eqproxy-config --lib import::caddy
test import::caddy::tests::tls_forms_are_classified_without_copying_paths ... ok
```

The test asserts the three reasons, that `on_demand` is named explicitly, and
that neither `/etc/caddy/cert.pem` nor `key.pem` appears in the generated TOML.
The listener is emitted in cleartext with the existing TLS review; the
operator supplies `[listener.*.tls]` with the final paths.

## 11. C-11 — native JSON (2026-12-04)

`eqproxy config import --from caddy` now dispatches a document starting with
`{` to the JSON adapter. It reads `apps.http.servers.*.listen` and the
effective `routes` order:

| JSON | EQProxy |
|---|---|
| `listen: [":8087"]` | listener `0.0.0.0:8087` |
| `handler: "reverse_proxy"` + `upstreams[].dial` | backend + rule/fallback |
| `static_response` with `Location` | `redirect` with its `status_code` |
| `static_response` with `body` | `direct_response` |

```console
$ ./target/debug/eqproxy config import --from caddy --input json.json …
import: … 1 converted, 0 degraded, 0 with notes, 0 rejected
$ ./target/debug/eqproxy config validate --config json.toml
config OK: 1 listener(s), 1 backend(s)
```

Tests: `json_reverse_proxy_is_equivalent_to_the_caddyfile` (the same listener,
backend and server from the Caddyfile and its `caddy adapt` JSON),
`json_redirect_and_direct_response_are_converted`, and
`json_unknown_handler_is_rejected_with_the_reason`.

**Limits:** this slice covers `reverse_proxy` and `static_response`
(redirect/direct). JSON `headers`, full `rewrite`, TLS/ACME and other handlers
are rejected or reviewed with the reason; a JSON site with only local
responses still needs a reverse_proxy fallback for the listener.
