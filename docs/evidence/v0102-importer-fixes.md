# v0.10.2 — importer fixes D1–D8

**Objective.** Close the eight converter defects reported against the published
v0.10.1 in an external test report, without weakening the converter contract:
every source directive is classified, nothing is silently dropped, and the
generated TOML is one the product accepts.

**Reported defects.** D1 flow-style Envoy YAML rejected; D2 `:method` condition
lost; D3 `direct_response` route lost; D4 `redirect` route lost; D5 nginx
`location ^~` treated as a regex; D6 `error_page` emitted a file that
`config validate` rejected; D7 `limit_req` not translated; D8 HAProxy
`use_backend … if ACL` produced zero rules.

## What changed

- **Envoy (D1–D4).** The YAML reader parses nested flow mappings and
  sequences. A route is one of `route`, `redirect` or `direct_response`, and
  all three are emitted; `:method`, `cookie` and the exact/regex/present/
  prefix/suffix/contains header matches become rule conditions. Exact paths
  precede the prefix that would swallow them and the `*` virtual host sorts
  last.
- **nginx (D5, D7).** `^~` is a prefix modifier, not a regex, and keeps its
  `rewrite ^/prefix/(.*)$ /replacement/$1 break` as
  `rewrite.path_prefix_rewrite`. `limit_req_zone` + `limit_req` become a
  per-IP `rate_limit` (rate/per/burst); a zone keyed by anything else is
  rejected with the reason.
- **nginx and HAProxy error pages (D6).** A file-based `error_page` /
  `errorfile` is classified as **rejected** and is not emitted: the importer
  does not copy assets, so a path could point at a file that is not there. The
  report keeps the codes and the path and tells the operator to place the file
  and declare `[[listener.*.error_pages]]`. The generated TOML validates.
- **HAProxy (D8).** `hdr(host),lower,field(1,:)` maps to the port-free host,
  `cook(name)` to a cookie-header condition, and `!{ path_beg … }` to the new
  `not_path_prefix` rule condition. `http-request return`, `redirect` and
  `set-path %[path,regsub(^PREFIX,REPLACEMENT)]` become local-response,
  redirect and rewrite rules; the source-prefix rule is emitted with the
  backend of the rewritten prefix.

## Verification with the real binary

Imports run against `docs/migration/haproxy.cfg`, `envoy.yaml` and `nginx.conf`
(the repository's own references), plus a minimal nginx config with
`error_page`:

| Input | `config import` | `config validate` |
|---|---|---|
| `envoy.yaml` | exit 2 · 20 converted · 1 rejected | exit 0 |
| `nginx.conf` | exit 2 · 17 converted · 2 rejected | exit 0 |
| `haproxy.cfg` | exit 2 · 25 converted · 1 rejected | exit 0 |
| `error_page` config | exit 2 · 1 rejected (the page) | exit 0 |

`error_pages` in the generated TOML: **0** (the page is rejected, not a broken
reference). Routing decisions from `config explain`:

| Input | Request | Decision |
|---|---|---|
| envoy | `GET /healthz` | `direct_response 200 "text/plain" (2 bytes)` |
| envoy | `GET /old/blog` | `redirect 301 -> "/blog"` |
| envoy | `GET /admin` / `POST /admin` | `web` / `admin` |
| nginx | `GET /api/v1/x` | `api_backend` + `path_prefix "/api/v1/" -> "/api/"` |
| haproxy | `GET /healthz` | `direct_response 200` |
| haproxy | `GET /admin` / `POST /admin` | `web` / `admin` |
| haproxy | `GET /api/v1/x` | `api` + `path_prefix "/api/v1/" -> "/api/"` |
| haproxy | `GET /` with `Cookie: canary=on` | `canary` |
| haproxy | `GET /admin` with the same cookie | `web` (`not_path_prefix`) |

## Tests

- `the_migration_fixture_keeps_routes_actions_and_order` (Envoy fixture:
  direct response, redirect, method, cookie, order).
- `the_migration_fixture_converts_every_routing_rule` (HAProxy fixture: 11
  rules, `not_path_prefix`, rewrite).
- `prefix_modifier_rewrite_and_rate_limit_translate` (nginx `^~`, rewrite,
  `limit_req`).
- `error_page_is_reported_and_not_emitted` and
  `every_vhost_error_page_is_reported_without_emitting_it` (D6).
- `not_path_prefix_excludes_matching_paths` (engine).
- `the_migration_reference_configs_import_and_validate` (the three
  `docs/migration` references join the import corpus gate).

Full workspace suite: `cargo test --workspace` → **937 passed, 0 failed, 3
ignored, 42 suites** on macOS arm64.

## Limits

- The routing table is checked with `config explain` (a simulation), not with
  traffic through every imported backend. Traffic equivalence for the
  hand-written translation remains the migration matrix's job; the importer's
  guarantee is that the generated TOML parses, validates and keeps the
  directives it accepts.
- File-based error pages and certificate/key/CA files are not copied. The
  operator must place the page or point the certificate at a path that exists
  where the TOML runs; `config validate` checks that.
- The remaining rejected directives in the three fixtures are the documented
  ones: an Envoy `safe_regex` route, nginx regex locations and `if`, and
  HAProxy `option httplog`; each is named in its report.
