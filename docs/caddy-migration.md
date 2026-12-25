# From Caddy to EQProxy: what changes

EQProxy imports the Caddyfile and Caddy's native JSON (`caddy adapt`) with
`eqproxy config import --from caddy`. The report classifies every directive as
converted, converted with a degradation, reviewed, or rejected. This page is the
operator's short version: the four differences that change behaviour, the
global block and placeholders (section 5), how to verify them, and the migration
loop.

Scope and refusals: [ADR-0056](adr/0056-caddy-importer-scope.md). The importer
subset is exercised against a real Caddy container in
[the differential evidence](evidence/v0102-caddy-differential.md).

## 1. Evaluation order is Caddy's, not file order

Caddy sorts directives by its fixed HTTP order and, within one directive,
single-path matchers by specificity (longer path first, exact before prefix).
`route` preserves the order written inside it. EQProxy reads `[[rules]]` in TOML
order, first match wins.

The importer emits **Caddy's effective order**: `handle`/`handle_path` before
`route`, `route` before `reverse_proxy`, and the same-name specificity sort.
When two emitted rules can match the same request and no path specificity
decides, it adds an `orden de reglas` review naming both, because the TOML
order is then the only tie-breaker.

What to do: if the report warns about an overlap, make the matcher more
specific or split the site. Tests:
`handles_are_sorted_by_path_specificity_before_emitting`,
`route_keeps_the_written_order`,
`overlapping_rules_without_specificity_warn`.

## 2. `lb_policy random` is Caddy's default, not EQProxy's

Caddy balances with `random` unless told otherwise. EQProxy's default is
weighted round-robin, so an omitted `lb_policy` with **more than one upstream**
is a **review**: the report says the split changes. With a single upstream there
is no split to change and no review is emitted. `round_robin`, `least_conn`,
`weighted_round_robin` with weights and `ip_hash` (as source affinity) map to
real EQProxy features; `uri_hash`, `first`, `random_choose`, `header`,
`cookie` and `query` are reviewed with what changes. No silent `round_robin`
is emitted for a pool whose split changes.

What to do: declare `lb_policy round_robin`/`least_conn` if that is what you
want, or keep the review and accept a different distribution. Tests:
`lb_policies_are_translated_or_reviewed_with_the_change`,
`least_conn_maps_and_random_is_reviewed`.

## 3. Dynamic upstreams have no equivalent

`reverse_proxy dynamic a|srv|multi` resolves backends at request time and has no
active health checks. EQProxy needs a static server list; the importer rejects
all three forms with the alternative (resolve outside EQProxy or list the
servers). Test: `dynamic_upstream_and_matchers_are_refused`.

## 4. TLS is yours, not automatic

Caddy obtains and renews certificates (`tls`, `tls internal`, `on_demand`).
EQProxy has integrated ACME, but the Caddy importer does **not** translate
these directives into `[acme]`: certificate automation is an explicit
operator decision, never inferred from a foreign config.

| Caddy | Importer |
|---|---|
| bare hostname (implicit automatic HTTPS) — listener emitted on :443 | **review**, listener has no TLS: add `[listener.<name>.tls]` cert/key yourself |
| `tls` (no arguments), `tls internal`, `tls { on_demand }` | rejected (exit 2) |
| `tls cert.pem key.pem` | review; paths are **never copied** |

A bare hostname site is not turned into plain HTTP on :80: Caddy serves it on
443 (also with `auto_https off`), so the importer keeps the port and marks the
missing TLS as a **review**; the listener stays cleartext until you add the
certificate. `tls internal` is not that case: it is refused.

What to do: put the final certificate and key in
`[listener.<name>.tls]` yourself; `config validate` reads them. Test:
`tls_forms_are_classified_without_copying_paths`.

## 5. Global options and placeholders (C-12)

The global block is classified option by option, never copied wholesale:

| Caddy | Importer |
|---|---|
| `email …` | review; the ACME account email is configured under `[acme]` |
| `admin off` | converted: no `[admin]` is emitted, so the API stays disabled |
| `admin <addr>` / `admin { … }` | review; the address, origins and origin enforcement are not copied |
| `auto_https off` | converted as an explicit decision: no certificate automation and no automatic redirects; the protocol does **not** change |
| `auto_https on/disable_*` | review |
| `servers { … }` | each option reviewed; `0rtt off` is converted (EQProxy never offers 0-RTT); `name` is informational; a duplicate `servers` block for the same listener is rejected like Caddy |

**`auto_https off` is not "serve HTTP".** Caddy keeps a host site on HTTPS and
only stops automating certificates/redirects; a port-only address (`:8080`) is
plain HTTP. The importer emits 443 for a host site (TLS material is still the
operator's, C-10) and never turns it into HTTP:80 because automatic HTTPS is
off. Explicit `http://` stays plain.

Placeholders are decided by measured behaviour, not by documentation. In
Caddy v2.11.9 and the EQProxy importer measured for C-12 on the 0.10.1 tree; the importer ships in 0.10.2, with `Host: c12.example:PORT`:

| Placeholder | Caddy examples | EQProxy template | Verdict |
|---|---|---|---|
| `{http.request.hostport}` | `c12.example:PORT` | `$host` | converted (`Location` and response headers) |
| `{http.request.host}`, `{host}` | `c12.example` (no port) | `$host` includes the port | review |
| `{http.request.uri.path}`, `{path}` | `/a/b` from `/a%2Fb` (decoded) | `$uri` keeps reserved escapes, rejects `%2F` | review |
| `{http.request.uri}`, `{uri}` | raw `/a%2Fb?x=1` | `$request_uri` normalises escapes | review |
| `{http.request.uri.query}`, `{query}` | raw query | no query variable | review |
| `{http.error.status_code}`, `{err.status_code}` | e.g. `502` in `handle_errors` | no error context | review |

If a site contains a **review** placeholder in a position that would be
emitted, the site is not generated: the import exits `2`, the report keeps the
placeholder row (location, context, original text, cause, impact, action) and
the generated TOML contains no `{…}`. The importer never substitutes `$host`
for a host-without-port or `$uri` for a decoded path; those are real semantic
differences. See the [C-12 evidence](evidence/v0102-caddy-c12.md) and
[ADR-0060](adr/0060-caddy-globals-and-placeholders.md).

## The migration loop

| Step | Caddy | EQProxy |
|---|---|---|
| Edit | SSH, edit the Caddyfile | `config import --from caddy` (or `caddy adapt` JSON + `--from caddy`) |
| Syntax | `caddy fmt`, `caddy validate` | `config import` re-parses and validates before writing |
| Understand | read the adapted JSON | `config explain --path … --host …`, `config diff`, `config plan` |
| Preflight | `caddy validate` | `doctor --config eqproxy.toml` |
| Apply | reload / admin API | `run --config …`; the admin socket hot-swaps |
| Rollback | restore the previous config | keep the previous TOML; `config diff`/`plan` before the swap |

Suggested order:

1. Inventory the sites, ports, certificates and upstreams.
2. Run the import into a temporary file; read the report and resolve every
   `review`/`rejected` entry.
3. Declare the TLS material and any secret the Caddyfile referenced.
4. `config validate`, `config explain` for the important routes, `doctor`.
5. Run EQProxy on alternate ports and send shadow traffic; compare status,
   `Location`, body and the headers you care about (the
   [differential](evidence/v0102-caddy-differential.md) is the same method).
6. Cut over DNS/port, keep the previous Caddy config and TOML for rollback.

## What does not change

`reverse_proxy` upstreams and weights, `redir` status/`Location`, `handle_path`
strip semantics, single-line response headers, `map` string equality (expanded
per value in EQProxy rules), and the Caddyfile/JSON syntax you already have.
Static files (`file_server`, `root`, `try_files`), PHP/FastCGI, ACME and
dynamic upstreams are the deliberate boundary; the importer rejects them instead
of emitting a configuration that looks equivalent and is not.

Also outside this slice, and reported as rejected rather than approximated:

- **Caddyfile `respond`** is rejected (exit 2). The Caddy **JSON**
  `static_response` handler — what `caddy adapt` emits — *is* converted to
  `direct_response`; only the Caddyfile shorthand is missing.
- **`header` block form** (`header { … }`), `header -Name` and `header +Name`
  are rejected and the site is not emitted; only the single-line
  `header [<matcher>] <field> <value>` is converted.
- Any other Caddyfile directive not described above (for example
  `basic_auth`, `templates`, `forward_auth`): rejected with its name and
  reason, exit 2. If the site still has a catch-all `reverse_proxy`, the TOML
  is written without the refused directive; if nothing usable remains, only the
  report is written.

A site refused as a whole (`file_server`, `root`, `try_files`, block
`header`, or an out-of-scope directive that blocks it) writes its report and
exits 2 without a TOML: the report starts at `Directivas leídas` and lists every
row classified up to the refusal. A site blocked only by review placeholders
(section 5) keeps the placeholder rows in that report.

## Related

- [Caddy importer scope (ADR-0056)](adr/0056-caddy-importer-scope.md)
- [Differential against Caddy v2.11.9](evidence/v0102-caddy-differential.md)
- [Caddyfile parser corpus](evidence/v0102-caddy-corpus/README.md)
- [Import report and severities](converters.md)
