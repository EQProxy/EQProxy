# From Caddy to EQProxy: what changes

EQProxy imports the Caddyfile and Caddy's native JSON (`caddy adapt`) with
`eqproxy config import --from caddy`. The report classifies every directive as
converted, converted with a degradation, reviewed, or rejected. This page is the
operator's short version: the four differences that change behaviour, how to
verify them, and the migration loop.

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
weighted round-robin, so an omitted `lb_policy` is a **review**: the report says
the split changes. `round_robin`, `least_conn`, `weighted_round_robin` with
weights and `ip_hash` (as source affinity) map to real EQProxy features;
`uri_hash`, `first`, `random_choose`, `header`, `cookie` and `query` are
reviewed with what changes. No silent `round_robin` is emitted.

What to do: declare `lb_policy round_robin`/`least_conn` if that is what you
want, or keep the review and accept a different distribution. Tests:
`lb_policies_are_translated_or_reviewed_with_the_change`,
`numeric_map_in_a_redir_becomes_one_rule_per_value`.

## 3. Dynamic upstreams have no equivalent

`reverse_proxy dynamic a|srv|multi` resolves backends at request time and has no
active health checks. EQProxy needs a static server list; the importer rejects
all three forms with the alternative (resolve outside EQProxy or list the
servers). Test: `dynamic_upstream_and_matchers_are_refused`.

## 4. TLS is yours, not automatic

Caddy obtains and renews certificates (`tls`, `tls internal`, `on_demand`).
EQProxy does not implement ACME:

| Caddy | Importer |
|---|---|
| automatic HTTPS / `tls internal` | rejected |
| `tls { on_demand }` | rejected |
| `tls cert.pem key.pem` | review; paths are **never copied** |

What to do: put the final certificate and key in
`[listener.<name>.tls]` yourself; `config validate` reads them. Test:
`tls_forms_are_classified_without_copying_paths`.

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
strip semantics, response headers, `map` string equality (expanded per value in
EQProxy rules), and the Caddyfile/JSON syntax you already have. Static files
(`file_server`, `root`, `try_files`), PHP/FastCGI, ACME and dynamic upstreams
are the deliberate boundary; the importer rejects them instead of emitting a
configuration that looks equivalent and is not.

## Related

- [Caddy importer scope (ADR-0056)](adr/0056-caddy-importer-scope.md)
- [Differential against Caddy v2.11.9](evidence/v0102-caddy-differential.md)
- [Caddyfile parser corpus](evidence/v0102-caddy-corpus/README.md)
- [Import report and severities](converters.md)
