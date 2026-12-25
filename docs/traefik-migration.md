# From Traefik to EQProxy: what changes

`eqproxy config import --from traefik --input dynamic.yaml --static static.yaml`
imports a Traefik dynamic configuration (YAML or TOML) plus the static file
that supplies `entryPoints`; `--from traefik-labels` reads one `docker inspect`
dump instead of a live provider and also needs that `--static` file. The report
classifies every router, service, middleware and static option; the generated
TOML is validated by EQProxy before it is written.

Reference version: **Traefik v3.8.0**, imported by EQProxy 0.10.2. Behaviour below was measured with that
binary, the real EQProxy binary and real HTTP backends; the raw runs are in
[the T-13 evidence](evidence/v0102-traefik.md).

## 1. Two trees: static and dynamic

Traefik's static file is read only for `entryPoints` (and, for an offline label
dump, the non-secret Docker provider settings). `providers`,
`certificatesResolvers`, `api`, `ping` and `metrics` are **rejected**: they are
discovery, control, ACME or observability planes that EQProxy does not execute.
Without `--static` there are no entrypoint addresses, so no listener is
invented: the import exits 2, writes the report (the `entryPoints` row is
rejected) and writes no TOML.

A TLS entrypoint (`entryPoints.websecure.http.tls`) is not emitted as plain
HTTP. EQProxy needs explicit `cert`/`key` in a listener you declare; the TLS
entrypoint is **rejected** (exit 2, row in the report), so a Traefik static file
that defines a `websecure` entrypoint is not a clean conversion even when its
plain `web` entrypoint translates.

## 2. Priority, not file order

Traefik sorts routers by explicit `priority`, else by rule length, highest
first. EQProxy evaluates `[[listener.*.rules]]` first-match-wins, so the
importer emits routers in Traefik's effective order. A tie is warned about:
Traefik does not guarantee an order there. See
`priorities_order_the_emitted_rules_with_a_warning_on_ties` and the
priority case in the differential (both sides choose the same backend).

## 3. References carry qualifiers

`middleware@file`, `service@docker` and entrypoint default middlewares are
resolved before emitting. A missing middleware or service is **rejected** with
its exact name; the route is not written (a partial route would silently change
routing or lose a security middleware). When no listener remains, the import
exits 1 with the missing name and writes neither TOML nor report (a source that
references a non-existent object is an input error; T-13 negative case). See
`missing_middleware_rejects_the_route_and_keeps_it_out_of_the_toml` and the
`missing@file` case in the evidence.

Tests: `labels_dump_and_dynamic_file_produce_the_same_toml`,
`entrypoint_default_middlewares_run_before_router_middlewares`.

## 4. EntryPoint default middlewares

`entryPoints.<name>.http.middlewares` are prepended to every router of that
entrypoint, before the router's own middlewares. The importer does the same.
Traefik cannot exclude them per container; EQProxy can exclude them per
listener, so the report names the operational difference instead of claiming
the exclusion exists in Traefik.

## 5. Rules and middlewares: what is real

| Element | Verdict |
|---|---|
| `Host`, `HostRegexp`, `Path`, `PathPrefix`, `Method`, `Headers`/`Header`, `Query`, `ClientIP`, `&&`, `\|\|`, parentheses | parsed structurally; Host/Path/PathPrefix/Method/Headers exact/ClientIP translated; `HostRegexp`, `Query` **review** because EQProxy's regex/query semantics are not proven equivalent |
| `stripPrefix`, `addPrefix` | converted as the rule's prefix rewrite (one per chain; requires a `PathPrefix`) |
| `replacePath`, `replacePathRegex`, `redirectRegex` | review: not expressible without changing semantics |
| `redirectScheme` | converted to a `Location` with `$host$request_uri` |
| `headers` (custom request/response) | converted; two middlewares merged (T-07) with the report naming the merge |
| `compress` | review per router: EQProxy configures compression per listener |
| `rateLimit` | converted when `period` is 1s/1m/1h; units preserved |
| `ipAllowList` | converted only from `sourceRange` on the connection IP; `ipStrategy` review (never relaxes identity) |
| `errors`, `retry`, `circuitBreaker` | review; EQProxy has no equivalent contract |
| Unsupported middleware | route rejected, no partial rule |

`passHostHeader: false` is a review (EQProxy has no switch). `sticky` is
converted as a cookie affinity with its name; cookie attributes without an
EQProxy field are reviewed.

## 6. Weights, health and Docker labels

`loadBalancer.servers[].weight` becomes weighted round-robin; the v0.10.2 E2E
sends 400 requests at 3:1 on native amd64 and arm64 and measures **300/100 on
both Traefik and EQProxy**. Traefik's weighted random is compared by
proportion, not by exact sequence.
`healthCheck` path/interval/timeout becomes the backend HTTP check.
`weighted.services` (a different Traefik structure) is reviewed, not confused
with server weights.

Sticky failover was re-measured on 2026-12-25 with the candidate binary against
Traefik v3.8.0 and real origins: with the cookie pinned to a server whose
`/health` returned 503, both Traefik and EQProxy moved the request to the
healthy server and reissued the cookie. The T-09 follow-up in the historical
v0.10.1 evidence had recorded a failover mismatch (EQProxy still selecting the
pinned server); that behaviour is not reproduced by the current tree.

A label dump is a **snapshot**: the importer reconstructs routers, services and
middlewares from `traefik.http.*` labels and resolves the backend from
`loadbalancer.server.port` plus the container's single network/port. Later IP,
label or container changes are not discovered. Several networks or ports
without an explicit label are reported instead of guessed. A live Docker
provider is not implemented and not implied.

TLS/ACME rules are in section 1; certificate paths are never copied.

## Related

- [ADR-0061: Traefik importer scope](adr/0061-traefik-importer-scope.md)
- [T-13 evidence](evidence/v0102-traefik.md)
- [Caddy migration guide](caddy-migration.md) (same importer contract)
