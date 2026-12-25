# v0.10.5 — importer alignment audit (Envoy, Caddy, Traefik, ingress-nginx)

Language: **English**.

**What this page answers:** what each importer detects, converts and validates;
which announced equivalence was observed with real origins; which advertised
constructs are partial/rejected; and what remains out of scope. It records the
CLI/validation matrix executed with the candidate release binary
`target/release/eqproxy` (sha256
`df0c712605886ac2365d9777c62cc51768393b337069b0004cac9a8f9cf6886b`, version
`eqproxy 0.10.5`) and the live-traffic tests executed against the candidate.
Raw output is under [`raw/`](raw/); docs/guides were aligned in the same
working tree.

Commands executed on 2026-12-25 (macOS arm64, Rust 1.100.0):

```bash
target/release/eqproxy config import --help
target/release/eqproxy config import ... --input ... --output ... --report ...
target/release/eqproxy config validate --config ...
cargo test --locked -p eqproxy-config --test import_contract          # 11 passed
cargo test --locked -p eqproxy-cli --test import_contract_e2e         # 13 passed
```

The 13 CLI tests include the new real-traffic tests
`caddy_wildcard_and_response_header_reach_the_real_binary`,
`ingress_default_backend_and_host_rules_route_real_traffic` and
`envoy_converted_subset_reaches_real_origins`; the full workspace run also
executed the pre-existing real-binary importer tests cited below.

## Matrix by format

| Format | Detection | Converted / classified | Validation | Observable equivalence demonstrated | Declared boundary (rejected/review) |
|---|---|---|---|---|---|
| **Envoy** | `static_resources`, `filter_chains` or `typed_config` (or `--from envoy`) | Static bootstrap clusters/endpoints, virtual hosts and routes (`path`, `prefix`, method/headers), `direct_response`, `redirect`, `prefix_rewrite`; every other route/directive gets a report row | Generated TOML re-parsed with EQProxy's own parser and checked by `config validate` | `envoy_converted_subset_reaches_real_origins`: real origins; `/healthz` → local `200 ok` with zero origin hits, `/old` → `301 Location: /new`, `/api/x?y=1` reached the API origin as `GET /v2/x?y=1`, `/hello` reached the web origin. Demo fixture `docs/migration/envoy.yaml` imports partially: exit **2**, report names `safe_regex`, valid TOML written | xDS (`dynamic_resources`) rejected (exit **2**, report, **no TOML**); regex-only routes rejected/not translated; Envoy is **partial**, not a full converter. The 70/70 migration matrix uses hand-written translations, not importer output |
| **Caddy** | Caddyfile site/matcher blocks or native JSON `apps.http.servers` | `reverse_proxy` (including wildcard `*`) with weights/balance, `handle`/`handle_path` and order, `redir`, exact `rewrite`, single-line `header`, `map`, `encode gzip`, `tls cert key` (review only), JSON `static_response`; report classifies all other directives | Imported TOML validated; CLI exit follows counts | `caddy_wildcard_and_response_header_reach_the_real_binary`: exit 0, `200`, response header `X-Added: yes`, origin received `GET /hello?x=1`. Existing real-binary tests (full suite): weighted 5:1 → observed 10:2; globals + `{http.request.hostport}` redirect → `302` with `Location`; mixed handle/route order → A/B/C/D; `redir` `308 Location: /new`; `map` host routing; static site refused | Caddyfile `respond` is **rejected** (exit 2; report row; JSON `static_response` is converted); block `header { … }`, `header -Name`/`+Name` rejected; `file_server`/`root`/`try_files` and placeholder-blocked sites exit **2** with report and **no TOML**; `tls internal`/`on_demand` rejected; cert paths never copied; omitted `lb_policy` reviewed when >1 upstream |
| **Traefik** | Dynamic YAML/TOML with `http.routers`, `traefik.http.*` labels, or `docker inspect`; `--static` supplies `entryPoints` | Routers/services/middlewares with priority; `Host`/`Path`/`PathPrefix`/`Method`/`Headers`/`ClientIP`; `stripPrefix`/`addPrefix`, `redirectScheme`, `headers`, `rateLimit`, `ipAllowList`, `sticky`, weights, `healthCheck` | Imported TOML validated; missing references are input errors | Existing real-binary test `imported_traefik_routes_priorities_middlewares_and_weights_through_the_real_binary`: priority fallback, stripPrefix rewrite observed at origin, custom request header observed, weighted 3:1 observed 9:3. Sticky failover probe ([raw/traefik-sticky/failover.txt](raw/traefik-sticky/failover.txt)): Traefik v3.8.0 image `sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17` and candidate EQProxy both pinned a cookie to A, moved a same-cookie request to B with reissued cookie after A `/health → 503` (observed DOWN at 1.04 s / 2.58 s), and B kept serving with the new cookie | TLS entrypoint **rejected** (exit **2**, report row, plain listeners still converted); missing middleware/service (exit **1**, error names it, no TOML/report); no `--static` (exit **2**, report, no TOML); providers/CRDs/ACME/unsupported middlewares rejected or reviewed. Label dump is a snapshot |
| **ingress-nginx** | Kubernetes manifest stream with `kind: Ingress` or annotations `nginx.ingress.kubernetes.io/`; `--from ingress` | Reads a **file** stream of Ingress, Service, Endpoints and ConfigMap; host/path (`Exact`/`Prefix`), annotations for rewrites/canary/CORS/rate limit/allowlist/timeouts/body size; `spec.defaultBackend` now emits the host-less fallback; snippets/unsafe regex/passthrough/UDP classified | Imported TOML validated; fixture with snippets exits **2**, valid TOML has fail-closed `503` | `ingress_default_backend_and_host_rules_route_real_traffic`: exit 0, validate 0; `Host: app.example.test /api/x` → app origin; declared host unmatched `/other` → defaultBackend; unknown host `/anything` → defaultBackend. Existing tests (full suite): snippet host denied while independent host serves; regex host 503; ConfigMap body-limit precedence/unlimited; only-rejected manifest keeps report, no TOML | **Not a Kubernetes controller:** no API watch/reconcile; file-only import; NGINX snippets never executed (host fail-closed 503); `ssl-passthrough` and general UDP unsupported; missing `defaultBackend`/host-less rule marks listener `fallback` review; no live Kubernetes cluster/controller E2E was run for this audit (the historical I-07 journey remains historical) |

## Defects corrected in this slice

- **Caddy wildcard.** `reverse_proxy * 127.0.0.1:9000` turned the `*` matcher
  into an upstream and generated an invalid `*:80` address. `split_matcher`
  now drops the wildcard like an absent matcher; the parse slice in
  `convert_proxy_entry` keeps the remaining upstream args. Cover:
  `caddy_wildcard_reverse_proxy_is_a_catch_all`,
  `caddy_wildcard_and_response_header_reach_the_real_binary`.
- **Caddy diagnostics / partial conversion.** A classified Caddy source whose
  only site is blocked (placeholder/out-of-scope directive) now returns a
  rejected-only error: exit **2**, report kept, no TOML; a rejected directive
  beside a usable catch-all keeps the TOML and its report row. Cover:
  `caddy_placeholder_blocked_site_is_rejected_only_with_report`,
  `caddy_file_server_site_is_rejected_only_with_report_and_location`,
  `caddy_blocking_directive_exits_two_with_report_and_no_toml`.
- **Traefik TLS entrypoint.** A TLS entrypoint was merely reviewed while its
  listener was silently omitted; it is now **rejected** (`entryPoints.*.http.tls`),
  exit **2** with report, while other plain listeners still convert and
  validate. Cover: `traefik_tls_entrypoint_is_rejected_even_when_web_converts`,
  `traefik_tls_entrypoint_is_rejected_and_plain_listener_still_validates`.
- **ingress-nginx default backend and rule order.** `spec.defaultBackend` was
  ignored; host-less fallback could also precede host rules because sorting
  keyed the missing host as `""`. It is now translated to a host-less `/`
  route, host rules sort before the host-less fallback (fail-closed deny rules
  still first, longest path within a host), and an implicit fallback with no
  declared default is marked `fallback` review. Cover:
  `ingress_without_default_backend_reviews_the_fallback`,
  `ingress_default_backend_and_host_rules_route_real_traffic`.
- **Rejected-only report paths.** The CLI error path wrote the library report
  with `@input@`/`@output@` placeholders; it now substitutes real input and
  output paths (cover: `envoy_xds_is_rejected_with_report_paths_and_no_toml`,
  `caddy_blocking_directive_exits_two_with_report_and_no_toml`). Raw matrix:
  [`raw/cli-matrix.txt`](raw/cli-matrix.txt).

## CLI / guide alignment

The CLI `config import --help`, `README.md`, `SPEC.md`,
`docs/converters.md`, `docs/caddy-migration.md`,
`docs/traefik-migration.md`, `docs/ingress-nginx-migration-guide.md` and
ADR-0056 now state the same exit contract and boundaries shown above:
exit **0** means no rejected/degraded directive (review notes may still need
reading); **2** means the report is written with rejected/degraded directives
(TOML only if a safe object remains); **1** means an input/execution error.
The README explicitly separates the hand-written migration matrix from
importer output and marks Envoy as partial and ingress-nginx as file
import.

## Limits / NOT EXECUTED

- No live Kubernetes API/controller comparison was run for this audit;
  ingress-nginx remains a file-object importer, and historical I-07 evidence
  is not re-labelled as a current candidate run.
- Caddy/Traefik/Envoy live cases cover the declared converted subset, not
  arbitrary configs; unsupported directives are named by the report.
- Traefik sticky failover was probed against the Traefik v3.8.0 container and
  the candidate binary; the dynamic source for EQProxy substitutes
  `host.docker.internal` with `127.0.0.1` solely for the host-vs-container
  topology (the files are preserved under `raw/traefik-sticky/`). No claim is
  made for failover under all health/weight/middleware combinations.
- Source `docs/evidence/v0102-*` records remain historical (v0.10.2) and are
  not rewritten; the new raw files above are the current candidate evidence.
