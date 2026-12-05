# ADR-0061 — Traefik importer: sources and limits (T-01)

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** roadmap `0.10.2-b`, tasks T-01…T-13; ADR-0044 (no ACME, no
  live providers), ADR-0056 (importer contract)
- **Reference version:** Traefik **v3.8.0**, measured with its real binary; the
  source tree and hashes are recorded in the T-13 evidence page.

## Inputs

| Input | CLI | What is read |
|---|---|---|
| Dynamic YAML/TOML | `--from traefik --input <file>` | `http.routers`, `http.services`, `http.middlewares`; TCP/UDP rejected |
| Static configuration | `--static <file>` (required to derive listeners) | only `entryPoints` and `providers.docker` fields needed to interpret an offline label dump |
| Docker label dump | `--from traefik-labels --input <docker-inspect.json>` | `Config.Labels` of one container (or the plain label map) |
| `docker inspect` array | same as above | the first element's labels plus `NetworkSettings`/`Config` metadata |

The input shape is decided by the caller (`--from`), never by a single word in
the file. Detection (`Source::detect`) recognises `http.routers`/`http.services`
keys, `traefik.http.*` labels or an inspect dump, and checks that a Kubernetes
manifest is not mistaken for Traefik. Ambiguous/unknown input is an error.

## Out of scope

- **Live providers** (`providers.docker`, `providers.file` discovery, Consul,
  Kubernetes CRD/gateway, etcd): the importer reads a file or a dump. It never
  contacts the Docker daemon, and `providers` is classified **rejected** even
  when its non-secret `docker` settings are used to resolve a dump.
- **Traefik CRDs** (`IngressRoute`, `Middleware`, …): outside this importer;
  the Kubernetes path remains Ingress/ingress-nginx (ADR-0044).
- **ACME/certificate automation**: `certificatesResolvers` and
  `tls.certResolver` are rejected; certificate file paths are reviewed and
  never copied (T-10).
- **TCP/UDP routers**, file-based IP lists, live health discovery and
  provider-specific plugins: rejected or reviewed with the source text.
- **The API, ping and metrics planes**: rejected; they are control/observability
  surfaces, not routing configuration.

## Contract

Every element is classified with `convertido`, `revisar` or `rechazado` using
the existing `Conv`/report contract. References (routers → middlewares →
services, entrypoint default middlewares, `@file`/`@docker` qualifiers) are
resolved **before** any rule is emitted; a missing reference is `rechazado`
with its exact name and no route is written. A listener with no representable
router is not emitted. The generated TOML is always re-parsed and validated by
EQProxy's own parser before it is written; the process exits `2` when anything
was rejected or degraded.

## Deliberate limits

- Traefik evaluates by router priority; EQProxy is first-match-wins. Priority
  is mapped to rule order (explicit priority, else rule length, as Traefik
  does), and equal priorities are warned about because the tie is not
  guaranteed.
- Middlewares become fields of the EQProxy rule/backend. A chain that needs
  two rewrites, an unsupported middleware or an unrepresentable order rejects
  the route instead of approximating it.
- `headers` middlewares are merged (T-07): different names survive, the last
  value wins on a conflict, and the report records the merge and any divergence
  measured against Traefik v3.8.0.
- `entryPoints.*.http.middlewares` are prepended to every router on that
  entrypoint, as T-12 requires; EQProxy could exclude them per listener, and
  the report says so.
- Docker port/IP resolution only reproduces the deterministic cells of the
  official matrix (explicit `loadbalancer.server.port`, one exposed/published
  port, one network). Ambiguity is reported, not guessed.
