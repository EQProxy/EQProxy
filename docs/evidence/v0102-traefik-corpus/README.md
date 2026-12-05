# Traefik v0.10.2-b corpus

Laboratory configurations used by the T-13 differential. No credentials,
private keys or user data.

| File | Purpose |
|---|---|
| `dynamic.yaml` | routers with explicit/overlapping priorities, `Host`/`PathPrefix`, `stripPrefix`, two `headers` middlewares and a 3:1 weighted service |
| `dynamic.toml` | the same routing tree in Traefik's TOML dynamic form (import test) |
| `static.yaml` | two entryPoints: `web` (plain, with a default middleware) and `websecure` (TLS, must not become plain HTTP) |
| `docker-inspect.json` | real `docker inspect` dump (Docker 29.6.1, alpine:3.20) with `traefik.enable`, one router rule/service and `loadbalancer.server.port` |
| `missing-reference.yaml` | router referencing `missing@file`; must be rejected, not emitted |
| `docker-inspect-cross.json` | real dump with a router whose `middlewares=strip@file` and a dynamic file defining that middleware; positive cross-provider import |

The pinned Traefik reference is **v3.8.0**; raw runs and hashes are in
[the T-13 evidence](../v0102-traefik.md).
