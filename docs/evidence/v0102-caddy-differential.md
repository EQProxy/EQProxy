# v0.10.2 — Caddy differential against a real container (C-13)

**Objective.** Prove the importer against a real Caddy, not only against its
own parser: same traffic, same requests, compare status, `Location`, body,
`X-Origin` and `X-Color`. Cases that cannot be equivalent are named, not
omitted.

## Artifact and environment

| Item | Value |
|---|---|
| Host | `netcup-bench` (Linux 6.8.0-147-generic, x86_64) |
| Caddy | `caddy:2-alpine`, **v2.11.9**, digest `sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0` |
| EQProxy | built from commit `57e9e39` in `rust:1.100-bookworm`; binary SHA-256 `ad982fb57291cfb8b5d21f6a4f57d6597fa7c37ccb68d0e3271e4484ddecc8be` |
| Binary | `eqproxy 0.10.1` |
| Network | `--network host`; origins on `127.0.0.1:19000…19003` |

The Caddy container runs the versioned [Caddyfile](v0102-caddy-differential/Caddyfile);
the EQProxy configuration is the importer's output
[eqproxy.toml](v0102-caddy-differential/eqproxy.toml) from
[Caddyfile.eqproxy](v0102-caddy-differential/Caddyfile.eqproxy) (same sites,
ports `28090…28093` instead of `28080…28083`, static site omitted).

```console
$ ./target/release/eqproxy --version
eqproxy 0.10.1
$ ./target/release/eqproxy config validate --config eqproxy.toml
config OK: 4 listener(s), 7 backend(s)
$ docker run --rm caddy:2-alpine caddy validate \
    --config /etc/caddy/Caddyfile --adapter caddyfile
Valid configuration
```

## Results (9 cases, one request each)

| Case | Request | Caddy | EQProxy | Equal |
|---|---|---|---|---|
| `handle_api` | `/api/x` Host `any.example` | 200 `B:/api/x` | 200 `B:/api/x` | yes |
| `handle_app` | `/app/x` Host `any.example` | 200 `C:/app/x` | 200 `C:/app/x` | yes |
| `redirect_308` | `/old` Host `any.example` | 308 `/new` | 308 `/new` | yes |
| `fallback` | `/other` Host `any.example` | 200 `A:/other` | 200 `A:/other` | yes |
| `map_vip` | `/x` Host `vip.example.com` | 200 `B:/x` | 200 `B:/x` | yes |
| `map_free` | `/x` Host `other.example.com` | 200 `A:/x` | 200 `A:/x` | yes |
| `header` | `/x` Host `any.example` | 200 `A:/x`, `X-Color: blue` | 200 `A:/x`, `X-Color: blue` | yes |
| `rewrite_exact` | `/old` Host `any.example` | 200 `D:/new` | 200 `D:/new` | yes |
| `rewrite_prefix` | `/old/x` Host `any.example` | 200 `D:/old/x` | 200 `D:/new/x` | **no (declared)** |

**8 of 9 equal.** The ninth is the documented limitation of C-08: EQProxy has
no exact-path rewrite, so the importer emits `path_prefix = "/old"` and
`/old/x` is rewritten too; Caddy leaves `/old/x` untouched. The report already
marks this as `review`; the differential confirms the exact divergence.

## Non-comparable, declared

- **Static site** (`:28084 { root * /srv; file_server }`): Caddy serves files;
  EQProxy has no static file server (ADR-0056) and the importer rejects the
  site without partial TOML. It is in the versioned Caddyfile but not in the
  EQProxy configuration; comparing it would be false equivalence.
- **TLS/ACME**: not in this fixture (C-10 rejects those forms by design).

## Reproduce

1. Build the binary from the source archive:
   `docker run --rm -v src:/src -v target:/target -e CARGO_TARGET_DIR=/target -w /src rust:1.100-bookworm cargo build --release -p eqproxy-cli`.
2. Start four labeled origins on `19000…19003` (body `LABEL:path`, header
   `X-Origin`), the Caddy container with the versioned Caddyfile and EQProxy
   with `eqproxy.toml`.
3. Send the nine requests to both sides and compare status, `Location`, body,
   `X-Origin` and `X-Color`. The raw result is
   [results.json](v0102-caddy-differential/results.json) and
   [results.md](v0102-caddy-differential/results.md).

**Limits:** one host and one architecture (`linux/amd64`), Caddy v2.11.9,
cleartext HTTP, no ACME/TLS and no static files. This is the C-13 differential
for the importer subset; it is not a benchmark and does not claim Caddy
parity outside that subset.
