# EQProxy documentation

**Current release: v0.10.6** (2026-12-25) —
[release record](release-0.10.6.md) ·
[production verdict](production-verdict.md) ·
[CHANGELOG](../CHANGELOG.md).

This folder holds two kinds of pages. **Reference** pages describe behaviour
that is current in `main`. **Release records** are dated snapshots of a past
cut, kept as published. A version in the title of a record — `release-0.9.1.md`,
for example — names the cut that page documents, never the version you should
install. The current artifact is the one linked above and in the root
[README](../README.md).

## Reference

| Page | Contents |
|---|---|
| [../SPEC.md](../SPEC.md) | Specified behaviour and the semantic-difference log |
| [../THREAT_MODEL.md](../THREAT_MODEL.md) | Assets, trust boundaries and non-protections |
| [semantics.md](semantics.md) | Per-feature semantics, limits and what EQProxy does **not** do |
| [parity-matrix.md](parity-matrix.md) | 120 reference rows: 11 E1 · 88 E2 · 21 E3 |
| [differential-corpus.md](differential-corpus.md) | Executable corpus of shared semantics |
| [migration/README.md](migration/README.md) | Migration matrix for the four original sources; Caddy/Traefik guides linked alongside |
| [converters.md](converters.md) | How to read the `config import` report, including I-12 occurrence counts and report time |
| [config-errors.md](config-errors.md) | Configuration error contract: `archivo:línea:columna`, field, stable codes, cause, example and `schema_version` policy |
| [config-explain.md](config-explain.md) | `config explain` (why a request went there) and `config diff --journey` (what changes for traffic) |
| [config-json.md](config-json.md) | Stable `--json` output for `config validate`, `explain`, `diff` and `import`; machine-readable schema |
| [equivalences.md](equivalences.md) | Native filters and their EQProxy mapping |
| [production-verdict.md](production-verdict.md) | Executed vs. still unproven for the current release |
| [public-deployment.md](public-deployment.md) | Public IP checklist and the safe default-404 demo |
| [haproxy-migration.md](haproxy-migration.md) | Migrating from HAProxy without a maintenance window: edit → validate → apply, keeping operational state (O-10, v0.10.5) |
| [caddy-migration.md](caddy-migration.md) | From Caddy to EQProxy: the four differences and the migration loop |
| [traefik-migration.md](traefik-migration.md) | From Traefik to EQProxy: rules, priorities, middlewares, labels and `@file`/`@docker` |
| [ingress-nginx-annotations.md](ingress-nginx-annotations.md) | 117 annotations of ingress-nginx with a generated verdict and importer conditions |
| [ingress-nginx-configmap.md](ingress-nginx-configmap.md) | 192 ConfigMap options with generated verdicts, real conversions and limits |
| [ingress-nginx-migration-guide.md](ingress-nginx-migration-guide.md) | Operator guide: inventory, import, validate, shadow, cutover, rollback and retirement |
| [evidence/v0104-diagnostics.md](evidence/v0104-diagnostics.md) | v0.10.4 (D-01…D-10): explain/diff/journeys, error contract, import trace, apply observability, static gate and audits; 2026-12-19 Linux D-09 traces (aarch64 and amd64) |
| [evidence/v0104-fuzz-lock.md](evidence/v0104-fuzz-lock.md) | v0.10.4 follow-up: fuzz workspace lock refreshed to the Wasmtime 50.0.5 set, effective versions and checks |
| [evidence/v0105-operate-without-restart.md](evidence/v0105-operate-without-restart.md) | v0.10.5 (O-01…O-10): per-task state, literal apply latency with `--scale` on amd64/arm64, metrics/state continuity, TLS rotation, audit trail, historical 24 h PASS for `b2b4bc8c…`, the FAIL → `no_thp` fix → final 24 h PASS for `e316346d…` (RSS +2.014 %) |
| [evidence/v0105-input-coverage/README.md](evidence/v0105-input-coverage/README.md) | v0.10.5 input coverage: seven new correction fuzz targets, 30 s campaigns, real Admin/h2/h3/TLS/mTLS/ACME integration and ACME staging NOT EXECUTED |
| [evidence/v0105-importer-audit/README.md](evidence/v0105-importer-audit/README.md) | v0.10.5 importer alignment: Envoy/Caddy/Traefik/ingress-nginx matrix, real-origin tests and Traefik sticky failover |
| [evidence/v0105-workspace-versions/README.md](evidence/v0105-workspace-versions/README.md) | v0.10.5 workspace/internal dependency alignment and lockfile-only version diff |
| [evidence/v0105-release/README.md](evidence/v0105-release/README.md) | v0.10.5 failed publication attempt: Docker Scout 33 HIGH on old Wolfi base, visible GHCR candidates and preserved tag |
| [evidence/v0106-deps/README.md](evidence/v0106-deps/README.md) | v0.10.6 dependency/base/tool review: applied updates, retained runtime/TLS versions and rationale |
| [evidence/v0106-release/README.md](evidence/v0106-release/README.md) | v0.10.6 full-image Scout preflight, candidate digests, O-01 revalidation and publication evidence |
| [evidence/v0104-release/README.md](evidence/v0104-release/README.md) | v0.10.4 release evidence index: publication record, gates, asset hashes and verification |
| [evidence/v0103-i04-configmap.md](evidence/v0103-i04-configmap.md) | I-04: 192 ConfigMap rows, real body/timeout conversions and Dylint repair |
| [evidence/v0103-i05-types.md](evidence/v0103-i05-types.md) | I-05: YAML types, string validation and h2/route remanentes |
| [evidence/v0103-i06-passthrough-udp.md](evidence/v0103-i06-passthrough-udp.md) | I-06: ssl-passthrough/UDP rejection, TCP TLS alternative and H3 diagnosis |
| [evidence/v0103-i07-migration.md](evidence/v0103-i07-migration.md) | I-07 complete: 9/9 real journey with ingress-nginx 1.13.3 on macOS/Netcup/Oracle |
| [evidence/v0103-i12/README.md](evidence/v0103-i12/README.md) | I-12: occurrence counts, report time, Netcup disk read-only and fuzz aftermath |
| [ingress-nginx-snippets.md](ingress-nginx-snippets.md) | Snippet policy, conditional reload risk, webhook/version caveat and recovery order |
| [evidence/v0103-i02-snippets-regex.md](evidence/v0103-i02-snippets-regex.md) | I-02: snippets rejected with line/redaction; regex/rewrite host-wide fail-closed |
| [evidence/v0103-i03-snippet-reload.md](evidence/v0103-i03-snippet-reload.md) | I-03: conditional ingress-nginx reload risk, recovery order and audit triage |
| [acme.md](acme.md) | Integrated ACME: HTTP-01, TLS-ALPN-01, DNS-01 providers, persistence and hot renewal |
| [rust-audit-runbook.md](rust-audit-runbook.md) | Static-audit gate procedure |
| [adr/](adr/) | One design decision per file |
| [evidence/](evidence/) | The raw runs behind every number |

## Release records

Newest first. Each page is kept as published; later releases do not rewrite it.

| Version | Date | Record |
|---|---|---|
| **v0.10.6** | 2026-12-25 | [release-0.10.6.md](release-0.10.6.md) — **current** |
| v0.10.5 | 2026-12-25 | [release-0.10.5.md](release-0.10.5.md) — tag exists, publication blocked at Scout (unpublished) |
| v0.10.4 | 2026-12-18 | [release-0.10.4.md](release-0.10.4.md) |
| v0.10.3 | 2026-12-15 | [release-0.10.3.md](release-0.10.3.md) |
| v0.10.2 | 2026-12-06 | [release-0.10.2.md](release-0.10.2.md) |
| v0.10.1 | 2026-11-28 | [release-0.10.1.md](release-0.10.1.md) |
| v0.10.0 | 2026-11-16 | [release-0.10.0.md](release-0.10.0.md) |
| v0.9.5 | 2026-11-11 | [release-0.9.5.md](release-0.9.5.md) |
| v0.9.4 | 2026-11-08 | [release-0.9.4.md](release-0.9.4.md) · [runbook](release-0.9.4-runbook.md) |
| v0.9.2 | 2026-11-06 | [release-0.9.2.md](release-0.9.2.md) |
| v0.9.1 | 2026-11-01 | [release-0.9.1.md](release-0.9.1.md) |
| v0.8.5 | 2026-10-31 | [release-0.8.5.md](release-0.8.5.md) |

The short, user-facing notes of the current release are in
[release-notes/v0.10.6.md](release-notes/v0.10.6.md); the full record is
[CHANGELOG.md](../CHANGELOG.md).
