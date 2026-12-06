# EQProxy documentation

**Current release: v0.10.2** (2026-12-06) —
[release record](release-0.10.2.md) ·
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
| [converters.md](converters.md) | How to read the `config import` report |
| [equivalences.md](equivalences.md) | Native filters and their EQProxy mapping |
| [production-verdict.md](production-verdict.md) | Executed vs. still unproven for the current release |
| [public-deployment.md](public-deployment.md) | Public IP checklist and the safe default-404 demo |
| [caddy-migration.md](caddy-migration.md) | From Caddy to EQProxy: the four differences and the migration loop |
| [traefik-migration.md](traefik-migration.md) | From Traefik to EQProxy: rules, priorities, middlewares, labels and `@file`/`@docker` |
| [acme.md](acme.md) | Integrated ACME: HTTP-01, TLS-ALPN-01, DNS-01 providers, persistence and hot renewal |
| [rust-audit-runbook.md](rust-audit-runbook.md) | Static-audit gate procedure |
| [adr/](adr/) | One design decision per file |
| [evidence/](evidence/) | The raw runs behind every number |

## Release records

Newest first. Each page is kept as published; later releases do not rewrite it.

| Version | Date | Record |
|---|---|---|
| **v0.10.2** | 2026-12-06 | [release-0.10.2.md](release-0.10.2.md) — **current** |
| v0.10.1 | 2026-11-28 | [release-0.10.1.md](release-0.10.1.md) |
| v0.10.0 | 2026-11-16 | [release-0.10.0.md](release-0.10.0.md) |
| v0.9.5 | 2026-11-11 | [release-0.9.5.md](release-0.9.5.md) |
| v0.9.4 | 2026-11-08 | [release-0.9.4.md](release-0.9.4.md) · [runbook](release-0.9.4-runbook.md) |
| v0.9.2 | 2026-11-06 | [release-0.9.2.md](release-0.9.2.md) |
| v0.9.1 | 2026-11-01 | [release-0.9.1.md](release-0.9.1.md) |
| v0.8.5 | 2026-10-31 | [release-0.8.5.md](release-0.8.5.md) |

The short, user-facing notes of the current release are in
[release-notes/v0.10.2.md](release-notes/v0.10.2.md); the full record is
[CHANGELOG.md](../CHANGELOG.md).
