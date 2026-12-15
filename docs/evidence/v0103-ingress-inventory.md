# I-01 — ingress-nginx annotation inventory (117 keys)

Status: **CLOSED** for the inventory scope; I-02 remains pending.

## Pinned source

- Repository: `kubernetes/ingress-nginx`
- Commit: `dbb11b92ddb77bee9c35e462479129354c84f939`
- Document: `docs/user-guide/nginx-configuration/annotations.md`
- SHA-256 of the document: `accd1f546187c8f0d997a53024549a207050c9a83c2cf9484a15a59e42810e46`
- Extraction: first `nginx.ingress.kubernetes.io/<key>` link on each Markdown
  table row. **117 table rows = 117 unique keys**; prose mentions are excluded.
- The upstream project was archived on 24 March 2026
  (<https://github.com/kubernetes/ingress-nginx>).

The separate frozen reference is
[`eqproxy-config/tests/fixtures/ingress-nginx-annotations-117.txt`](../../eqproxy-config/tests/fixtures/ingress-nginx-annotations-117.txt);
the registry is
[`eqproxy-config/src/import/ingress_annotations.tsv`](../../eqproxy-config/src/import/ingress_annotations.tsv).

## Generated artefacts

- Published table: [`docs/ingress-nginx-annotations.md`](../ingress-nginx-annotations.md)
- Regenerate: `EQPROXY_UPDATE_INGRESS_TABLE=1 cargo test -p eqproxy-config ingress_inventory_table_is_current`
- Test: `cargo test -p eqproxy-config ingress_inventory_table_is_current`
  fails if the published file differs from the registry.

Counts after I-02 corrected the effective verdicts: **6 convertidas**, **103
revisar**, **8 rechazadas**, **0 ignoradas a propósito**. The four categories
are present in the registry type; no official key is silently omitted.
`rechazada` covers `ssl-passthrough`, `use-regex`, `rewrite-target` and the
five official snippets; see the [I-02 evidence](v0103-i02-snippets-regex.md)
for the host-wide regex rule and the fail-closed 503. No official key is a pure
no-op in the importer, so `ignorada a propósito` is **0**; the category is
implemented and a future key can use it without changing the machinery.

## Importer behaviour checked

`ssl-passthrough: "true"` still omits the Ingress, but the loop now diagnoses
**every** annotation on it (previously a `continue` hid them). A manifest with
only an omitted Ingress returns exit `1` **and still carries the generated
report** through `ImportError::report`; the CLI writes it to `--report`.

Foreign prefixes are no longer stripped into bare ingress-nginx keys: they are
reported as `prefijo ajeno`. Unknown keys under the ingress-nginx prefix are
reported as `anotación desconocida`, never as official. Contexts use
`Ingress <namespace>/<name>`, so equal keys in two namespaces keep two rows.

The `annotation` fallback now reads the same registry:
`convertida`→review diagnostic if a branch forgot to emit, `revisar`→review,
`rechazada`→gap, `ignorada`→info. The table is not a decorative list.

## Commands and results

```text
python3 extraction from the pinned document:
  rows=117 unique=117
  sha256=accd1f546187c8f0d997a53024549a207050c9a83c2cf9484a15a59e42810e46

cargo test -p eqproxy-config import
  156 passed, 0 failed

cargo test -p eqproxy-config --lib import::ingress_inventory
  3 passed, 0 failed

cargo test -p eqproxy-config --lib import::ingress
  14 passed, 0 failed

cargo test -p eqproxy-cli --test cli_e2e import
  23 passed, 0 failed

eqproxy config import --from ingress --input /tmp/i01-clean.yaml \
  --output /tmp/i01-clean.toml --report /tmp/i01-clean.md
  exit 2: 4 converted, 0 degraded, 3 with notes, 1 rejected
  eqproxy config validate --config /tmp/i01-clean.toml
  config OK: 1 listener(s), 1 backend(s)

eqproxy config import (only ssl-passthrough Ingress)
  exit 2 after I-02: report written, no TOML written; names
  ssl-passthrough and the omitted Ingress's other annotations
```

`cargo fmt --all -- --check`, `git diff --check` and focused Clippy on
`eqproxy-config` and `eqproxy-cli` (`-D warnings`) are green.

## Architecture runs

Both binaries were built natively from the same tree and executed on the real
manifests:

| Host | Arch | Binary SHA-256 | Representative import | Only `ssl-passthrough` |
|---|---|---|---|---|
| Netcup | amd64 | `0cb23d92d810331ffe9cf78723c6994d999c770aa3a00ff6dde4b264344d67ac` | exit `2`, TOML valid, report written | exit `2`, report written, no TOML |
| Oracle | arm64 | `e316a35d2619c1284dbca1633ab9bf485704fcd682b3b9548cd2fc9625d964d0` | exit `2`, TOML valid, report written | exit `2`, report written, no TOML |

The representative clean import reported `4 converted, 0 degraded, 3 with
notes, 1 rejected`; `config validate` answered `config OK: 1 listener(s), 1
backend(s)`. (The earlier `configuration-snippet` fixture is now an I-02
rejection, so it is no longer used as the I-01 representative.)
The omitted-only manifest exits `2` and writes the report (no TOML), naming
`ssl-passthrough` and the other annotation on the omitted Ingress.

## Limitations after I-02

- The five official snippets are now **rechazadas** and the host is fail-closed
  with a local 503; `http-snippet` and `location-snippet` are covered by the
  importer but are not part of the 117-row official snapshot.
- `ssl-passthrough` is rejected by omitting the Ingress, not by a partial
  route; there is no SNI-routing equivalent (I-06).
- `use-regex` and any `rewrite-target` now reject **all routes of the host**
  and leave a fail-closed 503; regex/rewrite parity remains I-07.
- The inventory covers annotations, not the 183 ingress-nginx ConfigMap keys
  (I-04).
