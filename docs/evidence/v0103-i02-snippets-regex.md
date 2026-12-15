# I-02 — snippets rejected and `use-regex`/`rewrite-target` made coherent

Status: **CLOSED** for the seven snippets, route safety and the
`use-regex`/`rewrite-target` correction; the stricter regex/rewrite cases were
later exercised end to end in I-07.

## Verdicts and registry

The single registry remains
[`eqproxy-config/src/import/ingress_annotations.tsv`](../../eqproxy-config/src/import/ingress_annotations.tsv);
the generated table is
[`docs/ingress-nginx-annotations.md`](../ingress-nginx-annotations.md).

Counts: **12 convertidas**, **99 revisar**, **6 rechazadas**, **0 ignoradas a
propósito** (117 rows; the registry also carries the non-official snippet
keys).

- The five official snippets (`auth-snippet`, `configuration-snippet`,
  `modsecurity-snippet`, `server-snippet`, `stream-snippet`) are **`rechazada`**
  and never executed; `ssl-passthrough` is the sixth rejected official key.
- `rewrite-target` is **`convertida`** for a literal target
  (`rewrite.path_replace`); a substitution with captures requires
  `use-regex: "true"` and emits `path_regex_replace`; an unsafe capture without
  that annotation rejects the host instead of silently rewriting it.
- `use-regex: "true"` is **`convertida`** to case-insensitive `path_regex`
  routes for the host (with the host-wide ordering caveat); `"false"` keeps
  literal prefixes; invalid values reject the host.
- `http-snippet` and `location-snippet` are rejected when present but are not
  rows of the official 117 snapshot; the snapshot remains exact and independent
  in `eqproxy-config/tests/fixtures/ingress-nginx-annotations-117.txt`.

## Snippet behaviour

The importer recognises the union of seven snippet annotations:

`auth-snippet`, `configuration-snippet`, `modsecurity-snippet`,
`server-snippet`, `stream-snippet`, `http-snippet`, `location-snippet`.

Each one produces a **rejected** note with:

- the full annotation key;
- `Ingress <namespace>/<name>`;
- the real source line of the key (a narrow scanner follows
  `metadata.annotations`, skips comments and block-scalar bodies, and aligns
  documents with the YAML parser);
- a bounded, redacted fragment. Lines containing credentials/authorization/
  cookies/`proxy_set_header` are replaced by `[redacted]`; the rest is capped.
  Reports can contain configuration fragments and must be protected
  accordingly. The snippet is never executed, interpreted or copied to the
  TOML.

The entire Ingress is not traversed for routes. Its explicit host(s) are
recorded as blocked for every Ingress on that host. If the Ingress has no
explicit host, the address cannot be isolated and the importer refuses the
whole listener instead of exposing a catch-all fallback.

For a blocked host the emitted TOML contains a fail-closed local rule:

```toml
[[listener.<name>.rules]]
name = "deny_..."
path_prefix = "/"
host = "blocked.example.com"
direct_response = { status = 503 }
```

No route of that host reaches a backend or the listener fallback. Independent
hosts in the same manifest keep their routes. If no usable object remains, the
CLI writes the report, writes **no TOML**, and exits **2** (the input was read
and classified; it is not an input/execution error).

`Snippet` plus `ssl-passthrough: "true"` reports both annotations and creates no
route for the omitted Ingress.

## `use-regex` / `rewrite-target` semantics

Pinned upstream evidence: <https://kubernetes.github.io/ingress-nginx/user-guide/ingress-path-matching/>
(“if the `use-regex` OR `rewrite-target` annotation is used on any Ingress for a
given host, then the case insensitive regular expression location modifier will
be enforced on ALL paths for a given host regardless of what Ingress they are
defined on”).

Applied rule (verified by the current importer tests):

| Input | Result |
|---|---|
| `use-regex: "false"`, no unsafe rewrite on the host | literal prefix route converted; informational note |
| `use-regex: "true"` | all routes of that host emitted as case-insensitive `path_regex`; report names the host-wide effect and overlapping-rule risk |
| `use-regex` invalid value | host rejected; fail-closed 503 |
| `rewrite-target` literal | `rewrite.path_replace` on the route |
| `rewrite-target` with captures and `use-regex: "true"` | `rewrite.path_regex_replace` on the host routes |
| `rewrite-target` with captures without `use-regex: "true"` | host rejected; fail-closed 503 |
| another host in the same manifest | converted independently |

The current importer does not silently drop a rejected host: the TOML contains a
deny rule for that host and independent hosts keep serving. The exact
conversion is exercised by `use_regex_changes_matching_on_the_whole_host_but_not_another_host`
and `rewrite_target_capture_is_rejected_even_without_use_regex`; the real-binary
HTTP journeys are below.

## Tests and evidence

The following use the real importer and the real binary (no mocks):

```text
cargo test -p eqproxy-config import
  169 passed, 0 failed

cargo test -p eqproxy-config --lib import::ingress
  27 passed, 0 failed

cargo test -p eqproxy-cli --test cli_e2e run_denies_the_snippet_host
  1 passed, 0 failed
cargo test -p eqproxy-cli --test cli_e2e run_serves_the_regex_host
  1 passed, 0 failed
```

`run_denies_the_snippet_host_and_keeps_the_independent_host_serving` starts the
real imported configuration and real HTTP backends: the snippet host gets
**503**, while the independent host gets **200** and the backend body.
`run_serves_the_regex_host_and_keeps_another_host_serving` does the same with a
`use-regex: "true"` host: the regex host and the independent host both get
**200**. Unit tests cover all seven snippet keys, block scalars, redaction,
comments/block bodies, two namespaces, snippet+ssl-passthrough, same-host regex
conversion, independent host, invalid `use-regex`, and rewrite-target capture
rejection.

The real-binary fixture with seven snippets and an independent Ingress exits
**2**, writes the report naming each key/line, writes a TOML containing only
the independent route and the 503 deny rule, and `config validate` accepts it.
A snippet-only manifest exits **2**, writes the report, and writes no TOML.

## Historical architecture runs

These are the I-02-era runs with their then-current binaries; they predate the
I-07 regex/rewrite support and are kept as history, not as current behavior:

| Host | Arch | Binary SHA-256 | Seven snippets + independent | Snippet-only | `use-regex` + independent |
|---|---|---|---|---|---|
| Netcup | amd64 | `0cb23d92d810331ffe9cf78723c6994d999c770aa3a00ff6dde4b264344d67ac` | exit `2`, report, TOML valid, 0 snippet residue, deny 503 | exit `2`, no TOML, report | exit `2`, TOML valid, deny 503 |
| Oracle | arm64 | `e316a35d2619c1284dbca1633ab9bf485704fcd682b3b9548cd2fc9625d964d0` | exit `2`, report, TOML valid, 0 snippet residue, deny 503 | exit `2`, no TOML, report | exit `2`, TOML valid, deny 503 |

Real HTTP on each host with a real local backend:

| Host | `Host: protected.example.com` | `Host: clean.example.com` |
|---|---|---|
| Netcup amd64 | **503** | **200**, body `clean` |
| Oracle arm64 | **503** | **200**, body `clean` |

The 503 is the fail-closed deny rule; the independent host reaches the real
backend. The regex fixture follows the same path (deny rule + independent host),
with the import exiting `2` and the TOML validating.

## Out of scope / handoff

- Full regex path translation and rewrite ordering were taken through I-07;
  see `v0103-i07-migration.md` for the real imported journey.
- `ssl-passthrough`/UDP remains I-06.
- The 183 ConfigMap keys remain I-04; snippet detection only reads
  `metadata.annotations`, so ConfigMap keys are not claimed as covered.
- No commit, push, tag or release was made for this roadmap step.
