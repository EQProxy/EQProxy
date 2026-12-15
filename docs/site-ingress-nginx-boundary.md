# Site content draft — Kubernetes boundary (ingress-nginx)

**Status: APPLIED TO SOURCE, NOT PUBLISHED.**
Source: `/Volumes/Lexar/Cursor/Web ExyonQ/site/docs/eqproxy/migration/04-ingress-nginx.md`.
Target page: <https://eqproxy.dev/migration/ingress-nginx/>, immediately after
the opening paragraph ("An Ingress is a routing table…"). The block was inserted
into that source and `site/tools/build-docs.py` generated
`site/dist-docs/eqproxy.dev/migration/ingress-nginx/index.html`; the generated
line contains the declaration. Nothing was deployed.

The live page already says "reads the object statically (no API server)" and
lists "Objects that require watching the API server" under *What is rejected*.
This draft makes the boundary explicit without changing the claim.

## Block to insert

```markdown
> **EQProxy is not a Kubernetes controller.** It imports ingress-nginx objects
> from a file; it does not watch the API server or reconcile an Ingress when
> the object changes. Running EQProxy inside Kubernetes is supported, but after
> a change the operator exports the objects again, imports them, reads the
> report, validates and reloads the process (`SIGHUP` or the service manager's
> mechanism). There is no automatic update, service discovery or Gateway API
> integration implied by the importer.
```

## Verification

- Source edited: `04-ingress-nginx.md`.
- `python3 site/tools/build-docs.py` → 40 pages; generated HTML at
  `site/dist-docs/eqproxy.dev/migration/ingress-nginx/index.html:208`.
- Live `eqproxy.dev` is **not** updated: this change is local and unpublished.
