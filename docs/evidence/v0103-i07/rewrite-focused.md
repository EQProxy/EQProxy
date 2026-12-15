# I-07 — comprobación focalizada de rewrite de subruta

Un solo Ingress `rewrite.i07r.test` con `rewrite-target: "/v2"` y path `/api`,
sin la regla solapada `/api/users` que usaba la journey principal para probar la
selección de ruta. Petición `GET /api/users?x=1`:

| Lado | Estado | Cuerpo del backend |
|---|---|---|
| ingress-nginx 1.13.3 (kind 1.33.1) | 200 | `backend=api path=/v2?x=1` |
| EQProxy release `6b81ed78…` | 200 | `backend=api path=/v2?x=1` |

SHA-256 del cuerpo en ambos: `445be5b66c8f1998b69654ab381fe9f2535d637b91a26c39ebe304292c9cca1a`.
Export real: `rewrite-focused-bundle.yaml`; TOML importado:
`rewrite-focused.toml` (`rewrite = { path_replace = "/v2" }`). Esta prueba es
separada de la journey 9/9 y no la sustituye.
