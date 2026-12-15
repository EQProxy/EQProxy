# I-07 journey final — 9/9 iguales

Controller ingress-nginx 1.13.3 (kind v1.33.1), export real de 6 Ingress/4 hosts, import `imported-final.toml`. EQProxy 0.10.2 release local `6b81ed78e5f6f733064b88b681c2bcb45134d2a184a68a6807c0f63e9423f870`. Controller con `--default-backend-service=i07/api`; import usa `api` como fallback. Backends por port-forward.

| caso | host | URI | nginx | EQProxy | igual |
|---|---|---|---|---|---|
| rewrite_exact | app.i07.test | `/api` | 200 | 200 | sí |
| rewrite_query | app.i07.test | `/api?x=1` | 200 | 200 | sí |
| overlap_users | app.i07.test | `/api/users?x=1` | 200 | 200 | sí |
| health_default | app.i07.test | `/health` | 200 | 200 | sí |
| capture_case | capture.i07.test | `/API/users?x=1` | 200 | 200 | sí |
| capture_lower | capture.i07.test | `/api/users?x=1` | 200 | 200 | sí |
| independent_host | independent.i07.test | `/` | 200 | 200 | sí |
| redirect_permanent | other.i07.test | `/anything?q=2` | 301 | 301 | sí |
| unknown_host_default | missing.i07.test | `/unknown` | 200 | 200 | sí |

## 301

body sha256 nginx `9e17cb15dd75bbbd5dbb984eda674863c3b10ab72613cf8a39a00c3e11a8492a` = EQProxy `9e17cb15dd75bbbd5dbb984eda674863c3b10ab72613cf8a39a00c3e11a8492a`; content-type `text/html`; Location `https://example.test/target`.

Los 9 casos incluyen rewrite literal, query, ruta solapada `/api/users` (gana la regla más específica), captura con mayúsculas, host independiente, default y 301.
