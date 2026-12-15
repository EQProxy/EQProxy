# I-07 journey — ingress-nginx 1.13.3 vs EQProxy 0.10.3

Clúster kind aislado `kind-eqproxy-i07`; controller `registry.k8s.io/ingress-nginx/controller:v1.13.3@sha256:1b044f6dcac3afbb59e05d98463f1dec6f3d3fb99940bc12ca5d80270358e3bd`.
Export real: `kubectl get ingress -A -o yaml` (`kind: List`, 3 Ingress, 2 hosts); Services/Endpoints aparte. Backends HTTP reales nginx 1.27-alpine; fallback `--default-backend-service=i07/default`.
Binario EQProxy release: `447be371b3e8c3da9d4bb24d93a326d9aeec2542a6f306b40b0d0f62d92fb17a` (macOS arm64).

| Caso | Host | Ruta | nginx | EQProxy | Igual |
|---|---|---|---|---|---|
| rewrite_query | `app.i07.test` | `/api?x=1` | `200` x-backend=api | `200` x-backend=api | sí |
| rewrite_exact | `app.i07.test` | `/api` | `200` x-backend=api | `200` x-backend=api | sí |
| health_default | `app.i07.test` | `/health` | `200` x-backend=default | `200` x-backend=default | sí |
| redirect_permanent | `other.i07.test` | `/anything?q=2` | `301` `https://example.test/target` | `301` `https://example.test/target` | **no** |
| unknown_host_default | `missing.i07.test` | `/unknown` | `200` x-backend=default | `200` x-backend=default | sí |

- `redirect_permanent`: mismo 301 y `Location`; nginx añade body HTML, EQProxy responde body vacío `text/plain`. No hay backend implicado.
- `rewrite_query` (`/api?x=1`) y `rewrite_exact` (`/api`): idénticos. La variante con sufijo `/api/users` **no** es equivalente y no se usa en la journey.

`all_equal`: **False** (4/5 idénticos; la única diferencia es el body del 301).
