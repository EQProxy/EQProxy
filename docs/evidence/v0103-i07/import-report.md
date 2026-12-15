# Informe de conversión ingress-nginx → EQProxy

- Entrada: `/tmp/i07-lab/kubectl-ingress.yaml`
- Salida: `/tmp/i07-lab/eqproxy.toml`
- Listeners generados: **1** · Backends generados: **3**
- Directivas leídas: **12** · clasificadas: **12** — convertidas **4** · con degradación **0** · con aviso **8** · rechazadas **0**

«Nunca se descarta en silencio»: cada directiva del origen aparece abajo. «Con degradación» son directivas que sí están en el TOML pero con menos seguridad que la que declaraba el origen; junto con «con aviso» forman la columna «revisar». El fichero generado se ha parseado y validado con el propio parser de EQProxy (`schema_version = 1`) antes de escribirlo. La conversión es estática: no se ha ejecutado nada de la configuración de origen ni se ha medido tráfico.

## Conversión generada

| listener | escucha | modo | backend | TLS |
|---|---|---|---|---|
| `ingress_0_0_0_0_80` | 0.0.0.0:80 | http | `default_8080` | no |

| backend | servidores (peso) | balance | health check | PROXY | TLS backend |
|---|---|---|---|---|---|
| `api_8080` | api.i07.svc.cluster.local:8080 (1) | roundrobin | — | none | no |
| `api_8080_2` | api.i07.svc.cluster.local:8080 (1) | roundrobin | — | none | no |
| `default_8080` | default.i07.svc.cluster.local:8080 (1) | roundrobin | — | none | no |

## Detalle de la clasificación

### ❌ no traducible (0)


### ⛔ rechazado (sin equivalente en EQProxy) (0)


### ⚠️ convertido con degradación (revisar) (0)


### ⚠️ revisar (6)

- `kubectl.kubernetes.io/last-applied-configuration: {"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"annotations":{"nginx.ingress.kubernetes.io/rewrite-target":"/v2"},"name":"api-rewrite","namespace":"i07"},"spec":{"ingressClassName":"nginx","rules":[{"host":"app.i07.test","http":{"paths":[{"backend":{"service":{"name":"api","port":{"number":8080}}},"path":"/api","pathType":"Prefix"}]}}]}}` — *Ingress i07/api-rewrite*: anotación con prefijo ajeno «kubectl.kubernetes.io/last-applied-configuration»: no es ingress-nginx, no se interpreta ni se convierte
- `Service api:8080` — *Ingress i07/api-rewrite*: sin Endpoints en el manifiesto: se usa el nombre DNS «api.i07.svc.cluster.local:8080» (EQProxy lo re-resuelve en caliente)
- `kubectl.kubernetes.io/last-applied-configuration: {"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"annotations":{},"name":"health-default","namespace":"i07"},"spec":{"ingressClassName":"nginx","rules":[{"host":"app.i07.test","http":{"paths":[{"backend":{"service":{"name":"default","port":{"number":8080}}},"path":"/health","pathType":"Prefix"}]}}]}}` — *Ingress i07/health-default*: anotación con prefijo ajeno «kubectl.kubernetes.io/last-applied-configuration»: no es ingress-nginx, no se interpreta ni se convierte
- `Service default:8080` — *Ingress i07/health-default*: sin Endpoints en el manifiesto: se usa el nombre DNS «default.i07.svc.cluster.local:8080» (EQProxy lo re-resuelve en caliente)
- `kubectl.kubernetes.io/last-applied-configuration: {"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"annotations":{"nginx.ingress.kubernetes.io/permanent-redirect":"https://example.test/target"},"name":"other-redirect","namespace":"i07"},"spec":{"ingressClassName":"nginx","rules":[{"host":"other.i07.test","http":{"paths":[{"backend":{"service":{"name":"api","port":{"number":8080}}},"path":"/","pathType":"Prefix"}]}}]}}` — *Ingress i07/other-redirect*: anotación con prefijo ajeno «kubectl.kubernetes.io/last-applied-configuration»: no es ingress-nginx, no se interpreta ni se convierte
- `Service api:8080` — *Ingress i07/other-redirect*: sin Endpoints en el manifiesto: se usa el nombre DNS «api.i07.svc.cluster.local:8080» (EQProxy lo re-resuelve en caliente)

### ℹ️ informativo (2)

- `nginx.ingress.kubernetes.io/rewrite-target: /v2` — *Ingress i07/api-rewrite*: reescritura literal de prefijo «/v2»
- `nginx.ingress.kubernetes.io/permanent-redirect: https://example.test/target` — *Ingress i07/other-redirect*: redirección permanente 301 con Location literal

### ✅ convertido (4)

- `path /api → api:8080` — *Ingress i07/api-rewrite*: regla host app.i07.test → backend «api_8080»
- `path /health → default:8080` — *Ingress i07/health-default*: regla host app.i07.test → backend «default_8080»
- `path / → api:8080` — *Ingress i07/other-redirect*: regla host other.i07.test → backend «api_8080_2»
- `0.0.0.0:80` — *listener*: listener «ingress_0_0_0_0_80» con 3 reglas host+path

## Qué no se ha traducido

Ninguna: todas las directivas del origen tienen destino o son informativas.

## Siguiente paso

1. `eqproxy config validate --config <salida>` — el mismo gate que usa el binario.
2. Leer las secciones «revisar» y «rechazado» de arriba y corregir a mano lo que falte.
3. `eqproxy config diff --help` para comparar con la configuración actual antes de `config apply`.
