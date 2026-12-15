# Informe de conversión ingress-nginx → EQProxy

- Entrada: `/tmp/rw-bundle.yaml`
- Salida: `docs/evidence/v0103-i07/rewrite-focused.toml`
- Listeners generados: **1** · Backends generados: **1**
- Directivas leídas: **5** · clasificadas: **5** — convertidas **2** · con degradación **0** · con aviso **3** · rechazadas **0**

«Nunca se descarta en silencio»: cada directiva del origen aparece abajo. «Con degradación» son directivas que sí están en el TOML pero con menos seguridad que la que declaraba el origen; junto con «con aviso» forman la columna «revisar». El fichero generado se ha parseado y validado con el propio parser de EQProxy (`schema_version = 1`) antes de escribirlo. La conversión es estática: no se ha ejecutado nada de la configuración de origen ni se ha medido tráfico.

## Conversión generada

| listener | escucha | modo | backend | TLS |
|---|---|---|---|---|
| `ingress_0_0_0_0_80` | 0.0.0.0:80 | http | `api_8080` | no |

| backend | servidores (peso) | balance | health check | PROXY | TLS backend |
|---|---|---|---|---|---|
| `api_8080` | api.i07r.svc.cluster.local:8080 (1) | roundrobin | — | none | no |

## Detalle de la clasificación

### ❌ no traducible (0)


### ⛔ rechazado (sin equivalente en EQProxy) (0)


### ⚠️ convertido con degradación (revisar) (0)


### ⚠️ revisar (2)

- `kubectl.kubernetes.io/last-applied-configuration: {"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"annotations":{"nginx.ingress.kubernetes.io/rewrite-target":"/v2"},"name":"rewrite-subpath","namespace":"i07r"},"spec":{"ingressClassName":"nginx","rules":[{"host":"rewrite.i07r.test","http":{"paths":[{"backend":{"service":{"name":"api","port":{"number":8080}}},"path":"/api","pathType":"Prefix"}]}}]}}` — *Ingress i07r/rewrite-subpath*: anotación con prefijo ajeno «kubectl.kubernetes.io/last-applied-configuration»: no es ingress-nginx, no se interpreta ni se convierte
- `Service api:8080` — *Ingress i07r/rewrite-subpath*: sin Endpoints en el manifiesto: se usa el nombre DNS «api.i07r.svc.cluster.local:8080» (EQProxy lo re-resuelve en caliente)

### ℹ️ informativo (1)

- `nginx.ingress.kubernetes.io/rewrite-target: /v2` — *Ingress i07r/rewrite-subpath*: reescritura de ruta completa «/v2» (descarta el sufijo, como ingress-nginx)

### ✅ convertido (2)

- `path /api → api:8080` — *Ingress i07r/rewrite-subpath*: regla host rewrite.i07r.test → backend «api_8080»
- `0.0.0.0:80` — *listener*: listener «ingress_0_0_0_0_80» con 1 reglas host+path

## Qué no se ha traducido

Ninguna: todas las directivas del origen tienen destino o son informativas.

## Siguiente paso

1. `eqproxy config validate --config <salida>` — el mismo gate que usa el binario.
2. Leer las secciones «revisar» y «rechazado» de arriba y corregir a mano lo que falte.
3. `eqproxy config diff --help` para comparar con la configuración actual antes de `config apply`.
