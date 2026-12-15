# Informe de conversión ingress-nginx → EQProxy


> **Frontera Kubernetes:** EQProxy importa objetos desde ficheros. No es un controller: no observa la API, no hace `watch` ni reconcilia Ingress. Cuando cambien los objetos, vuelva a exportar, importar, revisar este informe, validar y recargar el proceso (`SIGHUP` o el mecanismo de su servicio); no hay actualización automática.

- Entrada: `/tmp/capture.yaml`
- Salida: `/tmp/i09-ok.toml`
- Listeners generados: **1** · Backends generados: **1**
- Directivas leídas: **5** · clasificadas: **5** — convertidas **2** · con degradación **0** · con aviso **3** · rechazadas **0**

«Nunca se descarta en silencio»: cada directiva del origen aparece abajo. «Con degradación» son directivas que sí están en el TOML pero con menos seguridad que la que declaraba el origen; junto con «con aviso» forman la columna «revisar». El fichero generado se ha parseado y validado con el propio parser de EQProxy (`schema_version = 1`) antes de escribirlo. La conversión es estática: no se ha ejecutado nada de la configuración de origen ni se ha medido tráfico.

## Conversión generada

| listener | escucha | modo | backend | TLS |
|---|---|---|---|---|
| `ingress_0_0_0_0_80` | 0.0.0.0:80 | http | `web_8080` | no |

| backend | servidores (peso) | balance | health check | PROXY | TLS backend |
|---|---|---|---|---|---|
| `web_8080` | web.capture.svc.cluster.local:8080 (1) | roundrobin | — | none | no |

## Detalle de la clasificación

### ❌ no traducible (0)


### ⛔ rechazado (sin equivalente en EQProxy) (0)


### ⚠️ convertido con degradación (revisar) (0)


### ⚠️ revisar (1)

- `Service web:8080` — *Ingress capture/capture*: sin Endpoints en el manifiesto: se usa el nombre DNS «web.capture.svc.cluster.local:8080» (EQProxy lo re-resuelve en caliente)

### ℹ️ informativo (2)

- `nginx.ingress.kubernetes.io/use-regex: true` — *Ingress capture/capture*: regex activa para todas las rutas del host; path_regex case-insensitive
- `nginx.ingress.kubernetes.io/rewrite-target: /$2` — *Ingress capture/capture*: reescritura regex con capturas; requiere use-regex y path_regex

### ✅ convertido (2)

- `path /api(/|$)(.*) → web:8080` — *Ingress capture/capture*: regla host capture.example.test → backend «web_8080»
- `0.0.0.0:80` — *listener*: listener «ingress_0_0_0_0_80» con 1 reglas host+path

## Qué no se ha traducido

Ninguna: todas las directivas del origen tienen destino o son informativas.

## Siguiente paso

1. `eqproxy config validate --config <salida>` — el mismo gate que usa el binario.
2. Leer las secciones «revisar» y «rechazado» de arriba y corregir a mano lo que falte.
3. `eqproxy config diff --help` para comparar con la configuración actual antes de `config apply`.
