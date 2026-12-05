# Informe de conversión Traefik → EQProxy

- Entrada: `/tmp/tmp.0eu6VpZqeF/dynamic.yaml`
- Salida: `/tmp/trf-out-amd64/imported.toml`
- Listeners generados: **1** · Backends generados: **3**
- Directivas leídas: **11** · clasificadas: **11** — convertidas **10** · con degradación **0** · con aviso **1** · rechazadas **0**

«Nunca se descarta en silencio»: cada directiva del origen aparece abajo. «Con degradación» son directivas que sí están en el TOML pero con menos seguridad que la que declaraba el origen; junto con «con aviso» forman la columna «revisar». El fichero generado se ha parseado y validado con el propio parser de EQProxy (`schema_version = 1`) antes de escribirlo. La conversión es estática: no se ha ejecutado nada de la configuración de origen ni se ha medido tráfico.

## Conversión generada

| listener | escucha | modo | backend | TLS |
|---|---|---|---|---|
| `traefik_web` | 0.0.0.0:53637 | http | — | no |

| backend | servidores (peso) | balance | health check | PROXY | TLS backend |
|---|---|---|---|---|---|
| `traefik_a` | 127.0.0.1:37809 (1) | roundrobin | — | none | no |
| `traefik_b` | 127.0.0.1:39715 (1) | roundrobin | — | none | no |
| `traefik_weighted` | 127.0.0.1:37809 (3), 127.0.0.1:39715 (1) | roundrobin | — | none | no |

## Detalle de la clasificación

### ❌ no traducible (0)


### ⛔ rechazado (sin equivalente en EQProxy) (0)


### ⚠️ convertido con degradación (revisar) (0)


### ⚠️ revisar (0)


### ℹ️ informativo (1)

- `headers fusionados` — *http.routers.api*: 4 middlewares `headers` del router fusionados: se conservan las claves distintas y la última gana en conflicto; el informe lo registra (T-07)

### ✅ convertido (10)

- `middlewares.def.headers` — *http.middlewares.def*: cabeceras de petición
- `routers.weighted` — *http.routers.weighted*: regla `Host(`trf.example`) && PathPrefix(`/w`)` con prioridad 30; servicio `weighted` (2 servidor(es)); cadena de 1 middleware(s)
- `middlewares.def.headers` — *http.middlewares.def*: cabeceras de petición
- `middlewares.def.headers` — *http.middlewares.def*: cabeceras de petición
- `middlewares.strip.stripPrefix` — *http.middlewares.strip*: reescritura de prefijo del router (stripPrefix/addPrefix)
- `middlewares.h1.headers` — *http.middlewares.h1*: cabeceras de respuesta
- `middlewares.h2.headers` — *http.middlewares.h2*: cabeceras de respuesta
- `routers.api` — *http.routers.api*: regla `Host(`trf.example`) && PathPrefix(`/api`)` con prioridad 20; servicio `a` (1 servidor(es)); cadena de 5 middleware(s)
- `middlewares.def.headers` — *http.middlewares.def*: cabeceras de petición
- `routers.fallback` — *http.routers.fallback*: regla `Host(`trf.example`)` con prioridad 1; servicio `b` (1 servidor(es)); cadena de 1 middleware(s)

## Qué no se ha traducido

Ninguna: todas las directivas del origen tienen destino o son informativas.

## Siguiente paso

1. `eqproxy config validate --config <salida>` — el mismo gate que usa el binario.
2. Leer las secciones «revisar» y «rechazado» de arriba y corregir a mano lo que falte.
3. `eqproxy config diff --help` para comparar con la configuración actual antes de `config apply`.
