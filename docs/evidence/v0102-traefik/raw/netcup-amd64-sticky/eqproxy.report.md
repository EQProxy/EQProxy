# Informe de conversión Traefik → EQProxy

- Entrada: `/tmp/stick-e8zwnzmx/dynamic.yaml`
- Salida: `/tmp/stick-e8zwnzmx/eq.toml`
- Listeners generados: **1** · Backends generados: **2**
- Directivas leídas: **3** · clasificadas: **3** — convertidas **3** · con degradación **0** · con aviso **0** · rechazadas **0**

«Nunca se descarta en silencio»: cada directiva del origen aparece abajo. «Con degradación» son directivas que sí están en el TOML pero con menos seguridad que la que declaraba el origen; junto con «con aviso» forman la columna «revisar». El fichero generado se ha parseado y validado con el propio parser de EQProxy (`schema_version = 1`) antes de escribirlo. La conversión es estática: no se ha ejecutado nada de la configuración de origen ni se ha medido tráfico.

## Conversión generada

| listener | escucha | modo | backend | TLS |
|---|---|---|---|---|
| `traefik_web` | 0.0.0.0:53819 | http | — | no |

| backend | servidores (peso) | balance | health check | PROXY | TLS backend |
|---|---|---|---|---|---|
| `traefik_sticky` | 127.0.0.1:44171 (1), 127.0.0.1:42453 (1) | roundrobin | HTTP 1s/500ms/fall 3/rise 2 /health | none | no |
| `traefik_weighted` | 127.0.0.1:44171 (3), 127.0.0.1:42453 (1) | roundrobin | HTTP 1s/500ms/fall 3/rise 2 /health | none | no |

## Detalle de la clasificación

### ❌ no traducible (0)


### ⛔ rechazado (sin equivalente en EQProxy) (0)


### ⚠️ convertido con degradación (revisar) (0)


### ⚠️ revisar (0)


### ℹ️ informativo (0)


### ✅ convertido (3)

- `routers.w` — *http.routers.w*: regla `Host(`h.example`) && PathPrefix(`/w`)` con prioridad 30; servicio `weighted` (2 servidor(es)); cadena de 0 middleware(s)
- `services.sticky.loadBalancer.sticky` — *http.services.sticky*: afinidad por cookie `eqstick`
- `routers.s` — *http.routers.s*: regla `Host(`h.example`) && PathPrefix(`/s`)` con prioridad 20; servicio `sticky` (2 servidor(es)); cadena de 0 middleware(s)

## Qué no se ha traducido

Ninguna: todas las directivas del origen tienen destino o son informativas.

## Siguiente paso

1. `eqproxy config validate --config <salida>` — el mismo gate que usa el binario.
2. Leer las secciones «revisar» y «rechazado» de arriba y corregir a mano lo que falte.
3. `eqproxy config diff --help` para comparar con la configuración actual antes de `config apply`.
