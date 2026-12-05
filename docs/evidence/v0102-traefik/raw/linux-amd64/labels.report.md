# Informe de conversión Traefik Docker labels → EQProxy

- Entrada: `/tmp/trf-inspect.json`
- Salida: `/tmp/trf-out-amd64/labels.toml`
- Listeners generados: **1** · Backends generados: **1**
- Directivas leídas: **2** · clasificadas: **2** — convertidas **2** · con degradación **0** · con aviso **0** · rechazadas **0**

«Nunca se descarta en silencio»: cada directiva del origen aparece abajo. «Con degradación» son directivas que sí están en el TOML pero con menos seguridad que la que declaraba el origen; junto con «con aviso» forman la columna «revisar». El fichero generado se ha parseado y validado con el propio parser de EQProxy (`schema_version = 1`) antes de escribirlo. La conversión es estática: no se ha ejecutado nada de la configuración de origen ni se ha medido tráfico.

## Conversión generada

| listener | escucha | modo | backend | TLS |
|---|---|---|---|---|
| `traefik_web` | 0.0.0.0:53637 | http | — | no |

| backend | servidores (peso) | balance | health check | PROXY | TLS backend |
|---|---|---|---|---|---|
| `traefik_lab` | 172.17.0.4:18080 (1) | roundrobin | — | none | no |

## Detalle de la clasificación

### ❌ no traducible (0)


### ⛔ rechazado (sin equivalente en EQProxy) (0)


### ⚠️ convertido con degradación (revisar) (0)


### ⚠️ revisar (0)


### ℹ️ informativo (0)


### ✅ convertido (2)

- `loadbalancer.server.port` — *docker labels*: puerto 18080 de la etiqueta
- `routers.lab` — *http.routers.lab*: regla `Host(`lab.example`)` con prioridad 19; servicio `lab` (1 servidor(es)); cadena de 0 middleware(s)

## Qué no se ha traducido

Ninguna: todas las directivas del origen tienen destino o son informativas.

## Siguiente paso

1. `eqproxy config validate --config <salida>` — el mismo gate que usa el binario.
2. Leer las secciones «revisar» y «rechazado» de arriba y corregir a mano lo que falte.
3. `eqproxy config diff --help` para comparar con la configuración actual antes de `config apply`.
