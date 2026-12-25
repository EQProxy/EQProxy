# Informe de conversión Traefik → EQProxy

- Entrada: `/var/folders/7z/2dgl35v966d7hs3w_jbg8klr0000gn/T/eqproxy-sticky-n00ky7ds/dynamic-eq.yaml`
- Salida: `/var/folders/7z/2dgl35v966d7hs3w_jbg8klr0000gn/T/eqproxy-sticky-n00ky7ds/eq.toml`
- Listeners generados: **1** · Backends generados: **1**
- Directivas leídas: **2** · clasificadas: **2** — convertidas **2** · con degradación **0** · con aviso **0** · rechazadas **0** · ignoradas **0**
- Notas/diagnósticos emitidos: **2** (varias notas de una misma directiva no se suman a las leídas)
- Tiempo del informe: **0.009 ms** (reloj monotónico: desde el inicio de `render` hasta justo antes de sustituir esta cifra; no incluye parseo, validación, TOML, sustitución de rutas ni escritura)
- Suma de categorías: **2** = leídas **2** (convertidas + revisadas + rechazadas + ignoradas)

«Nunca se descarta en silencio»: cada directiva del origen aparece abajo. «Con degradación» son directivas que sí están en el TOML pero con menos seguridad que la que declaraba el origen; junto con «con aviso» forman la columna «revisar». El fichero generado se ha parseado y validado con el propio parser de EQProxy (`schema_version = 1`) antes de escribirlo. La conversión es estática: no se ha ejecutado nada de la configuración de origen ni se ha medido tráfico.

## Conversión generada

| listener | escucha | modo | backend | TLS |
|---|---|---|---|---|
| `traefik_web` | 0.0.0.0:57411 | http | — | no |

| backend | servidores (peso) | balance | health check | PROXY | TLS backend |
|---|---|---|---|---|---|
| `traefik_sticky` | 127.0.0.1:57407 (1), 127.0.0.1:57408 (1) | roundrobin | HTTP 1s/500ms/fall 3/rise 2 /health | none | no |

## Detalle de la clasificación

### ❌ no traducible (0)


### ⛔ rechazado (sin equivalente en EQProxy) (0)


### ⚠️ convertido con degradación (revisar) (0)


### ⚠️ revisar (0)


### ℹ️ informativo (0)


### ✅ convertido (2)

- `services.sticky.loadBalancer.sticky` — *http.services.sticky*: afinidad por cookie `eqstick`
- `routers.s` — *http.routers.s*: regla `Host(`h.example`) && PathPrefix(`/s`)` con prioridad 20; servicio `sticky` (2 servidor(es)); cadena de 0 middleware(s)

## Qué no se ha traducido

Ninguna: todas las directivas del origen tienen destino o son informativas.

## Siguiente paso

1. `eqproxy config validate --config <salida>` — el mismo gate que usa el binario.
2. Leer las secciones «revisar» y «rechazado» de arriba y corregir a mano lo que falte.
3. `eqproxy config diff --help` para comparar con la configuración actual antes de `config apply`.
