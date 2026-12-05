# Informe de conversión Traefik → EQProxy

- Entrada: `/tmp/tmp.aBK2eMztx5/tls.yaml`
- Salida: `/tmp/trf-out-arm64/tls.toml`
- Listeners generados: **1** · Backends generados: **1**
- Directivas leídas: **8** · clasificadas: **8** — convertidas **1** · con degradación **0** · con aviso **3** · rechazadas **4**

«Nunca se descarta en silencio»: cada directiva del origen aparece abajo. «Con degradación» son directivas que sí están en el TOML pero con menos seguridad que la que declaraba el origen; junto con «con aviso» forman la columna «revisar». El fichero generado se ha parseado y validado con el propio parser de EQProxy (`schema_version = 1`) antes de escribirlo. La conversión es estática: no se ha ejecutado nada de la configuración de origen ni se ha medido tráfico.

## Conversión generada

| listener | escucha | modo | backend | TLS |
|---|---|---|---|---|
| `traefik_web` | 0.0.0.0:59317 | http | — | no |

| backend | servidores (peso) | balance | health check | PROXY | TLS backend |
|---|---|---|---|---|---|
| `traefik_s` | 127.0.0.1:9000 (1) | roundrobin | — | none | no |

## Detalle de la clasificación

### ❌ no traducible (4)

- `routers.acme.tls.certResolver` — *http.routers.acme*: certResolver `le`: ACME/certificados automáticos fuera del alcance (ADR-0044); la ruta no se emite
- `routers.acme` — *http.routers.acme*: router `acme` usa TLS que no puede representarse sin certificado; no se emite en claro
- `routers.files` — *http.routers.files*: router `files` usa TLS que no puede representarse sin certificado; no se emite en claro
- `routers.domains` — *http.routers.domains*: router `domains` usa TLS que no puede representarse sin certificado; no se emite en claro

### ⛔ rechazado (sin equivalente en EQProxy) (0)


### ⚠️ convertido con degradación (revisar) (0)


### ⚠️ revisar (3)

- `routers.files.tls.certificates` — *http.routers.files*: certificados por fichero: las rutas no se copian; declara cert/key en el listener de EQProxy (T-10)
- `routers.domains.tls.domains` — *http.routers.domains*: TLS de Traefik sin equivalente exacto; revisa dominios/opciones antes de migrar
- `routers.domains.tls.options` — *http.routers.domains*: TLS de Traefik sin equivalente exacto; revisa dominios/opciones antes de migrar

### ℹ️ informativo (0)


### ✅ convertido (1)

- `routers.plain` — *http.routers.plain*: regla `Host(`tls4.example`)` con prioridad 1; servicio `s` (1 servidor(es)); cadena de 0 middleware(s)

## Qué no se ha traducido

- certResolver `le`: ACME/certificados automáticos fuera del alcance (ADR-0044); la ruta no se emite (1)
- router `acme` usa TLS que no puede representarse sin certificado; no se emite en claro (1)
- router `domains` usa TLS que no puede representarse sin certificado; no se emite en claro (1)
- router `files` usa TLS que no puede representarse sin certificado; no se emite en claro (1)

Cada uno de estos puntos es un cambio de comportamiento frente al proxy de origen. Hasta que se resuelvan (o se acepten por escrito), la configuración **no es equivalente**.

## Siguiente paso

1. `eqproxy config validate --config <salida>` — el mismo gate que usa el binario.
2. Leer las secciones «revisar» y «rechazado» de arriba y corregir a mano lo que falte.
3. `eqproxy config diff --help` para comparar con la configuración actual antes de `config apply`.
