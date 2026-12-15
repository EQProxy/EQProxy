# Informe de conversión ingress-nginx → EQProxy


> **Frontera Kubernetes:** EQProxy importa objetos desde ficheros. No es un controller: no observa la API, no hace `watch` ni reconcilia Ingress. Cuando cambien los objetos, vuelva a exportar, importar, revisar este informe, validar y recargar el proceso (`SIGHUP` o el mecanismo de su servicio); no hay actualización automática.

- Entrada: `eqproxy-config/tests/fixtures/ingress-report-metrics.yaml`
- Salida: `/tmp/i12r.toml`
- Listeners generados: **1** · Backends generados: **1**
- Directivas leídas: **9** · clasificadas: **9** — convertidas **4** · con degradación **0** · con aviso **4** · rechazadas **1** · ignoradas **0**
- Notas/diagnósticos emitidos: **9** (varias notas de una misma directiva no se suman a las leídas)
- Tiempo del informe: **0.066 ms** (reloj monotónico: desde el inicio de `render` hasta justo antes de sustituir esta cifra; no incluye parseo, validación, TOML, sustitución de rutas ni escritura)
- Suma de categorías: **9** = leídas **9** (convertidas + revisadas + rechazadas + ignoradas)

«Nunca se descarta en silencio»: cada directiva del origen aparece abajo. «Con degradación» son directivas que sí están en el TOML pero con menos seguridad que la que declaraba el origen; junto con «con aviso» forman la columna «revisar». El fichero generado se ha parseado y validado con el propio parser de EQProxy (`schema_version = 1`) antes de escribirlo. La conversión es estática: no se ha ejecutado nada de la configuración de origen ni se ha medido tráfico.

## Conversión generada

| listener | escucha | modo | backend | TLS |
|---|---|---|---|---|
| `ingress_0_0_0_0_80` | 0.0.0.0:80 | http | `web_80` | no |

| backend | servidores (peso) | balance | health check | PROXY | TLS backend |
|---|---|---|---|---|---|
| `web_80` | web.edge-a.svc.cluster.local:80 (1) | roundrobin | — | none | no |

## Detalle de la clasificación

### ❌ no traducible (1)

- `nginx.ingress.kubernetes.io/configuration-snippet: add_header X yes;` — *Ingress edge-b/two*: snippet NGINX rechazado por política: EQProxy no lo ejecuta ni lo traduce; línea 25; fragmento: «add_header X yes;». Hecho conocido: la anotación queda fuera del TOML y el host afectado se cierra con 503. Riesgo condicional para ingress-nginx: si el controlador incluye este snippet en la configuración generada y esa configuración no valida, la recarga puede fallar; puede seguir sirviéndose la configuración anterior y algunos cambios de endpoints pueden aplicarse sin recarga. No verificado por EQProxy: sintaxis NGINX, admisión/webhook (su comportamiento depende de la versión; la validación de la configuración generada se retiró en versiones parcheadas por un problema de seguridad), versión del controlador, logs/eventos y estado del dataplane. Sin evidencia contextual aportada: no se ha verificado la sintaxis del snippet, la admisión/webhook, la versión del controlador, los logs/eventos ni el estado del clúster; la presencia del snippet no demuestra que sea inválido ni que una recarga esté bloqueada. Orden de comprobación: 1) versión y logs/eventos del controlador; 2) localizar el Ingress y el error de configuración; 3) respaldar y corregir o retirar la configuración problemática con el procedimiento autorizado del operador; 4) confirmar reconciliación/recarga y tráfico; 5) reimportar y validar en EQProxy. Ejemplos: `kubectl -n <namespace-controlador> logs <pod-controlador> --tail=200`, `kubectl -n <namespace-controlador> describe pod <pod-controlador>`, `kubectl -n <namespace-ingress> describe ingress <nombre>`. No ejecute `nginx -t` sobre snippets no confiables durante la importación ni desactive el webhook como solución general.

### ⛔ rechazado (sin equivalente en EQProxy) (0)


### ⚠️ convertido con degradación (revisar) (0)


### ⚠️ revisar (4)

- `nginx.ingress.kubernetes.io/unknown-key: x` — *Ingress edge-a/one*: anotación desconocida «nginx.ingress.kubernetes.io/unknown-key»: no está en el inventario oficial; revísela a mano
- `Service web:80` — *Ingress edge-a/one*: sin Endpoints en el manifiesto: se usa el nombre DNS «web.edge-a.svc.cluster.local:80» (EQProxy lo re-resuelve en caliente)
- `nginx.ingress.kubernetes.io/proxy-body-size: 2m` — *Ingress edge-b/two*: Ingress omitido por snippet/regex rechazado: la anotación no se convierte
- `host two.example.test` — *host*: anotación no representable (snippet o regex): el host queda con una respuesta local 503 (fail-closed) y no se enruta a ningún backend

### ℹ️ informativo (0)


### ✅ convertido (4)

- `nginx.ingress.kubernetes.io/proxy-body-size: 1m` — *Ingress edge-a/one*: listener.limits.max_body_bytes = 1048576
- `path / → web:80` — *Ingress edge-a/one*: regla host one.example.test → backend «web_80»
- `proxy-body-size: 4m` — *ConfigMap*: listener.limits.max_body_bytes = 4194304
- `0.0.0.0:80` — *listener*: listener «ingress_0_0_0_0_80» con 2 reglas host+path

## Qué no se ha traducido

- snippet NGINX rechazado por política: EQProxy no lo ejecuta ni lo traduce; línea 25; fragmento: «add_header X yes;». Hecho conocido: la anotación queda fuera del TOML y el host afectado se cierra con 503. Riesgo condicional para ingress-nginx: si el controlador incluye este snippet en la configuración generada y esa configuración no valida, la recarga puede fallar; puede seguir sirviéndose la configuración anterior y algunos cambios de endpoints pueden aplicarse sin recarga. No verificado por EQProxy: sintaxis NGINX, admisión/webhook (su comportamiento depende de la versión; la validación de la configuración generada se retiró en versiones parcheadas por un problema de seguridad), versión del controlador, logs/eventos y estado del dataplane. Sin evidencia contextual aportada: no se ha verificado la sintaxis del snippet, la admisión/webhook, la versión del controlador, los logs/eventos ni el estado del clúster; la presencia del snippet no demuestra que sea inválido ni que una recarga esté bloqueada. Orden de comprobación: 1) versión y logs/eventos del controlador; 2) localizar el Ingress y el error de configuración; 3) respaldar y corregir o retirar la configuración problemática con el procedimiento autorizado del operador; 4) confirmar reconciliación/recarga y tráfico; 5) reimportar y validar en EQProxy. Ejemplos: `kubectl -n <namespace-controlador> logs <pod-controlador> --tail=200`, `kubectl -n <namespace-controlador> describe pod <pod-controlador>`, `kubectl -n <namespace-ingress> describe ingress <nombre>`. No ejecute `nginx -t` sobre snippets no confiables durante la importación ni desactive el webhook como solución general. (1)

Cada uno de estos puntos es un cambio de comportamiento frente al proxy de origen. Hasta que se resuelvan (o se acepten por escrito), la configuración **no es equivalente**.

## Siguiente paso

1. `eqproxy config validate --config <salida>` — el mismo gate que usa el binario.
2. Leer las secciones «revisar» y «rechazado» de arriba y corregir a mano lo que falte.
3. `eqproxy config diff --help` para comparar con la configuración actual antes de `config apply`.
