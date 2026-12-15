# Informe de conversión ingress-nginx → EQProxy


> **Frontera Kubernetes:** EQProxy importa objetos desde ficheros. No es un controller: no observa la API, no hace `watch` ni reconcilia Ingress. Cuando cambien los objetos, vuelva a exportar, importar, revisar este informe, validar y recargar el proceso (`SIGHUP` o el mecanismo de su servicio); no hay actualización automática.

- Entrada: @input@
- Salida: @output@
- Listeners generados: **0** · Backends generados: **0**
- Directivas leídas: **2** · clasificadas: **2** — convertidas **0** · con degradación **0** · con aviso **1** · rechazadas **1** · ignoradas **0**
- Notas/diagnósticos emitidos: **2** (varias notas de una misma directiva no se suman a las leídas)
- Tiempo del informe: **0.657 ms** (reloj monotónico: desde el inicio de `render` hasta justo antes de sustituir esta cifra; no incluye parseo, validación, TOML, sustitución de rutas ni escritura)
- Suma de categorías: **2** = leídas **2** (convertidas + revisadas + rechazadas + ignoradas)

«Nunca se descarta en silencio»: cada directiva del origen aparece abajo. «Con degradación» son directivas que sí están en el TOML pero con menos seguridad que la que declaraba el origen; junto con «con aviso» forman la columna «revisar». El fichero generado se ha parseado y validado con el propio parser de EQProxy (`schema_version = 1`) antes de escribirlo. La conversión es estática: no se ha ejecutado nada de la configuración de origen ni se ha medido tráfico.

## Conversión generada

| listener | escucha | modo | backend | TLS |
|---|---|---|---|---|

| backend | servidores (peso) | balance | health check | PROXY | TLS backend |
|---|---|---|---|---|---|

## Detalle de la clasificación

### ❌ no traducible (1)

- `nginx.ingress.kubernetes.io/configuration-snippet: add_header X yes;` — *Ingress edge/only-snippet*: snippet NGINX rechazado por política: EQProxy no lo ejecuta ni lo traduce; línea 7; fragmento: «add_header X yes;». Hecho conocido: la anotación queda fuera del TOML y el host afectado se cierra con 503. Riesgo condicional para ingress-nginx: si el controlador incluye este snippet en la configuración generada y esa configuración no valida, la recarga puede fallar; puede seguir sirviéndose la configuración anterior y algunos cambios de endpoints pueden aplicarse sin recarga. No verificado por EQProxy: sintaxis NGINX, admisión/webhook (su comportamiento depende de la versión; la validación de la configuración generada se retiró en versiones parcheadas por un problema de seguridad), versión del controlador, logs/eventos y estado del dataplane. Sin evidencia contextual aportada: no se ha verificado la sintaxis del snippet, la admisión/webhook, la versión del controlador, los logs/eventos ni el estado del clúster; la presencia del snippet no demuestra que sea inválido ni que una recarga esté bloqueada. Orden de comprobación: 1) versión y logs/eventos del controlador; 2) localizar el Ingress y el error de configuración; 3) respaldar y corregir o retirar la configuración problemática con el procedimiento autorizado del operador; 4) confirmar reconciliación/recarga y tráfico; 5) reimportar y validar en EQProxy. Ejemplos: `kubectl -n <namespace-controlador> logs <pod-controlador> --tail=200`, `kubectl -n <namespace-controlador> describe pod <pod-controlador>`, `kubectl -n <namespace-ingress> describe ingress <nombre>`. No ejecute `nginx -t` sobre snippets no confiables durante la importación ni desactive el webhook como solución general.

### ⛔ rechazado (sin equivalente en EQProxy) (0)


### ⚠️ convertido con degradación (revisar) (0)


### ⚠️ revisar (1)

- `host only.example.test` — *host*: anotación no representable (snippet o regex): el host queda con una respuesta local 503 (fail-closed) y no se enruta a ningún backend

### ℹ️ informativo (0)


### ✅ convertido (0)


## Qué no se ha traducido

- snippet NGINX rechazado por política: EQProxy no lo ejecuta ni lo traduce; línea 7; fragmento: «add_header X yes;». Hecho conocido: la anotación queda fuera del TOML y el host afectado se cierra con 503. Riesgo condicional para ingress-nginx: si el controlador incluye este snippet en la configuración generada y esa configuración no valida, la recarga puede fallar; puede seguir sirviéndose la configuración anterior y algunos cambios de endpoints pueden aplicarse sin recarga. No verificado por EQProxy: sintaxis NGINX, admisión/webhook (su comportamiento depende de la versión; la validación de la configuración generada se retiró en versiones parcheadas por un problema de seguridad), versión del controlador, logs/eventos y estado del dataplane. Sin evidencia contextual aportada: no se ha verificado la sintaxis del snippet, la admisión/webhook, la versión del controlador, los logs/eventos ni el estado del clúster; la presencia del snippet no demuestra que sea inválido ni que una recarga esté bloqueada. Orden de comprobación: 1) versión y logs/eventos del controlador; 2) localizar el Ingress y el error de configuración; 3) respaldar y corregir o retirar la configuración problemática con el procedimiento autorizado del operador; 4) confirmar reconciliación/recarga y tráfico; 5) reimportar y validar en EQProxy. Ejemplos: `kubectl -n <namespace-controlador> logs <pod-controlador> --tail=200`, `kubectl -n <namespace-controlador> describe pod <pod-controlador>`, `kubectl -n <namespace-ingress> describe ingress <nombre>`. No ejecute `nginx -t` sobre snippets no confiables durante la importación ni desactive el webhook como solución general. (1)

Cada uno de estos puntos es un cambio de comportamiento frente al proxy de origen. Hasta que se resuelvan (o se acepten por escrito), la configuración **no es equivalente**.

## Siguiente paso

1. `eqproxy config validate --config <salida>` — el mismo gate que usa el binario.
2. Leer las secciones «revisar» y «rechazado» de arriba y corregir a mano lo que falte.
3. `eqproxy config diff --help` para comparar con la configuración actual antes de `config apply`.
