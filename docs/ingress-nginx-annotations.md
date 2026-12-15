# Anotaciones de ingress-nginx: inventario de 117 claves

Generado desde `eqproxy-config/src/import/ingress_annotations.tsv`, el mismo registro que consulta el importador. No editar a mano.

- Fuente: `kubernetes/ingress-nginx dbb11b92ddb77bee9c35e462479129354c84f939`
- Documento: `docs/user-guide/nginx-configuration/annotations.md`
- SHA-256 del documento: `accd1f546187c8f0d997a53024549a207050c9a83c2cf9484a15a59e42810e46`
- Alcance: las **117 filas de la tabla** del documento, no todas las cadenas con aspecto de anotación del resto del texto.
- Recuento: 12 convertidas, 99 revisar, 6 rechazadas, 0 ignoradas a propósito.
- Regenerar: `EQPROXY_UPDATE_INGRESS_TABLE=1 cargo test -p eqproxy-config ingress_inventory_table_is_current`

| # | Anotación | Veredicto | Condiciones, comportamiento real y límites |
|---:|---|---|---|
| 1 | `nginx.ingress.kubernetes.io/affinity` | revisar | Modos `cookie`/`ip`: el importador solo avisa; configure `[backend.*.affinity]` a mano. Otros modos quedan sin equivalente. |
| 2 | `nginx.ingress.kubernetes.io/affinity-canary-behavior` | revisar | Comportamiento de afinidad durante canary: no traducido; revisar con el split manual. |
| 3 | `nginx.ingress.kubernetes.io/affinity-mode` | revisar | Modo de afinidad (balanced/persistent): no traducido; decida la política en `[backend.*.affinity]`. |
| 4 | `nginx.ingress.kubernetes.io/app-root` | revisar | Redirección local: el importador no lee esta anotación. Créela como `[[listener.*.rules]].redirect` si necesita el mismo efecto. |
| 5 | `nginx.ingress.kubernetes.io/auth-cache-duration` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 6 | `nginx.ingress.kubernetes.io/auth-cache-key` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 7 | `nginx.ingress.kubernetes.io/auth-keepalive` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 8 | `nginx.ingress.kubernetes.io/auth-keepalive-requests` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 9 | `nginx.ingress.kubernetes.io/auth-keepalive-share-vars` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 10 | `nginx.ingress.kubernetes.io/auth-keepalive-timeout` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 11 | `nginx.ingress.kubernetes.io/auth-proxy-set-headers` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 12 | `nginx.ingress.kubernetes.io/auth-realm` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 13 | `nginx.ingress.kubernetes.io/auth-secret` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 14 | `nginx.ingress.kubernetes.io/auth-secret-type` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 15 | `nginx.ingress.kubernetes.io/auth-snippet` | rechazada | Snippet NGINX embebido: EQProxy no lo ejecuta ni traduce; el Ingress se omite, no se emite ninguna ruta y el efecto (auth, cabeceras o restricciones) debe resolverse explícitamente antes del corte. |
| 16 | `nginx.ingress.kubernetes.io/auth-tls-error-page` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 17 | `nginx.ingress.kubernetes.io/auth-tls-match-cn` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 18 | `nginx.ingress.kubernetes.io/auth-tls-pass-certificate-to-upstream` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 19 | `nginx.ingress.kubernetes.io/auth-tls-secret` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 20 | `nginx.ingress.kubernetes.io/auth-tls-verify-client` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 21 | `nginx.ingress.kubernetes.io/auth-tls-verify-depth` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 22 | `nginx.ingress.kubernetes.io/auth-type` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 23 | `nginx.ingress.kubernetes.io/auth-url` | revisar | Autenticación externa de ingress-nginx; el importador no emite la configuración de auth ni certificados de cliente. Revise y configure `[listener.*.rules].auth` o mTLS a mano. |
| 24 | `nginx.ingress.kubernetes.io/backend-protocol` | revisar | `AUTO_HTTP`/`HTTP` es informativo (HTTP/1.1 al backend); `GRPC`/`HTTPS` requieren `[backend.*.tls]` a mano; otros valores quedan sin equivalente. |
| 25 | `nginx.ingress.kubernetes.io/canary` | revisar | Anotación oficial de ingress-nginx sin traducción automática en el importador; revise el valor y configúrela a mano si afecta al servicio. |
| 26 | `nginx.ingress.kubernetes.io/canary-by-cookie` | revisar | Canary de ingress-nginx: no se traduce a reglas `split`/cabeceras/cookies; créelo a mano en `[[listener.*.rules]]`. |
| 27 | `nginx.ingress.kubernetes.io/canary-by-header` | revisar | Canary de ingress-nginx: no se traduce a reglas `split`/cabeceras/cookies; créelo a mano en `[[listener.*.rules]]`. |
| 28 | `nginx.ingress.kubernetes.io/canary-by-header-pattern` | revisar | Canary de ingress-nginx: no se traduce a reglas `split`/cabeceras/cookies; créelo a mano en `[[listener.*.rules]]`. |
| 29 | `nginx.ingress.kubernetes.io/canary-by-header-value` | revisar | Canary de ingress-nginx: no se traduce a reglas `split`/cabeceras/cookies; créelo a mano en `[[listener.*.rules]]`. |
| 30 | `nginx.ingress.kubernetes.io/canary-weight` | revisar | Canary de ingress-nginx: no se traduce a reglas `split`/cabeceras/cookies; créelo a mano en `[[listener.*.rules]]`. |
| 31 | `nginx.ingress.kubernetes.io/canary-weight-total` | revisar | Canary de ingress-nginx: no se traduce a reglas `split`/cabeceras/cookies; créelo a mano en `[[listener.*.rules]]`. |
| 32 | `nginx.ingress.kubernetes.io/client-body-buffer-size` | revisar | Comportamiento de buffering de nginx no modelado; EQProxy no expone estos knobs por Ingress. |
| 33 | `nginx.ingress.kubernetes.io/configuration-snippet` | rechazada | Snippet NGINX embebido: EQProxy no lo ejecuta ni traduce; el Ingress se omite, no se emite ninguna ruta y el efecto (auth, cabeceras o restricciones) debe resolverse explícitamente antes del corte. |
| 34 | `nginx.ingress.kubernetes.io/connection-proxy-header` | revisar | Cabeceras/reescritura no traducidas automáticamente; use `set_headers`/`del_headers`/`rewrite` en las reglas. |
| 35 | `nginx.ingress.kubernetes.io/cors-allow-credentials` | revisar | CORS parcial: el importador solo emite `allow_origin`; el resto de campos de CORS hay que transcribirlos a mano. |
| 36 | `nginx.ingress.kubernetes.io/cors-allow-headers` | revisar | CORS parcial: el importador solo emite `allow_origin`; el resto de campos de CORS hay que transcribirlos a mano. |
| 37 | `nginx.ingress.kubernetes.io/cors-allow-methods` | revisar | CORS parcial: el importador solo emite `allow_origin`; el resto de campos de CORS hay que transcribirlos a mano. |
| 38 | `nginx.ingress.kubernetes.io/cors-allow-origin` | convertida | Emite `[[listener.*.rules]].cors.allow_origin` con el valor literal; se aplica aunque `enable-cors` no esté presente. |
| 39 | `nginx.ingress.kubernetes.io/cors-expose-headers` | revisar | CORS parcial: el importador solo emite `allow_origin`; el resto de campos de CORS hay que transcribirlos a mano. |
| 40 | `nginx.ingress.kubernetes.io/cors-max-age` | revisar | CORS parcial: el importador solo emite `allow_origin`; el resto de campos de CORS hay que transcribirlos a mano. |
| 41 | `nginx.ingress.kubernetes.io/custom-headers` | revisar | Cabeceras/reescritura no traducidas automáticamente; use `set_headers`/`del_headers`/`rewrite` en las reglas. |
| 42 | `nginx.ingress.kubernetes.io/custom-http-errors` | revisar | El importador no puede leer el body del default backend; revisa la lista y añade `[[listener.*.error_pages]]` con body/file e `intercept = true`. |
| 43 | `nginx.ingress.kubernetes.io/default-backend` | revisar | Backend por defecto del controlador: no se traduce; resuelva el servicio/endpoints y cree el fallback manualmente. |
| 44 | `nginx.ingress.kubernetes.io/denylist-source-range` | revisar | Lista negra sin traducción directa: invierta la regla a la allowlist positiva (`ip`) a mano. |
| 45 | `nginx.ingress.kubernetes.io/enable-access-log` | revisar | Log de acceso por Ingress: EQProxy solo tiene el sink global `[access_log]`; no hay anotación por Ingress. |
| 46 | `nginx.ingress.kubernetes.io/enable-cors` | revisar | Con `"true"` activa `cors.allow_origin = "*"` (o el valor de `cors-allow-origin`), pero el reporte lo clasifica como **revisar** porque el comodín cambia la política CORS; con `"false"` no emite CORS. Revísalo antes de aplicar. |
| 47 | `nginx.ingress.kubernetes.io/enable-global-auth` | revisar | Auth global del controlador: no se traduce; configure auth por listener/regla. |
| 48 | `nginx.ingress.kubernetes.io/enable-modsecurity` | revisar | WAF/ModSecurity no implementado en el importador; use un plugin/filtro externo. |
| 49 | `nginx.ingress.kubernetes.io/enable-opentelemetry` | revisar | Telemetría OpenTelemetry no implementada; no hay campo equivalente. |
| 50 | `nginx.ingress.kubernetes.io/enable-owasp-core-rules` | revisar | WAF/ModSecurity no implementado en el importador; use un plugin/filtro externo. |
| 51 | `nginx.ingress.kubernetes.io/enable-rewrite-log` | revisar | Log de rewrites: sin equivalente por Ingress; use `[access_log]` global. |
| 52 | `nginx.ingress.kubernetes.io/force-ssl-redirect` | revisar | Fuerza TLS, pero la redirección HTTP → HTTPS no se emite como regla; créela explícitamente. |
| 53 | `nginx.ingress.kubernetes.io/from-to-www-redirect` | revisar | Redirección local: el importador no lee esta anotación. Créela como `[[listener.*.rules]].redirect` si necesita el mismo efecto. |
| 54 | `nginx.ingress.kubernetes.io/http2-push-preload` | revisar | HTTP/2 server push está obsoleto y EQProxy no lo implementa; no hay equivalente. |
| 55 | `nginx.ingress.kubernetes.io/limit-connections` | revisar | EQProxy solo tiene `maxconn` por listener, no un límite por cliente/IP como ingress-nginx; revise el valor. |
| 56 | `nginx.ingress.kubernetes.io/limit-rps` | convertida | Valor entero positivo: emite `[[listener.*.rules]].rate_limit rate = N, per = "1s"`; un valor no numérico pasa a revisar. |
| 57 | `nginx.ingress.kubernetes.io/load-balance` | convertida | `round_robin`/`roundrobin` emite `balance = "roundrobin"`; `least_conn` emite `balance = "leastconn"`; otros valores quedan como rechazo sin equivalente. |
| 58 | `nginx.ingress.kubernetes.io/mirror-host` | revisar | Mirror de peticiones no implementado en el importador; no hay campo equivalente. |
| 59 | `nginx.ingress.kubernetes.io/mirror-request-body` | revisar | Mirror de peticiones no implementado en el importador; no hay campo equivalente. |
| 60 | `nginx.ingress.kubernetes.io/mirror-target` | revisar | Mirror de peticiones no implementado en el importador; no hay campo equivalente. |
| 61 | `nginx.ingress.kubernetes.io/modsecurity-snippet` | rechazada | Snippet NGINX embebido: EQProxy no lo ejecuta ni traduce; el Ingress se omite, no se emite ninguna ruta y el efecto (auth, cabeceras o restricciones) debe resolverse explícitamente antes del corte. |
| 62 | `nginx.ingress.kubernetes.io/modsecurity-transaction-id` | revisar | WAF/ModSecurity no implementado en el importador; use un plugin/filtro externo. |
| 63 | `nginx.ingress.kubernetes.io/opentelemetry-trust-incoming-span` | revisar | Telemetría OpenTelemetry no implementada; no hay campo equivalente. |
| 64 | `nginx.ingress.kubernetes.io/permanent-redirect` | convertida | Emite una regla `redirect` 301 con `Location` y el body HTML de nginx (`text/html`); sólo cubre 301, no `permanent-redirect-code`. |
| 65 | `nginx.ingress.kubernetes.io/permanent-redirect-code` | revisar | Redirección local: el importador no lee esta anotación. Créela como `[[listener.*.rules]].redirect` si necesita el mismo efecto. |
| 66 | `nginx.ingress.kubernetes.io/preserve-trailing-slash` | revisar | Redirección local: el importador no lee esta anotación. Créela como `[[listener.*.rules]].redirect` si necesita el mismo efecto. |
| 67 | `nginx.ingress.kubernetes.io/proxy-body-size` | convertida | Tamaño válido: `listener.limits.max_body_bytes` del primer Ingress que reclama la dirección; un tamaño no reconocido pasa a revisar. El límite es por listener, no por ruta. |
| 68 | `nginx.ingress.kubernetes.io/proxy-buffer-size` | convertida | `listener.limits.response_head_bytes`: límite de la cabecera de respuesta del upstream. |
| 69 | `nginx.ingress.kubernetes.io/proxy-buffering` | revisar | Comportamiento de buffering de nginx no modelado; EQProxy no expone estos knobs por Ingress. |
| 70 | `nginx.ingress.kubernetes.io/proxy-buffers-number` | revisar | Comportamiento de buffering de nginx no modelado; EQProxy no expone estos knobs por Ingress. |
| 71 | `nginx.ingress.kubernetes.io/proxy-busy-buffers-size` | revisar | Comportamiento de buffering de nginx no modelado; EQProxy no expone estos knobs por Ingress. |
| 72 | `nginx.ingress.kubernetes.io/proxy-connect-timeout` | convertida | Duración válida: `listener.connect_timeout` del primer Ingress que reclama la dirección; una duración inválida pasa a revisar. El límite es por listener. |
| 73 | `nginx.ingress.kubernetes.io/proxy-cookie-domain` | revisar | Manipulación de cookies del upstream no implementada; use reglas de cabeceras/reescritura a mano. |
| 74 | `nginx.ingress.kubernetes.io/proxy-cookie-path` | revisar | Manipulación de cookies del upstream no implementada; use reglas de cabeceras/reescritura a mano. |
| 75 | `nginx.ingress.kubernetes.io/proxy-http-version` | revisar | EQProxy habla HTTP/1.1 al backend por defecto; el cambio de versión del upstream no se traduce. |
| 76 | `nginx.ingress.kubernetes.io/proxy-max-temp-file-size` | revisar | Comportamiento de buffering de nginx no modelado; EQProxy no expone estos knobs por Ingress. |
| 77 | `nginx.ingress.kubernetes.io/proxy-next-upstream` | revisar | Política de reintentos de nginx: EQProxy tiene `retries` + `retry_non_idempotent`; traslade la política a mano. |
| 78 | `nginx.ingress.kubernetes.io/proxy-next-upstream-timeout` | revisar | Timeout de reintentos: no hay campo equivalente exacto; configure `timeout`/retries y revise. |
| 79 | `nginx.ingress.kubernetes.io/proxy-next-upstream-tries` | revisar | Número de reintentos: no se copia automáticamente; use `[backend.*].retries` y revise idempotencia. |
| 80 | `nginx.ingress.kubernetes.io/proxy-read-timeout` | convertida | `listener.backend_read_timeout`: pausa entre lecturas del upstream, con precedencia sobre el ConfigMap. |
| 81 | `nginx.ingress.kubernetes.io/proxy-redirect-from` | revisar | Manipulación de cookies del upstream no implementada; use reglas de cabeceras/reescritura a mano. |
| 82 | `nginx.ingress.kubernetes.io/proxy-redirect-to` | revisar | Manipulación de cookies del upstream no implementada; use reglas de cabeceras/reescritura a mano. |
| 83 | `nginx.ingress.kubernetes.io/proxy-request-buffering` | revisar | Comportamiento de buffering de nginx no modelado; EQProxy no expone estos knobs por Ingress. |
| 84 | `nginx.ingress.kubernetes.io/proxy-send-timeout` | convertida | `listener.backend_send_timeout`: pausa entre escrituras al upstream, con precedencia sobre el ConfigMap. |
| 85 | `nginx.ingress.kubernetes.io/proxy-ssl-ciphers` | revisar | TLS hacia el backend: configure `[backend.*.tls]` (verify, ca_file, server_name) a mano; los secretos de Kubernetes no se copian. |
| 86 | `nginx.ingress.kubernetes.io/proxy-ssl-name` | revisar | TLS hacia el backend: configure `[backend.*.tls]` (verify, ca_file, server_name) a mano; los secretos de Kubernetes no se copian. |
| 87 | `nginx.ingress.kubernetes.io/proxy-ssl-protocols` | revisar | TLS hacia el backend: configure `[backend.*.tls]` (verify, ca_file, server_name) a mano; los secretos de Kubernetes no se copian. |
| 88 | `nginx.ingress.kubernetes.io/proxy-ssl-secret` | revisar | TLS hacia el backend: configure `[backend.*.tls]` (verify, ca_file, server_name) a mano; los secretos de Kubernetes no se copian. |
| 89 | `nginx.ingress.kubernetes.io/proxy-ssl-server-name` | revisar | TLS hacia el backend: configure `[backend.*.tls]` (verify, ca_file, server_name) a mano; los secretos de Kubernetes no se copian. |
| 90 | `nginx.ingress.kubernetes.io/proxy-ssl-verify` | revisar | TLS hacia el backend: configure `[backend.*.tls]` (verify, ca_file, server_name) a mano; los secretos de Kubernetes no se copian. |
| 91 | `nginx.ingress.kubernetes.io/proxy-ssl-verify-depth` | revisar | TLS hacia el backend: configure `[backend.*.tls]` (verify, ca_file, server_name) a mano; los secretos de Kubernetes no se copian. |
| 92 | `nginx.ingress.kubernetes.io/rewrite-target` | convertida | Valor literal: `rewrite.path_replace` sustituye la ruta completa y conserva la query; con `$1`/`$2` exige `use-regex` y emite `path_regex_replace`. El matching regex se aplica a todas las rutas del host, como el controller; revisa orden y límites. |
| 93 | `nginx.ingress.kubernetes.io/satisfy` | revisar | Combinación `any`/`all` de auth y allowlist: EQProxy no modela esa composición; revísela a mano. |
| 94 | `nginx.ingress.kubernetes.io/server-alias` | revisar | Hosts adicionales del server: el importador no los añade; cree reglas `host` separadas. |
| 95 | `nginx.ingress.kubernetes.io/server-snippet` | rechazada | Snippet NGINX embebido: EQProxy no lo ejecuta ni traduce; el Ingress se omite, no se emite ninguna ruta y el efecto (auth, cabeceras o restricciones) debe resolverse explícitamente antes del corte. |
| 96 | `nginx.ingress.kubernetes.io/service-upstream` | revisar | Uso del nombre de Service como upstream: el importador ya usa el DNS del Service cuando faltan Endpoints; revise el caso concreto. |
| 97 | `nginx.ingress.kubernetes.io/session-cookie-change-on-failure` | revisar | Afinidad de sesión por cookie: el importador solo avisa; configure `[backend.*.affinity]` a mano. |
| 98 | `nginx.ingress.kubernetes.io/session-cookie-conditional-samesite-none` | revisar | Afinidad de sesión por cookie: el importador solo avisa; configure `[backend.*.affinity]` a mano. |
| 99 | `nginx.ingress.kubernetes.io/session-cookie-domain` | revisar | Afinidad de sesión por cookie: el importador solo avisa; configure `[backend.*.affinity]` a mano. |
| 100 | `nginx.ingress.kubernetes.io/session-cookie-expires` | revisar | Afinidad de sesión por cookie: el importador solo avisa; configure `[backend.*.affinity]` a mano. |
| 101 | `nginx.ingress.kubernetes.io/session-cookie-max-age` | revisar | Afinidad de sesión por cookie: el importador solo avisa; configure `[backend.*.affinity]` a mano. |
| 102 | `nginx.ingress.kubernetes.io/session-cookie-name` | revisar | Afinidad de sesión por cookie: el importador solo avisa; configure `[backend.*.affinity]` a mano. |
| 103 | `nginx.ingress.kubernetes.io/session-cookie-path` | revisar | Afinidad de sesión por cookie: el importador solo avisa; configure `[backend.*.affinity]` a mano. |
| 104 | `nginx.ingress.kubernetes.io/session-cookie-samesite` | revisar | Afinidad de sesión por cookie: el importador solo avisa; configure `[backend.*.affinity]` a mano. |
| 105 | `nginx.ingress.kubernetes.io/session-cookie-secure` | revisar | Afinidad de sesión por cookie: el importador solo avisa; configure `[backend.*.affinity]` a mano. |
| 106 | `nginx.ingress.kubernetes.io/ssl-ciphers` | revisar | Las cipher suites las gestiona rustls/aws-lc-rs y no son configurables por listener; no hay traducción. |
| 107 | `nginx.ingress.kubernetes.io/ssl-passthrough` | rechazada | Con `"true"` el Ingress se omite por completo (no hay rutas TLS/SNI sin terminar); el resto de sus anotaciones se diagnostica como no convertida. Alternativa: terminación TLS en EQProxy o un listener `tcp` manual. |
| 108 | `nginx.ingress.kubernetes.io/ssl-prefer-server-ciphers` | revisar | rustls no expone la preferencia de cipher suites del servidor; no hay traducción. |
| 109 | `nginx.ingress.kubernetes.io/ssl-redirect` | revisar | La redirección 80 → 443 es un listener/regla aparte; el conversor genera el listener que sirve tráfico, no el redirect. |
| 110 | `nginx.ingress.kubernetes.io/stream-snippet` | rechazada | Snippet NGINX embebido: EQProxy no lo ejecuta ni traduce; el Ingress se omite, no se emite ninguna ruta y el efecto (auth, cabeceras o restricciones) debe resolverse explícitamente antes del corte. |
| 111 | `nginx.ingress.kubernetes.io/temporal-redirect` | revisar | Redirección local: el importador no lee esta anotación. Créela como `[[listener.*.rules]].redirect` si necesita el mismo efecto. |
| 112 | `nginx.ingress.kubernetes.io/temporal-redirect-code` | revisar | Redirección local: el importador no lee esta anotación. Créela como `[[listener.*.rules]].redirect` si necesita el mismo efecto. |
| 113 | `nginx.ingress.kubernetes.io/upstream-hash-by` | revisar | Hash de upstream por variable: EQProxy tiene `hash_policy` en `split`, pero no se traduce desde esta anotación. |
| 114 | `nginx.ingress.kubernetes.io/upstream-vhost` | revisar | Cabeceras/reescritura no traducidas automáticamente; use `set_headers`/`del_headers`/`rewrite` en las reglas. |
| 115 | `nginx.ingress.kubernetes.io/use-regex` | convertida | Con `"true"` las rutas del host se emiten con `path_regex` case-insensitive; con `"false"` se mantienen prefijos literales. Afecta a todas las rutas del host, no solo a este Ingress; revisa el orden de reglas solapadas. |
| 116 | `nginx.ingress.kubernetes.io/whitelist-source-range` | convertida | Lista de CIDR separada por comas: regla `ip` del listener. No se convierte en lista negra. |
| 117 | `nginx.ingress.kubernetes.io/x-forwarded-prefix` | revisar | Cabeceras/reescritura no traducidas automáticamente; use `set_headers`/`del_headers`/`rewrite` en las reglas. |
