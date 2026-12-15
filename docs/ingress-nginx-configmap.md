# Opciones del ConfigMap de ingress-nginx: inventario de 192 claves

Generado desde `eqproxy-config/src/import/configmap_annotations.tsv`, el mismo registro que consulta el importador. No editar a mano.

- Fuente: `kubernetes/ingress-nginx dbb11b92ddb77bee9c35e462479129354c84f939`
- Documento: `docs/user-guide/nginx-configuration/configmap.md`
- SHA-256 del documento: `f0bbf0b57bc10fa4549069426fd30b8d55412643831ab5bb646df0de677606de`
- Alcance: las **192 filas** de la tabla «Configuration options»; no encabezados, enlaces ni menciones en prosa.
- Recuento: 10 convertidas, 168 revisar, 12 rechazadas, 2 no traducidas.
- Regenerar: `EQPROXY_UPDATE_CONFIGMAP_TABLE=1 cargo test -p eqproxy-config import::configmap_inventory::tests::table_is_current`

| # | Clave | Estado | Efecto, equivalencia real y condiciones |
|---:|---|---|---|
| 1 | `access-log-params` | revisar | Parámetros de access log no cableados; revisar. |
| 2 | `access-log-path` | revisar | Ruta de access log nginx: EQProxy usa `[access_log]`; revisar. |
| 3 | `add-headers` | revisar | Cabeceras de respuesta globales: EQProxy las configura por regla; revisar. |
| 4 | `allow-backend-server-header` | revisar | Cabecera Server del backend no cableada; revisar. |
| 5 | `allow-cross-namespace-resources` | revisar | Política de referencias entre namespaces no modelada; revisar. |
| 6 | `allow-snippet-annotations` | rechazada | Habilita snippets NGINX en anotaciones; EQProxy no ejecuta ni traduce snippets. No se emite y el host que los use queda fail-closed. |
| 7 | `annotation-value-word-blocklist` | revisar | Blocklist de valores de anotación no modelada; revisar. |
| 8 | `annotations-risk-level` | revisar | Nivel de riesgo de anotaciones no modelado; revisar. |
| 9 | `bind-address` | revisar | Dirección de bind del controlador no se aplica al importador; revisar. |
| 10 | `block-cidrs` | revisar | Bloqueo por CIDR no cableado; revisar. |
| 11 | `block-referers` | revisar | Bloqueo por Referer no cableado; revisar. |
| 12 | `block-user-agents` | revisar | Bloqueo por User-Agent no cableado; revisar. |
| 13 | `brotli-level` | revisar | Nivel Brotli no cableado; revisar. |
| 14 | `brotli-min-length` | revisar | Tamaño mínimo Brotli no cableado; revisar. |
| 15 | `brotli-types` | revisar | Tipos MIME Brotli no cableados; revisar. |
| 16 | `client-body-buffer-size` | revisar | Buffer de body de nginx: no hay campo equivalente; EQProxy usa límites y streaming. |
| 17 | `client-body-timeout` | revisar | No hay un campo de timeout de lectura de body equivalente; `idle_timeout` es inactividad por dirección, no la misma fase. |
| 18 | `client-header-buffer-size` | revisar | Tamaño de buffer de cabecera nginx: EQProxy tiene `limits.max_head_bytes`, no el mismo control por buffer. |
| 19 | `client-header-timeout` | revisar | Hay `listener.client_header_timeout`, pero esta clave se procesa por listener y el importador no la cablea todavía: revise el valor y configúrelo por listener. |
| 20 | `compute-full-forwarded-for` | convertida | `real_ip_recursive = true` al activar la cadena; no se inventa confianza. |
| 21 | `custom-http-errors` | revisar | Página de error del default backend no legible desde el ConfigMap; añadir `[[listener.*.error_pages]]` con body/file e intercept. |
| 22 | `debug-connections` | revisar | Debug de conexiones nginx no modelado; revisar. |
| 23 | `default-type` | revisar | Content-Type por defecto no cableado; revisar. |
| 24 | `denylist-source-range` | revisar | Lista negra: sin traducción directa; invertir a allowlist a mano. |
| 25 | `disable-access-log` | revisar | Desactivación del access log: revisar. |
| 26 | `disable-ipv6` | revisar | Desactivación IPv6 no cableada; revisar. |
| 27 | `disable-ipv6-dns` | revisar | Desactivación DNS IPv6 no cableada; revisar. |
| 28 | `enable-access-log-for-default-backend` | revisar | Log del default backend no cableado; revisar. |
| 29 | `enable-aio-write` | revisar | Escritura AIO de nginx no modelada; revisar. |
| 30 | `enable-brotli` | revisar | Brotli: EQProxy puede comprimir, pero no hay cableado desde ConfigMap; revisar. |
| 31 | `enable-modsecurity` | rechazada | WAF/ModSecurity no implementado en EQProxy; no se emite. |
| 32 | `enable-multi-accept` | revisar | Multi-accept nginx no modelado; revisar. |
| 33 | `enable-ocsp` | revisar | OCSP no modelado; revisar. |
| 34 | `enable-opentelemetry` | revisar | OpenTelemetry no implementado en EQProxy; revisar. |
| 35 | `enable-owasp-modsecurity-crs` | rechazada | CRS/ModSecurity no implementado; no se emite. |
| 36 | `enable-real-ip` | convertida | Activa la resolución de identidad de `proxy-real-ip-cidr`; sin lista válida no hay confianza. |
| 37 | `enable-serial-reloads` | revisar | Recargas seriales no modeladas; revisar. |
| 38 | `enable-syslog` | revisar | Syslog no modelado; revisar. |
| 39 | `enable-underscores-in-headers` | revisar | Cabeceras con guion bajo: EQProxy sigue HTTP estricto; revisar. |
| 40 | `error-log-level` | revisar | Nivel de log nginx: revisar. |
| 41 | `error-log-path` | revisar | Ruta de error log: revisar. |
| 42 | `force-ssl-redirect` | revisar | Redirección forzada a TLS no cableada; revisar. |
| 43 | `forwarded-for-header` | convertida | `listener.real_ip_header` cuando la cadena de confianza está activa. |
| 44 | `forwarded-for-proxy-protocol-header` | rechazada | Cabecera de PROXY protocol: sin allowlist de orígenes no se puede confiar; revisar a mano. |
| 45 | `generate-request-id` | revisar | Request ID no cableado; revisar. |
| 46 | `geoip2-autoreload-in-minutes` | revisar | GeoIP2 no modelado; revisar. |
| 47 | `global-allowed-response-headers` | revisar | Allowlist global de cabeceras no cableada; revisar. |
| 48 | `global-auth-cache-duration` | revisar | Auth global no traducida; revisar. |
| 49 | `global-auth-cache-key` | revisar | Auth global no traducida; revisar. |
| 50 | `global-auth-method` | revisar | Auth global no traducida; revisar. |
| 51 | `global-auth-request-redirect` | revisar | Auth global no traducida; revisar. |
| 52 | `global-auth-response-headers` | revisar | Auth global no traducida; revisar. |
| 53 | `global-auth-signin` | revisar | Auth global no traducida; revisar. |
| 54 | `global-auth-signin-redirect-param` | revisar | Auth global no traducida; revisar. |
| 55 | `global-auth-snippet` | rechazada | Snippet de auth: no se ejecuta ni traduce; rechazado por política. |
| 56 | `global-auth-url` | revisar | Auth global no traducida; configurar por listener/regla. |
| 57 | `grpc-buffer-size-kb` | revisar | Buffer gRPC no modelado; revisar. |
| 58 | `gzip-disable` | revisar | Desactivación gzip no cableada; revisar. |
| 59 | `gzip-level` | revisar | Nivel gzip no cableado; revisar. |
| 60 | `gzip-min-length` | revisar | Tamaño mínimo gzip no cableado; revisar. |
| 61 | `gzip-types` | revisar | Tipos MIME gzip no cableados; revisar. |
| 62 | `hide-headers` | revisar | Cabeceras ocultas no cableadas; revisar. |
| 63 | `hsts` | revisar | HSTS global: EQProxy puede añadir la cabecera por regla, pero el importador no la emite desde ConfigMap; revisar. |
| 64 | `hsts-include-subdomains` | revisar | HSTS includeSubDomains no cableado desde ConfigMap; revisar. |
| 65 | `hsts-max-age` | revisar | HSTS max-age no cableado desde ConfigMap; revisar. |
| 66 | `hsts-preload` | revisar | HSTS preload no cableado desde ConfigMap; revisar. |
| 67 | `http-access-log-path` | revisar | Ruta de access log HTTP: revisar. |
| 68 | `http-redirect-code` | revisar | Código de redirect HTTP no cableado; revisar. |
| 69 | `http-snippet` | rechazada | Snippet NGINX: EQProxy no lo ejecuta ni traduce; no se copia al TOML. |
| 70 | `http2-max-concurrent-streams` | revisar | Límite de streams HTTP/2 no cableado; revisar. |
| 71 | `http2-max-field-size` | revisar | Límite HTTP/2 obsoleto; EQProxy tiene límites de cabecera por listener. Revisar. |
| 72 | `http2-max-header-size` | revisar | Límite HTTP/2 obsoleto; revisar. |
| 73 | `http2-max-requests` | revisar | Límite HTTP/2 obsoleto; revisar. |
| 74 | `ignore-invalid-headers` | revisar | Cabeceras inválidas: EQProxy rechaza lo inválido; revisar. |
| 75 | `jaeger-baggage-header` | revisar | Jaeger no implementado; revisar. |
| 76 | `jaeger-collector-host` | revisar | Jaeger no implementado; revisar. |
| 77 | `jaeger-collector-port` | revisar | Jaeger no implementado; revisar. |
| 78 | `jaeger-debug-header` | revisar | Jaeger no implementado; revisar. |
| 79 | `jaeger-endpoint` | revisar | Jaeger no implementado; revisar. |
| 80 | `jaeger-propagation-format` | revisar | Jaeger no implementado; revisar. |
| 81 | `jaeger-sampler-host` | revisar | Jaeger no implementado; revisar. |
| 82 | `jaeger-sampler-param` | revisar | Jaeger no implementado; revisar. |
| 83 | `jaeger-sampler-port` | revisar | Jaeger no implementado; revisar. |
| 84 | `jaeger-sampler-type` | revisar | Jaeger no implementado; revisar. |
| 85 | `jaeger-service-name` | revisar | Jaeger no implementado; revisar. |
| 86 | `jaeger-trace-baggage-header-prefix` | revisar | Jaeger no implementado; revisar. |
| 87 | `jaeger-trace-context-header-name` | revisar | Jaeger no implementado; revisar. |
| 88 | `keep-alive` | revisar | `listener.idle_timeout` es una aproximación de inactividad; nginx `keep-alive` solo cubre conexiones keepalive. Revise el valor. |
| 89 | `keep-alive-requests` | revisar | EQProxy no expone el número de peticiones por conexión keepalive; revisar. |
| 90 | `large-client-header-buffers` | revisar | Buffers de cabecera de nginx: EQProxy tiene `limits.max_head_bytes`, pero no el número de buffers; revisar. |
| 91 | `limit-conn-status-code` | revisar | Código de connection limit no cableado; revisar. |
| 92 | `limit-conn-zone-variable` | revisar | Zona de connection limit nginx: EQProxy tiene `maxconn` por listener; revisar. |
| 93 | `limit-rate` | revisar | Límite de tasa no cableado; revisar. |
| 94 | `limit-rate-after` | revisar | Límite de tasa tras bytes no cableado; revisar. |
| 95 | `limit-req-status-code` | revisar | Código de rate limit no cableado; revisar. |
| 96 | `load-balance` | revisar | El importador no aplica el balance global del ConfigMap a los backends generados; revise y fije `balance` por backend. |
| 97 | `location-snippet` | rechazada | Snippet NGINX: EQProxy no lo ejecuta ni traduce; no se copia al TOML. |
| 98 | `log-format-escape-json` | revisar | Formato de log nginx: revisar. |
| 99 | `log-format-escape-none` | revisar | Formato de log nginx: revisar. |
| 100 | `log-format-stream` | revisar | Formato de log stream: revisar. |
| 101 | `log-format-upstream` | revisar | Formato de log upstream: EQProxy usa `[access_log]`; revisar. |
| 102 | `lua-shared-dicts` | no traducida | Opción reconocida del ConfigMap de ingress-nginx sin equivalente directo en EQProxy; se conserva en el informe para revisión manual, no se emite al TOML. |
| 103 | `main-snippet` | rechazada | Snippet NGINX global: EQProxy no lo ejecuta ni traduce; no se copia al TOML. |
| 104 | `map-hash-bucket-size` | revisar | Tamaño de hash de mapas no modelado; revisar. |
| 105 | `max-worker-connections` | revisar | Capacidad de workers nginx no modelada; revisar. |
| 106 | `max-worker-open-files` | revisar | Límite de ficheros de workers no modelado; revisar. |
| 107 | `modsecurity-snippet` | rechazada | Snippet ModSecurity: EQProxy no ejecuta WAF embebido ni lo traduce. |
| 108 | `nginx-status-ipv4-whitelist` | revisar | Allowlist del endpoint de status nginx: EQProxy usa `[admin]`; revisar. |
| 109 | `nginx-status-ipv6-whitelist` | revisar | Allowlist IPv6 del status: EQProxy usa `[admin]`; revisar. |
| 110 | `no-auth-locations` | revisar | Excepciones de auth global no traducidas; revisar. |
| 111 | `no-tls-redirect-locations` | revisar | Excepciones de redirect TLS no cableadas; revisar. |
| 112 | `opentelemetry-config` | revisar | OpenTelemetry no implementado; revisar. |
| 113 | `opentelemetry-operation-name` | revisar | OpenTelemetry no implementado; revisar. |
| 114 | `opentelemetry-trust-incoming-span` | revisar | OpenTelemetry no implementado; revisar. |
| 115 | `otel-max-export-batch-size` | revisar | OpenTelemetry no implementado; revisar. |
| 116 | `otel-max-queuesize` | revisar | OpenTelemetry no implementado; revisar. |
| 117 | `otel-sampler` | revisar | OpenTelemetry no implementado; revisar. |
| 118 | `otel-sampler-parent-based` | revisar | OpenTelemetry no implementado; revisar. |
| 119 | `otel-sampler-ratio` | revisar | OpenTelemetry no implementado; revisar. |
| 120 | `otel-schedule-delay-millis` | revisar | OpenTelemetry no implementado; revisar. |
| 121 | `otel-service-name` | revisar | OpenTelemetry no implementado; revisar. |
| 122 | `otlp-collector-host` | revisar | OpenTelemetry no implementado; revisar. |
| 123 | `otlp-collector-port` | revisar | OpenTelemetry no implementado; revisar. |
| 124 | `proxy-add-original-uri-header` | revisar | Cabecera de URI original no cableada; revisar. |
| 125 | `proxy-body-size` | convertida | Tamaño válido (`k`/`m`/`g`): `listener.limits.max_body_bytes`. `0` se emite como ilimitado. La anotación por Ingress tiene precedencia sobre este valor global; un tamaño inválido pasa a revisar. |
| 126 | `proxy-buffer-size` | convertida | `listener.limits.response_head_bytes`: límite de la cabecera de respuesta del upstream, independiente del límite de cabecera de petición. |
| 127 | `proxy-buffering` | revisar | Buffering de respuesta nginx: EQProxy hace streaming; revisar el efecto necesario. |
| 128 | `proxy-buffers-number` | revisar | Número de buffers de respuesta nginx: EQProxy no expone el mismo control; revisar. |
| 129 | `proxy-busy-buffers-size` | revisar | Buffers ocupados nginx: sin equivalente directo; revisar. |
| 130 | `proxy-connect-timeout` | convertida | Duración válida: `listener.connect_timeout`. La anotación por Ingress tiene precedencia; una duración inválida pasa a revisar. |
| 131 | `proxy-cookie-domain` | revisar | Reescritura de cookies del upstream no implementada; revisar. |
| 132 | `proxy-cookie-path` | revisar | Reescritura de cookies del upstream no implementada; revisar. |
| 133 | `proxy-headers-hash-bucket-size` | revisar | Hash de cabeceras de proxy no modelado; revisar. |
| 134 | `proxy-headers-hash-max-size` | revisar | Hash de cabeceras de proxy no modelado; revisar. |
| 135 | `proxy-next-upstream` | revisar | Política de reintentos nginx: EQProxy tiene `retries`/`retry_non_idempotent`; trasladar a mano. |
| 136 | `proxy-next-upstream-timeout` | revisar | Timeout de reintentos no modelado; revisar. |
| 137 | `proxy-next-upstream-tries` | revisar | Número de reintentos no modelado; revisar. |
| 138 | `proxy-protocol-header-timeout` | no traducida | Opción reconocida del ConfigMap de ingress-nginx sin equivalente directo en EQProxy; se conserva en el informe para revisión manual, no se emite al TOML. |
| 139 | `proxy-read-timeout` | convertida | `listener.backend_read_timeout`: pausa entre lecturas del upstream (cabecera y cuerpo); la anotación por Ingress tiene precedencia. |
| 140 | `proxy-real-ip-cidr` | convertida | `listener.real_ip_cidrs` + `real_ip_recursive`: solo peers de confianza; requiere `enable-real-ip` y valida IPv4/IPv6. Una lista amplia se acepta solo si es explícita y se advierte del riesgo. |
| 141 | `proxy-redirect-from` | revisar | Reescritura de redirects no implementada; revisar. |
| 142 | `proxy-request-buffering` | revisar | Buffering de petición nginx: EQProxy no expone este control; revisar. |
| 143 | `proxy-send-timeout` | convertida | `listener.backend_send_timeout`: pausa entre escrituras al upstream; la anotación por Ingress tiene precedencia. |
| 144 | `proxy-set-headers` | revisar | Cabeceras adicionales al upstream: usar `set_headers` por regla; revisar. |
| 145 | `proxy-ssl-location-only` | revisar | TLS al backend por localización no cableado; revisar. |
| 146 | `proxy-stream-next-upstream` | revisar | Opciones de stream no traducidas; revisar. |
| 147 | `proxy-stream-next-upstream-timeout` | revisar | Opciones de stream no traducidas; revisar. |
| 148 | `proxy-stream-next-upstream-tries` | revisar | Opciones de stream no traducidas; revisar. |
| 149 | `proxy-stream-responses` | revisar | Opciones de stream no traducidas; revisar. |
| 150 | `proxy-stream-timeout` | revisar | Opciones de stream no se traducen a un listener HTTP; revisar. |
| 151 | `relative-redirects` | revisar | Redirects relativos no cableados; revisar. |
| 152 | `retry-non-idempotent` | revisar | Reintentos no idempotentes: EQProxy tiene `retry_non_idempotent` por backend; revisar. |
| 153 | `reuse-port` | revisar | reuse-port nginx no modelado; revisar. |
| 154 | `server-name-hash-bucket-size` | revisar | Hash de server_name no modelado; revisar. |
| 155 | `server-name-hash-max-size` | revisar | Hash de server_name no modelado; revisar. |
| 156 | `server-snippet` | rechazada | Snippet NGINX: EQProxy no lo ejecuta ni traduce; no se copia al TOML. |
| 157 | `server-tokens` | revisar | Cabecera Server no cableada; revisar. |
| 158 | `service-upstream` | revisar | Uso del DNS del Service: el importador ya usa DNS cuando faltan Endpoints; revisar el caso concreto. |
| 159 | `skip-access-log-urls` | revisar | Exclusión de URLs del access log no cableada; revisar. |
| 160 | `ssl-buffer-size` | revisar | Buffer TLS no modelado; revisar. |
| 161 | `ssl-ciphers` | revisar | Las cipher suites las gestiona rustls/aws-lc-rs; no hay traducción por ConfigMap. |
| 162 | `ssl-dh-param` | revisar | DH params no aplican a rustls; revisar. |
| 163 | `ssl-ecdh-curve` | revisar | Curva ECDH no configurable desde el importador; revisar. |
| 164 | `ssl-protocols` | revisar | EQProxy fija TLS modernos y el certificado se monta a mano; `[listener.*.tls].min_version/max_version` se revisa, no se automatiza desde el ConfigMap. |
| 165 | `ssl-redirect` | revisar | Redirección a TLS no cableada desde ConfigMap; revisar. |
| 166 | `ssl-reject-handshake` | revisar | Rechazo de handshake TLS no modelado; revisar. |
| 167 | `ssl-session-cache` | revisar | EQProxy no expone la caché de sesiones TLS por ConfigMap; revisar. |
| 168 | `ssl-session-cache-size` | revisar | Tamaño de caché TLS no modelado; revisar. |
| 169 | `ssl-session-ticket-key` | revisar | Clave de tickets TLS sensible y no modelada; no se copia. |
| 170 | `ssl-session-tickets` | revisar | Tickets TLS no modelados; revisar. |
| 171 | `ssl-session-timeout` | revisar | Timeout de sesión TLS no modelado; revisar. |
| 172 | `stream-access-log-path` | revisar | Ruta de access log stream: revisar. |
| 173 | `stream-snippet` | rechazada | Snippet NGINX de stream: EQProxy no lo ejecuta ni traduce; no se copia al TOML. |
| 174 | `strict-validate-path-type` | revisar | Validación estricta de pathType no modelada; revisar. |
| 175 | `syslog-host` | revisar | Syslog no modelado; revisar. |
| 176 | `syslog-port` | revisar | Syslog no modelado; revisar. |
| 177 | `upstream-keepalive-connections` | revisar | EQProxy usa un pool fijo de 64 conexiones idle por servidor; no se ajusta desde ConfigMap. |
| 178 | `upstream-keepalive-requests` | revisar | Pool keepalive fijo; revisar. |
| 179 | `upstream-keepalive-time` | revisar | Pool keepalive fijo; revisar. |
| 180 | `upstream-keepalive-timeout` | revisar | Pool keepalive fijo; revisar. |
| 181 | `use-forwarded-headers` | convertida | `listener.forwarded_headers = "replace"` solo con `enable-real-ip` + `proxy-real-ip-cidr`; sin lista no se reenvía identidad no confiable. |
| 182 | `use-geoip` | revisar | GeoIP no modelado; revisar. |
| 183 | `use-geoip2` | revisar | GeoIP2 no modelado; revisar. |
| 184 | `use-gzip` | revisar | Compresión gzip: EQProxy puede comprimir por listener, pero el importador no la activa desde ConfigMap; revisar. |
| 185 | `use-http2` | revisar | HTTP/2 se configura por listener/TLS, no desde ConfigMap; revisar. |
| 186 | `use-proxy-protocol` | rechazada | PROXY protocol no se activa desde una clave sin allowlist de orígenes confiables: hacerlo permitiría suplantación. Se revisa y se configura manualmente con `[listener.*].proxy_receive` + `proxy_allow`. |
| 187 | `variables-hash-bucket-size` | revisar | Hash de variables no modelado; revisar. |
| 188 | `variables-hash-max-size` | revisar | Hash de variables no modelado; revisar. |
| 189 | `whitelist-source-range` | revisar | Lista de CIDR: EQProxy tiene reglas `ip`, pero el importador no la aplica desde ConfigMap; revisar. |
| 190 | `worker-cpu-affinity` | revisar | Afinidad de CPU no modelada; revisar. |
| 191 | `worker-processes` | revisar | Número de workers no modelado; revisar. |
| 192 | `worker-shutdown-timeout` | revisar | Shutdown de workers no modelado; revisar. |

## Claves adicionales reconocidas por el código (fuera de las 192)

| Clave | Estado | Efecto / motivo |
|---|---|---|
| `access-log` | revisar | Nombre antiguo/no tabulado: EQProxy usa `[access_log]`; revisar. |
| `enable-prometheus-metrics` | revisar | Alias no tabulado: EQProxy expone métricas por `[admin]`; revisar. |
| `max-connections` | convertida | `listener.maxconn = N` (entero > 0). Clave no incluida en la tabla oficial de 192. |
