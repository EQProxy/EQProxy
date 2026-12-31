# Cómo leer el informe de `config import`

`eqproxy config import` escribe el `eqproxy.toml` y un informe Markdown con una
línea por directiva leída del origen: nada se descarta en silencio. Desde v0.10.2 acepta seis fuentes — nginx, HAProxy, ingress-nginx, Envoy, Caddy y Traefik —; Envoy se detecta pero no se convierte por completo, y Caddy/Traefik tienen sus límites en sus guías y ADR-0056/ADR-0061. La cabecera
reparte esas líneas en cuatro columnas.

| columna | severidad | significa |
|---|---|---|
| convertidas | `Done` | la directiva tiene un campo en el esquema y se escribe tal cual. |
| con degradación | `Degraded` | la configuración resultante conserva la directiva o su efecto, pero con menos seguridad que la que declaraba el origen. El motivo es obligatorio y nombra la propiedad perdida. |
| con aviso | `Info` / `Review` | no bloquea el arranque: la directiva no afecta al TOML (`Info`) o su traducción es aproximada y hay que leerla antes de cambiar (`Review`). |
| rechazadas | `Gap` / `Rejected` | EQProxy no tiene equivalente (`Gap`) o el valor no se puede traducir tal cual (`Rejected`). |

«Con degradación» y «con aviso» forman juntas la columna **revisar**: las
categorías exclusivas de la cabecera —convertidas, revisadas, rechazadas e
ignoradas— suman exactamente las **directivas leídas**.

### Qué cuenta la cabecera (I-12)

Una **ocurrencia** es una directiva identificada por su **recurso/contexto y su
clave**: `Ingress <namespace>/<nombre>` más la anotación, o el nombre del
ConfigMap más la clave. La misma anotación en dos Ingress o namespaces cuenta
dos veces; la misma clave en un Ingress y en el ConfigMap cuenta dos veces. Una
ocurrencia con varias notas o diagnósticos cuenta **una vez**, con el veredicto
más severo (`Rejected` > `Gap` > `Degraded` > `Review` > `Info` > `Done`); las
notas adicionales se conservan en el detalle y no engordan el total.

- **Convertidas:** la ocurrencia es `Done` y no tiene un diagnóstico más severo.
- **Revisadas:** `Info`, `Review` o `Degraded` como veredicto primario; la
  cabecera separa el subtotal `Degraded`.
- **Rechazadas:** `Gap` o `Rejected`; el valor no tiene equivalente o no se
  puede traducir. Una regla omitida por un snippet/regex cuenta como ocurrencia
  revisada/rechazada según su nota, y no se inventa una conversión.
- **Ignoradas:** reservada para una decisión explícita del importador; hoy vale
  **0** y se imprime para que la suma nunca pierda una fila.
- **Claves desconocidas** se revisan, no se convierten. **YAML inválido o un
  error de entrada** no producen un total inventado: si el parser no identificó
  directivas, la cabecera declara `0` y el CLI termina con el código de error
  normal. Una entrada solo rechazada conserva su informe y no escribe TOML
  (exit 2).

La cabecera imprime además **notas/diagnósticos emitidos**, que puede ser mayor
que las directivas leídas, y la identidad de la suma:

```text
- Directivas leídas: **9** · clasificadas: **9** — convertidas **4** · con degradación **0** · con aviso **4** · rechazadas **1** · ignoradas **0**
- Notas/diagnósticos emitidos: **9** (varias notas de una misma directiva no se suman a las leídas)
- Tiempo del informe: **0.066 ms** (reloj monotónico: desde el inicio de `render` hasta justo antes de sustituir esta cifra; no incluye parseo, validación, TOML, sustitución de rutas ni escritura)
- Suma de categorías: **9** = leídas **9** (convertidas + revisadas + rechazadas + ignoradas)
```

El tiempo usa un reloj monotónico y se mide **solo** la construcción del
contenido del informe: empieza al entrar en el renderer y termina justo antes de
sustituir su propio valor. No incluye la lectura del fichero, el parseo del
origen, la generación/validación del TOML, la sustitución de rutas de entrada y
salida ni la escritura a disco. No es una duración de la importación completa ni
del tráfico.

## Qué se considera una degradación

Una directiva es `Degraded` cuando la configuración resultante conserva su efecto
pero pierde una propiedad de seguridad que la fuente sí declaraba. Hoy el
contrato reconoce estas:

| motivo | caso típico |
|---|---|
| `certificado de cliente (mTLS)` | `proxy_ssl_certificate` / `proxy_ssl_certificate_key`: el origen se autentica ante el backend con mTLS y `[backend.*.tls]` no tiene campo para el certificado. |
| `política de versiones TLS` | `proxy_ssl_protocols`: el tramo al backend negocia con la política de EQProxy (`min_version`). |
| `política de cifrados` | `proxy_ssl_ciphers`: EQProxy usa sus cifrados, no los del origen. |
| `profundidad de verificación` | `proxy_ssl_verify_depth`: se acepta una cadena de certificados más larga que la que el origen admitía. |
| `identidad TLS compartida` | dos `location` comparten backend y declaran combinaciones `proxy_ssl_*` distintas: el modelo guarda una sola, así que una de las rutas verifica un nombre que su origen no declaró. |

Una directiva cuya traducción no relaja nada no se degrada: `proxy_ssl_verify
off` es el valor por defecto de nginx y el esquema lo expresa, así que sale como
convertida. Tampoco se degrada una directiva que nginx ignora en ese contexto
(por ejemplo `proxy_ssl_*` sobre un `proxy_pass http://`): se informa de que no
aplica. El informe lleva, además, una sección **Convertido con degradación** con
la lista agrupada por motivo y el aviso de que la configuración no es
equivalente en seguridad hasta corregirla o aceptarla por escrito.

`proxy_ssl_*` sigue la herencia de nginx **por directiva**, no por bloque: un
valor declarado en `http` llega a cada `server` y `location` que no declare la
misma directiva, y uno declarado en `server` llega a cada `location` que no la
sobrescriba. Así, `proxy_ssl_verify on` en `server` genera
`[backend.*.tls] verify = true`; `proxy_ssl_verify off` en una `location`
concreta vuelve a `false` solo para esa ruta. Las propiedades que el esquema no
puede expresar (`proxy_ssl_certificate`, `proxy_ssl_protocols`,
`proxy_ssl_ciphers`, `proxy_ssl_verify_depth`) se marcan `Degraded` también
cuando vienen heredadas de `http` o `server`, porque el backend sigue sin
expresarlas. Cualquier `proxy_ssl_*` que el conversor no reconozca se clasifica
`Review` con su nombre y la familia, sin asumir que rellene ningún campo de
`[backend.*.tls]`; no cae en el aviso genérico de location/upstream.

La terminación TLS del listener sigue la misma herencia por directiva, ahora de
`http` a `server`: `ssl_protocols`, `ssl_certificate`, `ssl_certificate_key`,
`ssl_client_certificate` y `ssl_verify_client` se resuelven campo a campo. Un
`ssl_protocols TLSv1.3` en `http` genera `min_version = "1.3"` y
`max_version = "1.3"` en `[listener.*.tls]`; un certificado o CA declarado solo
en `http` se emite en el listener si el servidor no lo sobrescribe. Solo
`ssl_verify_client on` se convierte: `optional` y `optional_no_ca` se rechazan
porque EQProxy exige el certificado de cliente al configurar `client_ca`, y
nginx lo pedía como opcional. En un
listener compartido, un certificado distinto del heredado se añade a
`[[listener.*.tls.certs]]`; una política de versiones o una política mTLS
(CA de clientes o exigencia de certificado) distinta de la del `default_server`
no se puede aplicar por vhost y se marca `Degraded`. `ssl_ciphers` queda fuera de esta herencia porque EQProxy no acepta
una selección de cifrados por configuración (ADR-0035).

## `server` que solo redirige

Un bloque `server` cuyo único destino es un `return` de redirección (por
ejemplo el clásico 80 → 443) se convierte en un listener real con
`[listener.*.redirect]` y **sin** `backend`:

```nginx
server {
    listen 80;
    server_name ejemplo.com www.ejemplo.com;
    return 301 https://$host$request_uri;
}
```

```toml
[listener.web_ejemplo_com]
listen = "0.0.0.0:80"
mode = "http"

[listener.web_ejemplo_com.redirect]
status = 301
location = "https://$host$request_uri"
```

El status debe ser 301, 302, 303, 307 o 308 y el destino solo puede usar las
variables que EQProxy renderiza (`$host`, `$uri`, `$request_uri`). Si el
bloque también tiene `location`, `deny` u otro destino, nginx aplica el
`return` antes que las locations y el conversor lo deja como aviso manual en
lugar de prometer una equivalencia que no tiene.

## `server_name` con comodines y expresiones

El conversor traduce las tres formas de nombre de nginx a condiciones de host
reales, conservando la precedencia de nginx: exacto, wildcard inicial más
largo, wildcard final más largo, expresiones en orden de aparición y, por
último, el fallback del listener.

| nginx | condición EQProxy | `certs[].names` |
|---|---|---|
| `api.example.org` | `host = "api.example.org"` | `api.example.org` |
| `*.example.org` | `host_regex = "^[^.]+(?:\\.[^.]+)*\\.example\\.org$"` | `*.example.org` |
| `.example.org` | `host = "example.org"` + el `host_regex` anterior | `example.org`, `*.example.org` |
| `mail.*` | `host_prefix = "mail."` | no se emite |
| `~^api-[0-9]+\.example\.org$` | `host_regex` con la expresión | no se emite |

`*.example.org` cubre uno o varios niveles (`a.example.org` y
`a.b.example.org`), pero no el apex; `.example.org` añade el apex exacto. `~*`
emite siempre `(?i)`; `~` lo añade cuando la expresión contiene mayúsculas,
porque nginx la compila case-insensitive. El resto se valida con el motor
`regex` de EQProxy antes de escribir el TOML. Si usa construcciones PCRE que
ese motor no admite (por ejemplo look-around), la expresión se rechaza y se
explica en el informe: nunca se elimina la condición para convertir el vhost
en catch-all.

## `include`, globs y ciclos

Sin `--include-root`, `include` sigue siendo una fila de revisión manual: el
importador no adivina el prefijo de nginx ni lee ficheros por su cuenta. Con
`--include-root <DIR>` expande cada `include` **en su posición del árbol**,
antes de agrupar vhosts, de modo que los `server`, `upstream`, `location` y
demás bloques de los ficheros incluidos se clasifican igual que si estuvieran
escritos en el fichero principal:

```bash
eqproxy config import --from nginx --input nginx.conf \
  --include-root /etc/nginx --output eqproxy.toml --report report.md
```

- Las rutas relativas se resuelven contra `--include-root`; una ruta relativa
  con `..` que salga de esa raíz se rechaza. Las rutas absolutas se leen tal
  como están escritas, como haría nginx. Las rutas relativas que resuelven por
  symlink fuera de la raíz también se rechazan.
- Los globs de nginx (`*`, `?`, `[...]`) se expanden con orden lexicográfico de
  ruta, no con el orden del sistema de ficheros. Un glob sin coincidencias es
  válido en nginx y aparece como `Review` en el informe; una ruta literal que
  no existe es un error.
- Los `include` anidados se expanden en profundidad y se clasifican uno a uno.
  Cada fichero se identifica por su ruta canónica: un ciclo `a → b → a` falla
  con la cadena completa y no se convierte en un bucle de lectura.
- Los topes de una importación son **16 niveles** de include, **256 ficheros**
  incluidos y **4 MiB** de contenido expandido (el fichero principal cuenta en
  los bytes). Superarlos es un error explícito; nunca se trunca el origen.
- El fichero incluido debe ser un fichero regular UTF-8. Variables de nginx en
  la ruta del `include`, rutas vacías y `include` con bloque se rechazan con
  el contexto donde aparecen.

La fila del `include` queda como `Info` cuando se expande (con el número de
ficheros leídos) o como `Review` si el glob no coincide con nada. Las
directivas de los ficheros incluidos conservan su clasificación normal, así
que un vhost incluido no desaparece del TOML ni del informe.

`certs[].names` expresa nombres exactos y wildcards `*.dominio` de **una**
etiqueta. Por eso un wildcard de nginx de varios niveles se enruta con toda su
semántica, pero para un nombre más profundo el handshake SNI recibe el
certificado por defecto del listener. Los nombres con `mail.*` o regex no se
pueden anunciar en `certs[].names`; su certificado no se emite y el informe lo
declara. Un nombre `$hostname` o un comodín mal formado se deja como aviso
manual en lugar de inventar un valor.

## El resumen de una línea

Al terminar, `config import` imprime una línea con el recuento y **los nombres
de las directivas degradadas** (hasta tres, con `+N more`), porque el informe
puede ir a un fichero y quien lee el log de CI no debe tener que abrirlo para
enterarse de que se perdió una propiedad de seguridad:

```
import: nginx.conf (nginx) → eqproxy.toml: 4 converted, 1 degraded (proxy_ssl_certificate /etc/client.pem), 2 with notes, 0 rejected
  1 directive(s) were converted with less security than the source declared (see the report)
```

## Códigos de salida

- `0`: ninguna directiva rechazada y **ninguna degradada**. Puede haber notas
  `Review`/`Info` (el resumen las cuenta como «with notes»): `0` no significa
  equivalencia demostrada, significa que el informe no contiene rechazos ni
  degradaciones que leer antes de seguir; las notas `Review` describen
  diferencias reales que el operador debe decidir (por ejemplo, un sitio Caddy
  con nombre de host queda en :443 sin TLS hasta que añadas cert/key).
- `2`: el fichero de origen es válido y el informe se escribe, pero hay
  directivas rechazadas o degradadas; el resumen y el informe las nombran y la
  configuración **no es equivalente** (en el caso degradado, no lo es en
  seguridad) sin resolverlas o aceptarlas por escrito. Se escribe TOML solo si
  queda algún objeto independiente utilizable; si todos los objetos se
  rechazan, el informe se escribe y **no** se escribe TOML. Es el mismo código
  para los dos casos porque la acción del operador es la misma: leer el informe
  antes de cambiar.
- `1`: error de entrada o de ejecución (entrada ilegible, sintaxis o referencia
  inválida, o una salida que no valida con el propio parser de EQProxy). Una
  fuente válida cuyas directivas se clasifican como rechazadas sale `2` aunque
  no quede ningún listener: escribe el informe y no escribe TOML.

En Traefik, una referencia a un middleware o servicio inexistente es un error
de la fuente: si no queda ningún listener, sale `1` nombrando la referencia,
sin TOML ni informe. Sin `--static` no hay entryPoints y sale `2` con el
informe (la fila `entryPoints` rechazada). En Caddy, una directiva que bloquea
el sitio (`file_server`, `root`, `try_files`, `header { … }`) o un sitio
cuyos placeholders no se pueden traducir sale `2` con el informe y sin TOML.

Los diagnósticos de snippets incluyen línea y fragmento redactado: el informe
es datos de configuración y debe protegerse como tal. `--controller-log <fichero>`
es opcional y solo para ingress-nginx: asocia una línea que contenga el
`namespace/nombre` y la clave completa con ese diagnóstico; no contacta el
clúster, no es obligatorio y no convierte la línea en prueba de la causa.

## Qué cubre la conversión

El importador lee YAML en estilo bloque y en estilo *flow* (`{ address: …,
port_value: … }` y `[{ name: … }]`, anidados a cualquier profundidad). En cada
dialecto traduce, además de lo documentado arriba:

- **Envoy:** `direct_response` con `inline_string`; `redirect` con
  `path_redirect`, `host_redirect`, `https_redirect` y `response_code`; y las
  condiciones de ruta `:method` (a `methods`), `cookie` y cabeceras
  `exact_match`, `safe_regex_match`, `present_match`, `prefix_match`,
  `suffix_match` y `contains_match`. El virtual host `*` queda como respaldo al
  final y una ruta exacta precede al prefijo que la contiene.
- **nginx:** `location ^~` es un prefijo, no una expresión regular, y conserva
  su `rewrite ^/prefijo/(.*)$ /destino/$1 break` como `path_prefix_rewrite`;
  `limit_req_zone` + `limit_req` por IP pasan a `rate_limit`
  (rate/per/burst). Una zona con otra clave se rechaza: EQProxy limita por IP.
- **HAProxy:** la cadena `hdr(host),lower,field(1,:)`; `cook(nombre)`;
  `use_backend` con ACLs positivas y con negaciones `!{ path_beg … }` (que se
  emiten como `not_path_prefix`); y `http-request return`, `redirect` y
  `set-path` con `regsub` de prefijo.

## Alcance por fuente (lo que anuncia el importador)

Resumen del contrato comprobado con el binario; el detalle y los límites de
comportamiento están en cada guía.

| Fuente | Detección | Qué convierte | Límite explícito (se rechaza con fila) |
|---|---|---|---|
| **Envoy** | `static_resources`, `filter_chains` o `typed_config` en el texto | bootstrap estático: clusters con endpoints y TLS de salida, virtual hosts y rutas `path`/`prefix` (método y cabeceras de match), `direct_response`, `redirect`, fallback `*` | xDS (`dynamic_resources`) y rutas que solo casan por `safe_regex`; no hay equivalencia automática total (la matriz 70/70 usa la traducción escrita a mano de `docs/migration/envoy.yaml`; el importador de ese mismo fichero sale `2` por la ruta regex) |
| **Caddy** | Caddyfile (sitio, matchers, bloques) o JSON nativo (`apps.http.servers`) | `reverse_proxy`, `lb_policy` con algoritmo equivalente, `handle`/`handle_path`, orden efectivo, `redir`, `rewrite` exacto, `header` de una línea, `map`, `encode gzip`, `tls cert key` (solo review), JSON `static_response` | `respond` de Caddyfile, `header` en bloque, `file_server`/`root`/`try_files`, `tls internal`/`on_demand`, upstreams dinámicos, placeholders revisados (el sitio no se emite) |
| **Traefik** | YAML/TOML dinámico (`http.routers`), etiquetas `traefik.http.*` o `docker inspect` | routers/servicios/middlewares con prioridad, reglas `Host`/`Path`/`PathPrefix`/`Method`/`Headers`/`ClientIP`, `stripPrefix`/`addPrefix`, `redirectScheme`, `headers`, `rateLimit`, `ipAllowList`, `sticky`, pesos y `healthCheck` | proveedores vivos, CRDs, ACME, entryPoints TLS (rechazado, sin listener), referencias inexistentes (error, sin TOML), `HostRegexp`/`Query`/middlewares sin equivalente (review/rechazo) |
| **ingress-nginx** | manifiesto con `kind: Ingress` o anotaciones `ingress.kubernetes.io/` | objetos Kubernetes desde fichero: Ingress, Service, Endpoints, ConfigMap del controller; reglas por host/path, `spec.defaultBackend`, rewrites, canary, CORS, rate limit, allowlist, timeouts | **no es un controller**: no observa el API ni reconcilia; snippets NGINX no se ejecutan y dejan el host fail-closed (503); `ssl-passthrough` no soportado; UDP general no soportado (`tcp-services` sí como túnel TCP); sin `defaultBackend` ni regla sin host el fallback es la regla `/` y se marca `revisar` |

Todas las fuentes reparsean y validan el TOML con el parser de EQProxy antes de
escribirlo. La equivalencia de tráfico no se deduce del informe: está en la
matriz y los diferenciales citados en cada guía (históricos de v0.10.2 para
Caddy/Traefik; el importador actual conserva el subconjunto convertido, no se
reclama paridad total).

## Ficheros y páginas de error

El importador **no copia** certificados, claves, CAs ni páginas de error.
Conserva las rutas, igual que hace con el material TLS, y la comprobación de
existencia y formato ocurre al cargar la configuración:

- `errorfile` de HAProxy es una respuesta HTTP completa. Desde v0.10.7 se
  convierte en `[[listener.*.error_pages]]` con `format = "raw"`, sus `codes`
  y la ruta original; el formato raw conserva desde S-03 los campos
  end-to-end de la página (salvo los que posee el emisor, ADR-0045). El
  informe ya no lo clasifica como rechazado ni pide transcribirlo a mano.
- `error_page` de nginx apunta a una URI que nginx resuelve contra `root` o
  `alias`; el importer no resuelve ese fichero seguro y sigue marcándolo como
  revisión con los códigos y la ruta. Las páginas raw de Envoy con
  `headers_to_add` sobre un cuerpo inline también siguen revisadas: el esquema
  no permite añadir cabeceras arbitrarias a un `body` inline, solo a un
  fichero `format = "raw"`.
- Las rutas de certificado se conservan tal cual. `config validate` comprueba
  que existan en la máquina donde se ejecutará el TOML; el importador no puede
  garantizar esa existencia por ti.
