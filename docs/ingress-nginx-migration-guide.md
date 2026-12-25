# Migrar de ingress-nginx a EQProxy: guía operativa

**Alcance.** EQProxy importa ficheros de configuración y sirve tráfico; **no es
un controller de Kubernetes**. No hace `watch`, no reconcilia Ingress ni crea
Services/Endpoints. Los cambios posteriores en Ingress se reflejan exportando de
nuevo, reimportando, validando y recargando el proceso; no hay sincronización
automática. Esta guía describe el procedimiento completo y separa lo que se
ejecutó en el laboratorio de lo que es un ejemplo para el operador.

Referencias de inventario y límites:

- [Anotaciones de ingress-nginx (117)](ingress-nginx-annotations.md)
- [Opciones del ConfigMap (192)](ingress-nginx-configmap.md)
- [Política de snippets](ingress-nginx-snippets.md)
- [Semántica y límites de EQProxy](semantics.md)
- [Evidencia I-07](evidence/v0103-i07-migration.md) · [journey final](evidence/v0103-i07/journey-final.md)
- [Evidencia I-04 por ruta](evidence/v0103-i04-final/README.md)

## 0. Antes de empezar: qué se puede migrar y qué no

| Área | Estado real | Acción |
|---|---|---|
| Hosts, paths `Exact`/`Prefix`, `spec.defaultBackend`, rewrites literales, capturas `$1/$2`, CORS, rate limit, allowlist IP, body size, timeouts por listener y por ruta | soportado; ver inventarios | importar y revisar el informe |
| Snippets NGINX (`configuration-snippet`, `server-snippet`, `http-snippet`, `location-snippet`) | **no se ejecutan ni traducen**; el host afectado queda fail-closed | reescribir a reglas, WASM o retirar la anotación antes de importar |
| `ssl-passthrough` por SNI | **no soportado** | usar un listener TCP a un destino fijo o mantener otro componente |
| UDP general / `tcp-services` | **no soportado** como proxy UDP general | mantener otro componente; `tcp-services` válido se conserva como túnel TCP |
| Anotaciones/ConfigMap sin equivalente | se clasifican como revisar/rechazar | leer el informe y corregir a mano |

El detalle por anotación y por clave del ConfigMap es el contrato: no hay
migración universal. Un `rechazada` en el informe no es un fallo del comando;
es una decisión explícita que hay que resolver antes del corte.

## 1. Inventario

### 1.1 Exportar Ingress, ConfigMap, Services y Endpoints

El importador acepta un flujo YAML multi-documento y también un `kind: List`
(lo expande). Para que resuelva backends y opciones globales, reúne en **un
solo fichero** los objetos que necesita:

```bash
kubectl get ingress -A -o yaml > ingress.yaml

# Sólo el ConfigMap del controller; el nombre cambia si tu release lo cambió.
kubectl -n ingress-nginx get configmap ingress-nginx-controller -o yaml > configmap.yaml

# Services y Endpoints de los namespaces que aparecen en los Ingress.
kubectl get svc -A -o yaml > services.yaml
kubectl get endpoints -A -o yaml > endpoints.yaml

cat ingress.yaml configmap.yaml services.yaml endpoints.yaml > bundle.yaml
```

Notas reales del formato:

- `kubectl get ingress -A -o yaml` produce un `kind: List`; el importador lo
  expande sin perder objetos. También acepta documentos separados por `---`.
- El nombre y el namespace de cada Ingress se conservan para el diagnóstico;
  los nombres de Service/puerto son los que resuelven las reglas.
- Si el export no incluye `Endpoints`, el importador usa
  `servicio.namespace.svc.cluster.local:puerto` y EQProxy lo re-resuelve en
  caliente. Eso exige que el **proceso EQProxy** resuelva DNS del clúster y
  alcance esas IPs. En un laboratorio con `port-forward` hay que sustituir los
  `server` del TOML por las direcciones accesibles; eso es una modificación
  explícita del operador, no algo que haga el importador.
- El ConfigMap debe llamarse `ingress-nginx-controller` o
  `nginx-configuration` para que sus claves se clasifiquen. Un ConfigMap de
  otro nombre se ignora como configuración global.
- No exportes Secrets al bundle si el importador no los necesita. Si incluyes
  certificados, trátalos como material sensible.

Comprobación de inventario:

```bash
kubectl get ingress -A
kubectl get svc -A | head
kubectl get endpoints -A | head
```

Resultado observable: cada host/path que esperas ver en el corte aparece en
`kubectl get ingress -A`; si falta un namespace, el `-A` no lo incluye y el
importador no lo puede inventar.

### 1.2 Proteger el bundle y el informe

El informe cita valores de anotaciones y fragmentos de snippets; puede contener
nombres internos, rutas o hosts. Guárdalo con los mismos controles que el
`bundle.yaml` (por ejemplo, `chmod 600` y un directorio de trabajo fuera de un
repo público). No publiques ninguno de los dos.

## 2. Importación y lectura del informe

Comando real comprobado en este árbol:

```bash
eqproxy config import \
  --from ingress \
  --input bundle.yaml \
  --output eqproxy.toml \
  --report import-report.md
```

`--from ingress` evita depender de la detección automática. Opciones
relacionadas que existen: `--controller-log` (sólo añade contexto a
diagnósticos de snippets; no contacta el clúster) y `--include-root` (para
`include` de nginx, no para este dialecto).

Códigos de salida:

| Código | Significado | Qué hacer |
|---|---|---|
| `0` | conversión limpia y TOML escrito | validar y seguir |
| `2` | informe escrito con directivas rechazadas o degradadas; el TOML puede faltar si no queda ningún objeto seguro | leer el informe y corregir |
| `1` | error de entrada/ejecución | corregir ruta, YAML o permisos; no hay conversión |

En el informe, cada directiva cae en una de estas categorías:

- **convertida**: tiene destino en el TOML.
- **revisar**: hay una diferencia de semántica que el operador debe decidir;
  el TOML no debe aplicarse a ciegas.
- **rechazada**: no existe equivalente; el objeto afectado no se emite o el
  host queda fail-closed. No se sustituye por una aproximación silenciosa.
- **degradada**: está en el TOML con menos seguridad que el origen; trátala
  como revisar.

Ejemplo de salida (ilustrativo, no capturado en este documento):

```text
Directivas leídas: 42 · convertidas 31 · con degradación 2 · con aviso 7 · rechazadas 2
```

Antes de seguir:

```bash
grep -nE "rechazad|degradad|revisar" import-report.md
```

Si aparece un snippet, `ssl-passthrough` o una anotación sin equivalente,
resuélvelo en el origen o cambia el diseño. No edites el TOML generado para
“hacerlo pasar” sin volver a validar.

## 3. Validación y arranque

### 3.1 Validar

```bash
eqproxy config validate --config eqproxy.toml
```

Resultado observable: `config OK: … listener(s), … backend(s) …` y exit `0`.
Un error nombra fichero, línea, campo, causa y ejemplo; exit no cero.

Validaciones adicionales sin tráfico:

```bash
eqproxy config explain --config eqproxy.toml \
  --listener ingress_0_0_0_0_80 \
  --host app.example.test --path /api/users?x=1

eqproxy config diff old.toml eqproxy.toml
eqproxy doctor --config eqproxy.toml
```

- `config explain` simula **una** decisión de routing; no envía tráfico.
- `config diff` compara dos TOML y no toca el proceso.
- `doctor --config` comprueba el gate, binds y presupuesto de FD; con
  `--probe-backends` hace peticiones GET a backends, úsalo sólo en un entorno
  controlado.

### 3.2 Arrancar

```bash
eqproxy run --config eqproxy.toml
```

En un servicio gestionado, el mismo comando es el `ExecStart`/entrypoint; no
hay un flag de daemon. `--metrics-interval` controla el informe periódico.
Comprueba:

```bash
eqproxy healthcheck --help    # opciones reales de este binario
curl -sS -D- -H 'Host: app.example.test' http://127.0.0.1:8080/api
```

Un arranque correcto imprime `listener … listening on …`; una configuración
inválida sale antes de abrir el socket. En el laboratorio I-07 se validó y se
arrancó el TOML importado; las cifras y cuerpos de la comparación están en la
evidencia enlazada, no en esta guía.

### 3.3 Recarga y cambios de Ingress

EQProxy no observa el API de Kubernetes. El bucle manual es:

```text
kubectl get ingress -A -o yaml  →  config import  →  config validate  →  recargar
```

La recarga de configuración se hace con `SIGHUP` (el mismo escritor único que
las recargas de certificados) o con el mecanismo de tu unidad de servicio; no
hay reconciliación ni “apply” remoto de Ingress. `config apply` es **estado
local versionado** (valida, copia de seguridad, swap atómico) y **no toca el
proceso en ejecución**: no lo confundas con un despliegue.

## 4. Comparación o sombra

EQProxy **no tiene shadowing/mirroring nativo**. No existe un flag que copie
tráfico de ingress-nginx a EQProxy. La comparación se hace con un componente
externo o con un arnés de peticiones reproducible:

### 4.1 Arnés de sólo lectura (recomendado para el primer contraste)

Envía las mismas peticiones a la referencia y a EQProxy por sus direcciones
reales y compara, por caso:

- host y `Host` header;
- método y URI/query exactos;
- estado;
- `Location` en 3xx;
- `Content-Type`, `X-Backend` u otras cabeceras de interés;
- cuerpo o SHA-256;
- backend alcanzado (si el backend lo hace visible).

```bash
# Ejemplo de una sola petición; repetir para cada caso.
curl -sS -o /tmp/ref.body -D /tmp/ref.head \
  -H 'Host: app.example.test' 'http://REFERENCIA/api/users?x=1'
curl -sS -o /tmp/eq.body -D /tmp/eq.head \
  -H 'Host: app.example.test' 'http://EQPROXY/api/users?x=1'
diff -u /tmp/ref.head /tmp/eq.head || true
sha256sum /tmp/ref.body /tmp/eq.body
```

No limites el contraste a códigos: dos `200` con backend o cuerpo distinto no
son iguales. Para POST/PUT/DELETE, usa un backend de pruebas o un usuario de
sólo lectura: repetir peticiones mutables contra el mismo backend puede duplicar
datos. No existe un “modo espejo seguro” universal.

### 4.2 Sombra con balanceador externo

Si el balanceador lo permite, envía una fracción de tráfico a EQProxy y
conserva la referencia. Requisitos:

- el balanceador debe poder enrutar por host/path y pesar destinos;
- el backend debe tolerar la duplicación o la sombra debe ser sólo de lectura;
- la observación debe incluir estado, cabeceras y cuerpo, no sólo latencia;
- el rollback debe ser cambiar pesos/DNS, sin destruir la configuración
  anterior.

No se atribuye a EQProxy una función de sombra que no tiene: el reparto lo hace
el componente externo.

## 5. Corte y vuelta atrás

El corte real depende de cómo entra el tráfico hoy (DNS, LoadBalancer, NodePort,
proxy corporativo). No hay una receta universal, y esta guía no ejecuta nada
sobre producción.

Secuencia segura:

1. **Congela** el inventario: export, TOML, informe, hashes y versión de EQProxy.
2. **Valida** el TOML y arranca una instancia EQProxy que reciba tráfico de
   prueba por host/path.
3. **Compara** los casos acordados (incluidos 301, captura y query) y registra
   resultados.
4. **Cambia el reparto** en el componente que realmente balancea: pesos del
   balanceador, regla de DNS o Service. Un cambio de `Service` de Kubernetes no
   es universal si el tráfico no pasa por él.
5. **Observa** errores 5xx, latencia, backend alcanzado y logs de acceso.
6. **Vuelve atrás** restaurando el reparto anterior (pesos/DNS/Service) y
   manteniendo ingress-nginx y su configuración intactos hasta cerrar la
   ventana de rollback.

Ejemplo de comprobación de que EQProxy está sirviendo antes de mover pesos:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' -H 'Host: app.example.test' \
  http://EQPROXY:8080/api
```

No uses `config apply` como botón de rollback de tráfico: es estado local del
fichero, no el balanceador.

## 6. Retirada de ingress-nginx

Contexto: Kubernetes **retiró ingress-nginx el 24 de marzo de 2026** y el
repositorio upstream fue archivado; no recibe nuevos arreglos ni parches
oficiales. Ver [el anuncio de Kubernetes](https://kubernetes.io/blog/2026/04/22/kubernetes-v1-36-release/)
y el [repositorio upstream](https://github.com/kubernetes/ingress-nginx). No
instales la versión 1.13.3 en producción por haber sido la referencia de
pruebas de este proyecto.

Antes de retirar el controller:

- todos los hosts/paths del inventario están servidos por EQProxy y
  comparados;
- las dependencias que no se migran (snippets, passthrough SNI, UDP general,
  WAF/ModSecurity, etc.) tienen dueño y alternativa;
- la ventana de rollback está cerrada y el export/TOML anterior está
  conservado;
- el balanceador/DNS ya no envía tráfico al controller.

Retirada genérica (adaptar a tu instalación; no ejecutado aquí):

```bash
kubectl -n ingress-nginx scale deployment/ingress-nginx-controller --replicas=0
# cuando ya no haya tráfico y el rollback esté cerrado:
kubectl delete -f ingress-nginx-v1.13.3.yaml
kubectl delete ingressclass nginx
```

En el laboratorio desechable de la evidencia I-07, la limpieza fue
`kind delete cluster --name eqproxy-i07-final`; eso **no** es una instrucción
para el clúster del operador.

## 7. Límites que no desaparecen al importar

- **No es un controller:** sin watch/reconciliación; cada cambio exige
  re-export, import, validate y recarga.
- **Snippets:** no se ejecutan; host fail-closed. Ver
  [política de snippets](ingress-nginx-snippets.md).
- **Host desconocido sin `defaultBackend`:** si el manifiesto no declara
  `spec.defaultBackend` ni una regla sin host, el listener usa como fallback el
  backend de la regla `/`. ingress-nginx responde con su backend por defecto
  (normalmente 404), así que **no es equivalente**: el informe lo marca
  `revisar` (`fallback`) en cada listener afectado. Añade `defaultBackend` o
  una regla sin host con el destino que quieras antes del corte.
- **`ssl-passthrough` por SNI:** no soportado; listener TCP fijo o mantener
  otro componente.
- **UDP general / `tcp-services`:** no hay proxy UDP general; `tcp-services`
  válido se conserva como túnel TCP.
- **Precedencia por ruta I-04:** implementada y probada para
  connect/read/buffer, keep-alive y streams H2/H3; `send-timeout` bajo
  contrapresión no produjo una respuesta final legible y el límite se mantiene
  **separado** en la [evidencia I-04](evidence/v0103-i04-final/README.md).
- **H3:** el reset por `backend_send_timeout` está atribuido por traza, pero no
  se presenta como un 504 legible; ver
  [evidencia H3](evidence/v0103-h3-reset/README.md).

## 8. Evidencia real reutilizable

La journey I-07 se ejecutó con kind v1.33.1 e ingress-nginx 1.13.3 sobre 6
Ingress/4 hosts y **9/9 casos iguales** en macOS arm64, Netcup amd64 y Oracle
arm64. Incluye rewrite literal, `/api/users` solapado, capturas, host
independiente, default y 301 con body y `Content-Type` idénticos. Consulta
[journey-final.md](evidence/v0103-i07/journey-final.md) y sus JSON. Es
evidencia de laboratorio, no una garantía para otro clúster ni una receta de
producción.
