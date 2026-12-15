# I-12 — métricas del informe y revisión de Netcup

Sin commit, push, tag, release ni despliegue. Binario final local:
`target/release/eqproxy` `a364c1be9e06d6f73bc74c90773b62047be03922d949813aac820b4c1656caf5`.

## 1. Netcup, comprobación actual (solo lectura)

El 100 % no es un dato heredado: se volvió a medir el 2026-12-13. El detalle
pre-limpieza está en `netcup-disk-readonly.txt`; la limpieza posterior, en
`netcup-cleanup.md`.

- `/dev/vda3` ext4, **503 G**, **485 G usados**, **0 B disponibles**, **100 %**.
- Inodos: 2.984.655 / 33.488.896, **9 %**; no es un problema de inodos.
- Consumo principal: `/root` **329 G**, `/tmp` **88 G**, `/var` **32 G**,
  `/home` 21 G, `/usr` 5 G.
- `/var/lib/containerd` 22 G, `/var/lib/docker` 8,7 G; Docker reporta 15,47 GB
  de imágenes (12,14 GB reclamables), 9,02 GB de volúmenes (4,37 GB
  reclamables) y 8,675 GB de build cache. No se ejecutó `prune`.
- Journal: **196,8 MB**. No es la causa.
- `lsof +L1` no mostró un gran fichero borrado mantenido por un proceso.
- Servicios relevantes: docker/containerd activos; `exyonq`, `eqproxy` y `nginx`
  inactivos; `apache2`, `apt-daily`, `exyonq-healthcheck` y `mariadb` en
  `failed`.
- **Limpieza segura ejecutada a petición del propietario el 2026-12-13:** se
  retiraron **54 directorios `target/`** de compilación Cargo (salida
  regenerable), no fuentes/evidencias/logs/imágenes/volúmenes.
- **Después:** 485 G → **155 G usados**, **328 G disponibles**, **33 %**; inodos
  7 %. `eqproxy run` del servicio y los cinco procesos trf siguen activos.
- Se conservaron `/opt/eqproxy-test`, `/opt/eqproxy-prod`, árboles fuente,
  documentación y evidencia. Docker y journal **no** se limpiaron.
- Incidente corregido: cuatro `cc-*/src/target` de la caché de Cargo (código
  fuente, no build) se restauraron desde sus `.crate`; verificado. Detalle en
  `netcup-cleanup.md`.

### Opciones restantes (no usadas)

Si se necesita más espacio, siguen disponibles sin ejecutar: retirar temporales
antiguos de `/tmp` no identificados, `docker image/builder prune` (~12 G + 8,7 G)
o limpiar journal (~0,2 G). No se tocaron.

| Opción | Tamaño potencial | Riesgo |
|---|---:|---|
| Retirar temporales antiguos de `/tmp` no identificados | variable; ya no hay targets | pueden ser inputs de campañas anteriores |
| `docker image prune` / `builder prune` | ~12 G imágenes + 8,7 G cache | afecta a imágenes no activas y a la cache compartida |
| Limpiar journal | ~0,2 G | innecesario ahora; no se tocó |

No se propone `docker system prune` ni reiniciar servicios por rutina.

### Fuzz amd64

`/root/.cargo/bin/cargo` y `cargo-fuzz 0.13.2` existen; tras la limpieza hay
**328 G disponibles**. La campaña amd64 se ejecutó después con el código final
de I-12: **32.850 ejecuciones en 61 s, exit 0, sin crash**. Detalle y límites en
[`netcup-fuzz-amd64.md`](netcup-fuzz-amd64.md); no reescribe la campaña
histórica de I-11 en Oracle.

## 2. Métricas reales del informe

Definición completa en `docs/converters.md` («Qué cuenta la cabecera»).

- **Ocurrencia** = recurso/contexto + clave. Dos Ingress/namespaces con la misma
  anotación cuentan dos; una anotación y la misma clave de ConfigMap cuentan dos.
- Varias notas/diagnósticos de una ocurrencia cuentan **una** vez, con el
  veredicto más severo; las notas se conservan.
- Categorías exclusivas: convertidas + revisadas + rechazadas + ignoradas =
  leídas. Hoy `ignoradas = 0`, pero se imprime.
- Clave desconocida → revisar. Valor inválido → revisar/rechazar según el
  diagnóstico. Regla omitida → se cuenta con su nota; no se inventa conversión.
- YAML inválido/no identificable → total 0, sin cifra inventada; puede escribir
  informe de diagnóstico y terminar en el código normal. Solo rechazado →
  informe sin TOML, exit 2.
- Tiempo: reloj monotónico desde el inicio de `render` hasta justo antes de
  sustituir la cifra. No incluye lectura, parseo, TOML, validación, sustitución
  de rutas ni escritura.

### Ejemplo real (fixture controlado, CLI release)

```text
- Directivas leídas: **9** · clasificadas: **9** — convertidas **4** · con degradación **0** · con aviso **4** · rechazadas **1** · ignoradas **0**
- Notas/diagnósticos emitidos: **9** (varias notas de una misma directiva no se suman a las leídas)
- Tiempo del informe: **0.066 ms** (reloj monotónico: ...)
- Suma de categorías: **9** = leídas **9** (convertidas + revisadas + rechazadas + ignoradas)
```

La misma clave `proxy-body-size` en `Ingress edge-a/one`, `Ingress edge-b/two`
y `ConfigMap ingress-nginx-controller` produce **tres filas** y no una. El
snippet de `two` cierra ese host fail-closed: su body-size se revisa y el total
de conversión baja; no se oculta.

Solo rechazado (`cli-rejected-only-report.md`): 2 leídas, 1 aviso, 1 rechazo,
exit **2**, sin TOML. Entrada inválida: 0 leídas, 0 categorías, sin total
inventado.

## 3. Fuzz afectado por el tiempo

El target I-11 se actualizó para:
- comparar el TOML de forma estricta y normalizar **solo** el valor de tiempo;
- exigir que la línea de tiempo exista;
- contar ocurrencias únicas `(contexto, directiva)` en los bullets, no bullets,
  porque una ocurrencia puede tener varios diagnósticos;
- comprobar que las categorías de cabecera suman las ocurrencias.

Dos artefactos de la primera campaña I-12 fueron **fallos de aserción del
harness**, no del producto: el primero esperaba 6 números de cabecera y ahora hay
7 (incluye `ignoradas`); el segundo comparaba bullets con ocurrencias. Se
conservan en `fuzz-harness-header6-crash.bin` y
`fuzz-harness-bullet-count-crash.bin` con el log; se corrigió el target y se
repitió la campaña.

Campaña final tras congelar el código (macOS arm64, mismo corpus, 61 s):

```text
Done 23699 runs in 61 second(s)
stat::number_of_executed_units: 23699
stat::peak_rss_mb: 922
```

Sin crash final; binario ver `fuzz-binary.sha256`.
Log `fuzz-macos-arm64-freeze.log`.

Después se ejecutó la campaña **Netcup amd64** con el árbol final, 6.897
ficheros de corpus y `-max_len=65536`: **32.850 ejecuciones en 61 s**, exit 0,
sin crash, RSS 871 MB; binario
`359143f0fcbac1914de3b07d8d315c789586e47c1c63d673d4be2c03a55128f6`. Ver
[`netcup-fuzz-amd64.md`](netcup-fuzz-amd64.md).

### Semilla de 70.285 B

El replay y la campaña aplican el cap de 64 KiB, así que esa semilla se pasa
**truncada** al importador (65.536 B como máximo), no completa. Para no ocultar
la cola descartada, `ingress_fuzz_corpus.rs` añade una prueba que entrega los
**70.285 B completos** al importador real; termina con una negativa normal, sin
panic ni cuelgue. No se presenta como si el fuzz hubiera consumido el fichero
completo.

## 4. Pruebas y gates

- `cargo test -p eqproxy-config --test import_report_metrics`: **5** pruebas.
- `cargo test -p eqproxy-config --test ingress_fuzz_corpus`: 2 pruebas.
- CLI real: `cli-metrics-release.log` / `.md`, `cli-rejected-only-*`.
- `cargo test --workspace`: exit 0, **46 binarios OK** (estado anterior al último
  test; Veyra `cargo-test`/`nextest` cubre el estado final).
- **Veyra: ACCEPTED**, `.veyra/evidence/20261213T161626Z`, exit 0;
  `geiger` **INCONCLUSIVE**.
- **Rust Audit: PASS**, `report/rust-audit-20261213-171900.md`, exit 0;
  6 high revisados, 0 nuevos.
- La primera pasada de Veyra de I-12 fue **REJECTED** por
  `clippy::single_match` en el test de la semilla de 70 KB; se corrigió y la
  pasada final fue ACCEPTED. La pasada rechazada queda registrada.
- `cargo fmt --all -- --check` y `git diff --check`: OK.
- Binario release final:
  `target/release/eqproxy` `a364c1be9e06d6f73bc74c90773b62047be03922d949813aac820b4c1656caf5`.

## 5. Remanentes independientes

- Buffer H2/H3: sólo macOS; Netcup/Oracle por campo **NOT EXECUTED**.
- Send bajo contrapresión: reset/terminación sin respuesta final legible; **no
  504**; H2/H3 remoto por campo **NOT EXECUTED**.
- Sitio I-09: fuente editada y compilada localmente, **no publicada**.
- Netcup: limpieza segura completada (328 G libres); campaña fuzz amd64
  ejecutada después (32.850 ejecuciones, 61 s, sin crash).
