# I-11 — fuzz del importador de Ingress

Objetivo: corpus YAML hostil conectado al target `config_import`, comprobación
del recorrido real de `Source::Ingress` y campaña de al menos 60 s sin `panic`
ni cuelgue. Sin commit, push, tag, release ni despliegue.

## Target y recorrido

- Target: `fuzz/fuzz_targets/config_import.rs`.
- Recibe bytes, aplica el cap de **64 KiB** del propio importador y llama a
  `import::convert` para `Nginx`, `Haproxy`, **`Ingress`** y `Envoy`; el caso
  Ingress se ejecuta en todas las entradas, no en un directorio que el target
  ignore.
- Para cada `Ok` reparsea el TOML con `eqproxy_config::parse_str`, exige al
  menos un listener, determinismo de TOML/informe y consistencia de los
  contadores del informe.
- Replay focalizado: `eqproxy-config/tests/ingress_fuzz_corpus.rs`, test
  `hostile_ingress_seeds_reach_the_real_importer`; recorre las 26 semillas y
  llama al importador real. Los errores normales de validación se aceptan; los
  `Ok` se reparsean y validan con `validate::check`.
- Se añadió `[patch.crates-io] quinn-proto = { path = "../vendor/quinn-proto" }`
  a `fuzz/Cargo.toml`: el workspace de fuzz es independiente y sin el parche
  usaba crates.io en vez del `quinn-proto` vendorizado que `eqproxy-net` espera;
  el primer build nightly falló con `unknown field negotiated_key_exchange_group`.
  Es un arreglo del harness, no del producto.

## Semillas

26 semillas en `fuzz/corpus/config_import/ingress-hostile-*`, versionables; el
corpus generado por libFuzzer sigue ignorado. La campaña macOS cargó además el
corpus local de trabajo (4.376 archivos/38 MB antes de la campaña); la de Oracle
usó sólo las 26 semillas hostiles en un directorio temporal aislado. `seeds.txt` tiene tamaño y SHA-256.
Cubren: multi-documento, `kind: List`/listas anidadas/items inválidos, objetos
desconocidos, Ingress incompleto, tipos YAML mezclados, claves duplicadas,
anchors/aliases, alias recursivo, YAML inválido, secuencia/nulo/vacío, host y
path de ~60 KB, anotación de ~60 KB y otra de ~70 KB, regex/capturas inválidas,
snippets, ssl-passthrough/UDP, tipos erróneos de ConfigMap, TLS y bytes no
UTF-8/NUL.

Tamaños: la mayor es **70.285 B**; el target recorta a **65.536 B**, igual que la
campaña (`-max_len=65536`). Por eso la semilla de 70 KB se procesa **truncada**,
no completa; la de 60 KB sí se procesa dentro del cap. Esto se registra y no se
declara como si el motor hubiera consumido los 70 KB.

## Campañas

| Plataforma | Comando | Duración | Ejecuciones | Resultado |
|---|---|---:|---:|---|
| macOS arm64 | `cargo +nightly fuzz run config_import -- -max_total_time=60 -print_final_stats=1 -max_len=65536 -rss_limit_mb=2048` | 61 s | 91.172 | exit 0, sin crash; 1.369 unidades nuevas; RSS pico 1.046 MB |
| Oracle arm64 | mismo comando, en `/tmp/i11-eqproxy` | 61 s | 7.043 | exit 0, sin crash; 790 unidades nuevas; RSS pico 573 MB |
| Netcup amd64 | — | — | — | **NOT EXECUTED**: `rustc`, `cargo` y `cargo-fuzz` no instalados; `/` al 100 % (0 B libres), no se instala ni se arriesga el servicio |

Logs: `fuzz-macos-arm64.log`, `fuzz-oracle-arm64.log`; toolchains:
`macos-toolchain.txt`, `oracle-toolchain.txt`, `netcup-toolchain.txt`.
No hay `fuzz/artifacts/config_import` nuevo en esta campaña; los artefactos
antiguos (fechados 2026-11) no se tocaron.

## Límites

- Fuzz de caja gris con ASan del toolchain nightly de cargo-fuzz; no cubre red,
  backends ni semántica de tráfico. No es prueba de ausencia total de defectos.
- El cap de 64 KiB es del target/importador; una semilla mayor se trunca.
- Netcup amd64 **NOT EXECUTED** por ausencia de toolchain y disco lleno.
- Remanentes I-04/H3 y publicación del sitio son independientes y no se
  convierten en PASS por esta campaña.

## Gates y pruebas

- Replay: `cargo test -p eqproxy-config --test ingress_fuzz_corpus` OK.
- `cargo fmt --all -- --check`: OK.
- `cargo clippy --workspace --all-targets -- -D warnings`: OK.
- Veyra Proof: **ACCEPTED**, `.veyra/evidence/20261213T045749Z`, exit 0;
  `geiger` **INCONCLUSIVE**.
- Rust Audit: **PASS**, `report/rust-audit-20261213-060008.md`, exit 0;
  6 high revisados, 0 nuevos.
- Binario fuzz local macOS arm64:
  `96193ad1c9ed2a3309e60a46cc26a03ffedde054fd0a30d3449dfdf662044d91`.
- Sin crash nuevo en `fuzz/artifacts/config_import`; los artefactos antiguos
  (2026-11) se conservan sin tocar.

## Estado

I-11 `[x]`, roadmap **11/12**. Sin commit, push, tag, release ni despliegue.
I-12 queda pendiente. Los remanentes I-04/H3 y la publicación del sitio son
independientes.

## Addendum 2026-12-13 — Netcup amd64 ejecutado después

La campaña amd64 que quedó **NOT EXECUTED** en I-11 se ejecutó más tarde con el
código final de I-12 y el mismo target/corpus hostil: **32.850 ejecuciones en
61 s**, exit 0, sin crash, binario
`359143f0fcbac1914de3b07d8d315c789586e47c1c63d673d4be2c03a55128f6`.
No reescribe la evidencia histórica de I-11; el detalle está en
`docs/evidence/v0103-i12/netcup-fuzz-amd64.md`.
