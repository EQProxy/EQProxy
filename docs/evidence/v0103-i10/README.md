# I-10 — matriz de paridad de anotaciones ingress-nginx

Matriz canónica: `docs/parity-matrix.md`, sección **3.1 Annotation supplement**.
Las filas no se suman a las 120 capacidades; el apéndice declara 11 anotaciones
revisadas, **0 E1 / 11 E2**, y el resto queda fuera de alcance (no se clasifica
automáticamente como E3). El inventario de 117 sigue en
`docs/ingress-nginx-annotations.md`; el ConfigMap de 192 claves es otro registro.

## Definiciones usadas

Tomadas de `docs/parity-matrix.md`:

- **E1:** misma semántica observable que la referencia, probada por un caso del
  corpus diferencial ejecutado contra la referencia y EQProxy.
- **E2:** equivalente con una diferencia conocida y documentada; requiere una
  prueba del comportamiento y la diferencia nombrada.
- **E3:** fuera de alcance por decisión, con ADR y alternativa.

No hay E1 para anotaciones: la journey I-07 no es el corpus diferencial
`differential_shared_semantics_corpus`. Por eso el máximo honesto es E2.

## Filas revisadas y pruebas

| Fila | Anotación | Clase | Test / evidencia |
|---|---|---|---|
| B-I-A1 | `cors-allow-origin` | E2 | `cors_preflight_is_local_and_responses_carry_headers`; `every_registry_conversion_really_emits_a_done_note` |
| B-I-A2 | `enable-cors` | E2 | `cors_preflight_is_local_and_responses_carry_headers` |
| B-I-A3 | `limit-rps` | E2 | `rate_limit_rejects_over_the_limit_explicitly` |
| B-I-A4 | `load-balance` | E2 | `balancer_roundrobin`; `every_registry_conversion_really_emits_a_done_note` |
| B-I-A5 | `proxy-body-size` | E2 | `ingress_annotation_body_size_wins_over_the_global_configmap`; `declared_body_over_the_cap_is_refused_before_the_dial` |
| B-I-A6 | `proxy-read-timeout` | E2 | `route_read_timeout_override_is_scoped_to_its_rule`; I-04 |
| B-I-A7 | `proxy-buffer-size` | E2 | `route_response_head_buffer_override_is_scoped_to_its_rule`; H2/H3 solo macOS |
| B-I-A8 | `whitelist-source-range` | E2 | `rules_route_by_path_host_method_header_and_ip`; `invalid_whitelist_fails_closed_instead_of_allowing_everyone`; `every_registry_conversion_really_emits_a_done_note` |
| B-I-A9 | `rewrite-target` | E2 | `path_replace_and_regex_capture_rewrites_reach_the_backend`; `literal_rewrite_target_converts_to_a_whole_path_replace`; I-07 |
| B-I-A10 | `use-regex` | E2 | `path_replace_and_regex_capture_rewrites_reach_the_backend`; `use_regex_true_and_captures_become_path_regex` |
| B-I-A11 | `permanent-redirect` | E2 | `redirect_action_sends_the_configured_body_and_content_type`; `permanent_redirect_carries_the_nginx_body_and_content_type`; I-07 |

## No clasificadas

- `proxy-connect-timeout` y `proxy-send-timeout`: tienen evidencia I-04, pero no
  una prueba Rust focalizada que demuestre la ruta anotación→runtime; se dejan
  **sin fila** en este apéndice.
- El resto de las 117 anotaciones no se revisó aquí y permanece fuera de
  alcance; no se les asigna E3 sin decisión/ADR.
- Snippets, `ssl-passthrough` y UDP general siguen siendo límites/rechazos, no
  equivalencias.

## Comprobación

`cargo test -p eqproxy-net --test e2e_rules route_` (4 tests: los dos de ruta y
los que comparten filtro) OK; `path_replace_and_regex...` OK;
`redirect_action_sends...` OK; `permanent_redirect_carries...` OK.
`every_registry_conversion...` OK tras actualizar el registro (12 convertidas,
99 revisar, 6 rechazadas). La tabla generada se regeneró con
`EQPROXY_UPDATE_INGRESS_TABLE=1 cargo test -p eqproxy-config ingress_inventory_table_is_current`.

Los remanentes I-04/H3 y el despliegue del sitio no se convierten en condiciones
de cierre de I-10; se reportan aparte.

## Gates finales

- Veyra Proof: **ACCEPTED**, `.veyra/evidence/20261213T035231Z`, exit 0;
  `geiger` **INCONCLUSIVE**.
- Rust Audit: **PASS**, `report/rust-audit-20261213-045712.md`, exit 0;
  6 high revisados, 0 nuevos.
- `cargo test --workspace`: exit 0, 44 binarios OK (estado con la matriz y el
  registro actualizados); Veyra `cargo-test`/`nextest` cubre además el estado
  final tras el ajuste de clippy.
- `cargo fmt --all -- --check` y `git diff --check`: OK.
- Binario release local: `155fb7e2e64fa4860faeb38f9d31007d9dc58ab118a8deb29c96c78c3c0dff95`.
- La primera pasada de Veyra (`20261213T033843Z`) fue **REJECTED** por
  `clippy::match_same_arms` en el helper de test (dos valores `"true"`); se
  corrigió y la pasada final fue ACCEPTED. No se ocultó la pasada rechazada.
