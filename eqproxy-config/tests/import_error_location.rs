//! D-02 import leg: an import failure carries the exact source position when
//! the importer knows it, without changing the operator-facing message.
//!
//! `ImportError.location` is `Some` for nginx syntax errors, nginx `include`
//! failures, Caddyfile parse errors, Caddy blocked sites, YAML parse errors
//! (ingress/envoy/traefik; line and exact column, including nested flow) and
//! JSON parse errors, and `None` for errors that are not tied to one source
//! position (options, size limit, no listener, internal checks). The message
//! text and `Display` stay exactly as they were.

use std::path::{Path, PathBuf};

use eqproxy_config::import::{self, ImportError, ImportLocation, ImportOptions, Source};

fn convert_nginx(text: &str) -> ImportError {
    import::convert(Source::Nginx, text).expect_err("the source must fail to import")
}

fn assert_location(err: &ImportError, line: usize, column: Option<usize>, name: &str) {
    assert_eq!(
        err.location,
        Some(ImportLocation { line, column }),
        "{name}: message={}",
        err.message
    );
}

fn nginx_options(root: &Path) -> ImportOptions<'_> {
    ImportOptions {
        include_root: Some(root),
        ..ImportOptions::default()
    }
}

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "eqproxy-import-location-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

#[test]
fn nginx_syntax_errors_report_line_and_column() {
    // (source, line, column, message) — the message is the exact previous text.
    let cases: [(&str, usize, Option<usize>, &str); 7] = [
        (
            "http {\n  server {\n    listen 80\n  }\n}\n",
            3,
            Some(5),
            "sintaxis nginx: la directiva «listen» no termina en «;» antes de «}»",
        ),
        (
            "http {\n  server {\n    listen 80\n",
            3,
            Some(5),
            "sintaxis nginx: la directiva «listen» no termina en «;» ni en «{»",
        ),
        (
            "http {\n  server {\n    listen 80;\n  }\n",
            1,
            Some(6),
            "sintaxis nginx: bloque sin cerrar (falta «}»)",
        ),
        ("}\n", 1, Some(1), "sintaxis nginx: «}» sin bloque abierto"),
        (
            "\n;\n",
            2,
            Some(1),
            "sintaxis nginx: «;» sin directiva delante",
        ),
        (
            "  {\n",
            1,
            Some(3),
            "sintaxis nginx: «{» sin nombre de bloque delante",
        ),
        (
            "http {\n  server_name \"x;\n}\n",
            2,
            Some(15),
            "cadena sin cerrar (posición 21): falta la comilla \"",
        ),
    ];
    for (source, line, column, message) in cases {
        let err = convert_nginx(source);
        assert_location(&err, line, column, source);
        assert_eq!(err.message, message, "message text must not change");
        assert_eq!(err.to_string(), message, "Display must not change");
    }
}

#[test]
fn nginx_include_errors_report_the_include_directive_position() {
    let root = scratch_dir("include");

    // Missing literal file: the failing directive is the include on line 2.
    let source = "http {\n  include missing.conf;\n  server { listen 80; location / { proxy_pass http://127.0.0.1:9000; } }\n}\n";
    let err = import::convert_with_options(Source::Nginx, source, nginx_options(&root))
        .expect_err("a missing literal include fails");
    assert_location(&err, 2, Some(3), "missing include");
    assert!(
        err.message
            .contains("include «missing.conf» no se puede leer"),
        "{}",
        err.message
    );

    // Malformed include directive (two arguments) on line 2, column 3.
    let source = "http {\n  include a b;\n}\n";
    let err = import::convert_with_options(Source::Nginx, source, nginx_options(&root))
        .expect_err("an include needs exactly one path");
    assert_location(&err, 2, Some(3), "include arity");
    assert_eq!(
        err.message,
        "include en «http» debe tener exactamente una ruta o patrón (encontrados 2)"
    );

    // Escaping the include root: same include position, message unchanged.
    let source = "http {\n  include ../outside.conf;\n}\n";
    let err = import::convert_with_options(Source::Nginx, source, nginx_options(&root))
        .expect_err("an include cannot escape the root");
    assert_location(&err, 2, Some(3), "include escape");
    assert_eq!(
        err.message,
        "include «../outside.conf» sale de --include-root con «..»"
    );

    // A syntax error inside the included file points at the include directive
    // that pulled it in; the message still names the included file and keeps
    // the parser cause. The bad directive sits on line 5 of bad.conf, so the
    // reported line (2) can only come from the include node in the main file.
    let bad = "server {\n  listen 80;\n  server_name ok;\n  location / {\n    proxy_pass http://127.0.0.1:9000\n  }\n}\n";
    std::fs::write(root.join("bad.conf"), bad).expect("write included file");
    let source = "http {\n  include bad.conf;\n}\n";
    let err = import::convert_with_options(Source::Nginx, source, nginx_options(&root))
        .expect_err("a syntax error in an included file fails the import");
    assert_location(&err, 2, Some(3), "included syntax error");
    assert!(
        err.message.contains("bad.conf") && err.message.contains("no termina en «;» antes de «}"),
        "the message keeps the included path and parser cause: {}",
        err.message
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn caddy_errors_report_line_and_column() {
    // Unterminated quoted argument: the opening quote is at line 2, column 16.
    let err = import::convert(Source::Caddy, ":8080 {\n\treverse_proxy \"oops\n}\n")
        .expect_err("an unterminated quote fails");
    assert_location(&err, 2, Some(16), "caddy quote");
    assert_eq!(
        err.message,
        "Caddyfile line 2:16: unterminated quoted argument"
    );

    // Stray closing brace outside a site.
    let err = import::convert(Source::Caddy, "}\n").expect_err("a stray brace fails");
    assert_location(&err, 1, Some(1), "caddy stray brace");
    assert_eq!(
        err.message,
        "Caddyfile line 1:1: unexpected } outside a site block"
    );

    // Native Caddy JSON: serde_json reports the line and column of the syntax
    // error; the importer forwards both without recomputing them.
    let err = import::convert(Source::Caddy, "{\n  \"apps\": \n}\n")
        .expect_err("invalid Caddy JSON fails");
    assert_location(&err, 3, Some(1), "caddy json");
    assert!(
        err.message.starts_with("Caddy JSON: JSON inválido:"),
        "the Caddy JSON prefix and serde cause are unchanged: {}",
        err.message
    );

    // A site that cannot be represented fails at the first blocking directive.
    let source = ":8080 {\n\treverse_proxy 127.0.0.1:9000\n\tfile_server\n}\n";
    let err = import::convert(Source::Caddy, source)
        .expect_err("file_server makes the site unrepresentable");
    assert_location(&err, 3, Some(2), "caddy blocked site");
    assert!(
        err.message.starts_with("file_server: "),
        "the blocked-site cause names the directive: {}",
        err.message
    );
}

#[test]
fn yaml_block_errors_report_exact_columns() {
    // ingress-nginx: indentation error on line 5 of the manifest. The parser
    // knows the line's leading indentation (one space), so the column of the
    // unexpected content is exact: indentation + 1 = 2.
    let ingress = "apiVersion: v1\nkind: Ingress\nmetadata:\n  name: web\n bad\n";
    let err = import::convert(Source::Ingress, ingress).expect_err("invalid YAML fails");
    assert_location(&err, 5, Some(2), "ingress yaml");
    assert_eq!(
        err.message,
        "YAML no válido: mapa: indentación inesperada (1 > 0)"
    );

    // Envoy bootstrap: an unsupported YAML anchor on line 2. The value starts
    // after `  clusters: ` (2 + 10 characters), so column 13 is exact.
    let envoy = "static_resources:\n  clusters: &anchor\n";
    let err = import::convert(Source::Envoy, envoy).expect_err("anchors are rejected");
    assert_location(&err, 2, Some(13), "envoy yaml");
    assert_eq!(
        err.message,
        "YAML no válido: anclas, alias y etiquetas YAML no soportados: «&anchor»"
    );

    // Traefik dynamic file: same YAML cause, line 2, with the Traefik prefix;
    // the value follows `  routers: ` (2 + 9 characters), column 12.
    let traefik = "http:\n  routers: &anchor\n";
    let err = import::convert(Source::Traefik, traefik).expect_err("anchors are rejected");
    assert_location(&err, 2, Some(12), "traefik yaml");
    assert_eq!(
        err.message,
        "Traefik YAML inválido: anclas, alias y etiquetas YAML no soportados: «&anchor»"
    );
}

#[test]
fn yaml_nested_flow_errors_report_original_columns() {
    // Each source, line, 1-based character column and exact Envoy-prefixed
    // message. Columns count Unicode scalar values from the line start; the
    // escape cases point at the offending backslash.
    let cases: [(&str, usize, usize, &str); 7] = [
        (
            "root: { a: [x, { b: y, c }] }\n",
            1,
            24,
            "YAML no válido: mapa en línea: se esperaba «clave: valor» en «c»",
        ),
        (
            "flow: [{ key: \"ok\\q\" }]\n",
            1,
            18,
            "YAML no válido: escape «\\q» no soportado en una cadena entre comillas dobles",
        ),
        (
            "flow: [{ key: \"oops }]\n",
            1,
            15,
            "YAML no válido: cadena sin cerrar: «\"oops»",
        ),
        (
            "clave: [{ ñ: \"ok\", 错误 }]\n",
            1,
            20,
            "YAML no válido: mapa en línea: se esperaba «clave: valor» en «错误»",
        ),
        (
            "first: ok\nsecond: [1, 2]\nthird: [{ a: 1, ñandú }]\n",
            3,
            17,
            "YAML no válido: mapa en línea: se esperaba «clave: valor» en «ñandú»",
        ),
        (
            "flow: [{ k: \"a\\n\\q\" }]\n",
            1,
            17,
            "YAML no válido: escape «\\q» no soportado en una cadena entre comillas dobles",
        ),
        (
            "foo: [{a: b]\n",
            1,
            7,
            "YAML no válido: mapa en línea sin cerrar: «{a: b»",
        ),
    ];
    for (source, line, column, expected) in cases {
        let Err(err) = import::convert(Source::Envoy, source) else {
            panic!("{source:?} must fail at YAML parse");
        };
        assert_location(&err, line, Some(column), source);
        assert_eq!(err.message, expected, "source: {source:?}");
    }
}

#[test]
fn errors_without_a_known_position_leave_location_none() {
    // A source with no listener has no single failing line.
    let err = import::convert(Source::Nginx, "events {}\n")
        .expect_err("a source without a listener fails");
    assert_eq!(err.location, None, "{}", err.message);
    assert!(
        err.message
            .starts_with("the source configuration produced no listener"),
        "{}",
        err.message
    );

    // An option that does not apply to the dialect is not a source error.
    let err = import::convert_with_options(
        Source::Haproxy,
        "global\n    maxconn 1\n",
        ImportOptions {
            include_root: Some(Path::new(".")),
            ..ImportOptions::default()
        },
    )
    .expect_err("--include-root is nginx-only");
    assert_eq!(err.location, None, "{}", err.message);
    assert_eq!(
        err.message,
        "--include-root only applies to nginx configurations"
    );
}

#[test]
fn migration_corpus_conversions_are_unaffected() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/migration");
    for (name, source) in [
        ("nginx.conf", Source::Nginx),
        ("haproxy.cfg", Source::Haproxy),
        ("ingress.yaml", Source::Ingress),
        ("envoy.yaml", Source::Envoy),
        ("ingress-nginx-generated.conf", Source::Nginx),
    ] {
        let path = docs.join(name);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("{name}: {} must be readable: {err}", path.display()));
        let outcome = import::convert(source, &text)
            .unwrap_or_else(|err| panic!("{name} must still import: {}", err.message));
        assert!(outcome.counts.seen > 0, "{name}: no directive was walked");
        assert!(!outcome.toml.is_empty(), "{name}: empty TOML");
    }
}

#[test]
fn import_location_serialises_as_line_and_column() {
    let location = ImportLocation {
        line: 7,
        column: Some(3),
    };
    assert_eq!(
        serde_json::to_value(location).expect("location serialises"),
        serde_json::json!({ "line": 7, "column": 3 })
    );
    let without_column = ImportLocation {
        line: 9,
        column: None,
    };
    assert_eq!(
        serde_json::to_value(without_column).expect("location serialises"),
        serde_json::json!({ "line": 9, "column": null })
    );
}
