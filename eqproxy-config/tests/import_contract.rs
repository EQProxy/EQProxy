//! Importer contract tests added by the v0.10.5 importer audit.
//!
//! They pin the behaviour the guides and `config import --help` announce:
//! a rejected-only source keeps its report (exit 2), a Caddy wildcard
//! matcher is not an upstream, a Traefik TLS entrypoint is rejected, and
//! the Envoy and ingress-nginx migration fixtures import partially with a
//! TOML that validates with the product parser.

use std::path::{Path, PathBuf};

use eqproxy_config::import::{self, ImportOptions, Source};

fn fixture(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

fn read(path: &str) -> String {
    let full = fixture(path);
    std::fs::read_to_string(&full).unwrap_or_else(|err| panic!("read {}: {err}", full.display()))
}

fn assert_valid(name: &str, toml: &str) {
    let path = Path::new(name);
    let parsed = eqproxy_config::parse_str(toml, path)
        .unwrap_or_else(|err| panic!("{name}: generated TOML must parse: {err}"));
    let check = eqproxy_config::validate::check(&parsed, toml, path);
    assert!(
        check.is_valid(),
        "{name}: generated TOML must validate: {check:?}"
    );
}

const TRAEFIK_DYNAMIC: &str = "http:\n  routers:\n    app:\n      rule: Host(`a.example`)\n      service: s\n  services:\n    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n";
const TRAEFIK_WEB: &str = "entryPoints:\n  web:\n    address: \":18080\"\n";
const TRAEFIK_WEB_TLS: &str = "entryPoints:\n  web:\n    address: \":18080\"\n  websecure:\n    address: \":18443\"\n    http:\n      tls: {}\n";
const TRAEFIK_TLS_ONLY: &str =
    "entryPoints:\n  websecure:\n    address: \":18443\"\n    http:\n      tls: {}\n";

fn traefik(dynamic: &str, static_text: &str) -> Result<import::Outcome, import::ImportError> {
    import::convert_with_options(
        Source::Traefik,
        dynamic,
        ImportOptions {
            traefik_static: Some(static_text),
            ..ImportOptions::default()
        },
    )
}

#[test]
fn caddy_wildcard_reverse_proxy_matcher_is_a_catch_all() {
    let outcome = import::convert(
        Source::Caddy,
        ":8080 {\n reverse_proxy * 127.0.0.1:9000\n}\n",
    )
    .expect("the wildcard matcher must not become an upstream");
    assert!(!outcome.toml.contains("*:80"), "{}", outcome.toml);
    assert!(outcome.toml.contains("127.0.0.1:9000"), "{}", outcome.toml);
    assert_eq!(outcome.counts.rejected, 0, "{}", outcome.report);
    assert_valid("caddy-wildcard", &outcome.toml);
}

#[test]
fn caddy_respond_is_rejected_but_does_not_break_the_wildcard_proxy() {
    let outcome = import::convert(
        Source::Caddy,
        ":8080 {\n @health path /healthz\n respond @health \"ok\" 200\n reverse_proxy * 127.0.0.1:9000\n}\n",
    )
    .expect("respond is a reported rejection, not an internal validation error");
    assert!(outcome.report.contains("respond"), "{}", outcome.report);
    assert!(outcome.counts.rejected >= 1, "{}", outcome.report);
    assert!(!outcome.toml.contains("*:80"), "{}", outcome.toml);
    assert_valid("caddy-respond", &outcome.toml);
}

#[test]
fn caddy_placeholder_blocked_site_is_rejected_only_with_report() {
    let err = import::convert(
        Source::Caddy,
        ":8080 {\n header X-Host {http.request.host}\n reverse_proxy 127.0.0.1:9000\n}\n",
    )
    .expect_err("the only site is blocked by a review placeholder");
    assert!(err.rejected_only, "{}", err.message);
    let report = err
        .report
        .as_deref()
        .expect("a rejected-only conversion keeps its report");
    assert!(report.contains("http.request.host"), "{report}");
    assert!(report.contains("sitio no emitido"), "{report}");
}

#[test]
fn caddy_file_server_site_is_rejected_only_with_report_and_location() {
    let err = import::convert(
        Source::Caddy,
        ":8080 {\n reverse_proxy 127.0.0.1:9000\n file_server\n}\n",
    )
    .expect_err("file_server blocks the site");
    assert_eq!(err.location.as_ref().map(|loc| loc.line), Some(3));
    assert!(err.rejected_only, "{}", err.message);
    let report = err
        .report
        .as_deref()
        .expect("a blocked site keeps its report");
    assert!(report.contains("file_server"), "{report}");
}

#[test]
fn traefik_tls_entrypoint_is_rejected_even_when_web_converts() {
    let outcome = traefik(TRAEFIK_DYNAMIC, TRAEFIK_WEB_TLS).expect("the plain entrypoint converts");
    assert_eq!(outcome.counts.rejected, 1, "{}", outcome.report);
    assert!(outcome.toml.contains("0.0.0.0:18080"), "{}", outcome.toml);
    assert!(!outcome.toml.contains("18443"), "{}", outcome.toml);
    assert!(
        outcome.report.contains("entryPoints.websecure.http.tls"),
        "{}",
        outcome.report
    );
    assert_valid("traefik-web-tls", &outcome.toml);
}

#[test]
fn traefik_tls_only_entrypoint_is_rejected_only_with_report() {
    let err = traefik(TRAEFIK_DYNAMIC, TRAEFIK_TLS_ONLY)
        .expect_err("a TLS-only entrypoint cannot become a plain listener");
    assert!(err.message.contains("no listener"), "{}", err.message);
    assert!(err.rejected_only, "{}", err.message);
    let report = err.report.as_deref().expect("the refusal keeps its report");
    assert!(
        report.contains("entryPoints.websecure.http.tls"),
        "{report}"
    );
}

#[test]
fn traefik_without_static_is_rejected_only_with_report() {
    let err = import::convert(Source::Traefik, TRAEFIK_DYNAMIC)
        .expect_err("without --static there are no entryPoints");
    assert!(err.rejected_only, "{}", err.message);
    let report = err
        .report
        .as_deref()
        .expect("the report explains the missing entryPoints");
    assert!(report.contains("entryPoints"), "{report}");
}

#[test]
fn traefik_missing_middleware_is_an_input_error() {
    let dynamic = "http:\n  routers:\n    app:\n      rule: Host(`a.example`)\n      service: s\n      middlewares: [missing]\n  services:\n    s:\n      loadBalancer:\n        servers:\n          - url: http://127.0.0.1:9000\n";
    let err = traefik(dynamic, TRAEFIK_WEB).expect_err("a missing middleware rejects the route");
    assert!(err.message.contains("missing"), "{}", err.message);
    assert!(err.message.contains("middleware"), "{}", err.message);
    assert!(
        !err.rejected_only,
        "T-13 documents exit 1 for a missing reference"
    );
    assert!(
        err.report.is_none(),
        "no report is written for the missing reference"
    );
}

#[test]
fn envoy_migration_fixture_imports_partially_and_validates() {
    let outcome = import::convert(Source::Envoy, &read("docs/migration/envoy.yaml"))
        .expect("the migration fixture must import");
    assert!(outcome.counts.rejected >= 1, "{}", outcome.report);
    assert!(outcome.report.contains("safe_regex"), "{}", outcome.report);
    assert!(
        outcome.report.contains("Qué no se ha traducido"),
        "{}",
        outcome.report
    );
    assert_valid("envoy-migration", &outcome.toml);
}

#[test]
fn ingress_without_default_backend_reviews_the_fallback() {
    let source = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: app\n  namespace: default\nspec:\n  rules:\n    - host: app.example\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 80\n";
    let outcome = import::convert(Source::Ingress, source).expect("the rule still converts");
    assert!(
        outcome.report.contains("sin defaultBackend"),
        "missing fallback review:\n{}",
        outcome.report
    );
    assert_eq!(outcome.counts.rejected, 0, "{}", outcome.report);
    assert_valid("ingress-no-default", &outcome.toml);

    let with_default = source.replace(
        "spec:\n  rules:",
        "spec:\n  defaultBackend:\n    service:\n      name: web\n      port:\n        number: 80\n  rules:",
    );
    let outcome = import::convert(Source::Ingress, &with_default)
        .expect("an explicit defaultBackend converts");
    assert!(
        !outcome.report.contains("sin defaultBackend"),
        "an explicit defaultBackend needs no fallback review:\n{}",
        outcome.report
    );
    let host_pos = outcome
        .toml
        .find("host = \"app.example\"")
        .expect("the host rule is emitted");
    let default_pos = outcome
        .toml
        .find("name = \"-/\"")
        .expect("the defaultBackend becomes a host-less route");
    assert!(
        host_pos < default_pos,
        "host rules must precede the host-less defaultBackend:\n{}",
        outcome.toml
    );
    assert_eq!(
        outcome.toml.matches("name = \"-/\"").count(),
        1,
        "only one host-less fallback route is emitted:\n{}",
        outcome.toml
    );
    assert_valid("ingress-with-default", &outcome.toml);
}

#[test]
fn ingress_guide_fixture_imports_as_file_objects_and_validates() {
    let outcome = import::convert(Source::Ingress, &read("docs/migration/ingress.yaml"))
        .expect("the ingress fixture must import");
    assert!(outcome.counts.rejected >= 1, "{}", outcome.report);
    assert!(
        outcome.report.contains("configuration-snippet"),
        "{}",
        outcome.report
    );
    assert!(
        outcome.toml.contains("status = 503"),
        "the snippet host must stay fail-closed: {}",
        outcome.toml
    );
    let api_pos = outcome
        .toml
        .find("host = \"api.example.com\"")
        .expect("the api host rule is emitted");
    let fallback_pos = outcome
        .toml
        .find("name = \"-/\"")
        .expect("the host-less fallback is emitted");
    assert!(
        api_pos < fallback_pos,
        "host rules must precede the host-less fallback:\n{}",
        outcome.toml
    );
    assert_valid("ingress-migration", &outcome.toml);
}
