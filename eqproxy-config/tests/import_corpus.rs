//! Corpus gate for `eqproxy config import` (Phase 8a, CE6/Q9/CE8).
//!
//! The four reference configurations in `docs/evidence/v085-config-import/raw/`
//! are real files (a `HAProxy`, an nginx, an ingress-nginx multi-document
//! manifest and an Envoy v3 bootstrap). For each one this test asserts the
//! contract the converter promises:
//!
//! 1. the generated `eqproxy.toml` parses **and** validates with the product's
//!    own parser (`import::convert` does it, and the test re-parses the text
//!    independently so a regression in `convert` cannot hide it);
//! 2. every walked source directive produced a classification — the report's
//!    "leídas" and "clasificadas" counters agree, and the report lists all of
//!    them;
//! 3. the conversion is not empty and names what it refused: each corpus file
//!    exercises features `EQProxy` does not have (syslog, Lua, ssl-passthrough,
//!    xDS), and those must appear as rejected, never disappear;
//! 4. converting twice yields the same bytes (deterministic: `BTreeMap`s and no
//!    timestamps).
//!
//! The include and TLS-divergence corpora are test fixtures under
//! `tests/fixtures/`, not evidence files: `docs/` publishes documentation.
//!
//! It does not claim traffic equivalence: that would need the origin backends
//! of each file. What it proves is the shape of the artifact and the honesty of
//! the report.

use std::path::{Path, PathBuf};

use eqproxy_config::import::{self, Outcome, Source};

fn corpus(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../docs/evidence/v085-config-import/raw")
        .join(name)
}

/// The nginx include and TLS-divergence corpora are test fixtures: `docs/`
/// publishes documentation and the evidence it cites, not inputs a test reads.
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn include_corpus(name: &str) -> PathBuf {
    fixture("nginx-includes").join(name)
}

fn convert(name: &str, source: Source) -> (String, Outcome) {
    let path = corpus(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("corpus file {} must be readable: {err}", path.display()));
    let outcome = import::convert(source, &text).unwrap_or_else(|err| {
        panic!("{name} must convert: {err}");
    });
    (text, outcome)
}

fn assert_contract(name: &str, text: &str, outcome: &Outcome) {
    // 1. The file validates with the real parser, not with a replica.
    let parsed = eqproxy_config::parse_str(&outcome.toml, Path::new(name))
        .unwrap_or_else(|err| panic!("{name}: generated TOML must parse: {err}"));
    let check = eqproxy_config::validate::check(&parsed, &outcome.toml, Path::new(name));
    assert!(
        check.is_valid(),
        "{name}: generated configuration must validate: {:?}",
        check
            .errors
            .iter()
            .map(|err| (err.field.clone(), err.cause.clone()))
            .collect::<Vec<_>>()
    );

    // 2. Every walked directive was classified and appears in the report.
    let walked = counter(&outcome.report, "Directivas leídas:");
    let classified = counter(&outcome.report, "clasificadas:");
    assert_eq!(
        walked, classified,
        "{name}: a walked directive produced no classification (silent omission)"
    );
    assert!(
        walked > 0,
        "{name}: the converter must walk the source, not skip it"
    );

    // 3. What the source has and EQProxy does not must be named.
    let rejected = outcome.counts.rejected;
    assert!(
        rejected > 0,
        "{name}: this corpus file exercises features EQProxy does not have today, \
         so at least one directive must be classified as rejected"
    );
    assert!(
        outcome.report.contains("Qué no se ha traducido"),
        "{name}: the report must summarise what was not translated"
    );
    assert!(
        !listeners_summary(&outcome.report).is_empty(),
        "{name}: at least one listener must be generated"
    );

    // 4. Deterministic output.
    let again = import::convert(source_of(name), text).expect("second pass");
    assert_eq!(
        again.toml, outcome.toml,
        "{name}: TOML must be deterministic"
    );
    assert_eq!(
        import::without_report_time(&again.report),
        import::without_report_time(&outcome.report),
        "{name}: report must be deterministic outside the measured time"
    );
}

/// Extracts the integer that follows `label` in the report header.
fn counter(report: &str, label: &str) -> usize {
    let start = report
        .find(label)
        .unwrap_or_else(|| panic!("report must carry «{label}»"));
    let rest = &report[start + label.len()..];
    let digits: String = rest
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    digits
        .parse()
        .unwrap_or_else(|_| panic!("«{label}» must be followed by a number"))
}

fn source_of(name: &str) -> Source {
    if name == "ingress-nginx-clean.yaml" {
        Source::Ingress
    } else if name.to_ascii_lowercase().ends_with(".cfg") {
        Source::Haproxy
    } else if name.to_ascii_lowercase().ends_with(".yaml") {
        Source::detect(&std::fs::read_to_string(corpus(name)).expect("read"))
    } else {
        Source::Nginx
    }
}

/// First listener row of the report table, proving the table is not empty.
fn listeners_summary(report: &str) -> String {
    report
        .lines()
        .skip_while(|line| !line.starts_with("| listener |"))
        .nth(2)
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn haproxy_frontend_backend_and_httpchk_convert() {
    let (text, outcome) = convert("haproxy.cfg", Source::Haproxy);
    assert_contract("haproxy.cfg", &text, &outcome);
    // HTTP health check is a real field since B-H6, not a gap.
    assert!(
        outcome.toml.contains("type = \"http\""),
        "option httpchk must become an HTTP health check:\n{}",
        outcome.toml
    );
    assert!(
        outcome.toml.contains("path_prefix = \"/api\"") || outcome.toml.contains("[[listener."),
        "rules must be emitted for the frontends that need them"
    );
    // A hostname server is accepted now (B-H13), not an error.
    assert!(
        outcome.report.contains("ejemplocpuerta.local"),
        "the hostname server must appear in the report"
    );
    // N-2: this file declares no TLS policy EQProxy cannot express, so the
    // report gains no degradation it cannot justify.
    assert!(
        !outcome.report.contains("Convertido con degradación"),
        "haproxy.cfg loses no security property:\n{}",
        outcome.report
    );
}

#[test]
fn nginx_vhosts_share_one_listener_with_host_rules_and_certs() {
    let (text, outcome) = convert("nginx.conf", Source::Nginx);
    assert_contract("nginx.conf", &text, &outcome);
    assert!(
        outcome.toml.contains("path_prefix = \"/api/\""),
        "the /api/ location must become a path rule:\n{}",
        outcome.toml
    );
    // Both vhosts share one listener: the default_server's certificate is the
    // listener's own, the other vhost rides in `certs[]`, and every rule is
    // tagged with its host so the two sites stay apart.
    // A top-level table is `[listener.<name>]`: one dot (after `listener`),
    // unlike `[listener.<name>.tls]` and the other subsections.
    let top_level_listeners = outcome
        .toml
        .lines()
        .filter(|line| {
            line.starts_with("[listener.")
                && line.ends_with(']')
                && line[1..line.len() - 1].matches('.').count() == 1
        })
        .count();
    assert_eq!(
        top_level_listeners, 2,
        "one listener per IP:port, including the 80→443 redirect listener:\n{}",
        outcome.toml
    );
    // The redirect-only server becomes a real listener whose fallback is a
    // local 3xx: no backend is invented for it and no request reaches one.
    let parsed = eqproxy_config::parse_str(&outcome.toml, Path::new("nginx.conf"))
        .expect("generated TOML parses");
    let redirect = parsed
        .listener
        .values()
        .find(|listener| listener.redirect.is_some())
        .expect("the server with only `return 301` must become a redirect listener");
    assert_eq!(redirect.listen, "0.0.0.0:80");
    assert!(redirect.backend.is_none(), "{redirect:?}");
    let redirect = redirect.redirect.as_ref().expect("redirect");
    assert_eq!(redirect.status, Some(301));
    assert_eq!(redirect.location, "https://$host$request_uri");
    assert!(
        !outcome.report.contains("créelo a mano"),
        "the redirect is no longer a manual step:\n{}",
        outcome.report
    );
    for needle in [
        "host = \"ejemplo.com\"",
        "host = \"panel.ejemplo.com\"",
        ".tls.certs]]",
        "names = [\"panel.ejemplo.com\"]",
        "use_backend = \"backend_10_0_2_5_3000\"",
    ] {
        assert!(
            outcome.toml.contains(needle),
            "the shared listener must carry {needle}:\n{}",
            outcome.toml
        );
    }
    assert!(
        !outcome.report.contains("quedan sin migrar")
            && !outcome.report.contains("varios vhosts comparten"),
        "a convertible vhost must not be reported as unmigrated:\n{}",
        outcome.report
    );
    assert!(
        outcome.toml.contains("gzip = true"),
        "gzip on must enable compression:\n{}",
        outcome.toml
    );
    // N-2: `proxy_ssl_verify off` is nginx's own default and the schema can
    // hold it, so nothing is degraded here.
    assert!(
        !outcome.report.contains("Convertido con degradación"),
        "nginx.conf loses no security property:\n{}",
        outcome.report
    );
}

#[test]
fn ingress_nginx_resolves_endpoints_and_annotations() {
    // The historical raw corpus carries a snippet and rewrite-target on the
    // `web` Ingress; I-02/I-03 reject that host, which is asserted here. The
    // clean copy exercises endpoints and the remaining annotations.
    let (text, outcome) = convert("ingress-nginx.yaml", Source::Ingress);
    assert_contract("ingress-nginx.yaml", &text, &outcome);
    assert!(
        outcome.report.contains("configuration-snippet")
            && outcome.report.contains("rewrite-target"),
        "the historical web host must be rejected explicitly"
    );
    assert!(
        outcome.report.contains("ssl-passthrough"),
        "ssl-passthrough has no equivalent and must be reported"
    );
    assert!(
        !outcome.toml.contains("host = \"ejemplo.com\"\nuse_backend"),
        "the rejected host must not reach a backend"
    );

    let clean_path = fixture("ingress-nginx-clean.yaml");
    let clean_text = std::fs::read_to_string(&clean_path).expect("clean corpus must be readable");
    let clean = import::convert(Source::Ingress, &clean_text).expect("clean corpus must convert");
    assert_contract("ingress-nginx-clean.yaml", &clean_text, &clean);
    assert!(
        clean.toml.contains("10.0.0.10:8080") && clean.toml.contains("10.0.1.20:8080"),
        "Endpoints must resolve to backend servers:\n{}",
        clean.toml
    );
    assert!(
        clean.toml.contains("rate_limit") && clean.toml.contains("cors"),
        "limit-rps and CORS annotations must land in the rules:\n{}",
        clean.toml
    );
}

#[test]
fn envoy_clusters_tls_and_routes_convert() {
    let (text, outcome) = convert("envoy.yaml", Source::Envoy);
    assert_contract("envoy.yaml", &text, &outcome);
    assert!(
        outcome.toml.contains("10.0.0.10:8080"),
        "cluster endpoints must become backend servers:\n{}",
        outcome.toml
    );
    assert!(
        outcome.toml.contains("server_name = \"api.interno\""),
        "UpstreamTlsContext.sni must become server_name:\n{}",
        outcome.toml
    );
    assert!(
        outcome.report.contains("xDS"),
        "dynamic_resources must be reported as unsupported"
    );
}

#[test]
fn detection_picks_the_right_dialect_for_each_corpus_file() {
    for (name, expected) in [
        ("haproxy.cfg", Source::Haproxy),
        ("nginx.conf", Source::Nginx),
        ("ingress-nginx.yaml", Source::Ingress),
        ("envoy.yaml", Source::Envoy),
    ] {
        let text = std::fs::read_to_string(corpus(name)).expect("read");
        assert_eq!(Source::detect(&text), expected, "{name}");
    }
    let caddyfile =
        std::fs::read_to_string(fixture("caddy-basic/Caddyfile")).expect("read the Caddy fixture");
    assert_eq!(Source::detect(&caddyfile), Source::Caddy);
    let caddy_json = std::fs::read_to_string(fixture("caddy-basic/site.json"))
        .expect("read the Caddy JSON fixture");
    assert_eq!(Source::detect(&caddy_json), Source::Caddy);
}

#[test]
fn nginx_include_corpus_keeps_every_vhost_in_glob_order() {
    let root = include_corpus("");
    let path = root.join("nginx.conf");
    let text = std::fs::read_to_string(&path).expect("read include corpus");
    let options = import::ImportOptions {
        include_root: Some(&root),
        traefik_static: None,
        traefik_docker: None,
        traefik_file: None,
        controller_evidence: None,
    };
    let outcome = import::convert_with_options(Source::Nginx, &text, options)
        .expect("the include corpus must convert");
    let parsed =
        eqproxy_config::parse_str(&outcome.toml, &path).expect("generated include TOML must parse");
    let check = eqproxy_config::validate::check(&parsed, &outcome.toml, &path);
    assert!(
        check.is_valid(),
        "generated include configuration must validate: {:?}",
        check
            .errors
            .iter()
            .map(|err| (err.field.clone(), err.cause.clone()))
            .collect::<Vec<_>>()
    );
    for needle in [
        "host = \"alpha.includes.test\"",
        "host = \"beta.includes.test\"",
        "use_backend = \"alpha\"",
        "use_backend = \"beta\"",
    ] {
        assert!(
            outcome.toml.contains(needle),
            "the include corpus must keep {needle}:\n{}",
            outcome.toml
        );
    }
    let alpha = outcome
        .toml
        .find("host = \"alpha.includes.test\"")
        .expect("alpha vhost");
    let beta = outcome
        .toml
        .find("host = \"beta.includes.test\"")
        .expect("beta vhost");
    assert!(
        alpha < beta,
        "conf.d glob must expand 10-alpha before 20-beta:\n{}",
        outcome.toml
    );
    assert!(
        outcome
            .report
            .contains("include expandido: 2 fichero(s) leído(s) en orden lexicográfico"),
        "the include itself must remain in the report:\n{}",
        outcome.report
    );
    let again = import::convert_with_options(Source::Nginx, &text, options)
        .expect("deterministic second include pass");
    assert_eq!(
        again.toml, outcome.toml,
        "include TOML must be deterministic"
    );
    assert_eq!(
        import::without_report_time(&again.report),
        import::without_report_time(&outcome.report),
        "include report must be deterministic outside the measured time"
    );
}

#[test]
fn nginx_tls_divergence_corpus_names_all_three_lost_policies() {
    // One listener cannot carry per-vhost TLS versions, ciphers and mTLS
    // policy. The default_server wins and the other vhost loses those three
    // properties; the report must name every one and count exactly three.
    let path = fixture("nginx-tls-divergence/nginx.conf");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("corpus file {} must be readable: {err}", path.display()));
    let (outcome, degraded) = import::convert_with_degraded(Source::Nginx, &text)
        .expect("the TLS-divergence corpus must convert");

    let mut names = degraded.clone();
    names.sort();
    let mut expected = vec![
        "ssl_protocols TLSv1.2".to_owned(),
        "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256".to_owned(),
        "ssl_client_certificate /etc/nginx/tls/clients.pem".to_owned(),
    ];
    expected.sort();
    assert_eq!(
        names, expected,
        "exactly the version, cipher and mTLS policies must be degraded"
    );

    assert!(
        outcome.report.contains("con degradación **3**"),
        "the summary must count the three losses:\n{}",
        outcome.report
    );
    assert!(
        outcome
            .report
            .contains("### ⚠️ convertido con degradación (revisar) (3)"),
        "the degraded section must list exactly three directives:\n{}",
        outcome.report
    );
    for loss in [
        "política de versiones TLS",
        "política de cifrados",
        "certificado de cliente (mTLS)",
    ] {
        assert!(
            outcome.report.contains(loss),
            "the report must name the lost {loss}:\n{}",
            outcome.report
        );
    }

    // The generated configuration is real: it parses and validates with the
    // product's own gate, and it keeps the default_server policy rather than
    // inventing per-vhost TLS that the schema cannot represent.
    let parsed = eqproxy_config::parse_str(&outcome.toml, &path)
        .expect("generated TLS-divergence TOML must parse");
    let check = eqproxy_config::validate::check(&parsed, &outcome.toml, &path);
    assert!(
        check.is_valid(),
        "generated TLS-divergence configuration must validate: {:?}",
        check
            .errors
            .iter()
            .map(|err| (err.field.clone(), err.cause.clone()))
            .collect::<Vec<_>>()
    );
    assert!(
        outcome.toml.contains("min_version = \"1.3\"")
            && outcome.toml.contains("max_version = \"1.3\"")
            && !outcome.toml.contains("TLSv1.2")
            && !outcome.toml.contains("min_version = \"1.2\""),
        "the default_server's TLS 1.3 policy must win:\n{}",
        outcome.toml
    );
    assert!(
        outcome.toml.contains("names = [\"b.example\"]")
            && outcome.toml.contains("/etc/nginx/tls/b.example.pem"),
        "the second vhost must keep its certificate:\n{}",
        outcome.toml
    );
    assert!(
        !outcome.toml.contains("client_ca")
            && !outcome.toml.contains("ECDHE-RSA-AES128-GCM-SHA256")
            && !outcome.toml.contains("HIGH:!aNULL"),
        "the listener must not claim the lost mTLS or cipher policy:\n{}",
        outcome.toml
    );

    let walked = counter(&outcome.report, "Directivas leídas:");
    let classified = counter(&outcome.report, "clasificadas:");
    assert_eq!(
        walked, classified,
        "every walked directive must be classified in the TLS-divergence corpus\n{}",
        outcome.report
    );
    let (again, degraded_again) = import::convert_with_degraded(Source::Nginx, &text)
        .expect("deterministic second TLS-divergence pass");
    assert_eq!(again.toml, outcome.toml, "TOML must be deterministic");
    assert_eq!(
        import::without_report_time(&again.report),
        import::without_report_time(&outcome.report),
        "report must be deterministic outside the measured time"
    );
    assert_eq!(
        degraded_again, degraded,
        "degraded names must be deterministic"
    );
}

/// B-08/P1-9: every parameter of a `HAProxy` `server` line has a verdict of its
/// own. The ones the schema holds per server land per server in the TOML; the
/// ones the schema only holds per backend are not collapsed silently; the
/// rest are named with their own reason.
#[test]
#[allow(clippy::too_many_lines)]
fn haproxy_server_line_directives_get_a_verdict_each() {
    let path = fixture("haproxy-server-directives/haproxy.cfg");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("fixture {} must be readable: {err}", path.display()));
    let (outcome, degraded) =
        import::convert_with_degraded(Source::Haproxy, &text).expect("per-server fixture converts");

    // The generated file is real: the product's own parser and gate accept it.
    let parsed = eqproxy_config::parse_str(&outcome.toml, &path).expect("generated TOML parses");
    let check = eqproxy_config::validate::check(&parsed, &outcome.toml, &path);
    assert!(
        check.is_valid(),
        "generated per-server configuration must validate: {:?}",
        check
            .errors
            .iter()
            .map(|err| (err.field.clone(), err.cause.clone()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        counter(&outcome.report, "Directivas leídas:"),
        counter(&outcome.report, "clasificadas:"),
        "every walked directive must be classified, including server parameters"
    );

    // Per server, not globally: weight, maxconn, backup, `disabled` and
    // `source` belong to their own server.
    let mixed = parsed.backend.get("mixed").expect("mixed backend");
    let entries = mixed.server_entries();
    assert_eq!(entries.len(), 4, "four servers in the mixed backend");
    assert_eq!(entries[0].addr, "10.0.0.10:8080");
    assert_eq!(entries[0].weight, 120);
    assert_eq!(entries[0].maxconn, 40);
    assert_eq!(entries[0].source, Some("10.0.0.99"));
    assert_eq!(
        entries[1].weight, 80,
        "the second server keeps its own weight"
    );
    assert_eq!(entries[1].maxconn, 0, "no inherited maxconn");
    assert_eq!(entries[1].source, None, "source is per server");
    assert!(entries[2].backup, "only the declared server is a backup");
    assert_eq!(entries[3].weight, 0, "`disabled` drains that server only");

    // PROXY v1 is a backend-level field: every server declares it in
    // `proxied`, so it is emitted; in `mixed` only two declare it, so it is
    // refused instead of announcing PROXY to the other two.
    assert_eq!(
        parsed
            .backend
            .get("proxied")
            .expect("proxied")
            .proxy_protocol,
        eqproxy_config::schema::ProxyProtocolMode::V1
    );
    assert_eq!(
        parsed.backend.get("mixed").expect("mixed").proxy_protocol,
        eqproxy_config::schema::ProxyProtocolMode::None,
        "a subset must not switch PROXY on for the whole backend"
    );
    assert!(
        outcome
            .report
            .contains("no se emite para no anunciar PROXY a los 2 servidor(es)"),
        "the refusal must name the other servers:\n{}",
        outcome.report
    );

    // A uniform TLS identity is emitted once; `ssl-min-ver` reaches the only
    // version field the backend has.
    let tls = parsed
        .backend
        .get("api_tls")
        .expect("api_tls")
        .tls
        .as_ref()
        .expect("uniform per-server TLS must reach [backend.*.tls]");
    assert!(tls.verify);
    assert_eq!(tls.server_name.as_deref(), Some("api.internal"));
    assert_eq!(tls.ca_file.as_deref(), Some("/etc/eqproxy/ca.pem"));
    assert_eq!(tls.alpn, vec!["h2".to_owned()]);
    assert_eq!(tls.min_version, eqproxy_config::schema::TlsVersion::V1_2);

    // A divergent identity is not overwritten in silence: the second server
    // is refused and the report says how to fix it.
    let divergent = parsed.backend.get("tls_divergent").expect("tls_divergent");
    assert_eq!(
        divergent
            .tls
            .as_ref()
            .and_then(|tls| tls.server_name.as_deref()),
        Some("a.internal"),
        "the first identity is the one emitted"
    );
    for needle in [
        "server b ssl",
        "ya la fija «a»",
        "separe este destino en otro backend",
    ] {
        assert!(
            outcome.report.contains(needle),
            "the divergent identity must be named: {needle}\n{}",
            outcome.report
        );
    }

    // Each unsupported per-server parameter has its own actionable reason,
    // attached to the server that declares it.
    for (directive, reason) in [
        ("server u1 tfo", "TCP Fast Open"),
        ("server u1 check-sni health.internal", "SNI del chequeo"),
        ("server u1 check-ssl", "chequeo de salud sobre TLS"),
        ("server u1 check-send-proxy", "PROXY protocol en el chequeo"),
        ("server u1 minconn 5", "mínimo de conexiones"),
        ("server u1 observe layer4", "modo de observación"),
        (
            "server u1 on-marked-down shutdown-sessions",
            "acción de estado",
        ),
        ("server u1 agent-port 9999", "chequeo por agente"),
        (
            "server u1 redir https://status.example.test",
            "regla redirect",
        ),
        ("server u1 interface eth0", "interfaz de salida"),
        ("server u1 namespace prod", "network namespace"),
        ("server u2 send-proxy-v2-ssl", "TLV de TLS"),
    ] {
        assert!(
            outcome.report.contains(directive),
            "the parameter `{directive}` must be classified under its server:\n{}",
            outcome.report
        );
        assert!(
            outcome.report.contains(reason),
            "`{directive}` needs its own reason ({reason}):\n{}",
            outcome.report
        );
    }
    // No generic «review it by hand» replaces a per-directive reason.
    for generic in [
        "parámetro de servidor sin equivalente conocido: revíselo a mano",
        "sin equivalente conocido: revíselo a mano",
    ] {
        assert!(
            !outcome.report.contains(generic),
            "generic review text must be gone ({generic}):\n{}",
            outcome.report
        );
    }

    // Only the two properties with no field are degraded, and both name what
    // was lost: the client certificate (mTLS) and the maximum TLS version.
    assert_eq!(
        degraded.len(),
        2,
        "exactly the two unrepresentable TLS properties degrade: {degraded:?}"
    );
    assert!(
        degraded
            .iter()
            .any(|name| name.contains("crt /etc/eqproxy/client.pem")),
        "the client certificate must be named: {degraded:?}"
    );
    assert!(
        degraded
            .iter()
            .any(|name| name.contains("ssl-max-ver TLSv1.2")),
        "the version cap must be named: {degraded:?}"
    );
    assert!(
        !outcome.toml.contains("/etc/eqproxy/client.pem"),
        "a client certificate has no field and must not be invented:\n{}",
        outcome.toml
    );

    let (again, degraded_again) =
        import::convert_with_degraded(Source::Haproxy, &text).expect("deterministic second pass");
    assert_eq!(again.toml, outcome.toml, "TOML must be deterministic");
    assert_eq!(
        import::without_report_time(&again.report),
        import::without_report_time(&outcome.report),
        "report must be deterministic outside the measured time"
    );
    assert_eq!(
        degraded_again, degraded,
        "degradations must be deterministic"
    );
}

/// B-08/P1-9: nginx `upstream` server parameters. `weight`, `max_conns`,
/// `backup` and `down` land per server; `max_fails`/`fail_timeout` (which the
/// schema only has per backend) and the nginx Plus metadata each get their
/// own reason.
#[test]
fn nginx_upstream_server_directives_get_a_verdict_each() {
    let path = fixture("nginx-server-directives/nginx.conf");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("fixture {} must be readable: {err}", path.display()));
    let (outcome, degraded) =
        import::convert_with_degraded(Source::Nginx, &text).expect("per-server fixture converts");

    let parsed = eqproxy_config::parse_str(&outcome.toml, &path).expect("generated TOML parses");
    let check = eqproxy_config::validate::check(&parsed, &outcome.toml, &path);
    assert!(
        check.is_valid(),
        "generated per-server configuration must validate: {:?}",
        check
            .errors
            .iter()
            .map(|err| (err.field.clone(), err.cause.clone()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        counter(&outcome.report, "Directivas leídas:"),
        counter(&outcome.report, "clasificadas:"),
        "every walked directive must be classified, including upstream parameters"
    );
    assert!(
        degraded.is_empty(),
        "nginx per-server parameters lose no security property: {degraded:?}"
    );

    let mixed = parsed.backend.get("mixed").expect("mixed upstream");
    let entries = mixed.server_entries();
    assert_eq!(entries.len(), 8, "eight servers in the mixed upstream");
    assert_eq!(entries[0].weight, 5);
    assert_eq!(entries[0].maxconn, 100, "max_conns is per server");
    assert_eq!(entries[1].weight, 5);
    assert_eq!(entries[1].maxconn, 100);
    assert!(entries[2].backup, "only the declared server is a backup");
    assert_eq!(entries[2].weight, 1);
    assert_eq!(entries[3].weight, 0, "`down` drains that server only");
    assert_eq!(entries[4].weight, 1, "slow_start does not drain");
    // The plain upstream keeps its own per-server caps, proving nothing is
    // collapsed to one backend-wide value.
    let plain = parsed.backend.get("plain").expect("plain upstream");
    let plain = plain.server_entries();
    assert_eq!(plain[0].weight, 2);
    assert_eq!(plain[0].maxconn, 20);
    assert_eq!(plain[1].weight, 1);
    assert_eq!(plain[1].maxconn, 0);

    for (directive, reason) in [
        (
            "server 10.0.1.10:8080 max_fails=3",
            "passive = true + fall = 3",
        ),
        (
            "server 10.0.1.10:8080 fail_timeout=30s",
            "ventana de indisponibilidad",
        ),
        ("server 10.0.1.12:8080 max_fails=1", "fall = 1"),
        ("server 10.0.1.13:8080 down", "«down» ≈ weight = 0"),
        (
            "server 10.0.1.14:8080 slow_start=30s",
            "slow_start (ventana entera, no por servidor)",
        ),
        ("server 10.0.1.15:8080 resolve", "resolve_interval"),
        ("server 10.0.1.16:8080 service=api", "nginx Plus"),
        ("server 10.0.1.17:8080 id=7", "metadato de nginx Plus"),
    ] {
        assert!(
            outcome.report.contains(directive),
            "the parameter `{directive}` must be classified under its server:\n{}",
            outcome.report
        );
        assert!(
            outcome.report.contains(reason),
            "`{directive}` needs its own reason ({reason}):\n{}",
            outcome.report
        );
    }
    for generic in [
        "parámetro de servidor sin equivalente conocido: revíselo a mano",
        "chequeo pasivo de nginx: EQProxy tiene check TCP activo y detección pasiva",
    ] {
        assert!(
            !outcome.report.contains(generic),
            "generic review text must be gone ({generic}):\n{}",
            outcome.report
        );
    }

    let (again, _) =
        import::convert_with_degraded(Source::Nginx, &text).expect("deterministic second pass");
    assert_eq!(again.toml, outcome.toml, "TOML must be deterministic");
    assert_eq!(
        import::without_report_time(&again.report),
        import::without_report_time(&outcome.report),
        "report must be deterministic outside the measured time"
    );
}

/// N-2 + B-08: the four reference sources gain no degradation the conversion
/// cannot justify. Per-server semantics are completed without relaxing any
/// security property of the corpus.
#[test]
fn corpus_declares_no_unjustified_degradation() {
    for (name, source) in [
        ("haproxy.cfg", Source::Haproxy),
        ("nginx.conf", Source::Nginx),
        ("ingress-nginx.yaml", Source::Ingress),
        ("envoy.yaml", Source::Envoy),
    ] {
        let (_, outcome) = convert(name, source);
        let (_, degraded) = import::convert_with_degraded(
            source,
            &std::fs::read_to_string(corpus(name)).expect("read"),
        )
        .expect("corpus converts with its degradation list");
        assert!(
            degraded.is_empty(),
            "{name}: the corpus must not gain a degradation: {degraded:?}"
        );
        assert!(
            outcome.report.contains("con degradación **0**"),
            "{name}: the summary must declare zero losses:\n{}",
            outcome.report
        );
    }
}

#[test]
fn nginx_include_corpus_cycle_fails_with_an_actionable_chain() {
    let root = include_corpus("");
    let path = root.join("cycle/nginx.conf");
    let text = std::fs::read_to_string(&path).expect("read cycle corpus");
    let error = import::convert_with_options(
        Source::Nginx,
        &text,
        import::ImportOptions {
            include_root: Some(&root),
            traefik_static: None,
            traefik_docker: None,
            traefik_file: None,
            controller_evidence: None,
        },
    )
    .expect_err("the cycle corpus must be rejected");
    assert!(
        error.message.contains("ciclo detectado")
            && error.message.contains("a.conf")
            && error.message.contains("b.conf"),
        "the cycle error must name the files: {}",
        error.message
    );
}

#[test]
fn caddy_fixture_converts_with_a_report_that_names_every_directive() {
    let text =
        std::fs::read_to_string(fixture("caddy-basic/Caddyfile")).expect("read the Caddy fixture");
    let outcome = import::convert(Source::Caddy, &text).expect("the Caddy fixture must convert");
    assert!(outcome.toml.contains("listen = \"0.0.0.0:8080\""));
    assert!(outcome.toml.contains("balance = \"leastconn\""));
    assert!(outcome.toml.contains("gzip = true"));
    assert_eq!(outcome.counts.rejected, 0);
    for directive in ["encode gzip", "lb_policy least_conn", "reverse_proxy"] {
        assert!(
            outcome.report.contains(directive),
            "{directive} missing from the report"
        );
    }
}

/// The repository's own migration references must be importable: they are the
/// configs the project promises to translate, so a converter change that
/// rejects one of them fails here before it reaches a release.
#[test]
fn the_migration_reference_configs_import_and_validate() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/migration");
    for (name, source) in [
        ("haproxy.cfg", Source::Haproxy),
        ("nginx.conf", Source::Nginx),
        ("envoy.yaml", Source::Envoy),
    ] {
        let path = docs.join(name);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
        let outcome = import::convert(source, &text)
            .unwrap_or_else(|err| panic!("{name} must import: {}", err.message));
        let parsed = eqproxy_config::parse_str(&outcome.toml, &path)
            .unwrap_or_else(|err| panic!("{name}: the TOML must parse: {}", err.cause));
        let check = eqproxy_config::validate::check(&parsed, &outcome.toml, &path);
        assert!(check.is_valid(), "{name}: {check:?}");
        assert!(!outcome.report.is_empty(), "{name}: empty report");
    }
}

/// v0.10.7 importer corpus: the native features added in S-01..S-05 now have
/// exact source-level equivalents. The map is emitted with `hostnames` and
/// `volatile`, `HAProxy` `errorfile` becomes a raw page whose headers survive,
/// and the current-date `HAProxy` idiom becomes `force_proxy_date`. A generic
/// response-header rule is deliberately not reinterpreted as a 100 Continue
/// header: no supported source format exposes that interim directly.
#[test]
fn v0107_corpus_converts_map_raw_headers_and_current_date() {
    let nginx_path = fixture("v0107-import/nginx-map-hostnames.conf");
    let nginx = std::fs::read_to_string(&nginx_path).expect("read nginx corpus");
    let outcome = import::convert(Source::Nginx, &nginx).expect("nginx map corpus imports");
    let parsed = eqproxy_config::parse_str(&outcome.toml, &nginx_path).expect("nginx TOML parses");
    let map = parsed
        .maps
        .get("backend_name")
        .expect("the native map is emitted even before a rule references it");
    assert!(map.hostnames && map.volatile, "{}", outcome.toml);
    assert_eq!(map.default.as_deref(), Some("api"));
    assert_eq!(
        map.entries
            .as_ref()
            .map_or(0, std::collections::BTreeMap::len),
        4,
        "{}",
        outcome.toml
    );
    assert!(
        !outcome.report.contains("map no traducido"),
        "{}",
        outcome.report
    );
    let nginx_check = eqproxy_config::validate::check(&parsed, &outcome.toml, &nginx_path);
    assert!(nginx_check.is_valid(), "{nginx_check:?}");

    let haproxy_path = fixture("v0107-import/haproxy-errorfile-date.cfg");
    let haproxy = std::fs::read_to_string(&haproxy_path).expect("read HAProxy corpus");
    let outcome = import::convert(Source::Haproxy, &haproxy).expect("HAProxy corpus imports");
    assert!(
        outcome.toml.contains("force_proxy_date = true")
            && outcome.toml.contains("format = \"raw\"")
            && outcome.toml.contains("codes = [502]"),
        "{}",
        outcome.toml
    );
    assert!(
        !outcome.report.contains("no copia el fichero")
            && outcome.report.contains("force_proxy_date = true"),
        "{}",
        outcome.report
    );
    assert!(
        outcome.report.lines().all(|line| {
            !(line.contains("http-response set-header Date") && line.contains("response_headers"))
        }),
        "the current-date rule must not stay a generic response-header review:\n{}",
        outcome.report
    );
    assert_eq!(outcome.counts.rejected, 0, "{}", outcome.report);
    let parsed =
        eqproxy_config::parse_str(&outcome.toml, &haproxy_path).expect("HAProxy TOML parses");
    let check = eqproxy_config::validate::check(&parsed, &outcome.toml, &haproxy_path);
    assert!(check.is_valid(), "{check:?}");

    let boundary_path = fixture("v0107-import/haproxy-response-header-boundary.cfg");
    let boundary = std::fs::read_to_string(&boundary_path).expect("read boundary corpus");
    let outcome = import::convert(Source::Haproxy, &boundary).expect("boundary corpus imports");
    assert!(
        !outcome.toml.contains("continue_headers"),
        "generic response headers are not 100 Continue fields:\n{}",
        outcome.toml
    );
    assert!(
        outcome
            .report
            .contains("http-response set-header X-Final yes")
            && outcome.report.contains("response_headers"),
        "the non-equivalent rule stays visible as a review:\n{}",
        outcome.report
    );
}
