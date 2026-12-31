//! D-10 golden tests: exact `Display` text of ten representative diagnostics.
//!
//! `docs/config-errors.md` reproduces the same table and explains how to
//! regenerate it. Changing a message without updating both this file and the
//! document breaks the suite on purpose: the text is the operator contract.

use std::path::PathBuf;

use eqproxy_config::error::codes;
use eqproxy_config::validate::check;
use eqproxy_config::{ConfigError, parse_str};

#[allow(clippy::result_large_err)]
fn parse(source: &str) -> Result<eqproxy_config::Config, ConfigError> {
    parse_str(source, &PathBuf::from("eqproxy.toml"))
}

fn rendered_errors(source: &str) -> Vec<(String, ConfigError)> {
    let file = PathBuf::from("eqproxy.toml");
    let config = parse(source).expect("source must parse");
    let result = check(&config, source, &file);
    result
        .errors
        .into_iter()
        .map(|error| (error.to_string(), error))
        .collect()
}

fn parse_error(source: &str) -> ConfigError {
    parse(source).expect_err("source must be rejected by the parser")
}

// --- 1. Unknown key ---
const UNKNOWN_KEY: &str = "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\nmaxcon = 10\n[backend.api]\nserver = \"127.0.0.1:9000\"\n";
const UNKNOWN_KEY_MESSAGE: &str = "configuration error in eqproxy.toml:5:1 — field `listener.web.maxcon` [E_SCHEMA_FIELD]: TOML parse error at line 5, column 1\n  |\n5 | maxcon = 10\n  | ^^^^^^\nunknown field `maxcon`, expected one of `listen`, `mode`, `backend`, `redirect`, `default_response`, `maxconn`, `connect_timeout`, `idle_timeout`, `client_header_timeout`, `server_header_timeout`, `backend_read_timeout`, `backend_send_timeout`, `max_stream_duration`, `tls`, `quic`, `proxy_receive`, `proxy_allow`, `forwarded_headers`, `real_ip_cidrs`, `real_ip_header`, `real_ip_recursive`, `local_response`, `error_pages`, `force_proxy_date`, `continue_headers`, `compression`, `limits`, `plugin`, `cache`, `rules`\n\n  example: remove or fix the field name; the valid fields are in eqproxy.toml.example";

// --- 2. Wrong type ---
const WRONG_TYPE: &str = "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\nmaxconn = \"many\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n";
const WRONG_TYPE_MESSAGE: &str = "configuration error in eqproxy.toml:5:11 — field `listener.web.maxconn` [E_SCHEMA_TYPE]: TOML parse error at line 5, column 11\n  |\n5 | maxconn = \"many\"\n  |           ^^^^^^\ninvalid type: string \"many\", expected u32\n\n  example: maxconn = 1024";

// --- 3. Dangling backend reference ---
const DANGLING_BACKEND: &str = "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"ghost\"\n";
const DANGLING_BACKEND_MESSAGE: &str = "configuration error in eqproxy.toml:5:1 — field `listener.web.backend` [E_BACKEND]: backend \"ghost\" does not exist\n  example: backend = \"ghost\" requires a [backend.ghost] section with server = \"127.0.0.1:9000\"";

// --- 4. Unreachable rule (warning) ---
const UNREACHABLE_RULE: &str = "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"api\"\n[[listener.web.rules]]\nname = \"first\"\npath_prefix = \"/admin\"\nuse_backend = \"api\"\n[[listener.web.rules]]\nname = \"second\"\npath_prefix = \"/admin\"\nuse_backend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n";
const UNREACHABLE_RULE_MESSAGE: &str = "listener \"web\": rule \"second\" (eqproxy.toml:10) is unreachable — shadowed by earlier rule \"first\" (eqproxy.toml:6): every request it can match also matches the earlier rule (first match wins)";

// --- 5. TLS listener without certificate material ---
const TLS_WITHOUT_CERT: &str = "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8443\"\nmode = \"http\"\nbackend = \"api\"\n[listener.web.tls]\nmin_version = \"1.2\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n";
const TLS_WITHOUT_CERT_MESSAGE: &str = "configuration error in eqproxy.toml:6:1 — field `listener.web.tls` [E_TLS]: a TLS listener needs cert and key, or acme = \"<set>\"\n  example: cert = \"certs/fullchain.pem\" and key = \"certs/privkey.pem\", or acme = \"main\"";

// --- 6. Negative maxconn ---
const NEGATIVE_MAXCONN: &str = "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\nmaxconn = -1\n[backend.api]\nserver = \"127.0.0.1:9000\"\n";
const NEGATIVE_MAXCONN_MESSAGE: &str = "configuration error in eqproxy.toml:5:11 — field `listener.web.maxconn` [E_SCHEMA_TYPE]: TOML parse error at line 5, column 11\n  |\n5 | maxconn = -1\n  |           ^^\ninvalid value: integer `-1`, expected u32\n\n  example: maxconn = 1024";

// --- 7. Duplicate map key ---
const DUPLICATE_MAP_KEY: &str = "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"api\"\n[[listener.web.rules]]\nname = \"tenant\"\nmap = { name = \"tenants\", key = \"host\" }\nuse_backend = \"api\"\n[maps.tenants]\nentries = { acme = \"vip\", acme = \"free\" }\n[backend.api]\nserver = \"127.0.0.1:9000\"\n";
const DUPLICATE_MAP_KEY_MESSAGE: &str = "configuration error in eqproxy.toml:11:12 [E_PARSE_SYNTAX]: TOML parse error at line 11, column 12\n   |\n11 | entries = { acme = \"vip\", acme = \"free\" }\n   |            ^\nduplicate key `acme`\n\n  example: see eqproxy.toml.example";

// --- 8. Future schema_version ---
const FUTURE_SCHEMA: &str = "schema_version = 99\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n";
const FUTURE_SCHEMA_MESSAGE: &str = "configuration error in eqproxy.toml:1:1 — field `schema_version` [E_SCHEMA_VERSION]: schema_version = 99 not supported by this binary (supported: 1..=1)\n  example: schema_version = 1";

// --- 9. Duplicate listener address ---
const DUPLICATE_ADDRESS: &str = "schema_version = 1\n[listener.a]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n[listener.b]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n";
const DUPLICATE_ADDRESS_MESSAGE: &str = "configuration error in eqproxy.toml:6:1 — field `listener.b.listen` [E_LISTENER_ADDRESS]: listener \"a\" and listener \"b\" both listen on 127.0.0.1:8080; two listeners cannot share one address\n  example: give each listener its own port, e.g. listen = \"127.0.0.1:8081\"";

// --- 10. Rule with no action ---
const RULE_WITHOUT_ACTION: &str = "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"api\"\n[[listener.web.rules]]\nname = \"route\"\npath_prefix = \"/api\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n";
const RULE_WITHOUT_ACTION_MESSAGE: &str = "configuration error in eqproxy.toml:6:1 — field `listener.web.rules[0]` [E_RULE_ACTION]: set exactly one of use_backend, split, redirect or direct_response\n  example: use_backend = \"api\" (route) | split = [{ backend = \"stable\", weight = 90 }, { backend = \"canary\", weight = 10 }] | redirect = { status = 301, location = \"https://$host$request_uri\" } | direct_response = { status = 200, body = \"ok\" }";

#[test]
fn unknown_key_golden_message() {
    let err = parse_error(UNKNOWN_KEY);
    assert_eq!(err.code, codes::E_SCHEMA_FIELD);
    assert_eq!(err.to_string(), UNKNOWN_KEY_MESSAGE);
}

#[test]
fn wrong_type_golden_message() {
    let err = parse_error(WRONG_TYPE);
    assert_eq!(err.code, codes::E_SCHEMA_TYPE);
    assert_eq!(err.to_string(), WRONG_TYPE_MESSAGE);
}

#[test]
fn dangling_backend_golden_message() {
    let errors = rendered_errors(DANGLING_BACKEND);
    assert_eq!(errors.len(), 1, "errors: {errors:?}");
    assert_eq!(errors[0].1.code, codes::E_BACKEND);
    assert_eq!(errors[0].0, DANGLING_BACKEND_MESSAGE);
}

#[test]
fn unreachable_rule_golden_warning() {
    let file = PathBuf::from("eqproxy.toml");
    let config = parse(UNREACHABLE_RULE).expect("valid TOML");
    let result = check(&config, UNREACHABLE_RULE, &file);
    assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
    let shadow: Vec<_> = result
        .warnings
        .iter()
        .filter(|warning| warning.contains("is unreachable"))
        .collect();
    assert_eq!(shadow.len(), 1, "warnings: {:?}", result.warnings);
    assert_eq!(shadow[0], UNREACHABLE_RULE_MESSAGE);
}

#[test]
fn tls_without_certificate_golden_message() {
    let errors = rendered_errors(TLS_WITHOUT_CERT);
    assert_eq!(errors.len(), 1, "errors: {errors:?}");
    assert_eq!(errors[0].1.code, codes::E_TLS);
    assert_eq!(errors[0].0, TLS_WITHOUT_CERT_MESSAGE);
}

#[test]
fn negative_maxconn_golden_message() {
    let err = parse_error(NEGATIVE_MAXCONN);
    assert_eq!(err.code, codes::E_SCHEMA_TYPE);
    assert_eq!(err.to_string(), NEGATIVE_MAXCONN_MESSAGE);
}

#[test]
fn duplicate_map_key_golden_message() {
    let err = parse_error(DUPLICATE_MAP_KEY);
    assert_eq!(err.code, codes::E_PARSE_SYNTAX);
    assert_eq!(err.field, None, "a root-level parse failure has no field");
    assert_eq!(err.to_string(), DUPLICATE_MAP_KEY_MESSAGE);
}

#[test]
fn future_schema_version_golden_message() {
    let errors = rendered_errors(FUTURE_SCHEMA);
    assert_eq!(errors.len(), 1, "errors: {errors:?}");
    assert_eq!(errors[0].1.code, codes::E_SCHEMA_VERSION);
    assert_eq!(errors[0].0, FUTURE_SCHEMA_MESSAGE);
}

#[test]
fn duplicate_listener_address_golden_message() {
    let errors = rendered_errors(DUPLICATE_ADDRESS);
    assert_eq!(errors.len(), 1, "errors: {errors:?}");
    assert_eq!(errors[0].1.code, codes::E_LISTENER_ADDRESS);
    assert_eq!(errors[0].0, DUPLICATE_ADDRESS_MESSAGE);
}

#[test]
fn rule_without_action_golden_message() {
    let errors = rendered_errors(RULE_WITHOUT_ACTION);
    assert_eq!(errors.len(), 1, "errors: {errors:?}");
    assert_eq!(errors[0].1.code, codes::E_RULE_ACTION);
    assert_eq!(errors[0].0, RULE_WITHOUT_ACTION_MESSAGE);
}

/// Every golden message names `file:line:column` (or `file:line` for a
/// warning), its stable code and the field it is about.
#[test]
fn every_golden_message_carries_location_code_and_field() {
    for (name, message, marker, location) in [
        (
            "unknown key",
            UNKNOWN_KEY_MESSAGE,
            "[E_SCHEMA_FIELD]",
            "eqproxy.toml:5:1",
        ),
        (
            "wrong type",
            WRONG_TYPE_MESSAGE,
            "[E_SCHEMA_TYPE]",
            "eqproxy.toml:5:11",
        ),
        (
            "dangling backend",
            DANGLING_BACKEND_MESSAGE,
            "[E_BACKEND]",
            "eqproxy.toml:5:1",
        ),
        (
            "unreachable rule",
            UNREACHABLE_RULE_MESSAGE,
            "is unreachable",
            "eqproxy.toml:10",
        ),
        (
            "tls without cert",
            TLS_WITHOUT_CERT_MESSAGE,
            "[E_TLS]",
            "eqproxy.toml:6:1",
        ),
        (
            "negative maxconn",
            NEGATIVE_MAXCONN_MESSAGE,
            "[E_SCHEMA_TYPE]",
            "eqproxy.toml:5:11",
        ),
        (
            "duplicate map key",
            DUPLICATE_MAP_KEY_MESSAGE,
            "[E_PARSE_SYNTAX]",
            "eqproxy.toml:11:12",
        ),
        (
            "future schema",
            FUTURE_SCHEMA_MESSAGE,
            "[E_SCHEMA_VERSION]",
            "eqproxy.toml:1:1",
        ),
        (
            "duplicate address",
            DUPLICATE_ADDRESS_MESSAGE,
            "[E_LISTENER_ADDRESS]",
            "eqproxy.toml:6:1",
        ),
        (
            "rule without action",
            RULE_WITHOUT_ACTION_MESSAGE,
            "[E_RULE_ACTION]",
            "eqproxy.toml:6:1",
        ),
    ] {
        assert!(message.contains(location), "{name}: {message}");
        assert!(
            message.contains(marker),
            "{name}: missing {marker} in: {message}"
        );
        // Warnings have no `example:`; errors always end with one.
        if marker != "is unreachable" {
            assert!(message.contains("example:"), "{name}: {message}");
        }
    }
}

/// The JSON form is the flat, stable shape published in
/// `docs/config-errors.md`: missing parts are `null`, never omitted.
#[test]
fn golden_error_json_is_flat_and_stable() {
    let err = parse_error(WRONG_TYPE);
    let json = err.to_json();
    let object = json.as_object().expect("JSON object");
    let mut keys: Vec<_> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "cause", "code", "column", "example", "field", "file", "line"
        ]
    );
    assert_eq!(json["code"], "E_SCHEMA_TYPE");
    assert_eq!(json["file"], "eqproxy.toml");
    assert_eq!(json["line"], 5);
    assert_eq!(json["column"], 11);
    assert_eq!(json["field"], "listener.web.maxconn");
    assert_eq!(json["cause"], err.cause);
    assert_eq!(json["example"], "maxconn = 1024");
}
