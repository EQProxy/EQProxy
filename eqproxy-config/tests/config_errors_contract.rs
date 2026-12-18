//! D-07 contract tests: the published error code table and the
//! `schema_version` compatibility policy match the implementation.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use eqproxy_config::error::codes;
use eqproxy_config::validate::check;
use eqproxy_config::{SCHEMA_VERSION, parse_str};

const DOCS: &str = include_str!("../../docs/config-errors.md");
const ERROR_SOURCE: &str = include_str!("../src/error.rs");

/// Codes documented in the section 3 table (rows whose first cell is a
/// backticked `E_...` identifier).
fn documented_codes(docs: &str) -> BTreeSet<String> {
    docs.lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("| `E_")?;
            let end = rest.find('`')?;
            Some(format!("E_{}", &rest[..end]))
        })
        .collect()
}

/// Codes declared as `pub const E_...` in `error::codes`.
fn declared_codes() -> BTreeSet<String> {
    ERROR_SOURCE
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("pub const E_")?;
            let end = rest.find(':')?;
            Some(format!("E_{}", &rest[..end]))
        })
        .collect()
}

/// Finds every `codes::E_...` reference in the crate's `src/` tree.
fn collect_emitted_codes(dir: &Path, out: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display())) {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            collect_emitted_codes(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            for (index, _) in text.match_indices("codes::E_") {
                let tail = &text[index + "codes::".len()..];
                let end = tail
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(tail.len());
                out.insert(tail[..end].to_owned());
            }
        }
    }
}

fn src_tree() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

#[test]
fn documented_codes_match_the_emitted_constants() {
    let docs = documented_codes(DOCS);
    let all: BTreeSet<String> = codes::ALL.iter().map(|code| (*code).to_owned()).collect();
    assert_eq!(all.len(), codes::ALL.len(), "codes::ALL has duplicates");
    let missing: Vec<_> = all.difference(&docs).collect();
    let extra: Vec<_> = docs.difference(&all).collect();
    assert!(
        missing.is_empty(),
        "documented table is missing codes: {missing:?}"
    );
    assert!(
        extra.is_empty(),
        "documented table has codes that do not exist: {extra:?}"
    );
}

#[test]
fn every_declared_constant_is_listed_in_all() {
    let declared = declared_codes();
    let all: BTreeSet<String> = codes::ALL.iter().map(|code| (*code).to_owned()).collect();
    assert_eq!(declared, all, "error::codes constants vs codes::ALL");
}

#[test]
fn every_code_used_in_source_is_declared_and_documented() {
    let mut emitted = BTreeSet::new();
    collect_emitted_codes(&src_tree(), &mut emitted);
    assert!(
        !emitted.is_empty(),
        "no codes::E_... reference found in src (scan is broken)"
    );
    let docs = documented_codes(DOCS);
    let all: BTreeSet<String> = codes::ALL.iter().map(|code| (*code).to_owned()).collect();
    for code in &emitted {
        assert!(
            all.contains(code),
            "emitted code {code} is not in codes::ALL"
        );
        assert!(docs.contains(code), "emitted code {code} is not documented");
    }
}

fn valid_body(version_line: &str) -> String {
    format!(
        "{version_line}\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n"
    )
}

fn check_version(version: u32) -> eqproxy_config::CheckResult {
    let source = valid_body(&format!("schema_version = {version}"));
    let file = PathBuf::from("eqproxy.toml");
    let config = parse_str(&source, &file).expect("schema_version parses as u32");
    check(&config, &source, &file)
}

#[test]
fn schema_version_accepts_the_current_and_previous_and_rejects_newer() {
    // The version this binary knows is accepted without errors.
    let current = check_version(SCHEMA_VERSION);
    assert!(
        current.is_valid(),
        "schema_version = {SCHEMA_VERSION} must load: {:?}",
        current.errors
    );

    // A future version is rejected with a stable code, the field, the
    // 1-based location and the supported range in the cause.
    let future = check_version(SCHEMA_VERSION + 1);
    let error = future
        .errors
        .iter()
        .find(|error| error.field.as_deref() == Some("schema_version"))
        .unwrap_or_else(|| panic!("no schema_version error: {:?}", future.errors));
    assert_eq!(error.code, codes::E_SCHEMA_VERSION);
    assert!(
        error
            .cause
            .contains(&format!("supported: 1..={SCHEMA_VERSION}")),
        "cause: {}",
        error.cause
    );
    let location = error.location.as_ref().expect("schema_version is located");
    assert_eq!(location.line, 1);
    assert_eq!(location.column, Some(1));

    // Version 0 is always invalid.
    let zero = check_version(0);
    assert!(
        zero.errors
            .iter()
            .any(|error| error.code == codes::E_SCHEMA_VERSION),
        "errors: {:?}",
        zero.errors
    );

    // The previous version (N-1) stays accepted once it exists; while
    // SCHEMA_VERSION is 1 the previous slot is 0, which is the invalid
    // value checked above.
    if SCHEMA_VERSION >= 2 {
        let previous = check_version(SCHEMA_VERSION - 1);
        assert!(
            previous.is_valid(),
            "schema_version = {} (N-1) must load: {:?}",
            SCHEMA_VERSION - 1,
            previous.errors
        );
    }
}

#[test]
fn golden_table_in_docs_has_the_ten_messages_with_lines() {
    // Each representative case: the location that must be named and a
    // signature of its real message, copied in docs/config-errors.md.
    let cases = [
        (
            "eqproxy.toml:5:1 — field `listener.web.maxcon` [E_SCHEMA_FIELD]",
            "unknown field `maxcon`",
        ),
        (
            "eqproxy.toml:5:11 — field `listener.web.maxconn` [E_SCHEMA_TYPE]: TOML parse error at line 5, column 11",
            "invalid type: string \"many\", expected u32",
        ),
        (
            "eqproxy.toml:5:1 — field `listener.web.backend` [E_BACKEND]: backend \"ghost\" does not exist",
            "backend = \"ghost\" requires a [backend.ghost] section",
        ),
        (
            "listener \"web\": rule \"second\" (eqproxy.toml:10) is unreachable — shadowed by earlier rule \"first\" (eqproxy.toml:6)",
            "every request it can match also matches the earlier rule (first match wins)",
        ),
        (
            "eqproxy.toml:6:1 — field `listener.web.tls` [E_TLS]: a TLS listener needs cert and key, or acme = \"<set>\"",
            "cert = \"certs/fullchain.pem\" and key = \"certs/privkey.pem\", or acme = \"main\"",
        ),
        (
            "eqproxy.toml:5:11 — field `listener.web.maxconn` [E_SCHEMA_TYPE]: TOML parse error at line 5, column 11",
            "invalid value: integer `-1`, expected u32",
        ),
        (
            "eqproxy.toml:11:12 [E_PARSE_SYNTAX]: TOML parse error at line 11, column 12",
            "duplicate key `acme`",
        ),
        (
            "eqproxy.toml:1:1 — field `schema_version` [E_SCHEMA_VERSION]: schema_version = 99 not supported by this binary (supported: 1..=1)",
            "example: schema_version = 1",
        ),
        (
            "eqproxy.toml:6:1 — field `listener.b.listen` [E_LISTENER_ADDRESS]: listener \"a\" and listener \"b\" both listen on 127.0.0.1:8080",
            "two listeners cannot share one address",
        ),
        (
            "eqproxy.toml:6:1 — field `listener.web.rules[0]` [E_RULE_ACTION]: set exactly one of use_backend, split, redirect or direct_response",
            "direct_response = { status = 200, body = \"ok\" }",
        ),
    ];
    for (location, signature) in cases {
        assert!(
            DOCS.contains(location),
            "docs/config-errors.md is missing the golden location: {location}"
        );
        assert!(
            DOCS.contains(signature),
            "docs/config-errors.md is missing the golden signature: {signature}"
        );
    }
    assert!(
        DOCS.contains("cargo test -p eqproxy-config --test error_messages"),
        "the document must say how to reproduce the goldens"
    );
}
