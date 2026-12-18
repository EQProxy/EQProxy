//! E2E diagnostics through the real `eqproxy` binary (D-01, D-06, D-08):
//! `config explain` with rule/backend source locations and first-match-wins
//! stopping, traffic-oriented `config diff --journey`, and the stable `--json`
//! contract on `validate`, `explain`, `diff` and `import` (including exit
//! codes 0/1/2 and the published schema).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_eqproxy"))
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate directory has a parent")
        .to_path_buf()
}

fn migration() -> &'static str {
    "docs/migration/eqproxy.toml"
}

fn baseline() -> &'static str {
    "eqproxy-cli/tests/fixtures/migration-v095.toml"
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("eqproxy-diag-{}-{name}", std::process::id()))
}

fn run(args: &[&str]) -> Output {
    bin()
        .current_dir(workspace_root())
        .args(args)
        .output()
        .expect("run eqproxy")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Parses stdout as JSON and proves the round-trip: serialising the parsed
/// value and parsing it again yields the same value.
fn parse_json(output: &Output) -> serde_json::Value {
    let text = stdout(output);
    let value: serde_json::Value =
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("stdout is not JSON: {e}\n{text}"));
    let reserialised = serde_json::to_string(&value).expect("serialize parsed JSON");
    let again: serde_json::Value =
        serde_json::from_str(&reserialised).expect("parse reserialised JSON");
    assert_eq!(value, again, "JSON round-trip changed the value");
    value
}

fn explain_args(config: &str) -> Vec<String> {
    vec![
        "config".to_owned(),
        "explain".to_owned(),
        "--config".to_owned(),
        config.to_owned(),
        "--listener".to_owned(),
        "web".to_owned(),
    ]
}

fn as_refs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn explain_migration_journeys_name_the_rule_location_and_backend() {
    // m1: GET / shop.example.com -> rule "shop" -> backend web (rule header
    // line 97, backend header line 102 in docs/migration/eqproxy.toml).
    let mut args = explain_args(migration());
    args.extend(
        [
            "--method",
            "GET",
            "--host",
            "shop.example.com",
            "--path",
            "/",
        ]
        .iter()
        .map(|s| (*s).to_owned()),
    );
    let out = run(&as_refs(&args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    for expected in [
        "rule[0] \"healthz\": no match (path: expected \"/healthz\", got \"/\") [source: docs/migration/eqproxy.toml:18:1]",
        "rule[6] \"canary-cookie\": no match (cookie \"canary\": not present) [source: docs/migration/eqproxy.toml:63:1]",
        "rule[11] \"shop\": match -> use_backend \"web\" [source: docs/migration/eqproxy.toml:97:1]",
        "route_decision: first matching rule -> use_backend \"web\" (rule \"shop\" at docs/migration/eqproxy.toml:97:1)",
        "backend \"web\": balance=roundrobin servers=1 tls=no proxy_protocol=none health_check=none affinity=none source=docs/migration/eqproxy.toml:102:1",
        "server 172.24.0.11:80 weight=1 state=UP(initial)",
        "decision: server 172.24.0.11:80",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
    // All twelve rules are evaluated before the last one can match.
    assert!(text.contains("rules: 12 (first match wins)"), "{text}");
    for index in 0..11 {
        assert!(
            text.contains(&format!("rule[{index}] \"")),
            "rule[{index}] must appear before the winner: {text}"
        );
    }

    // m2: GET /api/x shop.example.com + Cookie: canary=on -> canary-cookie
    // -> backend canary; rules after the winner are not evaluated.
    let mut args = explain_args(migration());
    args.extend(
        [
            "--method",
            "GET",
            "--host",
            "shop.example.com",
            "--path",
            "/api/x",
            "--header",
            "Cookie=canary=on",
        ]
        .iter()
        .map(|s| (*s).to_owned()),
    );
    let out = run(&as_refs(&args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    for expected in [
        "rule[6] \"canary-cookie\": match -> use_backend \"canary\" [source: docs/migration/eqproxy.toml:63:1]",
        "rule[7] \"canary-header\": not evaluated (first match wins) [source: docs/migration/eqproxy.toml:69:1]",
        "rule[11] \"shop\": not evaluated (first match wins) [source: docs/migration/eqproxy.toml:97:1]",
        "route_decision: first matching rule -> use_backend \"canary\" (rule \"canary-cookie\" at docs/migration/eqproxy.toml:63:1)",
        "backend \"canary\": balance=roundrobin servers=1",
        "decision: server 172.24.0.14:80",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
    assert!(
        !text.contains("\"shop\": match"),
        "later rules never win: {text}"
    );

    // m3: GET / shop.example.com + X-Canary: on -> canary-header -> canary.
    let mut args = explain_args(migration());
    args.extend(
        [
            "--method",
            "GET",
            "--host",
            "shop.example.com",
            "--path",
            "/",
            "--header",
            "X-Canary=on",
        ]
        .iter()
        .map(|s| (*s).to_owned()),
    );
    let out = run(&as_refs(&args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    for expected in [
        "rule[6] \"canary-cookie\": no match (cookie \"canary\": not present)",
        "rule[7] \"canary-header\": match -> use_backend \"canary\" [source: docs/migration/eqproxy.toml:69:1]",
        "rule[8] \"api-rewrite\": not evaluated (first match wins)",
        "route_decision: first matching rule -> use_backend \"canary\" (rule \"canary-header\" at docs/migration/eqproxy.toml:69:1)",
        "backend \"canary\": balance=roundrobin servers=1",
        "decision: server 172.24.0.14:80",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }

    // m12: GET /x other.example.com -> no rule matches -> default backend
    // fallback, with the [backend.fallback] line (114).
    let mut args = explain_args(migration());
    args.extend(
        [
            "--method",
            "GET",
            "--host",
            "other.example.com",
            "--path",
            "/x",
        ]
        .iter()
        .map(|s| (*s).to_owned()),
    );
    let out = run(&as_refs(&args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    for expected in [
        "route_decision: no rule matched -> default backend \"fallback\" (backend \"fallback\" at docs/migration/eqproxy.toml:114:1)",
        "backend \"fallback\": balance=roundrobin servers=1",
        "server 172.24.0.15:80 weight=1 state=UP(initial)",
        "decision: server 172.24.0.15:80",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
    assert!(!text.contains(": match ->"), "no rule matches m12: {text}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn explain_json_matches_the_trace_and_round_trips() {
    let mut args = explain_args(migration());
    args.extend(
        [
            "--method",
            "GET",
            "--host",
            "shop.example.com",
            "--path",
            "/",
            "--json",
        ]
        .iter()
        .map(|s| (*s).to_owned()),
    );
    let out = run(&as_refs(&args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        !stderr(&out).contains("warning:") && !stderr(&out).contains("error:"),
        "JSON mode must not mix human messages into the report: {}",
        stderr(&out)
    );
    let value = parse_json(&out);
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["command"], "config.explain");
    assert_eq!(value["ok"], true);
    assert_eq!(value["request"]["method"], "GET");
    assert_eq!(value["request"]["host"], "shop.example.com");
    assert_eq!(value["request"]["path"], "/");
    assert_eq!(value["listener"]["name"], "web");
    assert_eq!(value["listener"]["mode"], "http");
    assert_eq!(value["listener"]["location"]["line"], 11);
    assert!(
        value["warnings"].as_array().is_some_and(|w| !w.is_empty()),
        "warnings travel in the JSON report: {}",
        value["warnings"]
    );

    let rules = value["rules"].as_array().expect("rules array");
    assert_eq!(rules.len(), 12, "every rule is reported");
    assert_eq!(rules[0]["name"], "healthz");
    assert_eq!(rules[0]["matched"], false);
    assert_eq!(rules[0]["evaluated"], true);
    assert!(
        rules[0]["failed_predicate"]
            .as_str()
            .is_some_and(|reason| reason.contains("path")),
        "failed_predicate names the predicate: {}",
        rules[0]["failed_predicate"]
    );
    assert_eq!(rules[0]["action"], serde_json::Value::Null);
    assert_eq!(rules[0]["location"]["line"], 18);
    assert_eq!(rules[11]["name"], "shop");
    assert_eq!(rules[11]["matched"], true);
    assert_eq!(rules[11]["evaluated"], true);
    assert_eq!(rules[11]["failed_predicate"], serde_json::Value::Null);
    assert_eq!(rules[11]["action"], "use_backend \"web\"");
    assert_eq!(rules[11]["location"]["line"], 97);
    assert!(
        rules[11]["location"]["file"]
            .as_str()
            .is_some_and(|f| f.ends_with("docs/migration/eqproxy.toml")),
        "location file: {}",
        rules[11]["location"]["file"]
    );

    let decision = &value["decision"];
    assert_eq!(decision["kind"], "rule");
    assert_eq!(decision["rule"]["name"], "shop");
    assert_eq!(decision["rule"]["index"], 11);
    assert_eq!(decision["rule"]["location"]["line"], 97);
    assert_eq!(decision["location"]["line"], 97);
    assert_eq!(decision["action"], "use_backend \"web\"");
    assert_eq!(decision["backend"], "web");
    assert_eq!(decision["backend_location"]["line"], 102);
    assert_eq!(decision["pool"]["balance"], "roundrobin");
    assert_eq!(decision["pool"]["servers"], 1);
    assert_eq!(decision["chosen_server"], "172.24.0.11:80");
    assert_eq!(value["backend"]["name"], "web");
    assert_eq!(value["backend"]["servers"][0]["addr"], "172.24.0.11:80");
    assert_eq!(value["backend"]["servers"][0]["state"], "UP(initial)");
    assert_eq!(value["timeouts"]["connect_ms"], 5000);
    assert_eq!(value["timeouts"]["idle_ms"], 60000);
    assert!(
        value["timeout_on_fire"]
            .as_str()
            .is_some_and(|t| t.starts_with("connect=502 after 5s")),
        "timeout_on_fire: {}",
        value["timeout_on_fire"]
    );

    // m2 JSON: the winner is canary-cookie and the next rule is not evaluated.
    let mut args = explain_args(migration());
    args.extend(
        [
            "--method",
            "GET",
            "--host",
            "shop.example.com",
            "--path",
            "/api/x",
            "--header",
            "Cookie=canary=on",
            "--json",
        ]
        .iter()
        .map(|s| (*s).to_owned()),
    );
    let out = run(&as_refs(&args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = parse_json(&out);
    let rules = value["rules"].as_array().expect("rules array");
    assert_eq!(rules[6]["name"], "canary-cookie");
    assert_eq!(rules[6]["matched"], true);
    assert_eq!(rules[7]["name"], "canary-header");
    assert_eq!(rules[7]["evaluated"], false);
    assert_eq!(rules[7]["matched"], false);
    assert_eq!(rules[7]["failed_predicate"], serde_json::Value::Null);
    assert_eq!(value["decision"]["rule"]["name"], "canary-cookie");
    assert_eq!(value["decision"]["backend"], "canary");
    assert_eq!(value["decision"]["chosen_server"], "172.24.0.14:80");
    assert_eq!(value["request"]["headers"][0]["name"], "Cookie");
    assert_eq!(value["request"]["headers"][0]["value"], "canary=on");

    // m12 JSON: fallback with location on the backend and listener.
    let mut args = explain_args(migration());
    args.extend(
        [
            "--method",
            "GET",
            "--host",
            "other.example.com",
            "--path",
            "/x",
            "--json",
        ]
        .iter()
        .map(|s| (*s).to_owned()),
    );
    let out = run(&as_refs(&args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = parse_json(&out);
    let decision = &value["decision"];
    assert_eq!(decision["kind"], "default_backend");
    assert_eq!(decision["rule"], serde_json::Value::Null);
    assert_eq!(decision["location"]["line"], 114);
    assert_eq!(decision["backend"], "fallback");
    assert_eq!(decision["backend_location"]["line"], 114);
    assert_eq!(decision["chosen_server"], "172.24.0.15:80");
    assert!(
        value["rules"]
            .as_array()
            .is_some_and(|rules| rules.iter().all(|rule| rule["matched"] == false)),
        "no rule matched m12"
    );
}

const JOURNEYS: [&str; 3] = [
    "m1: GET / shop.example.com",
    "m2: GET /api/x shop.example.com | Cookie: canary=on",
    "m3: GET / shop.example.com | X-Canary: on",
];

#[test]
fn diff_v095_to_migration_classifies_three_journeys_unchanged() {
    let mut args = vec!["config", "diff", baseline(), migration()];
    for journey in JOURNEYS {
        args.push("--journey");
        args.push(journey);
    }
    let out = run(&args);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    for expected in [
        // The added route and backend/TLS of the migration TOML.
        "+ rule[5] \"tls-origin\": when host=\"shop.example.com\", path_prefix=\"/tls/\" -> use_backend \"tls_origin\"",
        "+ backend \"tls_origin\" (added):",
        "  + server 172.24.0.16:8443 weight=1",
        "  ~ tls verify: true -> false",
        // The three matrix journeys are unchanged by the new rule.
        "m1 GET / host=shop.example.com @ listener \"web\": unchanged (rule \"shop\", action use_backend \"web\", backend web)",
        "m2 GET /api/x host=shop.example.com headers=[Cookie: canary=on] @ listener \"web\": unchanged (rule \"canary-cookie\", action use_backend \"canary\", backend canary)",
        "m3 GET / host=shop.example.com headers=[X-Canary: on] @ listener \"web\": unchanged (rule \"canary-header\", action use_backend \"canary\", backend canary)",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
    assert!(
        !text.contains("\": changed"),
        "none of m1/m2/m3 changed in traffic: {text}"
    );
}

#[test]
fn diff_v095_to_migration_json_lists_traffic_changes() {
    let mut args = vec![
        "config",
        "diff",
        baseline(),
        migration(),
        "--json",
        "--journey",
        JOURNEYS[0],
        "--journey",
        JOURNEYS[1],
        "--journey",
        JOURNEYS[2],
    ];
    args.shrink_to_fit();
    let out = run(&args);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).is_empty(),
        "JSON mode keeps stderr empty: {}",
        stderr(&out)
    );
    let value = parse_json(&out);
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["command"], "config.diff");
    assert_eq!(value["ok"], true);
    assert_eq!(value["left"], baseline());
    assert_eq!(value["right"], migration());
    assert!(
        value["changes"].as_array().is_some_and(|c| c
            .iter()
            .any(|line| line == "+ backend \"tls_origin\" (only in right)")),
        "changes: {}",
        value["changes"]
    );

    let listeners = value["traffic"]["listeners"].as_array().expect("listeners");
    assert_eq!(listeners.len(), 1, "only listener web changed");
    let listener = &listeners[0];
    assert_eq!(listener["name"], "web");
    assert_eq!(listener["status"], "changed");
    let added = listener["rules_added"].as_array().expect("rules_added");
    assert!(
        added.iter().any(|rule| {
            rule["name"] == "tls-origin"
                && rule["index"] == 5
                && rule["summary"]
                    .as_str()
                    .is_some_and(|s| s.contains("use_backend \"tls_origin\""))
        }),
        "rules_added: {added:?}"
    );
    assert!(
        listener["rules_removed"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );
    assert!(
        listener["rules_changed"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );

    let backends = value["traffic"]["backends"].as_array().expect("backends");
    assert_eq!(backends.len(), 1, "only backend tls_origin changed");
    let backend = &backends[0];
    assert_eq!(backend["name"], "tls_origin");
    assert_eq!(backend["status"], "added");
    assert_eq!(backend["servers_added"][0]["addr"], "172.24.0.16:8443");
    assert_eq!(backend["servers_added"][0]["weight"], 1);
    assert_eq!(backend["tls_changes"][0]["field"], "verify");
    assert_eq!(backend["tls_changes"][0]["from"], true);
    assert_eq!(backend["tls_changes"][0]["to"], false);
    assert!(
        backend["referenced_by"].as_array().is_some_and(|refs| refs
            .iter()
            .any(|r| r == "listener \"web\" rule \"tls-origin\"")),
        "referenced_by: {}",
        backend["referenced_by"]
    );

    let journeys = value["journeys"].as_array().expect("journeys");
    assert_eq!(journeys.len(), 3);
    let expected = [
        ("m1", "shop", "web"),
        ("m2", "canary-cookie", "canary"),
        ("m3", "canary-header", "canary"),
    ];
    for (index, (name, rule, backend)) in expected.iter().enumerate() {
        let entry = &journeys[index];
        assert_eq!(entry["name"], *name);
        assert_eq!(entry["listener"], "web");
        assert_eq!(entry["classification"], "unchanged");
        assert_eq!(entry["new"]["rule"], *rule);
        assert_eq!(entry["old"]["rule"], *rule);
        assert_eq!(entry["new"]["backend"], *backend);
        assert_eq!(entry["new"]["action"], format!("use_backend \"{backend}\""));
    }
    assert_eq!(journeys[1]["headers"][0]["name"], "Cookie");
    assert_eq!(journeys[1]["headers"][0]["value"], "canary=on");
    assert_eq!(journeys[2]["headers"][0]["name"], "X-Canary");
    assert_eq!(journeys[2]["headers"][0]["value"], "on");
}

#[test]
fn diff_reports_a_weight_only_split_change() {
    let left = temp_path("split-left.toml");
    let right = temp_path("split-right.toml");
    let template = "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"fallback\"\n[[listener.web.rules]]\nname = \"canary\"\nhost = \"shop.example.com\"\nsplit = [{ backend = \"web\", weight = %W1% }, { backend = \"canary\", weight = %W2% }]\n[backend.web]\nserver = \"127.0.0.1:9001\"\n[backend.canary]\nserver = \"127.0.0.1:9002\"\n[backend.fallback]\nserver = \"127.0.0.1:9003\"\n";
    std::fs::write(&left, template.replace("%W1%", "90").replace("%W2%", "10"))
        .expect("write left");
    std::fs::write(&right, template.replace("%W1%", "80").replace("%W2%", "20"))
        .expect("write right");
    let left_str = left.to_string_lossy().into_owned();
    let right_str = right.to_string_lossy().into_owned();

    // Text: the weight-only change is named explicitly and is not lost.
    let out = run(&[
        "config",
        "diff",
        &left_str,
        &right_str,
        "--journey",
        "canary: GET / shop.example.com",
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("  ~ rule \"canary\" split weights: [web=90, canary=10] -> [web=80, canary=20] (weight-only)"),
        "{text}"
    );
    assert!(
        text.contains("canary GET / host=shop.example.com @ listener \"web\": changed"),
        "the journey changes with the weights: {text}"
    );
    assert!(
        text.contains("split [web w=90, canary w=10]")
            && text.contains("split [web w=80, canary w=20]"),
        "old and new split actions appear: {text}"
    );
    assert!(!text.contains("no differences"), "{text}");

    // JSON: weight_only plus the structured weights on both sides.
    let out = run(&[
        "config",
        "diff",
        &left_str,
        &right_str,
        "--json",
        "--journey",
        "canary: GET / shop.example.com",
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value = parse_json(&out);
    let changed = &value["traffic"]["listeners"][0]["rules_changed"][0];
    assert_eq!(changed["name"], "canary");
    assert_eq!(changed["weight_only"], true);
    assert_eq!(changed["split_weights"]["from"][0]["backend"], "web");
    assert_eq!(changed["split_weights"]["from"][0]["weight"], 90);
    assert_eq!(changed["split_weights"]["to"][1]["backend"], "canary");
    assert_eq!(changed["split_weights"]["to"][1]["weight"], 20);
    assert_eq!(value["journeys"][0]["classification"], "changed");
    assert_eq!(
        value["journeys"][0]["old"]["backend"],
        "split[web w=90, canary w=10]"
    );
    assert_eq!(
        value["journeys"][0]["new"]["backend"],
        "split[web w=80, canary w=20]"
    );
    let _ = std::fs::remove_file(&left);
    let _ = std::fs::remove_file(&right);
}

#[test]
fn diff_rejects_an_invalid_side_and_a_malformed_journey() {
    let bad = temp_path("diff-bad.toml");
    std::fs::write(
        &bad,
        "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:0\"\nbackend = \"missing\"\n",
    )
    .expect("write bad config");
    let bad_str = bad.to_string_lossy().into_owned();

    // Text mode: exit 1, errors on stderr, nothing on stdout.
    let out = run(&["config", "diff", migration(), &bad_str]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "stdout: {}", stdout(&out));
    let errors = stderr(&out);
    for expected in [
        "configuration error in",
        ":4:1",
        "field `listener.web.backend`",
        "[E_BACKEND]",
        "refusing to diff until both sides validate",
    ] {
        assert!(
            errors.contains(expected),
            "missing {expected:?} in:\n{errors}"
        );
    }

    // JSON mode: exit 1 and the same failure as a report on stdout.
    let out = run(&["config", "diff", migration(), &bad_str, "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).is_empty(),
        "JSON mode stderr: {}",
        stderr(&out)
    );
    let value = parse_json(&out);
    assert_eq!(value["ok"], false);
    assert_eq!(value["command"], "config.diff");
    assert_eq!(value["errors"][0]["code"], "E_BACKEND");
    assert_eq!(value["errors"][0]["line"], 4);
    assert_eq!(value["errors"][0]["field"], "listener.web.backend");
    assert_eq!(value["errors"][0]["file"], bad_str.as_str());
    assert!(value["changes"].as_array().is_some_and(Vec::is_empty));
    assert!(value["journeys"].as_array().is_some_and(Vec::is_empty));
    assert!(
        value["traffic"]["listeners"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );
    assert!(
        value["traffic"]["backends"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );

    // A malformed --journey is a usage error with an actionable message.
    let out = run(&[
        "config",
        "diff",
        baseline(),
        migration(),
        "--journey",
        "GET / shop.example.com",
    ]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "");
    let errors = stderr(&out);
    assert!(
        errors.contains("has no \"<name>:\" prefix") && errors.contains("<METHOD> <PATH> <HOST>"),
        "stderr: {errors}"
    );
    let out = run(&[
        "config",
        "diff",
        baseline(),
        migration(),
        "--journey",
        "GET / shop.example.com",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let value = parse_json(&out);
    assert_eq!(value["ok"], false);
    assert!(
        value["errors"][0]["cause"]
            .as_str()
            .is_some_and(|cause| cause.contains("has no \"<name>:\" prefix")),
        "errors: {}",
        value["errors"]
    );
    let _ = std::fs::remove_file(&bad);
}

#[test]
fn validate_json_reports_ok_errors_and_exit_codes() {
    // Valid config: exit 0, ok true, warnings included, empty errors.
    let out = run(&["config", "validate", "--config", migration(), "--json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));
    let value = parse_json(&out);
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["command"], "config.validate");
    assert_eq!(value["ok"], true);
    assert_eq!(value["file"], migration());
    assert!(value["errors"].as_array().is_some_and(Vec::is_empty));
    let warnings = value["warnings"].as_array().expect("warnings array");
    assert!(
        warnings
            .iter()
            .any(|warning| warning.as_str().is_some_and(|w| w.contains("without TLS"))),
        "warnings: {warnings:?}"
    );

    // Invalid config: exit 1, ok false, the ConfigError object with line/field/code.
    let bad = temp_path("validate-bad.toml");
    std::fs::write(
        &bad,
        "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:0\"\nbackend = \"missing\"\n",
    )
    .expect("write bad");
    let bad_str = bad.to_string_lossy().into_owned();
    let out = run(&["config", "validate", "--config", &bad_str, "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));
    let value = parse_json(&out);
    assert_eq!(value["ok"], false);
    assert_eq!(value["file"], bad_str.as_str());
    let error = &value["errors"][0];
    assert_eq!(error["code"], "E_BACKEND");
    assert_eq!(error["file"], bad_str.as_str());
    assert_eq!(error["line"], 4);
    assert_eq!(error["column"], 1);
    assert_eq!(error["field"], "listener.web.backend");
    assert!(
        error["cause"]
            .as_str()
            .is_some_and(|cause| cause.contains("does not exist")),
        "cause: {}",
        error["cause"]
    );
    assert!(
        error["example"]
            .as_str()
            .is_some_and(|example| !example.is_empty()),
        "example: {}",
        error["example"]
    );
    let _ = std::fs::remove_file(&bad);

    // Unreadable file: exit 1, E_IO error with null location, no panic.
    let missing = temp_path("validate-missing.toml");
    let missing_str = missing.to_string_lossy().into_owned();
    let _ = std::fs::remove_file(&missing);
    let out = run(&["config", "validate", "--config", &missing_str, "--json"]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let value = parse_json(&out);
    assert_eq!(value["ok"], false);
    assert_eq!(value["errors"][0]["code"], "E_IO");
    assert_eq!(value["errors"][0]["line"], serde_json::Value::Null);
    assert!(
        value["errors"][0]["cause"]
            .as_str()
            .is_some_and(|cause| cause.contains("could not read")),
        "errors: {}",
        value["errors"]
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn import_json_exit_codes_and_trace() {
    // Clean conversion: exit 0, ok true, full trace, output written.
    let source = temp_path("clean.conf");
    let output = temp_path("clean-out.toml");
    let report = temp_path("clean-report.md");
    std::fs::write(
        &source,
        "http {\n  server {\n    listen 80;\n    server_name example.test;\n    location / { proxy_pass http://127.0.0.1:9000; }\n  }\n}\n",
    )
    .expect("write clean nginx");
    let source_str = source.to_string_lossy().into_owned();
    let output_str = output.to_string_lossy().into_owned();
    let report_str = report.to_string_lossy().into_owned();
    let _ = std::fs::remove_file(&output);
    let _ = std::fs::remove_file(&report);
    let out = run(&[
        "config",
        "import",
        "--from",
        "nginx",
        "--input",
        &source_str,
        "--output",
        &output_str,
        "--report",
        &report_str,
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));
    let value = parse_json(&out);
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["command"], "config.import");
    assert_eq!(value["ok"], true);
    assert_eq!(value["exit_code"], 0);
    assert_eq!(value["source"], "nginx");
    assert_eq!(value["input"], source_str.as_str());
    assert_eq!(value["output"], output_str.as_str());
    assert_eq!(value["counts"]["rejected"], 0);
    assert!(value["degraded"].as_array().is_some_and(Vec::is_empty));
    assert!(value["errors"].as_array().is_some_and(Vec::is_empty));
    let trace = &value["trace"];
    let entries = trace["entries"].as_array().expect("trace entries");
    assert!(!entries.is_empty(), "trace must not be empty");
    let walked = trace["walked"].as_u64().expect("walked");
    let units: u64 = entries
        .iter()
        .map(|entry| entry["units"].as_u64().expect("units"))
        .sum();
    assert_eq!(walked, units, "walked equals the sum of units");
    for entry in entries {
        for key in ["context", "directive", "severity", "units", "message"] {
            assert!(!entry[key].is_null(), "trace entry misses {key}: {entry}");
        }
        assert!(
            ["done", "info", "review", "degraded", "gap", "rejected"]
                .contains(&entry["severity"].as_str().expect("severity string")),
            "severity label: {}",
            entry["severity"]
        );
    }
    assert!(output.exists(), "the generated TOML is written");
    assert!(report.exists(), "the Markdown report is written");

    // Rejected/degraded conversion: exit 2, ok false, trace still present.
    let output2 = temp_path("migration-out.toml");
    let report2 = temp_path("migration-report.md");
    let second_output_str = output2.to_string_lossy().into_owned();
    let second_report_str = report2.to_string_lossy().into_owned();
    let _ = std::fs::remove_file(&output2);
    let _ = std::fs::remove_file(&report2);
    let out = run(&[
        "config",
        "import",
        "--from",
        "nginx",
        "--input",
        "docs/migration/nginx.conf",
        "--output",
        &second_output_str,
        "--report",
        &second_report_str,
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));
    let value = parse_json(&out);
    assert_eq!(value["ok"], false);
    assert_eq!(value["exit_code"], 2);
    assert_eq!(value["source"], "nginx");
    assert!(
        value["counts"]["rejected"].as_u64().is_some_and(|n| n > 0),
        "migration nginx has rejected directives: {}",
        value["counts"]
    );
    let trace = &value["trace"];
    let entries = trace["entries"].as_array().expect("trace entries");
    assert!(!entries.is_empty(), "trace must not be empty");
    let walked = trace["walked"].as_u64().expect("walked");
    let units: u64 = entries
        .iter()
        .map(|entry| entry["units"].as_u64().expect("units"))
        .sum();
    assert_eq!(walked, units);
    assert!(value["errors"].as_array().is_some_and(Vec::is_empty));

    // Unreadable input: exit 1, no trace/counts, cause names the path.
    let missing = temp_path("missing.conf");
    let missing_str = missing.to_string_lossy().into_owned();
    let _ = std::fs::remove_file(&missing);
    let out = run(&[
        "config",
        "import",
        "--from",
        "nginx",
        "--input",
        &missing_str,
        "--output",
        &second_output_str,
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));
    let value = parse_json(&out);
    assert_eq!(value["ok"], false);
    assert_eq!(value["exit_code"], 1);
    assert_eq!(value["source"], serde_json::Value::Null);
    assert_eq!(value["counts"], serde_json::Value::Null);
    assert_eq!(value["trace"], serde_json::Value::Null);
    assert!(
        value["errors"][0]["cause"]
            .as_str()
            .is_some_and(|cause| cause.contains("cannot read") && cause.contains(&missing_str)),
        "errors: {}",
        value["errors"]
    );
    for path in [&source, &output, &report, &output2, &report2] {
        let _ = std::fs::remove_file(path);
    }
}

#[test]
fn import_explain_prints_the_trace_after_the_verdict() {
    let output = temp_path("explain-out.toml");
    let report = temp_path("explain-report.md");
    let output_str = output.to_string_lossy().into_owned();
    let report_str = report.to_string_lossy().into_owned();
    let _ = std::fs::remove_file(&output);
    let _ = std::fs::remove_file(&report);
    let out = run(&[
        "config",
        "import",
        "--from",
        "nginx",
        "--input",
        "docs/migration/nginx.conf",
        "--output",
        &output_str,
        "--report",
        &report_str,
        "--explain",
    ]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    let verdict = text
        .find("import: docs/migration/nginx.conf (nginx)")
        .expect("verdict line");
    let trace_line = text
        .lines()
        .find(|line| line.starts_with("[done] "))
        .unwrap_or_else(|| {
            panic!("a trace line in [severity] context: directive -> message form: {text}")
        });
    assert!(
        trace_line.contains(": ") && trace_line.contains(" -> "),
        "trace line shape: {trace_line}"
    );
    let trace_offset = text.find(trace_line).expect("trace offset");
    assert!(
        verdict < trace_offset,
        "the trace prints after the report/verdict:\n{text}"
    );
    assert!(text.lines().all(|line| {
        !line.starts_with('[')
            || line.starts_with("[done] ")
            || line.starts_with("[info] ")
            || line.starts_with("[review] ")
            || line.starts_with("[degraded] ")
            || line.starts_with("[gap] ")
            || line.starts_with("[rejected] ")
    }));
    let _ = std::fs::remove_file(&output);
    let _ = std::fs::remove_file(&report);
}

#[test]
#[allow(clippy::too_many_lines)]
fn json_schema_covers_every_emitted_top_level_key() {
    let schema_path = workspace_root().join("docs/config-json.schema.json");
    let schema_text = std::fs::read_to_string(&schema_path).expect("read schema");
    let schema: serde_json::Value = serde_json::from_str(&schema_text).expect("schema is JSON");
    assert_eq!(
        schema["$schema"], "https://json-schema.org/draft/2020-12/schema",
        "draft 2020-12 schema"
    );
    let refs: Vec<&str> = schema["oneOf"]
        .as_array()
        .expect("oneOf")
        .iter()
        .filter_map(|entry| entry["$ref"].as_str())
        .collect();
    for want in [
        "#/$defs/validate",
        "#/$defs/explain",
        "#/$defs/diff",
        "#/$defs/import",
    ] {
        assert!(refs.contains(&want), "oneOf misses {want}: {refs:?}");
    }

    // Produce one real success report per command.
    let validate = run(&["config", "validate", "--config", migration(), "--json"]);
    assert_eq!(validate.status.code(), Some(0));
    let explain = run(&[
        "config",
        "explain",
        "--config",
        migration(),
        "--listener",
        "web",
        "--method",
        "GET",
        "--host",
        "shop.example.com",
        "--path",
        "/",
        "--json",
    ]);
    assert_eq!(explain.status.code(), Some(0));
    let diff = run(&[
        "config",
        "diff",
        baseline(),
        migration(),
        "--journey",
        JOURNEYS[0],
        "--json",
    ]);
    assert_eq!(diff.status.code(), Some(0));
    let source = temp_path("schema-clean.conf");
    let output = temp_path("schema-clean-out.toml");
    let source_str = source.to_string_lossy().into_owned();
    let output_str = output.to_string_lossy().into_owned();
    std::fs::write(
        &source,
        "http {\n  server {\n    listen 80;\n    server_name example.test;\n    location / { proxy_pass http://127.0.0.1:9000; }\n  }\n}\n",
    )
    .expect("write clean nginx");
    let import = run(&[
        "config",
        "import",
        "--from",
        "nginx",
        "--input",
        &source_str,
        "--output",
        &output_str,
        "--json",
    ]);
    assert_eq!(import.status.code(), Some(0));
    let _ = std::fs::remove_file(&source);
    let _ = std::fs::remove_file(&output);

    let reports: [(&str, &str, serde_json::Value); 4] = [
        ("validate", "config.validate", parse_json(&validate)),
        ("explain", "config.explain", parse_json(&explain)),
        ("diff", "config.diff", parse_json(&diff)),
        ("import", "config.import", parse_json(&import)),
    ];
    for (definition, command, report) in reports {
        assert_eq!(report["command"], command);
        let properties = schema["$defs"][definition]["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("schema $defs/{definition}/properties missing"));
        let emitted = report.as_object().expect("report object");
        for key in emitted.keys() {
            assert!(
                properties.contains_key(key),
                "schema $defs/{definition} does not document emitted key {key:?}"
            );
        }
        let required = schema["$defs"][definition]["required"]
            .as_array()
            .expect("required array");
        for key in required {
            let key = key.as_str().expect("required key");
            assert!(
                emitted.contains_key(key),
                "required key {key:?} missing from a real {definition} report"
            );
        }
    }
}

#[test]
fn explain_fallbacks_name_action_and_location_for_default_response_and_redirect() {
    // default_response fallback: the decision points at the listener table.
    let config = temp_path("fallback-default-response.toml");
    std::fs::write(
        &config,
        "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\n[listener.web.default_response]\nstatus = 404\nbody = \"missing\"\n",
    )
    .expect("write default_response config");
    let config_str = config.to_str().expect("utf8 temp path");
    let mut args = explain_args(config_str);
    args.extend(
        ["--host", "x", "--path", "/"]
            .iter()
            .map(|s| (*s).to_owned()),
    );
    let out = run(&as_refs(&args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains(&format!(
            "route_decision: no rule matched -> default_response 404 (listener \"web\" at {config_str}:2:1)"
        )),
        "default_response action/location: {text}"
    );
    let mut json_args = args.clone();
    json_args.push("--json".to_owned());
    let out = run(&as_refs(&json_args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let report = parse_json(&out);
    assert_eq!(report["decision"]["kind"], "default_response");
    assert_eq!(report["decision"]["action"], "default_response 404");
    assert_eq!(report["decision"]["location"]["file"], config_str);
    assert_eq!(report["decision"]["location"]["line"], 2);
    assert_eq!(report["decision"]["location"]["column"], 1);
    assert_eq!(report["decision"]["backend"], serde_json::Value::Null);
    let _ = std::fs::remove_file(&config);

    // redirect fallback: the rendered Location is the action; the decision
    // still points at the listener table that declares the fallback.
    let config = temp_path("fallback-redirect.toml");
    std::fs::write(
        &config,
        "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\n[listener.web.redirect]\nstatus = 302\nlocation = \"/elsewhere\"\n",
    )
    .expect("write redirect config");
    let config_str = config.to_str().expect("utf8 temp path");
    let mut args = explain_args(config_str);
    args.extend(
        ["--host", "x", "--path", "/"]
            .iter()
            .map(|s| (*s).to_owned()),
    );
    let out = run(&as_refs(&args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains(&format!(
            "route_decision: no rule matched -> redirect 302 -> \"/elsewhere\" (listener \"web\" at {config_str}:2:1)"
        )),
        "redirect action/location: {text}"
    );
    let mut json_args = args.clone();
    json_args.push("--json".to_owned());
    let out = run(&as_refs(&json_args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let report = parse_json(&out);
    assert_eq!(report["decision"]["kind"], "default_redirect");
    assert_eq!(
        report["decision"]["action"],
        "redirect 302 -> \"/elsewhere\""
    );
    assert_eq!(report["decision"]["location"]["file"], config_str);
    assert_eq!(report["decision"]["location"]["line"], 2);
    assert_eq!(report["decision"]["location"]["column"], 1);
    assert_eq!(report["decision"]["backend"], serde_json::Value::Null);
    let _ = std::fs::remove_file(&config);
}

#[test]
fn explain_default_backend_fallback_names_backend_location() {
    let config = temp_path("fallback-backend.toml");
    std::fs::write(
        &config,
        "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:0\"\nmode = \"http\"\nbackend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n",
    )
    .expect("write default backend config");
    let config_str = config.to_str().expect("utf8 temp path");
    let mut args = explain_args(config_str);
    args.extend(
        ["--host", "x", "--path", "/"]
            .iter()
            .map(|s| (*s).to_owned()),
    );
    let out = run(&as_refs(&args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains(&format!(
            "route_decision: no rule matched -> default backend \"api\" (backend \"api\" at {config_str}:6:1)"
        )),
        "default backend action/location: {text}"
    );
    let mut json_args = args.clone();
    json_args.push("--json".to_owned());
    let out = run(&as_refs(&json_args));
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let report = parse_json(&out);
    assert_eq!(report["decision"]["kind"], "default_backend");
    assert_eq!(report["decision"]["backend"], "api");
    assert_eq!(report["decision"]["location"]["file"], config_str);
    assert_eq!(report["decision"]["location"]["line"], 6);
    assert_eq!(report["decision"]["location"]["column"], 1);
    assert_eq!(report["decision"]["backend_location"]["line"], 6);
    let _ = std::fs::remove_file(&config);
}

#[test]
fn import_json_reports_nested_flow_yaml_line_and_column() {
    let source = temp_path("nested-flow.yaml");
    let output = temp_path("nested-flow-out.toml");
    let source_str = source.display().to_string();
    let output_str = output.display().to_string();
    std::fs::write(&source, "root: { a: [x, { b: y, c }] }\n").expect("write nested flow YAML");

    // Text mode: the CLI frame carries input:line:column and the parser cause
    // names the offending nested flow entry.
    let text = run(&[
        "config",
        "import",
        "--from",
        "envoy",
        "--input",
        &source_str,
        "--output",
        &output_str,
    ]);
    assert_eq!(text.status.code(), Some(1), "stderr: {}", stderr(&text));
    let errors = stderr(&text);
    assert!(
        errors.contains(&format!(
            "error: {source_str}:1:24 is not a convertible envoy configuration:"
        )),
        "located import error: {errors}"
    );
    assert!(
        errors.contains("mapa en línea: se esperaba «clave: valor» en «c»"),
        "parser cause: {errors}"
    );

    // JSON mode: the same real import failure exposes line and column as
    // numbers in the error object (stable flat shape, code null for ImportError).
    let json = run(&[
        "config",
        "import",
        "--from",
        "envoy",
        "--input",
        &source_str,
        "--output",
        &output_str,
        "--json",
    ]);
    assert_eq!(json.status.code(), Some(1), "stderr: {}", stderr(&json));
    let report = parse_json(&json);
    assert_eq!(report["command"], "config.import");
    assert_eq!(report["ok"], false);
    let error = &report["errors"][0];
    assert_eq!(error["file"], source_str);
    assert_eq!(error["line"], 1);
    assert_eq!(error["column"], 24);
    assert_eq!(error["code"], serde_json::Value::Null);
    assert!(
        error["cause"]
            .as_str()
            .is_some_and(|cause| cause.contains("mapa en línea: se esperaba «clave: valor» en «c»")),
        "JSON cause: {error}"
    );
    assert!(
        !std::path::Path::new(&output_str).exists(),
        "no TOML on a failed import"
    );
    let _ = std::fs::remove_file(&source);
}

#[test]
fn cli_option_error_names_option_cause_and_fix_without_location() {
    let input = temp_path("option-envoy.yaml");
    let output = temp_path("option-out.toml");
    let input_str = input.display().to_string();
    let output_str = output.display().to_string();
    std::fs::write(&input, "admin: {}\n").expect("write envoy source");
    let args = [
        "config",
        "import",
        "--from",
        "envoy",
        "--input",
        &input_str,
        "--output",
        &output_str,
        "--include-root",
        ".",
    ];

    let text = run(&args);
    assert_eq!(text.status.code(), Some(1), "stderr: {}", stderr(&text));
    let errors = stderr(&text);
    for expected in [
        "error: --include-root only applies to nginx configurations",
        "example:",
        "--from nginx",
    ] {
        assert!(
            errors.contains(expected),
            "missing {expected:?} in option error: {errors}"
        );
    }

    let mut json_args = args.to_vec();
    json_args.push("--json");
    let json = run(&json_args);
    assert_eq!(json.status.code(), Some(1), "stderr: {}", stderr(&json));
    assert!(stderr(&json).is_empty(), "stderr: {}", stderr(&json));
    let report = parse_json(&json);
    assert_eq!(report["command"], "config.import");
    assert_eq!(report["ok"], false);
    assert_eq!(report["input"], input_str);
    let error = &report["errors"][0];
    assert_eq!(error["file"], serde_json::Value::Null);
    assert_eq!(error["line"], serde_json::Value::Null);
    assert_eq!(error["column"], serde_json::Value::Null);
    assert_eq!(error["field"], serde_json::Value::Null);
    assert_eq!(error["code"], serde_json::Value::Null);
    let cause = error["cause"].as_str().expect("cause");
    assert!(cause.contains("--include-root"), "cause: {cause}");
    assert!(cause.contains("example:"), "cause: {cause}");
    let _ = std::fs::remove_file(&input);
}
