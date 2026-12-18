//! Decision-trace contract for `config import --explain` (v0.10.4, D-04).
//!
//! The trace must explain every walked unit: each source unit is accounted for
//! by exactly one entry with a severity label, a units count and a reason.
//! These tests run the real public converters on the migration corpus in
//! `docs/migration/`, on the TLS-divergence fixture and on the Caddy fixture,
//! and compare the trace against the rendered report and the counts — the
//! trace is not a parallel rendering, it is built from the same notes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use eqproxy_config::import::{self, ImportOptions, Outcome, Severity, Source};
use serde::Deserialize;

fn corpus_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../docs/migration")
        .join(name)
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn read(name: &str, path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("{name}: {} must be readable: {err}", path.display()))
}

fn convert(name: &str, source: Source) -> (String, Outcome) {
    let path = corpus_path(name);
    let text = read(name, &path);
    let outcome = import::convert(source, &text)
        .unwrap_or_else(|err| panic!("{name} must import: {}", err.message));
    (text, outcome)
}

/// Integer following `label` in the report header or a report line.
fn counter(report: &str, label: &str) -> usize {
    let at = report
        .find(label)
        .unwrap_or_else(|| panic!("report must carry «{label}»:\n{report}"));
    let digits: String = report[at + label.len()..]
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    digits
        .parse()
        .unwrap_or_else(|_| panic!("«{label}» must be followed by a number:\n{report}"))
}

const LABELS: [&str; 6] = ["done", "info", "review", "degraded", "gap", "rejected"];

/// Typed mirror of the published JSON shape, used to prove the trace JSON
/// parses back into the named fields without loss or renaming.
#[derive(Deserialize)]
struct TraceMirror {
    walked: usize,
    entries: Vec<EntryMirror>,
}

#[derive(Deserialize)]
struct EntryMirror {
    context: String,
    directive: String,
    severity: String,
    units: usize,
    message: String,
}

fn rank(label: &str) -> u8 {
    match label {
        "done" => 0,
        "info" => 1,
        "review" => 2,
        "degraded" => 3,
        "gap" => 4,
        "rejected" => 5,
        other => panic!("unknown severity label {other:?}"),
    }
}

/// Primary verdict per directive occurrence: the most severe label recorded for
/// `(context, directive)`, exactly like the report's counts.
fn occurrence_labels(outcome: &Outcome) -> BTreeMap<(&str, &str), &str> {
    let mut verdicts: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    for entry in &outcome.trace.entries {
        let key = (entry.context.as_str(), entry.directive.as_str());
        verdicts
            .entry(key)
            .and_modify(|current| {
                if rank(entry.severity) > rank(current) {
                    *current = entry.severity;
                }
            })
            .or_insert(entry.severity);
    }
    verdicts
}

/// The shared contract: trace sums to `walked`, covers every occurrence and
/// note, labels match the reported counts, JSON round-trips, order is stable
/// and the generated TOML still validates with the product's own parser.
#[allow(clippy::too_many_lines)]
fn assert_trace_contract(name: &str, path: &Path, source: Source, outcome: &Outcome) {
    let trace = &outcome.trace;
    let report = &outcome.report;

    // 1. The trace is derived from the real classifications, not a side channel.
    assert!(
        !trace.entries.is_empty(),
        "{name}: the converter walked nothing"
    );
    let summed: usize = trace.entries.iter().map(|entry| entry.units).sum();
    assert_eq!(
        trace.walked, summed,
        "{name}: walked must equal the sum of entry units (no untraced unit)"
    );
    assert!(
        trace.walked > 0,
        "{name}: a trace with zero walked units would hide the source"
    );
    assert_eq!(
        trace.entries.len(),
        counter(report, "Notas/diagnósticos emitidos:"),
        "{name}: one trace entry per note the report renders"
    );

    // 2. Every entry names what it is, why, and accounts for at least one unit.
    for entry in &trace.entries {
        assert!(
            LABELS.contains(&entry.severity),
            "{name}: unstable severity label {:?} for «{}»",
            entry.severity,
            entry.directive
        );
        assert!(
            entry.units >= 1,
            "{name}: «{}» in {} accounts for no walked unit",
            entry.directive,
            entry.context
        );
        assert!(
            !entry.message.trim().is_empty(),
            "{name}: «{}» in {} has no reason",
            entry.directive,
            entry.context
        );
        assert!(
            !entry.directive.trim().is_empty(),
            "{name}: a trace entry has no directive ({})",
            entry.context
        );
        assert!(
            !entry.context.trim().is_empty(),
            "{name}: «{}» has no context",
            entry.directive
        );
    }

    // 3. The trace covers every counted occurrence and its labels reproduce the
    //    counts the report prints, including the degraded subtotal.
    let verdicts = occurrence_labels(outcome);
    assert_eq!(
        verdicts.len(),
        outcome.counts.seen,
        "{name}: every walked occurrence (context + directive) has a trace entry"
    );
    let mut converted = 0usize;
    let mut degraded = 0usize;
    let mut reviewed = 0usize;
    let mut rejected = 0usize;
    for label in verdicts.values() {
        match *label {
            "done" => converted += 1,
            "degraded" => degraded += 1,
            "info" | "review" => reviewed += 1,
            "gap" | "rejected" => rejected += 1,
            other => panic!("{name}: label {other:?} outside the counts taxonomy"),
        }
    }
    assert_eq!(converted, outcome.counts.converted, "{name}: converted");
    assert_eq!(
        degraded + reviewed,
        outcome.counts.review,
        "{name}: review column = degraded + warnings"
    );
    assert_eq!(rejected, outcome.counts.rejected, "{name}: rejected");
    assert_eq!(outcome.counts.ignored, 0, "{name}: nothing is ignored");
    assert_eq!(
        outcome.counts.converted + outcome.counts.review + outcome.counts.rejected,
        outcome.counts.seen,
        "{name}: exclusive categories sum to seen"
    );
    let header = report
        .lines()
        .find(|line| line.starts_with("- Directivas leídas:"))
        .unwrap_or_else(|| panic!("{name}: report has no summary"));
    assert_eq!(counter(header, "Directivas leídas:"), verdicts.len());
    assert_eq!(counter(header, "convertidas **"), converted);
    assert_eq!(counter(header, "con degradación **"), degraded);
    assert_eq!(counter(header, "con aviso **"), reviewed);
    assert_eq!(counter(header, "rechazadas **"), rejected);
    assert_eq!(counter(header, "ignoradas **"), 0);

    // 4. The JSON shape is the stable one `--json` publishes, and it round-trips.
    let json = serde_json::to_string(trace).expect("trace serialises to JSON");
    let value: serde_json::Value = serde_json::from_str(&json).expect("trace JSON parses");
    let object = value.as_object().expect("trace is a JSON object");
    assert_eq!(
        object.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from(["entries", "walked"]),
        "{name}: trace object keys"
    );
    assert_eq!(object["walked"], serde_json::json!(trace.walked));
    let entries = object["entries"]
        .as_array()
        .unwrap_or_else(|| panic!("{name}: entries is a JSON array"));
    assert_eq!(entries.len(), trace.entries.len());
    for (entry, json_entry) in trace.entries.iter().zip(entries) {
        let fields = json_entry
            .as_object()
            .unwrap_or_else(|| panic!("{name}: trace entry is a JSON object"));
        assert_eq!(
            fields.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(["context", "directive", "severity", "units", "message"]),
            "{name}: trace entry keys"
        );
        assert_eq!(fields["context"], serde_json::json!(entry.context));
        assert_eq!(fields["directive"], serde_json::json!(entry.directive));
        assert_eq!(fields["severity"], serde_json::json!(entry.severity));
        assert_eq!(fields["units"], serde_json::json!(entry.units));
        assert_eq!(fields["message"], serde_json::json!(entry.message));
    }
    // Typed round-trip through a mirror: the JSON parses back into the named
    // fields `--json` consumers read, with no field lost or renamed.
    let mirror: TraceMirror = serde_json::from_str(&json).expect("trace JSON round-trips");
    assert_eq!(mirror.walked, trace.walked);
    assert_eq!(mirror.entries.len(), trace.entries.len());
    for (entry, parsed) in trace.entries.iter().zip(&mirror.entries) {
        assert_eq!(entry.context, parsed.context);
        assert_eq!(entry.directive, parsed.directive);
        assert_eq!(entry.severity, parsed.severity);
        assert_eq!(entry.units, parsed.units);
        assert_eq!(entry.message, parsed.message);
    }
    let reparsed: serde_json::Value = serde_json::from_str(&serde_json::to_string(&value).unwrap())
        .expect("trace JSON re-serialises");
    assert_eq!(
        value, reparsed,
        "{name}: JSON is stable under re-serialisation"
    );

    // 5. Deterministic ordering: a second conversion yields the same trace.
    let again = import::convert(source, &read(name, path))
        .unwrap_or_else(|err| panic!("{name}: second conversion must succeed: {}", err.message));
    assert_eq!(
        again.trace, outcome.trace,
        "{name}: trace must be deterministic"
    );
    assert_eq!(
        again.trace.entries, outcome.trace.entries,
        "{name}: entry order must be deterministic"
    );

    // 6. The generated TOML is still the product's own valid configuration
    //    (same check the existing corpus gate performs, not weakened).
    let parsed = eqproxy_config::parse_str(&outcome.toml, path)
        .unwrap_or_else(|err| panic!("{name}: generated TOML must parse: {err}"));
    let check = eqproxy_config::validate::check(&parsed, &outcome.toml, path);
    assert!(
        check.is_valid(),
        "{name}: generated configuration must validate: {:?}",
        check
            .errors
            .iter()
            .map(|err| (err.field.clone(), err.cause.clone()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn severity_labels_are_stable_lowercase() {
    assert_eq!(Severity::Done.label(), "done");
    assert_eq!(Severity::Info.label(), "info");
    assert_eq!(Severity::Review.label(), "review");
    assert_eq!(Severity::Degraded.label(), "degraded");
    assert_eq!(Severity::Gap.label(), "gap");
    assert_eq!(Severity::Rejected.label(), "rejected");
}

#[test]
fn migration_corpus_traces_explain_every_walked_directive() {
    let mut labels = BTreeSet::new();
    for (name, source) in [
        ("nginx.conf", Source::Nginx),
        ("haproxy.cfg", Source::Haproxy),
        ("ingress.yaml", Source::Ingress),
        ("envoy.yaml", Source::Envoy),
        ("ingress-nginx-generated.conf", Source::Nginx),
    ] {
        let (_text, outcome) = convert(name, source);
        let path = corpus_path(name);
        assert_trace_contract(name, &path, source, &outcome);
        labels.extend(outcome.trace.entries.iter().map(|entry| entry.severity));
        // The corpus is not a trace of rubber-stamped `done`: the files use
        // features EQProxy lacks and directives that need review.
        assert!(
            outcome.counts.review + outcome.counts.rejected > 0,
            "{name}: every migration file has something to review or reject"
        );
    }
    for expected in ["done", "review", "gap", "rejected"] {
        assert!(
            labels.contains(expected),
            "the migration corpus trace must exercise the {expected} label: {labels:?}"
        );
    }
}

#[test]
fn wrappers_keep_the_same_trace_as_convert() {
    let name = "nginx.conf";
    let path = corpus_path(name);
    let text = read(name, &path);
    let plain = import::convert(Source::Nginx, &text).expect("plain conversion");
    let with_options = import::convert_with_options(Source::Nginx, &text, ImportOptions::default())
        .expect("conversion with default options");
    let (with_degraded, degraded) =
        import::convert_with_degraded(Source::Nginx, &text).expect("conversion with degraded list");
    assert_eq!(
        with_options.trace, plain.trace,
        "convert_with_options must fill the trace exactly like convert"
    );
    assert_eq!(
        with_degraded.trace, plain.trace,
        "convert_with_degraded must fill the trace exactly like convert"
    );
    assert!(
        degraded.is_empty(),
        "nginx.conf declares no TLS policy EQProxy cannot express: {degraded:?}"
    );
    assert_eq!(with_degraded.counts, plain.counts);
    assert_eq!(with_degraded.toml, plain.toml);
}

#[test]
fn degraded_directives_keep_their_label_and_reason_in_the_trace() {
    let path = fixture_path("nginx-tls-divergence/nginx.conf");
    let text = read("nginx-tls-divergence/nginx.conf", &path);
    let outcome = import::convert(Source::Nginx, &text).expect("TLS-divergence fixture imports");
    assert_trace_contract(
        "nginx-tls-divergence/nginx.conf",
        &path,
        Source::Nginx,
        &outcome,
    );

    let degraded: Vec<_> = outcome
        .trace
        .entries
        .iter()
        .filter(|entry| entry.severity == "degraded")
        .collect();
    let mut directives: Vec<&str> = degraded
        .iter()
        .map(|entry| entry.directive.as_str())
        .collect();
    directives.sort_unstable();
    let mut expected = vec![
        "ssl_protocols TLSv1.2",
        "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256",
        "ssl_client_certificate /etc/nginx/tls/clients.pem",
    ];
    expected.sort_unstable();
    assert_eq!(
        directives, expected,
        "exactly the three lost TLS policies are labelled degraded"
    );
    // The label matches the degraded list the existing API reports and the
    // report's degraded subtotal.
    let (_, degraded_names) =
        import::convert_with_degraded(Source::Nginx, &text).expect("second pass");
    let mut names = degraded_names.clone();
    names.sort();
    assert_eq!(names, expected, "degraded names agree with the trace");
    let header = outcome
        .report
        .lines()
        .find(|line| line.starts_with("- Directivas leídas:"))
        .expect("report has a summary");
    assert_eq!(counter(header, "con degradación **"), 3);
    // Every degraded entry states the lost property, so the label is never bare.
    let messages = degraded
        .iter()
        .map(|entry| entry.message.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for loss in [
        "política de versiones TLS",
        "política de cifrados",
        "certificado de cliente (mTLS)",
    ] {
        assert!(
            messages.contains(loss),
            "a degraded entry must name the lost {loss}: {messages}"
        );
    }
    // Degraded entries stay in the review column and are not counted as done.
    assert_eq!(
        occurrence_labels(&outcome)
            .values()
            .filter(|label| **label == "degraded")
            .count(),
        3
    );
}

#[test]
fn multi_unit_notes_carry_their_units_into_the_trace() {
    let path = fixture_path("caddy-basic/Caddyfile");
    let text = read("caddy-basic/Caddyfile", &path);
    let outcome = import::convert(Source::Caddy, &text).expect("Caddy fixture imports");
    assert_trace_contract("caddy-basic/Caddyfile", &path, Source::Caddy, &outcome);
    // `reverse_proxy` with two upstreams is one note that accounts for two
    // source units; the trace carries the 2 instead of flattening it to 1.
    let reverse_proxy = outcome
        .trace
        .entries
        .iter()
        .find(|entry| entry.directive.starts_with("reverse_proxy 127.0.0.1:9000"))
        .expect("the reverse_proxy note is traced");
    assert_eq!(
        reverse_proxy.units, 2,
        "two upstreams are two walked units: {reverse_proxy:?}"
    );
    assert!(
        reverse_proxy.message.contains("2 upstream"),
        "the reason names the unit count: {}",
        reverse_proxy.message
    );
    let summed: usize = outcome.trace.entries.iter().map(|entry| entry.units).sum();
    assert_eq!(outcome.trace.walked, summed);
    assert!(
        outcome.trace.walked > outcome.trace.entries.len(),
        "the multi-unit note makes walked exceed the number of notes"
    );
}
