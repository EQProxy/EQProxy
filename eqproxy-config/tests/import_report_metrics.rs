//! Independent checks for the I-12 report metrics: the header must count
//! directive occurrences (resource/context + key), not notes, and its
//! exclusive categories must add up to the occurrences it names.

use eqproxy_config::import::{self, Source};

fn counter(report: &str, label: &str) -> usize {
    let line = report
        .lines()
        .find(|line| line.contains("Directivas leídas:"))
        .unwrap_or_else(|| panic!("report has no summary:\n{report}"));
    let at = line
        .find(label)
        .unwrap_or_else(|| panic!("report summary lacks {label:?}: {line}"));
    let digits: String = line[at + label.len()..]
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    digits
        .parse()
        .unwrap_or_else(|_| panic!("no count for {label:?}: {line}"))
}

fn manifest() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/ingress-report-metrics.yaml"),
    )
    .expect("controlled metrics fixture")
}

#[test]
fn header_counts_two_resources_and_configmap_separately() {
    let outcome = import::convert(Source::Ingress, &manifest()).expect("manifest imports");
    let report = &outcome.report;
    let seen = counter(report, "Directivas leídas:");
    let converted = counter(report, "convertidas **");
    let review = counter(report, "con aviso **");
    let rejected = counter(report, "rechazadas **");
    let ignored = counter(report, "ignoradas **");
    assert_eq!(seen, outcome.counts.seen);
    assert_eq!(outcome.counts.converted, converted);
    assert_eq!(outcome.counts.rejected, rejected);
    assert_eq!(outcome.counts.ignored, ignored);
    assert_eq!(converted + review + rejected + ignored, seen);
    // Two Ingress resources use the same body-size key in different namespaces,
    // and the ConfigMap uses it in a third context.
    // The snippet closes its host fail-closed, so its body-size annotation is
    // reviewed rather than converted; the other two body-size contexts convert.
    // v0.10.5 importer audit: the manifest declares no defaultBackend nor a
    // host-less rule, so the listener fallback is now reported as a review
    // row; that is the tenth occurrence and the fifth review.
    assert_eq!(
        seen, 10,
        "all occurrences in the controlled manifest:\n{report}"
    );
    assert_eq!(
        converted, 4,
        "body-size one + path + ConfigMap + listener:\n{report}"
    );
    assert_eq!(
        review, 5,
        "unknown + service + omitted body-size + omitted host + fallback:\n{report}"
    );
    assert!(report.contains("sin defaultBackend"), "{report}");
    assert_eq!(rejected, 1, "the snippet is rejected:\n{report}");
    assert_eq!(ignored, 0);
    // The same annotation key is counted once per resource/context.
    let body_size_rows = report
        .lines()
        .filter(|line| line.contains("proxy-body-size"))
        .filter(|line| line.starts_with("- `"))
        .count();
    assert_eq!(body_size_rows, 3, "two Ingress + one ConfigMap:\n{report}");
}

#[test]
fn report_has_a_real_monotonic_time_with_scope() {
    let outcome = import::convert(Source::Ingress, &manifest()).expect("manifest imports");
    let line = outcome
        .report
        .lines()
        .find(|line| line.starts_with("- Tiempo del informe:"))
        .expect("report exposes the report time");
    assert!(line.contains(" ms**"), "{line}");
    assert!(line.contains("reloj monotónico"), "{line}");
    assert!(line.contains("no incluye parseo"), "{line}");
    assert!(!line.contains("@@"), "the sentinel must be replaced");
}

#[test]
fn invalid_annotation_value_is_reviewed_and_counted_once() {
    let source = r#"apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: invalid-value
  namespace: edge
  annotations:
    nginx.ingress.kubernetes.io/proxy-read-timeout: "not-a-duration"
spec:
  rules:
    - host: invalid.example.test
      http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }] }
"#;
    let outcome =
        import::convert(Source::Ingress, source).expect("invalid value is a review, not a crash");
    let report = &outcome.report;
    let seen = counter(report, "Directivas leídas:");
    let review = counter(report, "con aviso **");
    assert!(seen >= 1, "{report}");
    assert!(review >= 1, "invalid duration is reviewed:\n{report}");
    assert!(report.contains("proxy-read-timeout"), "{report}");
    assert_eq!(seen, outcome.counts.seen);
}

#[test]
fn rejected_only_writes_a_report_with_real_occurrences_and_no_toml() {
    let source = r#"apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: only-snippet
  namespace: edge
  annotations:
    nginx.ingress.kubernetes.io/configuration-snippet: "add_header X yes;"
spec:
  rules:
    - host: only.example.test
      http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }] }
"#;
    let err = import::convert(Source::Ingress, source).expect_err("snippet-only is refused");
    assert!(err.rejected_only, "the source was classified: CLI exit 2");
    let report = err.report.expect("a rejected-only source keeps its report");
    let seen = counter(&report, "Directivas leídas:");
    assert!(
        seen > 0,
        "the rejected occurrence has a row:
{report}"
    );
    assert!(report.contains("ignoradas **0**"), "{report}");
    assert!(report.contains("Tiempo del informe:"), "{report}");
}

#[test]
fn an_input_error_without_classified_directives_has_no_invented_total() {
    let err = import::convert(Source::Ingress, "apiVersion: [").expect_err("invalid YAML");
    let report = err.report.expect("the CLI writes a diagnostic report");
    let seen = counter(&report, "Directivas leídas:");
    assert!(
        seen == 0,
        "no directive was identified, so the total is zero:\n{report}"
    );
    assert!(report.contains("ignoradas **0**"), "{report}");
    assert!(err.rejected_only, "no listener was emitted: exit 2");
}
