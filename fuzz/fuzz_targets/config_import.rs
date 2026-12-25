#![no_main]

//! v0.8.5 (CE6/Q9/CE8) — Live fuzz target for `eqproxy config import`.
//!
//! Seeded with the four reference configurations in
//! `docs/evidence/v085-config-import/raw/`, then mutated freely. Oracle for
//! arbitrary bytes, in every dialect:
//!
//! 1. `convert` never panics (the parser is fed hostile text, not config);
//! 2. whenever it returns `Ok`, the emitted TOML re-parses with the crate's
//!    own parser and declares at least one listener — the promise that the
//!    importer cannot hand back a file the product rejects;
//! 3. the conversion is deterministic: the same input yields the same bytes
//!    for the TOML and for the report;
//! 4. the occurrence counts are consistent with the returned result: the
//!    header's exclusive categories add up to the unique
//!    (context, directive) pairs in `Outcome::trace`, and one rendered detail
//!    bullet exists per trace entry (extra diagnostics for one occurrence are
//!    preserved and do not inflate the total). Occurrence accounting reads
//!    the structured trace built from the same notes the report renders,
//!    not the free-form Markdown bullet text (directive/context may contain
//!    the `` ` — * `` delimiters unescaped). The measured report time is the
//!    only non-deterministic field and is normalized.
//!
//! It does not check semantic equivalence with the source configuration:
//! that needs the origin backends of each file, and is covered (where it can
//! be) by `eqproxy-config/tests/import_corpus.rs` and the container E2E.

use eqproxy_config::import::{self, Source, without_report_time};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Configurations are bounded text; the importer enforces the same cap.
    let data = &data[..data.len().min(64 * 1024)];
    let text = String::from_utf8_lossy(data);

    for source in [
        Source::Nginx,
        Source::Haproxy,
        Source::Ingress,
        Source::Envoy,
    ] {
        let Ok(first) = import::convert(source, &text) else {
            continue;
        };

        let parsed = eqproxy_config::parse_str(&first.toml, std::path::Path::new("<fuzz>"));
        assert!(
            parsed.is_ok(),
            "{}: emitted TOML does not parse: {} — input:\n{text}",
            source.as_str(),
            parsed
                .as_ref()
                .err()
                .map_or("unknown parse error", |err| err.cause.as_str())
        );
        let Ok(config) = parsed else {
            return;
        };
        assert!(
            !config.listener.is_empty(),
            "{}: converted output has no listener — input:\n{text}",
            source.as_str()
        );

        let second = import::convert(source, &text);
        assert!(second.is_ok(), "deterministic conversion");
        let Ok(second) = second else {
            return;
        };
        assert_eq!(
            first.toml,
            second.toml,
            "{}: TOML is not deterministic",
            source.as_str()
        );
        assert_eq!(
            without_report_time(&first.report),
            without_report_time(&second.report),
            "{}: report is not deterministic outside the measured time",
            source.as_str()
        );
        assert_eq!(
            first.trace,
            second.trace,
            "{}: decision trace is not deterministic",
            source.as_str()
        );
        assert!(
            first.report.contains("Tiempo del informe: **") && first.report.contains(" ms**"),
            "{}: report does not expose its measured time",
            source.as_str()
        );

        let counts = first.counts;
        let total = counts.converted + counts.review + counts.rejected + counts.ignored;
        assert_eq!(
            total,
            counts.seen,
            "{}: category sum != Counts::seen",
            source.as_str()
        );
        assert!(
            total > 0,
            "{}: converted output with no classified directive",
            source.as_str()
        );

        // The header prints walked/classified and the three buckets; the
        // detail section prints one bullet per directive. Both must agree
        // with `Outcome::counts`, otherwise the report lies about its own
        // completeness.
        let header = first
            .report
            .lines()
            .find(|line| line.starts_with("- Directivas leídas:"));
        assert!(
            header.is_some(),
            "{}: report has no counts header",
            source.as_str()
        );
        let Some(header) = header else {
            return;
        };
        let numbers: Vec<usize> = header
            .split(|c: char| !c.is_ascii_digit())
            .filter(|token| !token.is_empty())
            .filter_map(|token| token.parse().ok())
            .collect();
        // The header prints seven numbers: walked, classified, converted,
        // degraded, warned (the rest of the «revisar» column), rejected and
        // ignored. `Counts::review` groups degraded and warned, so the split is
        // checked by summing those two back together.
        assert_eq!(
            numbers.len(),
            7,
            "{}: unexpected counts header {numbers:?} in {header:?}",
            source.as_str()
        );
        let (read, classified, converted, degraded, warned, rejected, ignored) = (
            numbers[0], numbers[1], numbers[2], numbers[3], numbers[4], numbers[5], numbers[6],
        );
        assert_eq!(
            read,
            classified,
            "{}: walked != classified",
            source.as_str()
        );
        assert_eq!(
            classified,
            total,
            "{}: header total != counts",
            source.as_str()
        );
        assert_eq!(
            classified,
            converted + degraded + warned + rejected + ignored,
            "{}: header buckets do not partition {classified} classified directives",
            source.as_str()
        );
        assert_eq!(
            (converted, degraded + warned, rejected, ignored),
            (
                counts.converted,
                counts.review,
                counts.rejected,
                counts.ignored
            ),
            "{}: header buckets != Outcome::counts",
            source.as_str()
        );
        // Detail rows are diagnostics: one occurrence can have more than one.
        // The header counts unique (context, directive) pairs, so the trace
        // (the same notes the detail renders) must cover exactly that many
        // occurrences without losing any row. Report bullets are counted by
        // line only: directive/context text is free-form and may itself
        // contain the Markdown delimiters, so the Markdown is not re-parsed
        // as a structured format.
        let bullets = first
            .report
            .lines()
            .filter(|line| line.starts_with("- `"))
            .count();
        assert_eq!(
            bullets,
            first.trace.entries.len(),
            "{}: {bullets} detail bullets for {} trace entries",
            source.as_str(),
            first.trace.entries.len()
        );
        let mut occurrences = std::collections::BTreeSet::new();
        let mut units = 0usize;
        for entry in &first.trace.entries {
            assert!(
                entry.units >= 1,
                "{}: trace entry with zero units for {:?}",
                source.as_str(),
                entry.directive
            );
            units = units.saturating_add(entry.units);
            occurrences.insert((entry.context.as_str(), entry.directive.as_str()));
        }
        assert_eq!(
            units,
            first.trace.walked,
            "{}: trace units do not sum to walked",
            source.as_str()
        );
        assert_eq!(
            occurrences.len(),
            total,
            "{}: {} unique trace occurrences for {total} classified",
            source.as_str(),
            occurrences.len()
        );
        assert!(
            bullets >= total,
            "{}: {} bullets for {total} occurrences",
            source.as_str(),
            bullets
        );
    }
});
