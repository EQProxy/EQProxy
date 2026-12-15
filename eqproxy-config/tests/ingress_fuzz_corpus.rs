//! Replay of the hostile ingress-nginx corpus used by
//! `fuzz/fuzz_targets/config_import.rs` (I-11).
//!
//! The fuzz target feeds every input to the four importers, including
//! `Source::Ingress`; this test proves the reviewed seeds actually reach the
//! real ingress importer and keep its contract (no panic, no hang, and the
//! generated TOML parses and validates with the product parser). It mirrors
//! the campaign's 64 KiB cap so a large seed is tested in the same truncated
//! form the engine receives.

use std::path::{Path, PathBuf};

use eqproxy_config::import::{self, Source};

fn seed_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz/corpus/config_import")
}

#[test]
fn hostile_ingress_seeds_reach_the_real_importer() {
    const CAP: usize = 64 * 1024;
    let dir = seed_dir();
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("{} must be readable: {err}", dir.display()))
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("ingress-hostile-"))
        })
        .collect();
    files.sort();
    assert_eq!(files.len(), 26, "the reviewed seed set is incomplete");

    let mut converted = 0usize;
    for path in files {
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|err| panic!("{} must be readable: {err}", path.display()));
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(CAP)]);
        let Ok(outcome) = import::convert(Source::Ingress, &text) else {
            continue;
        };
        let parsed = eqproxy_config::parse_str(&outcome.toml, &path)
            .unwrap_or_else(|err| panic!("{}: emitted TOML must parse: {err}", path.display()));
        let check = eqproxy_config::validate::check(&parsed, &outcome.toml, &path);
        assert!(
            check.is_valid(),
            "{}: emitted configuration must validate: {:?}",
            path.display(),
            check
                .errors
                .iter()
                .map(|err| (err.field.clone(), err.cause.clone()))
                .collect::<Vec<_>>()
        );
        converted += 1;
    }
    assert!(converted > 0, "at least one hostile seed must convert");
}

#[test]
fn over_cap_seed_is_truncated_by_the_fuzzer_but_not_by_this_replay() {
    let path = seed_dir().join("ingress-hostile-15-over-limit-annotation.yaml");
    let bytes = std::fs::read(&path).expect("70 KiB seed");
    assert_eq!(bytes.len(), 70_285, "the reviewed seed keeps its full size");
    // The campaign and the replay above deliberately apply the importer's
    // 64 KiB cap. This separate call feeds the complete 70 KiB to the real
    // importer so the discarded tail is at least exercised here.
    let full = String::from_utf8_lossy(&bytes);
    let result = import::convert(Source::Ingress, &full);
    // A normal validation refusal is acceptable; the point of this call is
    // that the full over-cap bytes do not panic or hang.
    if let Ok(outcome) = result {
        let parsed = eqproxy_config::parse_str(&outcome.toml, &path)
            .expect("full over-cap seed still emits valid TOML");
        let check = eqproxy_config::validate::check(&parsed, &outcome.toml, &path);
        assert!(check.is_valid(), "{}", path.display());
    }
}
