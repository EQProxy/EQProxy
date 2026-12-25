#![no_main]

//! Correction fuzz target for the TLS key-exchange policy shared by the
//! config gate and dataplane (PQ mode + group list).
//!
//! Oracle: every accepted group name re-parses from its canonical name;
//! rejected names explain what is accepted; absent group lists resolve to
//! the mode default; a validated explicit list is non-empty, duplicate-free
//! and coherent with its mode (`off` has no hybrid, `prefer` has a hybrid
//! and a classical fallback, `require` has only the hybrid); the dataplane
//! `KxPolicy` reports the same validation verdict and the same effective
//! order.

use eqproxy_core::tls_policy::{
    KxGroupName, PqMode, default_groups, effective_groups, validate_groups,
};
use eqproxy_net::tls::KxPolicy;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(16 * 1024)];
    let mode = PqMode::ALL[usize::from(data.first().copied().unwrap_or(0)) % PqMode::ALL.len()];

    // Absent list: always valid and equal to the documented mode default.
    assert!(
        validate_groups(mode, None).is_ok(),
        "absent list is always valid"
    );
    assert_eq!(effective_groups(mode, None), default_groups(mode));
    assert!(!effective_groups(mode, None).is_empty());
    let absent = KxPolicy::new(mode, None);
    assert!(absent.validate().is_ok());
    assert_eq!(absent.effective_groups(), default_groups(mode));
    assert_eq!(absent.tls13_only(), mode == PqMode::Require);

    // Name parser on each comma-separated chunk of the remaining text.
    let text = String::from_utf8_lossy(data.get(1..).unwrap_or(&[]));
    let mut parsed = Some(Vec::new());
    for chunk in text.split(',').take(16) {
        match KxGroupName::parse(chunk) {
            Ok(group) => {
                assert_eq!(
                    KxGroupName::parse(group.name()),
                    Ok(group),
                    "canonical group name must round-trip"
                );
                assert_eq!(group.is_hybrid(), group == KxGroupName::X25519MlKem768);
                if let Some(list) = parsed.as_mut() {
                    list.push(group);
                }
            }
            Err(why) => {
                assert!(!why.is_empty(), "group rejection must explain itself");
                assert!(
                    why.contains("X25519MLKEM768"),
                    "group rejection must name accepted groups: {why}"
                );
                parsed = None;
            }
        }
    }
    if let Some(list) = parsed {
        check_list(mode, &list);
    }

    // Raw byte-derived list reaches duplicates and every mode/list shape
    // without depending on the parser accepting the text.
    let compact: Vec<u8> = data
        .iter()
        .filter(|byte| **byte != b' ' && **byte != b'\n' && **byte != b'\r')
        .copied()
        .take(12)
        .collect();
    if !compact.is_empty() {
        let list: Vec<KxGroupName> = compact
            .iter()
            .map(|byte| KxGroupName::ALL[usize::from(*byte) % KxGroupName::ALL.len()])
            .collect();
        check_list(mode, &list);
    }
});

fn check_list(mode: PqMode, list: &[KxGroupName]) {
    let verdict = validate_groups(mode, Some(list));
    let policy = KxPolicy::new(mode, Some(list.to_vec()));
    assert_eq!(
        policy.validate(),
        verdict,
        "dataplane policy and shared gate must agree for {mode:?} {list:?}"
    );
    assert_eq!(
        policy.effective_groups(),
        effective_groups(mode, Some(list))
    );
    assert_eq!(policy.tls13_only(), mode == PqMode::Require);
    match verdict {
        Ok(()) => {
            assert!(!list.is_empty(), "valid list cannot be empty");
            let mut seen = Vec::new();
            for group in list {
                assert!(
                    !seen.contains(group),
                    "validated list must not repeat a group: {list:?}"
                );
                seen.push(*group);
            }
            let hybrid = list.iter().any(|g| g.is_hybrid());
            let classical = list.iter().filter(|g| !g.is_hybrid()).count();
            match mode {
                PqMode::Off => assert!(!hybrid, "off cannot validate a hybrid group: {list:?}"),
                PqMode::Prefer => {
                    assert!(hybrid, "prefer needs a hybrid group: {list:?}");
                    assert!(classical > 0, "prefer needs a classical fallback: {list:?}");
                }
                PqMode::Require => {
                    assert!(hybrid, "require needs the hybrid group: {list:?}");
                    assert_eq!(
                        classical, 0,
                        "require accepts only the hybrid group: {list:?}"
                    );
                }
            }
        }
        Err(why) => assert!(
            !why.is_empty(),
            "invalid policy must explain itself: {list:?}"
        ),
    }
}
