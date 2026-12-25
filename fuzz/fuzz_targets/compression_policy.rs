#![no_main]

//! Correction fuzz target for compression negotiation and media-type
//! matching shared by the config gate and dataplane.
//!
//! Oracle: parsing never panics; an accepted media type is lowercase,
//! canonicalizes to itself, matches its own type/subtype (with parameters and
//! case ignored) and does not match a neighbouring type/subtype; encoding
//! selection only returns a coding enabled on the listener, and
//! `accepts_gzip` is exactly the gzip-only selection.

use eqproxy_core::compression::{
    EnabledCodings, Encoding, MediaType, accepts_gzip, choose_encoding,
};
use libfuzzer_sys::fuzz_target;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(16 * 1024)];
    let all = text(data);
    let mut lines: Vec<&str> = all.lines().take(32).collect();
    lines.push(all.as_str());

    for line in &lines {
        match MediaType::parse(line) {
            Ok(media) => {
                let shown = media.to_string();
                assert_eq!(
                    shown,
                    shown.to_ascii_lowercase(),
                    "media type must canonicalize lowercase"
                );
                assert_eq!(
                    MediaType::parse(&shown),
                    Ok(media.clone()),
                    "canonical media type must round-trip"
                );
                match &media {
                    MediaType::Any => {
                        assert!(media.matches("text/html; charset=utf-8"));
                        assert!(media.matches("application/json"));
                        assert!(!media.matches("no-slash"));
                        assert!(!media.matches("a/b/c"));
                    }
                    MediaType::Family(family) => {
                        assert!(!family.is_empty());
                        assert!(media.matches(&format!("{family}/x; charset=utf-8")));
                        assert!(
                            media.matches(&format!("{}", format!("{family}/x").to_uppercase()))
                        );
                        let other = if family == "application" {
                            "text"
                        } else {
                            "application"
                        };
                        assert!(!media.matches(&format!("{other}/json")));
                    }
                    MediaType::Exact(kind, subtype) => {
                        assert!(!kind.is_empty() && !subtype.is_empty());
                        assert!(media.matches(&format!("{kind}/{subtype}; charset=utf-8")));
                        assert!(media.matches(&format!("{kind}/{subtype}").to_uppercase()));
                        let other = if subtype == "other" {
                            "another"
                        } else {
                            "other"
                        };
                        assert!(!media.matches(&format!("{kind}/{other}")));
                    }
                }
            }
            Err(why) => assert!(!why.is_empty(), "media type rejection must explain itself"),
        }
    }

    let header = lines.first().copied();
    for enabled in [
        EnabledCodings {
            gzip: false,
            brotli: false,
        },
        EnabledCodings {
            gzip: true,
            brotli: false,
        },
        EnabledCodings {
            gzip: false,
            brotli: true,
        },
        EnabledCodings {
            gzip: true,
            brotli: true,
        },
    ] {
        let chosen = choose_encoding(header, enabled);
        match chosen {
            Some(Encoding::Gzip) => assert!(enabled.gzip, "selected gzip while disabled"),
            Some(Encoding::Brotli) => assert!(enabled.brotli, "selected brotli while disabled"),
            None => {}
        }
        assert_eq!(
            chosen,
            choose_encoding(header, enabled),
            "encoding choice must be deterministic"
        );
    }
    assert_eq!(
        accepts_gzip(header),
        choose_encoding(
            header,
            EnabledCodings {
                gzip: true,
                brotli: false
            }
        ) == Some(Encoding::Gzip),
        "accepts_gzip must equal the gzip-only selection"
    );
    assert_eq!(
        choose_encoding(
            None,
            EnabledCodings {
                gzip: true,
                brotli: true
            }
        ),
        None
    );
    assert_eq!(accepts_gzip(None), false);
});
