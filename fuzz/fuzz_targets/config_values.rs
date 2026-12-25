#![no_main]

//! Correction fuzz target for EQProxy's typed configuration value grammars:
//! server targets (`IP:PORT`, `HOSTNAME:PORT`, bracketed IPv6, Unix socket),
//! human durations, and raw HTTP error pages.
//!
//! Oracle: parsers never panic and reject with a reason; an accepted server
//! target round-trips its canonical form; an accepted duration serializes
//! back to an accepted duration with the same millisecond count; an accepted
//! raw error page has a 400..=599 status, carries exactly the bytes after the
//! head terminator, and re-parses to the same status/body when rendered as a
//! complete response.

use eqproxy_config::duration;
use eqproxy_config::error_page::parse_raw_error_page;
use eqproxy_config::schema::{ServerTarget, parse_server_target};
use libfuzzer_sys::fuzz_target;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(64 * 1024)];
    let all = text(data);
    let mut lines: Vec<&str> = all.lines().take(64).collect();
    lines.push(all.as_str());

    for line in &lines {
        match parse_server_target(line) {
            Ok(target) => match &target {
                ServerTarget::Ip(addr) => {
                    assert_eq!(
                        addr.to_string().parse::<std::net::SocketAddr>().ok(),
                        Some(*addr)
                    );
                    assert_eq!(
                        parse_server_target(&addr.to_string()),
                        Ok(ServerTarget::Ip(*addr)),
                        "canonical IP target must round-trip"
                    );
                }
                ServerTarget::Name { host, port } => {
                    assert!(
                        !host.is_empty(),
                        "accepted hostname target has an empty host"
                    );
                    assert_eq!(
                        host,
                        &host.to_ascii_lowercase(),
                        "hostname must be lowercased"
                    );
                    assert!(!host.contains(':'), "name target host cannot contain ':'");
                    assert!(
                        host.chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                    );
                    let rebuilt = format!("{host}:{port}");
                    assert_eq!(
                        parse_server_target(&rebuilt),
                        Ok(target.clone()),
                        "canonical name target must round-trip: {line:?}"
                    );
                }
                ServerTarget::Unix(path) => {
                    assert!(
                        path.is_absolute(),
                        "accepted Unix socket path must be absolute"
                    );
                    assert_eq!(
                        path.as_os_str().len() <= eqproxy_config::schema::MAX_UNIX_SOCKET_PATH,
                        true
                    );
                    assert!(
                        line.get(..5).is_some_and(|prefix| {
                            prefix.eq_ignore_ascii_case("unix:")
                                || prefix.eq_ignore_ascii_case("unix@")
                        }),
                        "accepted Unix target carries a case-insensitive unix prefix: {line:?}"
                    );
                    let raw = &line[5..];
                    assert_eq!(path.as_os_str(), raw, "Unix path must be kept verbatim");
                }
            },
            Err(why) => assert!(
                !why.is_empty(),
                "server-target rejection must explain itself"
            ),
        }

        match duration::parse(line) {
            Ok(parsed) => {
                let canonical = format!("{}ms", parsed.as_millis());
                let again = duration::parse(&canonical).expect("rendered duration must parse");
                assert_eq!(
                    again, parsed,
                    "duration must round-trip through its millisecond form"
                );
                let trimmed = line.trim();
                assert!(
                    trimmed.ends_with("ms")
                        || trimmed.ends_with('s')
                        || trimmed.ends_with('m')
                        || trimmed.ends_with('h'),
                    "accepted duration without an accepted suffix: {line:?}"
                );
            }
            Err(err) => {
                assert!(
                    !err.to_string().is_empty(),
                    "duration rejection must explain itself"
                );
                assert_eq!(
                    err.input,
                    line.to_owned(),
                    "duration error must name the input"
                );
            }
        }
    }

    match parse_raw_error_page(data) {
        Ok(page) => {
            assert!(
                (400..=599).contains(&page.status),
                "raw error page status outside 400..=599: {}",
                page.status
            );
            let end = data
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("accepted page has a head terminator");
            assert_eq!(
                page.body,
                data[end + 4..],
                "raw error page body must be the bytes after the head"
            );
            let mut reconstructed = format!(
                "HTTP/1.1 {} X\r\nContent-Length: {}\r\n\r\n",
                page.status,
                page.body.len()
            )
            .into_bytes();
            reconstructed.extend_from_slice(&page.body);
            let again =
                parse_raw_error_page(&reconstructed).expect("rendered raw error page must parse");
            assert_eq!(again.status, page.status);
            assert_eq!(again.body, page.body);
        }
        Err(why) => assert!(
            !why.is_empty(),
            "raw error page rejection must explain itself"
        ),
    }
});
