#![no_main]

//! Correction fuzz target for the pure matchers shared by validation and the
//! dataplane: health-check status expectations and IP/CIDR allowlists.
//!
//! Oracle: parsers never panic and reject with a reason; an accepted status
//! expectation has 100..=599 non-inverted ranges and `matches` is exactly
//! membership in those ranges; an accepted IP block contains the address it
//! was parsed from and never the other address family; an accepted allowlist
//! keeps one block per entry and its `contains` is the union of its blocks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use eqproxy_core::expectation::{IpAllowlist, IpBlock, StatusExpectation};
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
        match StatusExpectation::parse(line) {
            Ok(expect) => {
                let ranges = expect.ranges();
                assert!(!ranges.is_empty(), "accepted expectation has no range");
                for &(start, end) in ranges {
                    assert!(
                        (100..=599).contains(&start) && (100..=599).contains(&end),
                        "range outside 100..=599: {start}-{end}"
                    );
                    assert!(start <= end, "inverted range validated: {start}-{end}");
                    assert!(
                        expect.matches(start) && expect.matches(end),
                        "range endpoints must match"
                    );
                }
                for status in [0u16, 99, 600, 65535] {
                    assert!(
                        !expect.matches(status),
                        "out-of-grammar status matched: {status}"
                    );
                }
                for status in [
                    0u16, 99, 100, 150, 199, 200, 204, 299, 300, 399, 400, 404, 499, 500, 503, 599,
                    600, 65535,
                ] {
                    let manual = ranges.iter().any(|&(a, b)| (a..=b).contains(&status));
                    assert_eq!(
                        expect.matches(status),
                        manual,
                        "matches disagrees with ranges for {status}"
                    );
                }
                let rebuilt = ranges
                    .iter()
                    .map(|(a, b)| {
                        if a == b {
                            format!("{a}")
                        } else {
                            format!("{a}-{b}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                let again =
                    StatusExpectation::parse(&rebuilt).expect("rendered expectation parses");
                assert_eq!(
                    again.ranges(),
                    ranges,
                    "status expectation does not round-trip"
                );
            }
            Err(why) => assert!(!why.is_empty(), "status rejection must explain itself"),
        }

        match IpBlock::parse(line) {
            Ok(block) => {
                let addr_part = line.split('/').next().unwrap_or(line).trim();
                let parsed = addr_part.parse::<IpAddr>();
                assert!(
                    parsed.is_ok(),
                    "accepted IP block without a parseable address: {line:?}"
                );
                if let Ok(addr) = parsed {
                    assert!(
                        block.contains(addr),
                        "block must contain its own address: {line:?}"
                    );
                    let other = match addr {
                        IpAddr::V4(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
                        IpAddr::V6(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    };
                    assert!(
                        !block.contains(other),
                        "block must not cross address families: {line:?}"
                    );
                }
            }
            Err(why) => assert!(!why.is_empty(), "IP block rejection must explain itself"),
        }
    }

    let entries: Vec<String> = all
        .lines()
        .filter(|line| !line.is_empty())
        .take(32)
        .map(str::to_owned)
        .collect();
    match IpAllowlist::parse(&entries) {
        Ok(list) => {
            assert_eq!(
                list.blocks().len(),
                entries.len(),
                "allowlist dropped or merged an entry"
            );
            for (block, entry) in list.blocks().iter().zip(&entries) {
                let addr: IpAddr = entry
                    .split('/')
                    .next()
                    .unwrap_or(entry)
                    .trim()
                    .parse()
                    .expect("accepted allowlist entry has an address");
                assert!(
                    block.contains(addr),
                    "allowlist block lost its entry: {entry:?}"
                );
                assert!(
                    list.contains(addr),
                    "allowlist must contain an address its block contains"
                );
            }
            let probes = [
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::BROADCAST),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ];
            for probe in probes {
                let manual = list.blocks().iter().any(|block| block.contains(probe));
                assert_eq!(
                    list.contains(probe),
                    manual,
                    "allowlist contains is not the union of its blocks"
                );
            }
        }
        Err(why) => {
            assert!(!why.is_empty(), "allowlist rejection must explain itself");
            assert!(
                entries.is_empty() || entries.iter().any(|entry| IpBlock::parse(entry).is_err())
            );
        }
    }
});
