//! Property tests for the parsers that read hostile or free form input: each
//! returns `Ok` or `Err` for any input, never panics and always finishes.
//!
//! The reader of raw HTTP bytes is not public; its properties are beside it
//! in `src/tls.rs`, and those of the MCP argument builder in `src/mcp`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use dcert::cli::parse_headers_file;
use dcert::connect::{parse_connect_to, parse_resolve};
use dcert::netpolicy::DestinationPolicy;
use dcert::output::starttls_host_port;
use proptest::prelude::*;
use std::time::{Duration, Instant};
use support::spawn_fake_proxy;

/// Text close to `HOST:PORT:HOST:PORT` forms, so that cases get past the
/// first check of a parser. Arbitrary text covers the rest.
fn address_like() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        "[a-z0-9.:\\[\\]/%+*, -]{0,40}",
        "(\\[[0-9a-f:]{0,20}\\]|[a-z0-9.-]{0,12}):[0-9]{0,7}(:[0-9a-f.:\\[\\]]{0,24}){0,3}",
    ]
}

/// Entries that are often valid in an allow list.
fn allow_list() -> impl Strategy<Value = String> {
    let entry = prop_oneof![
        "\\*?\\.?[A-Za-z0-9-]{1,10}(\\.[a-z]{2,5}){0,2}\\.?",
        // A suffix with characters that no host name has.
        "(\\*\\.|\\.)[a-z .@:]{0,6}",
        any::<std::net::IpAddr>().prop_map(|ip| ip.to_string()),
        (any::<std::net::Ipv4Addr>(), 0u8..=40).prop_map(|(ip, len)| format!("{ip}/{len}")),
        (any::<std::net::Ipv6Addr>(), 0u8..=140).prop_map(|(ip, len)| format!("{ip}/{len}")),
        any::<std::net::Ipv6Addr>().prop_map(|ip| format!("[{ip}]")),
    ];
    prop_oneof![
        any::<String>(),
        proptest::collection::vec(entry, 0..5).prop_map(|entries| entries.join(",")),
    ]
}

fn policy(allowed: &str) -> Result<DestinationPolicy, String> {
    DestinationPolicy::parse(Some(allowed), None, true, "ALLOW", "DENY")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn connect_overrides_never_panic(spec in address_like()) {
        let _ = parse_resolve(&spec);
        let _ = parse_connect_to(&spec);
    }

    #[test]
    fn a_starttls_target_never_panics(target in address_like(), port in any::<u16>()) {
        let _ = starttls_host_port(&target, port);
    }

    #[test]
    fn a_headers_file_never_panics(text in any::<String>(), lines in "([A-Za-z-]{0,8}:? ?[ -~]{0,12}\r?\n){0,6}") {
        let _ = parse_headers_file(&text);
        if let Ok(headers) = parse_headers_file(&lines) {
            prop_assert!(headers.iter().all(|(name, _)| !name.is_empty()));
        }
    }

    /// The server hands its policy to each child as text, so the child must
    /// read back the same policy.
    #[test]
    fn an_accepted_policy_survives_the_trip_to_a_child(allowed in allow_list()) {
        if let Ok(first) = policy(&allowed) {
            let sent = first.allow_list_env();
            let second = policy(&sent);
            prop_assert_eq!(second.as_ref(), Ok(&first), "sent {:?}", sent);
        }
    }

    #[test]
    fn a_proxy_reply_never_panics_or_hangs(
        reply in prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..2048),
            "HTTP/1\\.[01] [0-9]{0,6} [ -~]{0,20}\r\n([A-Za-z-]{0,8}:[ -~]{0,20}\r\n){0,4}(\r\n)?"
                .prop_map(String::into_bytes),
        ],
    ) {
        let port = spawn_fake_proxy(Box::leak(reply.into_boxed_slice()));
        let started = Instant::now();
        let _ = dcert::proxy::connect_through_proxy(
            &format!("http://127.0.0.1:{port}"),
            "target.example",
            443,
            Duration::from_secs(2),
            2,
            false,
        );
        prop_assert!(started.elapsed() < Duration::from_secs(5));
    }
}
