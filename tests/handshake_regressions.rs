//! End to end tests for handshake failure diagnostics: each simulator shape
//! run through the built `dcert` binary, in pretty, JSON and `diagnose` form.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use std::net::SocketAddr;
use std::process::Output;

use support::handshake_sim::{SimShape, spawn};
use support::{dcert_bin, json_output};

const HOST: &str = "api.example.test";

fn target(addr: SocketAddr) -> String {
    format!("https://{HOST}:{}", addr.port())
}

fn resolve(addr: SocketAddr) -> String {
    format!("{HOST}:{}:{}", addr.port(), addr.ip())
}

/// Run `dcert <args> <target> --resolve ...` against a fresh simulator.
fn run(shape: SimShape, args: &[&str]) -> Output {
    let addr = spawn(shape);
    dcert_bin()
        .args(args)
        .arg(target(addr))
        .args(["--resolve", &resolve(addr), "--read-timeout", "1", "--timeout", "10"])
        .output()
        .expect("run dcert")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// The `error.class` and the ids of the diagnosis from `--format json`.
fn json_class(shape: SimShape) -> (String, Vec<String>, serde_json::Value) {
    let out = run(shape, &["check", "--format", "json"]);
    assert!(!out.status.success(), "a failed handshake must not exit 0");
    let v = json_output(&out);
    let class = v["error"]["class"].as_str().unwrap_or_default().to_string();
    let ids = v["diagnosis"]
        .as_array()
        .map(|a| a.iter().filter_map(|d| d["id"].as_str().map(String::from)).collect())
        .unwrap_or_default();
    (class, ids, v)
}

#[test]
fn closed_on_accept_is_named_in_pretty_output() {
    for shape in [SimShape::CloseOnAccept, SimShape::CloseAfterHello] {
        let out = run(shape, &["check"]);
        let err = stderr(&out);
        assert!(
            err.contains("the server closed the TCP connection without answering the TLS ClientHello"),
            "{shape:?}: {err}"
        );
        assert!(err.contains("  TCP: connected to 127.0.0.1:"), "{err}");
        assert!(err.contains("(--resolve api.example.test:"), "{err}");
        assert!(err.contains("  TLS: sent "), "{err}");
        assert!(err.contains("  OpenSSL: "), "{err}");
        assert!(!err.contains("captive portal"), "{err}");
    }
}

#[test]
fn reset_is_named() {
    let out = run(SimShape::ResetAfterHello, &["check"]);
    let err = stderr(&out);
    assert!(err.contains("the server reset the TCP connection"), "{err}");
}

#[test]
fn silence_is_named() {
    let out = run(SimShape::Silence, &["check"]);
    let err = stderr(&out);
    assert!(err.contains("sent nothing for 1s after the TLS ClientHello"), "{err}");
}

#[test]
fn alerts_are_named() {
    let out = run(SimShape::Alert(112), &["check"]);
    assert!(
        stderr(&out).contains("TLS alert 112 (unrecognized_name) before ServerHello"),
        "{}",
        stderr(&out)
    );
    let out = run(SimShape::Alert(40), &["check"]);
    assert!(
        stderr(&out).contains("TLS alert 40 (handshake_failure) before ServerHello"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn plain_http_is_named_and_shows_what_came_back() {
    let out = run(SimShape::PlainHttp, &["check"]);
    let err = stderr(&out);
    assert!(
        err.contains("the server answered in plain text, not TLS (an HTTP response)"),
        "{err}"
    );
    assert!(err.contains("  Received: \"HTTP/"), "{err}");
}

#[test]
fn json_failures_carry_the_class_and_go_to_stdout_only() {
    let cases = [
        (SimShape::CloseOnAccept, "closed_before_server_hello"),
        (SimShape::CloseAfterHello, "closed_before_server_hello"),
        (SimShape::ResetAfterHello, "reset_before_server_hello"),
        (SimShape::Silence, "no_server_response"),
        (SimShape::Alert(112), "alert_received"),
        (SimShape::PlainHttp, "not_tls"),
    ];
    for (shape, want) in cases {
        let (class, _, v) = json_class(shape);
        assert_eq!(class, want, "{shape:?}: {v}");
        assert!(
            v["error"]["message"]
                .as_str()
                .is_some_and(|m| m.starts_with("TLS handshake failed"))
        );
        assert!(v["error"]["tcp"]["peer"].as_str().is_some(), "{v}");
        assert!(v["error"]["tls"]["bytes_sent"].as_u64().is_some_and(|n| n > 0), "{v}");
        assert!(v["error"]["openssl"]["version"].as_str().is_some(), "{v}");
    }
    let out = run(SimShape::CloseOnAccept, &["check", "--format", "json"]);
    assert!(!stderr(&out).contains("Error:"), "{}", stderr(&out));
}

#[test]
fn yaml_failures_parse() {
    let out = run(SimShape::ResetAfterHello, &["check", "--format", "yaml"]);
    let v: serde_json::Value = serde_norway::from_str(&stdout(&out)).expect("YAML failure record");
    assert_eq!(v["error"]["class"], "reset_before_server_hello");
}

#[test]
fn knowledge_base_entries_match_each_shape() {
    let cases = [
        (SimShape::CloseAfterHello, "tls.handshake.closed-before-server-hello"),
        (SimShape::ResetAfterHello, "tls.handshake.reset-before-server-hello"),
        (SimShape::Silence, "tls.handshake.no-response"),
        (SimShape::PlainHttp, "tls.handshake.plaintext-backend"),
        (SimShape::Alert(40), "tls.handshake.no-certificate-for-sni"),
        (SimShape::Alert(80), "tls.handshake.no-certificate-for-sni"),
    ];
    for (shape, id) in cases {
        let (_, ids, v) = json_class(shape);
        assert!(ids.iter().any(|i| i == id), "{shape:?}: want {id}, got {ids:?}: {v}");
        // Nothing here identifies AWS, and --resolve rules out a proxy.
        assert!(!ids.iter().any(|i| i.ends_with(".aws-nlb")), "{shape:?}: {ids:?}");
        assert!(!ids.iter().any(|i| i.starts_with("proxy.")), "{shape:?}: {ids:?}");
    }
}

#[test]
fn diagnose_json_keeps_the_error_string_and_adds_the_failure_object() {
    let out = run(SimShape::CloseAfterHello, &["diagnose", "--format", "json"]);
    let v = json_output(&out);
    let item = &v[0];
    assert!(
        item["error"]
            .as_str()
            .is_some_and(|e| e.contains("closed the TCP connection")),
        "{v}"
    );
    assert_eq!(item["failure"]["class"], "closed_before_server_hello", "{v}");
}

#[test]
fn diagnose_probes_each_address_and_names_the_one_that_fails() {
    use support::handshake_sim::spawn_on;
    // 127.0.0.2 needs an alias on macOS; Linux routes all of 127/8 to lo.
    // Another test may hold the same port there, so try a few ports.
    let pair = (0..20).find_map(|_| {
        let good = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
        let bad = std::net::TcpListener::bind(("127.0.0.2", good.local_addr().ok()?.port())).ok()?;
        Some((good, bad))
    });
    let Some((good, bad)) = pair else {
        eprintln!("skipped: cannot bind 127.0.0.2");
        return;
    };
    let good = spawn_on(good, SimShape::PlainHttp);
    let bad = spawn_on(bad, SimShape::CloseAfterHello);
    let out = dcert_bin()
        .args(["diagnose", "--format", "json", "--read-timeout", "1", "--repeat", "2"])
        .arg(target(good))
        .args(["--resolve", &format!("{HOST}:{}:127.0.0.1,127.0.0.2", good.port())])
        .output()
        .expect("run dcert");
    let v = json_output(&out);
    let item = &v[0];
    let probes = item["probes"].as_array().expect("probes");
    assert_eq!(probes.len(), 4, "{v}");
    for p in probes {
        let want = match p["address"].as_str() {
            Some("127.0.0.1") => "not_tls",
            Some("127.0.0.2") => "closed_before_server_hello",
            other => panic!("unexpected address {other:?}: {v}"),
        };
        assert_eq!(p["outcome"], want, "{v}");
    }
    assert_eq!(item["outcomes"]["not_tls"], 2, "{v}");
    assert_eq!(item["outcomes"]["closed_before_server_hello"], 2, "{v}");
    let split = item["address_split"].as_str().expect("address split");
    assert!(split.contains("127.0.0.2 (closed_before_server_hello)"), "{split}");
    let _ = bad;
}

#[test]
fn repeat_is_capped_at_twenty() {
    let out = dcert_bin()
        .args(["diagnose", "--repeat", "21", "https://example.invalid"])
        .output()
        .expect("run dcert");
    assert!(!out.status.success());
    assert!(stderr(&out).contains("21"), "{}", stderr(&out));
}
