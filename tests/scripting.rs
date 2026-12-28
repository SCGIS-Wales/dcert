//! What scripts rely on: nothing is overwritten or revoked unasked, output
//! can be parsed, errors name the real problem, and exit codes hold.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::{HTTP_200, TlsServer, closed_loopback_port, dcert_bin, json_output, test_data, test_pki};

fn run(args: &[&str]) -> Output {
    dcert_bin().args(args).stdin(Stdio::null()).output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn valid_pem() -> String {
    test_data("valid.pem").to_str().unwrap().to_string()
}

// ---------------------------------------------------------------
// Output files
// ---------------------------------------------------------------

#[test]
fn an_existing_key_survives_csr_create() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("app.key");
    let csr = dir.path().join("app.csr");
    std::fs::write(&key, "the only copy").unwrap();
    let args = |extra: &[&str]| -> Vec<String> {
        ["csr", "create", "--cn", "app.example.com", "--key-algo", "ecdsa-p256"]
            .iter()
            .chain(["--key-out", key.to_str().unwrap(), "--csr-out", csr.to_str().unwrap()].iter())
            .chain(extra)
            .map(ToString::to_string)
            .collect()
    };
    let output = dcert_bin().args(args(&[])).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--force"), "{}", stderr(&output));
    assert_eq!(std::fs::read_to_string(&key).unwrap(), "the only copy");
    assert!(!csr.exists(), "nothing is written when one path is refused");

    let output = dcert_bin().args(args(&["--force"])).output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(std::fs::read_to_string(&key).unwrap().contains("PRIVATE KEY"));
}

#[test]
fn export_pem_checks_the_file_before_it_probes() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("chain.pem");
    std::fs::write(&out, "old").unwrap();
    let out = out.to_str().unwrap();
    let output = run(&["check", &valid_pem(), "--export-pem", out]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty(), "no probe, no report");
    assert_eq!(std::fs::read_to_string(out).unwrap(), "old");
    assert!(
        run(&["check", &valid_pem(), "--export-pem", out, "--force"])
            .status
            .success()
    );
    assert!(std::fs::read_to_string(out).unwrap().contains("BEGIN CERTIFICATE"));
}

// ---------------------------------------------------------------
// Vault
// ---------------------------------------------------------------

type Requests = Arc<Mutex<Vec<String>>>;

/// A Vault that holds one certificate at `secret/app` (KV v1) and issues the
/// same one from any mount. Returns its address and the requests it got.
fn vault() -> (String, Requests) {
    let pair = &test_pki().ecdsa;
    let cert = String::from_utf8(pair.cert.to_pem().unwrap()).unwrap();
    let key = String::from_utf8(pair.key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let stored = serde_json::json!({ "data": { "cert": cert, "key": key } }).to_string();
    let issued = serde_json::json!({
        "data": { "certificate": cert, "private_key": key, "ca_chain": [], "serial_number": "0a:0b" }
    })
    .to_string();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let requests: Requests = Arc::default();
    let seen = requests.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let head = read_request(&mut stream);
            let line: Vec<&str> = head.split_whitespace().take(2).collect();
            let [method, path] = line[..] else { continue };
            seen.lock().unwrap().push(format!("{method} {path}"));
            let (status, body) = match (method, path) {
                ("GET", "/v1/secret/app") => (200, stored.as_str()),
                ("POST", p) if p.contains("/issue/") => (200, issued.as_str()),
                ("POST", p) if p.ends_with("/revoke") => (200, r#"{"data":{"revocation_time":1798000000}}"#),
                ("POST", _) => (200, "{}"),
                (_, p) if p.ends_with("/certs") || p.contains("certs?") => (200, r#"{"data":{"keys":[]}}"#),
                _ => (404, r#"{"errors":[]}"#),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (addr, requests)
}

/// Read one request, body included, so closing does not reset the client.
fn read_request(stream: &mut std::net::TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&data).into_owned();
        if let Some(end) = text.find("\r\n\r\n") {
            let length = text
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")?
                        .trim()
                        .parse()
                        .ok()
                })
                .unwrap_or(0);
            if data.len() >= end + 4 + length {
                return text;
            }
        }
        match stream.read(&mut buf) {
            Ok(n) if n > 0 => data.extend_from_slice(&buf[..n]),
            _ => return text,
        }
    }
}

fn run_vault(addr: &str, args: &[&str]) -> Output {
    dcert_bin()
        .arg("vault")
        .args(args)
        .env("VAULT_ADDR", addr)
        .env("VAULT_TOKEN", "placeholder")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn renew_and_revoke_do_nothing_without_an_answer() {
    let (addr, requests) = vault();
    for args in [
        &["renew", "secret/app", "--role", "web"][..],
        &["revoke", "--serial", "0a:0b"][..],
        &[
            "issue",
            "--cn",
            "a.example",
            "--role",
            "web",
            "--store-path",
            "secret/app",
        ][..],
    ] {
        let output = run_vault(&addr, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {}", stderr(&output));
        assert!(stderr(&output).contains("--yes"), "{args:?}: {}", stderr(&output));
    }
    let requests = requests.lock().unwrap();
    assert!(requests.iter().all(|r| r.starts_with("GET ")), "{requests:?}");
}

#[test]
fn every_vault_command_prints_one_json_document_without_the_key() {
    let (addr, _) = vault();
    let dir = tempfile::tempdir().unwrap();
    let pair = &test_pki().ecdsa;
    let file = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let (cert, key, out) = (file("c.pem"), file("k.pem"), file("issued"));
    std::fs::write(&cert, pair.cert.to_pem().unwrap()).unwrap();
    std::fs::write(&key, pair.key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    for (args, field) in [
        (&["validate", "secret/app"][..], "private_key"),
        (&["renew", "secret/app", "--role", "web", "--yes"][..], "renewed"),
        (&["revoke", "--serial", "0a:0b", "--yes"][..], "revoked"),
        (
            &["store", "--cert-file", &cert, "--key-file", &key, "secret/app", "--yes"][..],
            "stored",
        ),
        (
            &["issue", "--cn", "a.example", "--role", "web", "--output", &out][..],
            "output_files",
        ),
    ] {
        let output = run_vault(&addr, &[args, &["--format", "json"][..]].concat());
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        let document = json_output(&output);
        assert!(!document[field].is_null(), "{args:?}: {document}");
        assert!(!stdout(&output).contains("PRIVATE KEY"), "{args:?}");
    }
    assert!(Path::new(&format!("{out}.key")).exists());
}

#[test]
fn vault_options_are_checked_and_read_from_the_environment() {
    let output = run(&["vault", "--auth-method", "ldpa", "list"]);
    assert_eq!(output.status.code(), Some(2));
    for method in ["token", "ldap", "approle"] {
        assert!(stderr(&output).contains(method), "{}", stderr(&output));
    }

    let (addr, requests) = vault();
    let output = dcert_bin()
        .args(["vault", "list"])
        .env("VAULT_ADDR", &addr)
        .env("VAULT_TOKEN", "placeholder")
        .env("DCERT_VAULT_PKI_MOUNT", "pki")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let requests = requests.lock().unwrap();
    assert!(requests[0].contains("/v1/pki/"), "{requests:?}");
}

// ---------------------------------------------------------------
// Targets, errors and streams
// ---------------------------------------------------------------

#[test]
fn a_typing_mistake_is_reported_and_not_probed() {
    let output = run(&["verfy-key"]);
    assert_eq!(output.status.code(), Some(2));
    let message = stderr(&output);
    assert!(message.contains("unrecognized subcommand"), "{message}");
    assert!(message.contains("dcert check verfy-key"), "{message}");

    let output = run(&["missing.pem"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("file not found"), "{}", stderr(&output));
}

#[test]
fn pretty_errors_show_every_cause() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad.p12");
    std::fs::write(&bad, "not a keystore").unwrap();
    let missing = dir.path().join("no.p12");
    let output = run(&["convert", "pfx-to-pem", missing.to_str().unwrap(), "--password", "x"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("No such file") || cfg!(windows),
        "{}",
        stderr(&output)
    );
    assert!(stderr(&output).contains("no.p12"), "{}", stderr(&output));
}

#[cfg(unix)]
#[test]
fn a_reader_that_stops_early_causes_no_panic() {
    let output = std::process::Command::new("sh")
        .args(["-c", "\"$1\" ciphers list | head -1", "sh", env!("CARGO_BIN_EXE_dcert")])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty(), "{}", stderr(&output));

    // The exit code of the command itself is kept.
    let output = std::process::Command::new("bash")
        .args([
            "-c",
            "set -o pipefail; \"$1\" ciphers list | true",
            "bash",
            env!("CARGO_BIN_EXE_dcert"),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
}

#[test]
fn colour_follows_the_option_and_quiet_is_silent() {
    let pem = valid_pem();
    let always = run(&["--color", "always", "check", &pem]);
    assert!(stdout(&always).contains('\u{1b}'));
    for args in [
        &["check", pem.as_str()][..],
        &["--color=never", "check", pem.as_str()][..],
    ] {
        let output = run(args);
        assert!(!stdout(&output).contains('\u{1b}') && !stderr(&output).contains('\u{1b}'));
    }

    // Without trust checks nothing else writes to stderr.
    let output = run(&["-q", "check", &pem, "--expiry-warn", "36500"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
}

#[test]
fn completions_and_manual_pages_are_generated() {
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let output = run(&["completions", shell]);
        assert!(
            output.status.success() && stdout(&output).contains("verify-key"),
            "{shell}"
        );
    }
    assert!(stdout(&run(&["man"])).contains(".TH dcert"));
    let renew = stdout(&run(&["man", "vault", "renew"]));
    assert!(renew.contains("kv") && renew.contains("yes"), "{renew}");
    assert_eq!(run(&["man", "nothing"]).status.code(), Some(2));
}

// ---------------------------------------------------------------
// Several targets and watch
// ---------------------------------------------------------------

#[test]
fn targets_are_probed_at_the_same_time() {
    // Connections are accepted by the kernel and never answered.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let targets: Vec<String> = (1..=8).map(|n| format!("https://127.0.0.1:{port}/{n}")).collect();
    let started = Instant::now();
    let output = dcert_bin()
        .args([
            "check",
            "--timeout",
            "1",
            "--read-timeout",
            "1",
            "--jobs",
            "8",
            "-f",
            "json",
        ])
        .args(&targets)
        .output()
        .unwrap();
    // One after the other they need at least eight seconds.
    assert!(started.elapsed() < Duration::from_secs(6), "{:?}", started.elapsed());
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(json_output(&output).as_object().unwrap().len(), 8);
}

#[test]
fn the_number_of_jobs_does_not_change_the_result() {
    let servers: Vec<TlsServer> = (0..4)
        .map(|_| {
            TlsServer::builder()
                .respond(|_| HTTP_200.to_vec())
                .connections(4)
                .spawn()
        })
        .collect();
    let urls: Vec<String> = servers.iter().map(TlsServer::url).collect();
    let closed = format!("https://127.0.0.1:{}", closed_loopback_port());
    let check = |jobs: &str| {
        let output = dcert_bin()
            .args(["check", "--no-verify", "--jobs", jobs])
            .args(&urls)
            .arg(&closed)
            .output()
            .unwrap();
        assert_ne!(output.status.code(), Some(0), "one target cannot be reached");
        // Latencies differ from run to run.
        let report: Vec<String> = stdout(&output)
            .lines()
            .filter(|l| !l.to_lowercase().contains("latency") && !l.contains(" ms"))
            .map(str::to_string)
            .collect();
        (report, stderr(&output), output.status.code())
    };
    let (one, four) = (check("1"), check("4"));
    assert_eq!(one.0, four.0);
    assert_eq!(one.1, four.1);
    assert_eq!(one.2, four.2);
}

/// A self signed certificate that expired a day ago, as PEM.
#[cfg(unix)]
fn expired_pem() -> Vec<u8> {
    use openssl::asn1::Asn1Time;
    let pair = &test_pki().ecdsa;
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let mut builder = openssl::x509::X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(pair.cert.subject_name()).unwrap();
    builder.set_issuer_name(pair.cert.subject_name()).unwrap();
    builder.set_pubkey(&pair.key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(now - 2 * 86400).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now - 86400).unwrap())
        .unwrap();
    builder.sign(&pair.key, openssl::hash::MessageDigest::sha256()).unwrap();
    builder.build().to_pem().unwrap()
}

#[cfg(unix)]
#[test]
fn watch_prints_one_document_per_line_and_ends_with_the_last_code() {
    let dir = tempfile::tempdir().unwrap();
    let pem = dir.path().join("expired.pem");
    std::fs::write(&pem, expired_pem()).unwrap();
    let mut child = dcert_bin()
        .args(["check", pem.to_str().unwrap(), "--watch", "1", "-f", "json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
    for iteration in 1..=2 {
        let mut line = String::new();
        std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
        let pass: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(pass["iteration"], iteration, "{pass}");
        assert_eq!(pass["changed"], serde_json::json!([]));
        assert!(pass["results"][0]["certificates"].is_array(), "{pass}");
    }
    std::process::Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(4), "the certificate has expired");
}

// ---------------------------------------------------------------
// Compliance
// ---------------------------------------------------------------

#[test]
fn compliance_does_not_depend_on_the_order_of_the_report() {
    let pki = test_pki();
    let dir = tempfile::tempdir().unwrap();
    let chain = dir.path().join("chain.pem");
    std::fs::write(&chain, [pki.ecdsa.cert.to_pem().unwrap(), pki.ca_pem()].concat()).unwrap();
    let chain = chain.to_str().unwrap();
    let report = |extra: &[&str]| {
        let args = [
            &["check", chain, "--compliance", "--no-trust-check", "-f", "json"],
            extra,
        ]
        .concat();
        let mut document = json_output(&run(&args));
        let mut certificates = document["compliance"]["certificates"].take();
        certificates
            .as_array_mut()
            .unwrap()
            .sort_by_key(|c| c["index"].as_u64());
        certificates
    };
    let plain = report(&[]);
    assert_eq!(plain, report(&["--sort-expiry", "asc"]));
    assert_eq!(plain, report(&["--sort-expiry", "desc"]));
}
