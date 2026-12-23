//! Regression tests for the audit quick fixes (plan PR 0.3).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use openssl::ssl::SslVersion;
use support::{
    ClientAuthMode, HOSTILE_CN, HOSTILE_CN_ESCAPED, Identity, TEST_SERVER_CN, TlsServer, csr_pem, dcert_bin,
    json_output, self_signed, spawn_fake_proxy, test_data, verify_key_dir,
};

#[test]
fn starttls_with_a_bare_host_dials_the_host_not_a_url() {
    let server = TlsServer::builder().starttls_smtp().identity(Identity::Rsa).spawn();
    let output = dcert_bin()
        .args([
            &format!("127.0.0.1:{}", server.port()),
            "--starttls",
            "smtp",
            "--no-verify",
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run dcert");
    let parsed = json_output(&output);
    assert_eq!(parsed["certificates"][0]["common_name"], TEST_SERVER_CN, "{parsed}");
}

#[test]
fn starttls_presents_the_configured_client_certificate() {
    let fixtures = verify_key_dir();
    let server = TlsServer::builder()
        .starttls_smtp()
        .versions(Some(SslVersion::TLS1_2), Some(SslVersion::TLS1_2))
        .client_auth(ClientAuthMode::Required)
        .spawn();
    let output = dcert_bin()
        .args([
            &format!("127.0.0.1:{}", server.port()),
            "--starttls",
            "smtp",
            "--no-verify",
            "--client-cert",
            fixtures.path().join("server.crt").to_str().unwrap(),
            "--client-key",
            fixtures.path().join("server.key").to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run dcert");
    let parsed = json_output(&output);
    assert_eq!(parsed["connection"]["tls_version"], "TLSv1.2", "{parsed}");
    assert_eq!(parsed["connection"]["client_auth"], "presented", "{parsed}");
}

#[test]
fn export_pem_dash_puts_the_chain_in_json() {
    let output = dcert_bin()
        .args([
            test_data("valid.pem").to_str().unwrap(),
            "--export-pem",
            "-",
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run dcert");
    let parsed = json_output(&output);
    assert!(
        parsed["pem_data"]
            .as_str()
            .is_some_and(|p| p.starts_with("-----BEGIN CERTIFICATE-----")),
        "{parsed}"
    );
}

#[test]
fn export_pem_dash_prints_the_chain_in_pretty_output() {
    let output = dcert_bin()
        .args([test_data("valid.pem").to_str().unwrap(), "--export-pem", "-"])
        .output()
        .expect("failed to run dcert");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.trim_end().ends_with("-----END CERTIFICATE-----"), "{stdout}");
}

#[test]
fn export_pem_to_a_file_keeps_json_stdout_valid() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chain.pem");
    let output = dcert_bin()
        .args([
            test_data("valid.pem").to_str().unwrap(),
            "--export-pem",
            path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run dcert");
    let parsed = json_output(&output);
    assert!(parsed.get("pem_data").is_none(), "file export must not echo the PEM");
    assert!(path.exists());
}

#[test]
fn no_verify_warning_is_printed_once() {
    let server = TlsServer::builder().spawn();
    let output = dcert_bin()
        .args([&server.url(), "--no-verify", "--format", "json"])
        .output()
        .expect("failed to run dcert");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.matches("verification is disabled").count(), 1, "{stderr}");
}

#[test]
fn check_subcommand_and_separator_route_a_subcommand_named_target() {
    // `kb` is a dcert subcommand and a directory in this repository. After
    // `--` it must be read as a target, so the error names the file read.
    let output = dcert_bin()
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["check", "--format", "json", "--", "kb"])
        .output()
        .expect("failed to run dcert");
    // JSON output carries the failure on stdout (README, Exit Codes).
    let parsed = json_output(&output);
    let message = parsed["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("Failed to read PEM file: kb"), "{parsed}");
}

#[cfg(unix)]
#[test]
fn watch_mode_stops_cleanly_on_ctrl_c() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut child = dcert_bin()
        .args([test_data("valid.pem").to_str().unwrap(), "--watch", "30"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dcert --watch");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut line = String::new();
    while stdout.read_line(&mut line).expect("read") > 0 && !line.contains("Watch iteration 1") {
        line.clear();
    }
    // Let the first report finish so the loop is sleeping.
    std::thread::sleep(Duration::from_millis(500));
    let status = std::process::Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("kill -INT");
    assert!(status.success());

    let started = Instant::now();
    let exit = loop {
        if let Some(exit) = child.try_wait().expect("wait") {
            break exit;
        }
        assert!(started.elapsed() < Duration::from_secs(5), "watch did not stop");
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut stdout, &mut rest).expect("read rest");
    assert_eq!(exit.code(), Some(0), "cooperative stop exits 0");
    assert!(rest.contains("Watch stopped."), "{rest}");
}

// ---------------------------------------------------------------
// Plan PR 1.3: the CLI enforces the destination policy it is handed
// ---------------------------------------------------------------

#[test]
fn cli_refuses_a_loopback_target_when_private_destinations_are_denied() {
    let server = TlsServer::builder().spawn();
    let output = dcert_bin()
        .env("DCERT_DENY_PRIVATE_TARGETS", "1")
        .args([&server.url(), "--no-verify", "--format", "json"])
        .output()
        .expect("failed to run dcert");
    assert!(!output.status.success());
    let parsed = json_output(&output);
    assert_eq!(parsed["error"]["class"], "other", "{parsed}");
    let message = parsed["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("DCERT_DENY_PRIVATE_TARGETS"), "{parsed}");
}

#[test]
fn cli_allow_list_overrides_the_private_denial() {
    let server = TlsServer::builder().spawn();
    let output = dcert_bin()
        .env("DCERT_DENY_PRIVATE_TARGETS", "1")
        .env("DCERT_ALLOWED_TARGETS", "127.0.0.0/8")
        .args([&server.url(), "--no-verify", "--format", "json"])
        .output()
        .expect("failed to run dcert");
    let parsed = json_output(&output);
    assert_eq!(parsed["certificates"][0]["common_name"], TEST_SERVER_CN, "{parsed}");
}

#[test]
fn cli_refuses_a_connect_to_override_outside_the_allow_list() {
    let server = TlsServer::builder().spawn();
    let output = dcert_bin()
        .env("DCERT_ALLOWED_TARGETS", "api.example.com")
        .args([
            "https://api.example.com",
            "--connect-to",
            &format!("api.example.com:443:127.0.0.1:{}", server.port()),
            "--no-verify",
        ])
        .output()
        .expect("failed to run dcert");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("DCERT_ALLOWED_TARGETS"), "{stderr}");
}

// ---------------------------------------------------------------
// Plan PR 1.5: secrets out of --help and argv
// ---------------------------------------------------------------

#[test]
fn help_never_prints_secret_environment_values() {
    for (subcommand, var) in [
        (vec!["check", "--help"], "DCERT_CERT_PASSWORD"),
        (vec!["check", "--help"], "DCERT_PROXY"),
        (vec!["vault", "--help"], "DCERT_LDAP_PASSWORD"),
        (vec!["vault", "--help"], "DCERT_APPROLE_SECRET_ID"),
    ] {
        let output = dcert_bin()
            .env(var, "hunter2-secret-value")
            .args(&subcommand)
            .output()
            .expect("failed to run dcert");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(var), "{var} should still be documented");
        assert!(!stdout.contains("hunter2-secret-value"), "{var} value leaked: {stdout}");
    }
}

#[test]
fn headers_file_headers_reach_the_server() {
    let server = TlsServer::builder()
        .respond(|req| {
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                req.len()
            )
            .into_bytes();
            out.extend_from_slice(req);
            out
        })
        .spawn();
    let dir = tempfile::tempdir().unwrap();
    let headers = dir.path().join("headers.txt");
    std::fs::write(&headers, "# comment\n\nX-Api-Key: from-file\nX-Second: two\n").unwrap();
    let output = dcert_bin()
        .args([
            &server.url(),
            "--no-verify",
            "--show-body",
            "--headers-file",
            headers.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run dcert");
    let parsed = json_output(&output);
    let body = parsed["connection"]["http_body_excerpt"]
        .as_str()
        .expect("echoed request");
    assert!(body.contains("\r\nX-Api-Key: from-file\r\n"), "{body:?}");
    assert!(body.contains("\r\nX-Second: two\r\n"), "{body:?}");
}

#[test]
fn malformed_headers_file_names_the_line_without_echoing_it() {
    let dir = tempfile::tempdir().unwrap();
    let headers = dir.path().join("headers.txt");
    std::fs::write(&headers, "Good: yes\nno-colon-secret-value\n").unwrap();
    let output = dcert_bin()
        .args(["https://example.invalid", "--headers-file", headers.to_str().unwrap()])
        .output()
        .expect("failed to run dcert");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("line 2"), "{stderr}");
    assert!(!stderr.contains("no-colon-secret-value"), "{stderr}");
}

#[test]
fn proxy_errors_mask_credentials() {
    let output = dcert_bin()
        .args(["https://example.invalid", "--proxy", "http://user:hunter2@[bad"])
        .output()
        .expect("failed to run dcert");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(!stderr.contains("hunter2"), "{stderr}");
}

// ---------------------------------------------------------------
// Plan PR 1.6: https:// proxies are refused rather than spoken to in plaintext
// ---------------------------------------------------------------

#[test]
fn https_proxy_flag_is_refused_with_a_clear_error() {
    let output = dcert_bin()
        .args(["https://example.invalid", "--proxy", "https://user:pw@proxy.corp:3128"])
        .output()
        .expect("failed to run dcert");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("not supported yet"), "{stderr}");
    assert!(!stderr.contains(":pw@"), "{stderr}");
}

#[test]
fn https_proxy_from_the_environment_gets_no_plaintext_connect() {
    use std::io::Read as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let output = dcert_bin()
        .env("HTTPS_PROXY", format!("https://127.0.0.1:{port}"))
        .args(["https://example.invalid", "--no-verify"])
        .output()
        .expect("failed to run dcert");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("not supported yet"), "{stderr}");
    if let Ok((mut stream, _)) = listener.accept() {
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf);
        assert!(
            !String::from_utf8_lossy(&buf).contains("CONNECT"),
            "plaintext CONNECT was sent"
        );
    }
}

// ---------------------------------------------------------------
// Plan PR 2.2: every resolved address is tried
// ---------------------------------------------------------------

#[test]
fn localhost_reaches_an_ipv4_only_server_even_when_ipv6_resolves_first() {
    // The harness binds 127.0.0.1 only. Where localhost resolves to ::1
    // first, taking only the first address used to fail the probe.
    let server = TlsServer::builder().spawn();
    let output = dcert_bin()
        .args([
            &format!("https://localhost:{}", server.port()),
            "--no-verify",
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run dcert");
    let parsed = json_output(&output);
    assert_eq!(
        parsed["connection"]["peer_address"],
        format!("127.0.0.1:{}", server.port()),
        "{parsed}"
    );
}

// ---------------------------------------------------------------
// Plan PR 2.4: numeric options have ranges, on both surfaces
// ---------------------------------------------------------------

#[test]
fn cli_rejects_out_of_range_numeric_options() {
    for (flag, value) in [
        ("--timeout", "0"),
        ("--read-timeout", "301"),
        ("--issuer-timeout", "61"),
        ("--watch", "0"),
        ("--body-limit", "2000000"),
    ] {
        let output = dcert_bin()
            .args(["https://example.invalid", flag, value])
            .output()
            .expect("failed to run dcert");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{flag} {value}: {stderr}");
        assert!(stderr.contains(flag), "{flag}: {stderr}");
    }
}

// dcert-mcp has required-features = ["mcp"], so these tests only exist when the
// feature is on (`cargo test --features mcp`).
#[cfg(feature = "mcp")]
fn mcp_bin() -> std::process::Command {
    std::process::Command::new(env!("CARGO_BIN_EXE_dcert-mcp"))
}

#[cfg(feature = "mcp")]
#[test]
fn mcp_refuses_a_zero_subprocess_timeout_at_startup() {
    let output = mcp_bin()
        .env("DCERT_MCP_TIMEOUT", "0")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("failed to run dcert-mcp");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("--timeout") || stderr.contains("DCERT_MCP_TIMEOUT"),
        "{stderr}"
    );
}

#[cfg(feature = "mcp")]
#[test]
fn mcp_refuses_an_unknown_mode() {
    let output = mcp_bin()
        .args(["--mode", "grpc"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("failed to run dcert-mcp");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("grpc"), "{stderr}");
}

/// The CLI must refuse `path` at once instead of reading it for ever.
#[cfg(unix)]
fn assert_refused_at_once(args: &[&str]) {
    let started = std::time::Instant::now();
    let mut child = dcert_bin()
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to run dcert");
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() > std::time::Duration::from_secs(5) {
            child.kill().unwrap();
            panic!("dcert {args:?} did not finish");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("not a regular file"), "{text}");
}

#[cfg(unix)]
#[test]
fn devices_and_fifos_are_refused_as_input_files() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let fifo = fifo.to_str().unwrap();
    let cert = test_data("valid.pem");
    let cert = cert.to_str().unwrap();
    assert_refused_at_once(&["check", "/dev/zero"]);
    assert_refused_at_once(&["check", fifo]);
    assert_refused_at_once(&["csr", "validate", fifo]);
    assert_refused_at_once(&["verify-key", cert, "--key", "/dev/zero"]);
    assert_refused_at_once(&["verify-key", fifo, "--key", fifo]);
    assert_refused_at_once(&["check", "https://127.0.0.1:1", "--data-file", fifo]);
    assert_refused_at_once(&["check", "https://127.0.0.1:1", "--headers-file", "/dev/zero"]);
}

/// Run dcert on files in `dir` and check that stdout shows the hostile name
/// escaped and holds no raw escape sequence.
fn assert_hostile_name_is_escaped(dir: &std::path::Path, args: &[&str]) {
    let output = dcert_bin()
        .current_dir(dir)
        .args(args)
        .output()
        .expect("failed to run dcert");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains(HOSTILE_CN_ESCAPED),
        "stdout: {stdout:?}; stderr: {stderr:?}"
    );
    assert!(!stdout.contains("\x1b]"), "raw escape in stdout: {stdout:?}");
    assert!(!stderr.contains("\x1b]"), "raw escape in stderr: {stderr:?}");
}

#[test]
fn hostile_subject_is_escaped_by_verify_key() {
    let dir = tempfile::tempdir().unwrap();
    let pair = self_signed(HOSTILE_CN);
    std::fs::write(dir.path().join("a.pem"), pair.cert.to_pem().unwrap()).unwrap();
    std::fs::write(dir.path().join("a.key"), pair.key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    assert_hostile_name_is_escaped(dir.path(), &["verify-key", "a.pem", "--key", "a.key"]);
}

#[test]
fn hostile_subject_is_escaped_by_csr_validate() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.csr"), csr_pem(HOSTILE_CN)).unwrap();
    assert_hostile_name_is_escaped(dir.path(), &["csr", "validate", "a.csr"]);
}

#[test]
fn hostile_subject_is_escaped_by_chain_diff() {
    let dir = tempfile::tempdir().unwrap();
    let one = self_signed(HOSTILE_CN).cert.to_pem().unwrap();
    let mut two = self_signed(TEST_SERVER_CN).cert.to_pem().unwrap();
    // The changed first certificate and the extra second one print on
    // different paths; both carry the hostile name.
    two.extend_from_slice(&one);
    std::fs::write(dir.path().join("a.pem"), &one).unwrap();
    std::fs::write(dir.path().join("b.pem"), &two).unwrap();
    assert_hostile_name_is_escaped(dir.path(), &["a.pem", "b.pem", "--diff"]);
    assert_hostile_name_is_escaped(dir.path(), &["b.pem", "a.pem", "--diff"]);
}

/// The private key read from Vault is compared in memory. The temporary
/// directory does not exist, so any attempt to write a file there fails.
#[test]
fn validate_from_kv_creates_no_temp_files() {
    let pair = self_signed(TEST_SERVER_CN);
    let secret = serde_json::json!({ "data": { "data": {
        "cert": String::from_utf8(pair.cert.to_pem().unwrap()).unwrap(),
        "key": String::from_utf8(pair.key.private_key_to_pem_pkcs8().unwrap()).unwrap(),
    }}})
    .to_string();
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{secret}",
        secret.len()
    );
    let port = spawn_fake_proxy(Box::leak(reply.into_bytes().into_boxed_slice()));

    let dir = tempfile::tempdir().unwrap();
    let output = dcert_bin()
        .args([
            "vault",
            "validate",
            "secret/certs/app",
            "--cert-key",
            "cert",
            "--key-key",
            "key",
        ])
        .args(["--kv-version", "2"])
        .env("VAULT_ADDR", format!("http://127.0.0.1:{port}"))
        .env("VAULT_TOKEN", "test-token")
        .env("TMPDIR", dir.path().join("absent"))
        .env("NO_PROXY", "127.0.0.1")
        .output()
        .expect("failed to run dcert");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout: {stdout}; stderr: {stderr}");
    assert!(
        stdout.contains("Private key matches certificate"),
        "stdout: {stdout}; stderr: {stderr}"
    );
}
