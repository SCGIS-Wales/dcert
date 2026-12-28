//! Unit and end to end tests for dcert-mcp.
//!
//! VaultParams implements Drop (to zeroize secrets), which forbids the
//! `..Default::default()` functional update syntax; tests build via
//! `VaultParams::default()` then assign fields, so the related lint is allowed.
#![allow(clippy::field_reassign_with_default, unsafe_code, unused_imports)]

use crate::cliargs::ToCliArgs;
use crate::config::*;
use crate::exec::*;
use crate::http::*;
use crate::params::*;
use crate::params_vault::*;
use crate::security;
use crate::security::middleware::auth_middleware;
use crate::tools::*;
use crate::validate::*;
use rmcp::{ServerHandler, ServiceExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

// ---------------------------------------------------------------
// CORS origin policy parsing
// ---------------------------------------------------------------

#[test]
fn test_parse_allowed_origins_empty_is_none() {
    assert_eq!(parse_allowed_origins(""), CorsOriginPolicy::None);
    assert_eq!(parse_allowed_origins("   "), CorsOriginPolicy::None);
    assert_eq!(parse_allowed_origins(" , , "), CorsOriginPolicy::None);
}

// ---------------------------------------------------------------
// Insecure-bind guard helper
// ---------------------------------------------------------------

#[test]
fn test_addr_is_loopback() {
    assert!(addr_is_loopback("127.0.0.1:3000"));
    assert!(addr_is_loopback("[::1]:3000"));
    assert!(!addr_is_loopback("0.0.0.0:3000"));
    assert!(!addr_is_loopback("192.168.1.10:3000"));
    // Unparseable → fail closed (treated as non-loopback).
    assert!(!addr_is_loopback("not-an-addr"));
}

#[test]
fn test_parse_allowed_origins_wildcard_is_any() {
    assert_eq!(parse_allowed_origins("*"), CorsOriginPolicy::Any);
    // A wildcard anywhere in the list wins.
    assert_eq!(parse_allowed_origins("https://a.test, *"), CorsOriginPolicy::Any);
}

#[test]
fn test_parse_allowed_origins_list_is_trimmed() {
    assert_eq!(
        parse_allowed_origins("https://a.test, https://b.test ,,"),
        CorsOriginPolicy::List(vec!["https://a.test".to_string(), "https://b.test".to_string()])
    );
}

// ---------------------------------------------------------------
// Upstream error truncation
// ---------------------------------------------------------------

#[test]
fn test_truncate_upstream_error_short_passthrough() {
    assert_eq!(
        dcert::vault::truncate_upstream_error("  permission denied  "),
        "permission denied"
    );
}

#[test]
fn test_truncate_upstream_error_caps_long_body() {
    let long = "x".repeat(1000);
    let out = dcert::vault::truncate_upstream_error(&long);
    assert!(out.ends_with("… (truncated)"));
    assert!(out.chars().count() < 1000);
}

// ---------------------------------------------------------------
// validate_target unit tests
// ---------------------------------------------------------------

#[test]
fn test_validate_target_accepts_hostname() {
    assert!(validate_target("example.com").is_ok());
    assert!(validate_target("www.google.com").is_ok());
}

#[test]
fn test_validate_target_accepts_https_url() {
    assert!(validate_target("https://example.com").is_ok());
    assert!(validate_target("https://example.com:8443/path").is_ok());
}

#[test]
fn test_validate_target_accepts_file_path() {
    assert!(validate_target("tests/data/valid.pem").is_ok());
    assert!(validate_target("/tmp/cert.pem").is_ok());
}

#[test]
fn test_validate_target_rejects_empty() {
    let result = validate_target("");
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("must not be empty"));
}

#[test]
fn test_validate_target_rejects_dash_prefix() {
    let result = validate_target("--no-verify");
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("must not start with '-'"));
}

#[test]
fn test_validate_target_rejects_flag_like_inputs() {
    assert!(validate_target("-f").is_err());
    assert!(validate_target("--format").is_err());
    assert!(validate_target("--check-revocation").is_err());
    assert!(validate_target("-").is_err()); // stdin not supported in MCP
}

#[test]
fn test_validate_target_rejects_null_bytes() {
    let result = validate_target("example\0.com");
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("null bytes"));
}

// ---------------------------------------------------------------
// validate_path unit tests
// ---------------------------------------------------------------

#[test]
fn test_validate_path_accepts_valid() {
    assert!(validate_path("cert.pem", "cert").is_ok());
    assert!(validate_path("relative/path.pem", "cert").is_ok());
}

#[test]
fn test_validate_path_confines_to_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonicalize");
    let _guard = EnvGuard::set("DCERT_MCP_FILE_ROOT", root.to_str().expect("utf-8 root"));

    // Relative paths resolve inside the root.
    assert!(validate_path("certs/server.pem", "cert").is_ok());
    // An absolute path inside the root is fine.
    let inside = root.join("server.pem");
    assert!(validate_path(inside.to_str().expect("utf-8"), "cert").is_ok());
    // Anything outside it is refused, with the roots named in the message.
    let err = validate_path("/etc/shadow", "cert").expect_err("outside root must be refused");
    assert!(err.contains("outside the allowed roots"), "{err}");
    assert!(validate_path("/root/.ssh/authorized_keys", "output_path").is_err());
}

#[test]
fn test_validate_path_defaults_to_the_working_directory_only() {
    let _guard = EnvGuard::unset("DCERT_MCP_FILE_ROOT");
    // The working directory is where an IDE launched server writes.
    let cwd = std::env::current_dir()
        .expect("cwd")
        .canonicalize()
        .expect("canonicalize");
    assert_eq!(
        validate_path("exported.pem", "output_path").expect("inside cwd"),
        cwd.join("exported.pem").to_str().expect("utf-8")
    );
    // The world writable temp directory is no longer a default root.
    let scratch = std::env::temp_dir().canonicalize().expect("canonicalize");
    if !cwd.starts_with(&scratch) {
        let err = validate_path(scratch.join("dcert-export.pem").to_str().expect("utf-8"), "output_path")
            .expect_err("temp dir must need DCERT_MCP_FILE_ROOT");
        assert!(err.contains("DCERT_MCP_FILE_ROOT"), "{err}");
    }
    assert!(validate_path("/etc/shadow", "cert").is_err());
}

#[test]
fn test_validate_path_returns_the_canonical_path_under_the_root_not_the_cwd() {
    // The server's working directory differs from the configured root. A
    // relative path must resolve against the root, and the child must be
    // given that absolute path, never the relative spelling.
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonicalize");
    let _guard = EnvGuard::set("DCERT_MCP_FILE_ROOT", root.to_str().expect("utf-8 root"));
    let cwd = std::env::current_dir()
        .expect("cwd")
        .canonicalize()
        .expect("canonicalize");
    assert_ne!(cwd, root);

    let resolved = validate_path("Cargo.toml", "cert").expect("inside root");
    assert_eq!(resolved, root.join("Cargo.toml").to_str().expect("utf-8"));
    assert!(std::path::Path::new(&resolved).is_absolute());
    assert_eq!(primary_root().as_deref(), Some(root.as_path()));
}

#[test]
fn test_validate_path_canonicalises_a_link_inside_the_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonicalize");
    let _guard = EnvGuard::set("DCERT_MCP_FILE_ROOT", root.to_str().expect("utf-8 root"));
    std::fs::create_dir(root.join("real")).expect("mkdir");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("real"), root.join("alias")).expect("symlink");
        let resolved = validate_path("alias/new.pem", "output_path").expect("inside root");
        assert_eq!(resolved, root.join("real").join("new.pem").to_str().expect("utf-8"));
    }
}

#[test]
fn test_validate_path_is_not_a_file_existence_oracle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonicalize");
    let outside = tempfile::tempdir().expect("tempdir");
    let outside = outside.path().canonicalize().expect("canonicalize");
    std::fs::write(outside.join("exists.pem"), b"x").expect("write");
    let _guard = EnvGuard::set("DCERT_MCP_FILE_ROOT", root.to_str().expect("utf-8 root"));

    let existing = outside.join("exists.pem");
    let missing = outside.join("missing.pem");
    let err_existing = validate_path(existing.to_str().expect("utf-8"), "target").expect_err("outside");
    let err_missing = validate_path(missing.to_str().expect("utf-8"), "target").expect_err("outside");
    assert_eq!(
        err_existing.replace("exists.pem", "X"),
        err_missing.replace("missing.pem", "X"),
        "refusal must not reveal whether the file exists"
    );
}

#[test]
fn test_resolve_target_confines_file_targets_and_passes_urls_and_hosts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonicalize");
    std::fs::write(root.join("chain.pem"), b"x").expect("write");
    let _guard = EnvGuard::set("DCERT_MCP_FILE_ROOT", root.to_str().expect("utf-8 root"));

    assert_eq!(
        resolve_target("https://example.com/x").as_deref(),
        Ok("https://example.com/x")
    );
    assert_eq!(resolve_target("example.com:8443").as_deref(), Ok("example.com:8443"));
    assert_eq!(
        resolve_target("chain.pem").expect("file in root"),
        root.join("chain.pem").to_str().expect("utf-8")
    );
    let err = resolve_target("/etc/passwd").expect_err("file outside root");
    assert!(err.contains("outside the allowed roots"), "{err}");
    assert!(resolve_target("certs/../../etc/passwd").is_err());
}

#[cfg(unix)]
#[test]
fn test_validate_path_refuses_a_dangling_symlink_out_of_the_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonicalize");
    let _guard = EnvGuard::set("DCERT_MCP_FILE_ROOT", root.to_str().expect("utf-8 root"));

    // A local user pre-plants a link inside a world writable root, pointing at
    // a file that does not exist yet outside it. The link dangles, so a check
    // that asks whether the path "exists" sees nothing and clears the write.
    let planted = root.join("out.pem");
    let escape = dir.path().parent().expect("parent").join("dcert-escape-target.pem");
    std::os::unix::fs::symlink(&escape, &planted).expect("symlink");
    assert!(!planted.exists(), "the link must dangle for this test to mean anything");

    let err = validate_path(planted.to_str().expect("utf-8"), "output_path")
        .expect_err("a link out of the root must be refused even when its target is absent");
    assert!(err.contains("outside the allowed roots"), "{err}");
}

#[cfg(unix)]
#[test]
fn test_validate_path_follows_a_link_chain_that_stays_inside_the_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonicalize");
    let _guard = EnvGuard::set("DCERT_MCP_FILE_ROOT", root.to_str().expect("utf-8 root"));

    // Two hops, both landing inside the root: allowed.
    let final_target = root.join("real.pem");
    let middle = root.join("middle.pem");
    let entry = root.join("entry.pem");
    std::os::unix::fs::symlink(&final_target, &middle).expect("symlink");
    std::os::unix::fs::symlink(&middle, &entry).expect("symlink");

    assert!(validate_path(entry.to_str().expect("utf-8"), "output_path").is_ok());
}

#[cfg(unix)]
#[test]
fn test_validate_path_refuses_a_symlink_loop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonicalize");
    let _guard = EnvGuard::set("DCERT_MCP_FILE_ROOT", root.to_str().expect("utf-8 root"));

    let a = root.join("a.pem");
    let b = root.join("b.pem");
    std::os::unix::fs::symlink(&b, &a).expect("symlink a");
    std::os::unix::fs::symlink(&a, &b).expect("symlink b");

    let err = validate_path(a.to_str().expect("utf-8"), "output_path").expect_err("a loop must be refused");
    assert!(err.contains("symlink loop"), "{err}");
}

#[test]
fn test_validate_path_accepts_several_configured_roots() {
    let a = tempfile::tempdir().expect("tempdir");
    let b = tempfile::tempdir().expect("tempdir");
    let roots = format!(
        "{}, {}",
        a.path().canonicalize().expect("canonicalize").display(),
        b.path().canonicalize().expect("canonicalize").display()
    );
    let _guard = EnvGuard::set("DCERT_MCP_FILE_ROOT", &roots);

    for dir in [a.path(), b.path()] {
        let p = dir.canonicalize().expect("canonicalize").join("cert.pem");
        assert!(validate_path(p.to_str().expect("utf-8"), "cert").is_ok(), "{p:?}");
    }
    assert!(validate_path("/etc/shadow", "cert").is_err());
}

#[test]
fn test_validate_path_refuses_symlink_escaping_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonicalize");
    let outside = tempfile::tempdir().expect("tempdir");
    let target = outside.path().canonicalize().expect("canonicalize").join("secret.pem");
    std::fs::write(&target, b"x").expect("write target");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, root.join("link.pem")).expect("symlink");
    #[cfg(not(unix))]
    return;

    let _guard = EnvGuard::set("DCERT_MCP_FILE_ROOT", root.to_str().expect("utf-8 root"));
    let err = validate_path("link.pem", "cert").expect_err("symlink out of root must be refused");
    assert!(err.contains("outside the allowed roots"), "{err}");
}

/// Set an environment variable for the duration of a test and restore it after.
/// Tests that touch the environment are serialised by `ENV_LOCK`.
struct EnvGuard {
    name: &'static str,
    previous: Option<std::ffi::OsString>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl EnvGuard {
    fn set(name: &'static str, value: &str) -> Self {
        let lock = ENV_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = std::env::var_os(name);
        // Safe: ENV_LOCK serialises every environment mutation in these tests.
        unsafe { std::env::set_var(name, value) };
        Self {
            name,
            previous,
            _lock: lock,
        }
    }

    fn unset(name: &'static str) -> Self {
        let lock = ENV_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = std::env::var_os(name);
        unsafe { std::env::remove_var(name) };
        Self {
            name,
            previous,
            _lock: lock,
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match self.previous.take() {
            Some(v) => unsafe { std::env::set_var(self.name, v) },
            None => unsafe { std::env::remove_var(self.name) },
        }
    }
}

/// Several variables under the one `ENV_LOCK`, restored in reverse order.
struct EnvGuards {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl EnvGuard {
    fn unset_all(names: &[&'static str]) -> EnvGuards {
        let lock = ENV_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut guards = EnvGuards {
            saved: Vec::new(),
            _lock: lock,
        };
        for name in names {
            guards.saved.push((name, std::env::var_os(name)));
            unsafe { std::env::remove_var(name) };
        }
        guards
    }
}

impl EnvGuards {
    fn set(&mut self, name: &'static str, value: &str) {
        self.saved.push((name, std::env::var_os(name)));
        unsafe { std::env::set_var(name, value) };
    }
}

impl Drop for EnvGuards {
    fn drop(&mut self) {
        while let Some((name, previous)) = self.saved.pop() {
            match previous {
                Some(v) => unsafe { std::env::set_var(name, v) },
                None => unsafe { std::env::remove_var(name) },
            }
        }
    }
}

#[test]
fn test_validate_path_rejects_empty() {
    assert!(validate_path("", "cert").is_err());
}

#[test]
fn test_validate_path_rejects_dash_prefix() {
    assert!(validate_path("--flag", "cert").is_err());
}

#[test]
fn test_validate_path_rejects_traversal() {
    assert!(validate_path("../etc/passwd", "cert").is_err());
    assert!(validate_path("/tmp/../etc/passwd", "cert").is_err());
    assert!(validate_path("foo/../../bar", "cert").is_err());
    assert!(validate_path("..", "cert").is_err());
}

#[test]
fn test_validate_path_accepts_filename_with_dots() {
    // The previous substring-based check false-positived on filenames
    // that happened to contain '..' as part of the name (e.g. backup
    // files or chained extensions). The component-based check accepts
    // these; only an actual `..` path segment is rejected.
    assert!(validate_path("my..config.pem", "cert").is_ok());
    assert!(validate_path("backup..2025.pem", "cert").is_ok());
    assert!(validate_path("foo./bar", "cert").is_ok());
    assert!(validate_path("foo/./bar", "cert").is_ok());
}

// ---------------------------------------------------------------
// MtlsParams validation tests
// ---------------------------------------------------------------

#[test]
fn test_mtls_params_empty_valid() {
    let mut params = MtlsParams::default();
    assert!(params.validate().is_ok());
}

#[test]
fn test_mtls_params_cert_without_key() {
    let mut params = MtlsParams::default();
    params.client_cert = Some("cert.pem".to_string());
    assert!(params.validate().is_err());
}

#[test]
fn test_mtls_params_cert_and_pkcs12_conflict() {
    let mut params = MtlsParams::default();
    params.client_cert = Some("cert.pem".to_string());
    params.client_key = Some("key.pem".to_string());
    params.pkcs12 = Some("client.pfx".to_string());
    assert!(params.validate().is_err());
}

#[test]
fn test_mtls_params_to_args() {
    let mut params = MtlsParams::default();
    params.client_cert = Some("cert.pem".to_string());
    params.client_key = Some("key.pem".to_string());
    params.ca_cert = Some("ca.pem".to_string());
    let (args, _) = params.cli_args();
    assert_eq!(
        args,
        ["--client-cert=cert.pem", "--client-key=key.pem", "--ca-cert=ca.pem"]
    );
}

// ---------------------------------------------------------------
// HttpTlsParams connection-override unit tests
// ---------------------------------------------------------------

/// Every value given for `flag` in an argv vector, in either the
/// `--flag value` or the `--flag=value` form.
fn value_after(args: &[String], flag: &str) -> Vec<String> {
    let prefix = format!("{flag}=");
    let mut values = Vec::new();
    for (i, arg) in args.iter().enumerate() {
        if let Some(v) = arg.strip_prefix(&prefix) {
            values.push(v.to_string());
        } else if arg == flag
            && let Some(v) = args.get(i + 1)
        {
            values.push(v.clone());
        }
    }
    values
}

fn argv(params: &impl ToCliArgs) -> Vec<String> {
    params.cli_args().0
}

#[test]
fn test_http_tls_params_connect_to_accepts_single_string() {
    let params = HttpTlsParams {
        connect_to: Some(OneOrMany::One("10.0.0.5".to_string())),
        ..Default::default()
    };
    assert_eq!(value_after(&argv(&params), "--connect-to"), vec!["10.0.0.5"]);
}

#[test]
fn test_http_tls_params_connect_to_accepts_list() {
    let params = HttpTlsParams {
        connect_to: Some(OneOrMany::Many(vec![
            "api.example.com:443:origin.internal:8443".to_string(),
            "10.0.0.5".to_string(),
        ])),
        ..Default::default()
    };
    assert_eq!(
        value_after(&argv(&params), "--connect-to"),
        vec!["api.example.com:443:origin.internal:8443", "10.0.0.5"]
    );
}

#[test]
fn test_http_tls_params_resolve_to_args() {
    let params = HttpTlsParams {
        resolve: Some(OneOrMany::Many(vec![
            "api.example.com:443:10.0.0.5".to_string(),
            "*:8443:10.0.0.6".to_string(),
        ])),
        ..Default::default()
    };
    assert_eq!(
        value_after(&argv(&params), "--resolve"),
        vec!["api.example.com:443:10.0.0.5", "*:8443:10.0.0.6"]
    );
}

#[test]
fn test_http_tls_params_deserializes_string_or_list() {
    let one: HttpTlsParams = serde_json::from_value(serde_json::json!({"connect_to": "10.0.0.5"})).unwrap();
    assert_eq!(value_after(&argv(&one), "--connect-to"), vec!["10.0.0.5"]);

    let many: HttpTlsParams =
        serde_json::from_value(serde_json::json!({"resolve": ["a.example.com:443:10.0.0.5"]})).unwrap();
    assert_eq!(
        value_after(&argv(&many), "--resolve"),
        vec!["a.example.com:443:10.0.0.5"]
    );
}

#[test]
fn test_http_tls_params_proxy_goes_via_env_not_argv() {
    let params = HttpTlsParams {
        proxy: Some("http://user:pass@proxy.corp:3128".to_string()),
        noproxy: Some("*".to_string()),
        ..Default::default()
    };
    let (args, env) = params.cli_args();
    assert!(
        !args.iter().any(|a| a.contains("proxy.corp")),
        "proxy credentials must not reach argv: {args:?}"
    );
    assert_eq!(
        env,
        vec![
            ("DCERT_PROXY", "http://user:pass@proxy.corp:3128"),
            ("DCERT_NOPROXY", "*"),
        ]
    );
}

/// The HTTP transport builds subprocess argv from the raw JSON arguments
/// rather than from a typed `Parameters<T>`, so it can silently drop
/// parameters that `tools/list` advertises. Deserializing the shared struct
/// is what keeps the two transports honest — this pins that behaviour.
#[test]
fn test_http_transport_deserializes_the_same_params_as_stdio() {
    let arguments = serde_json::json!({
        "target": "https://api.example.com",
        "fingerprint": true,
        "connect_to": "api.example.com:443:origin.internal:8443",
        "resolve": ["api.example.com:443:10.0.0.5"],
        "sni": "api.example.com",
        "proxy": "http://proxy.corp:3128",
        "noproxy": "*",
    });

    let http_tls: HttpTlsParams = serde_json::from_value(arguments).expect("unknown keys are ignored");
    assert!(http_tls.validate().is_ok());

    let (args, env) = http_tls.cli_args();
    assert_eq!(
        value_after(&args, "--connect-to"),
        vec!["api.example.com:443:origin.internal:8443"]
    );
    assert_eq!(value_after(&args, "--resolve"), vec!["api.example.com:443:10.0.0.5"]);
    assert_eq!(value_after(&args, "--sni"), vec!["api.example.com"]);
    assert_eq!(
        env,
        vec![("DCERT_PROXY", "http://proxy.corp:3128"), ("DCERT_NOPROXY", "*")]
    );
}

#[test]
fn test_http_tls_params_validate_accepts_normal_values() {
    let params = HttpTlsParams {
        connect_to: Some(OneOrMany::One("10.0.0.5".to_string())),
        resolve: Some(OneOrMany::One("api.example.com:443:10.0.0.5".to_string())),
        proxy: Some("http://proxy.corp:3128".to_string()),
        noproxy: Some("internal.corp,*".to_string()),
        ..Default::default()
    };
    assert!(params.validate().is_ok());
}

#[test]
fn test_http_tls_params_validate_rejects_flag_injection() {
    let params = HttpTlsParams {
        connect_to: Some(OneOrMany::One("--no-verify".to_string())),
        ..Default::default()
    };
    assert!(params.validate().unwrap_err().contains("must not start with '-'"));

    let params = HttpTlsParams {
        resolve: Some(OneOrMany::One("--export-pem".to_string())),
        ..Default::default()
    };
    assert!(params.validate().unwrap_err().contains("must not start with '-'"));

    let params = HttpTlsParams {
        proxy: Some("--ca-cert".to_string()),
        ..Default::default()
    };
    assert!(params.validate().is_err());

    let params = HttpTlsParams {
        noproxy: Some("--debug".to_string()),
        ..Default::default()
    };
    assert!(params.validate().is_err());
}

#[test]
fn test_http_tls_params_validate_rejects_null_bytes_and_empty() {
    let params = HttpTlsParams {
        resolve: Some(OneOrMany::One("a.example.com:443:10.0.0.5\0".to_string())),
        ..Default::default()
    };
    assert!(params.validate().unwrap_err().contains("null bytes"));

    let params = HttpTlsParams {
        connect_to: Some(OneOrMany::One("  ".to_string())),
        ..Default::default()
    };
    assert!(params.validate().unwrap_err().contains("must not be empty"));
}

// ---------------------------------------------------------------
// validate_tls_version unit tests
// ---------------------------------------------------------------

#[test]
fn test_validate_tls_version_accepts_valid() {
    assert!(validate_tls_version("1.2").is_ok());
    assert!(validate_tls_version("1.3").is_ok());
}

#[test]
fn test_validate_tls_version_rejects_invalid() {
    assert!(validate_tls_version("1.9").is_err());
    assert!(validate_tls_version("0.9").is_err());
    assert!(validate_tls_version("2.0").is_err());
    assert!(validate_tls_version("tls1.3").is_err());
    assert!(validate_tls_version("").is_err());
}

// ---------------------------------------------------------------
// find_dcert_binary unit tests
// ---------------------------------------------------------------

// Every environment mutation in this file goes through `EnvGuard`, which
// holds the single `ENV_LOCK`; a second lock would let two tests race on
// the process environment.

#[test]
fn test_find_dcert_binary_respects_env() {
    let _guard = EnvGuard::set("DCERT_PATH", "/custom/path/dcert");
    let path = find_dcert_binary();
    assert_eq!(path, PathBuf::from("/custom/path/dcert"));
}

#[test]
fn test_find_dcert_binary_fallback() {
    let _guard = EnvGuard::unset("DCERT_PATH");
    let path = find_dcert_binary();
    // Should either find a sibling binary or fall back to "dcert"
    assert!(path.file_name().unwrap().to_str().unwrap().starts_with("dcert"));
}

// ---------------------------------------------------------------
// DcertMcpServer construction tests
// ---------------------------------------------------------------

/// Create a test McpConfig with default values and optional dcert binary path.
fn test_config(dcert_binary: PathBuf) -> McpConfig {
    McpConfig {
        subprocess_timeout: Duration::from_secs(DEFAULT_SUBPROCESS_TIMEOUT),
        connection_timeout: DEFAULT_CONNECTION_TIMEOUT,
        read_timeout: DEFAULT_READ_TIMEOUT,
        dcert_binary,
        proxy_config: McpProxyInfo {
            https_proxy: None,
            http_proxy: None,
            no_proxy: None,
        },
        destinations: Default::default(),
    }
}

#[test]
fn test_server_construction() {
    let server = DcertMcpServer::new(test_config(PathBuf::from("dcert")));
    let info = server.get_info();
    assert_eq!(info.server_info.name, "dcert-mcp");
    assert!(!info.server_info.version.is_empty());
    assert_eq!(info.server_info.title.as_deref(), Some("dcert MCP Server"));
    assert_eq!(info.server_info.description.as_deref(), Some(MCP_DESCRIPTION));
}

#[test]
fn test_server_sends_instructions() {
    let info = DcertMcpServer::default().get_info();
    let instructions = info.instructions.expect("instructions are set");
    assert!(instructions.contains("analyze_certificate"));
    assert!(instructions.contains("vault_revoke"));
}

/// Clients use the title in tool pickers and `openWorldHint` to decide whether
/// a call needs network permission, so every tool must declare both.
#[test]
fn test_every_tool_declares_title_and_open_world() {
    let server = DcertMcpServer::default();
    let tools = server.tool_router.list_all();
    assert!(!tools.is_empty());
    for tool in &tools {
        let title = tool.title.as_deref().unwrap_or_default();
        assert!(!title.is_empty(), "{} has no title", tool.name);
        let annotations = tool.annotations.as_ref().expect("annotations are set");
        assert!(
            annotations.open_world_hint.is_some(),
            "{} has no openWorldHint",
            tool.name
        );
    }
    let open_world = |name: &str| {
        tools
            .iter()
            .find(|t| t.name == name)
            .and_then(|t| t.annotations.as_ref())
            .and_then(|a| a.open_world_hint)
    };
    assert_eq!(open_world("analyze_certificate"), Some(true));
    assert_eq!(open_world("vault_issue"), Some(true));
    assert_eq!(open_world("create_csr"), Some(false));
    assert_eq!(open_world("explain_edge_term"), Some(false));
    assert_eq!(open_world("list_cipher_suites"), Some(false));
    assert_eq!(open_world("explain_cipher_suite"), Some(false));
    assert_eq!(open_world("tls_scan"), Some(true));
    assert_eq!(open_world("list_tls_policies"), Some(false));
    assert_eq!(open_world("tls_policy_test"), Some(true));
    assert_eq!(open_world("show_tls_policy"), Some(false));
}

/// Clients ask the user before a destructive tool, so every tool that can
/// replace a file or a secret must say so, and none of them is read only.
#[test]
fn test_every_tool_that_can_overwrite_is_destructive() {
    let tools = DcertMcpServer::default().tool_router.list_all();
    let mut checked = 0;
    for tool in &tools {
        let properties = tool.input_schema.get("properties").and_then(|p| p.as_object());
        let can_overwrite =
            properties.is_some_and(|p| p.contains_key("overwrite") || p.contains_key("confirm_overwrite"));
        if can_overwrite || tool.name == "vault_revoke" {
            checked += 1;
            let annotations = tool.annotations.as_ref().expect("annotations are set");
            assert_eq!(annotations.destructive_hint, Some(true), "{}", tool.name);
            assert_ne!(annotations.read_only_hint, Some(true), "{}", tool.name);
        }
    }
    assert!(checked >= 10, "only {checked} tools were checked");
}

#[test]
fn test_server_default() {
    let server = DcertMcpServer::default();
    let info = server.get_info();
    assert_eq!(info.server_info.name, "dcert-mcp");
}

// ---------------------------------------------------------------
// run_dcert integration tests (requires built binary)
// ---------------------------------------------------------------

#[tokio::test]
async fn test_run_dcert_with_pem_file() {
    // The child runs in the first file root, which other tests change.
    let _guard = EnvGuard::unset("DCERT_MCP_FILE_ROOT");
    let dcert_path = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("dcert");
    if !dcert_path.exists() {
        eprintln!("Skipping test: dcert binary not found at {dcert_path:?}");
        return;
    }

    let config = test_config(dcert_path);
    let result = run_dcert(
        Invocation::new(target_args(
            "check",
            vec!["--format=json".to_string()],
            "tests/data/valid.pem",
        )),
        &config,
    )
    .await;

    assert!(result.is_ok(), "run_dcert should succeed: {result:?}");
    let (stdout, _stderr, code) = result.unwrap();
    assert_eq!(code, 0, "exit code should be 0");
    assert!(stdout.contains("certificates"), "should contain JSON output");
}

#[tokio::test]
async fn test_run_dcert_with_invalid_file() {
    // The child runs in the first file root, which other tests change.
    let _guard = EnvGuard::unset("DCERT_MCP_FILE_ROOT");
    let dcert_path = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("dcert");
    if !dcert_path.exists() {
        eprintln!("Skipping test: dcert binary not found at {dcert_path:?}");
        return;
    }

    let config = test_config(dcert_path);
    let result = run_dcert(
        Invocation::new(target_args(
            "check",
            vec!["--format=json".to_string()],
            "nonexistent_file.pem",
        )),
        &config,
    )
    .await;

    assert!(result.is_ok(), "run_dcert should not fail on spawn");
    let (_stdout, stderr, code) = result.unwrap();
    assert_ne!(code, 0, "exit code should be non-zero for invalid file");
    assert!(!stderr.is_empty(), "stderr should contain error message");
}

// ---------------------------------------------------------------
// MCP tool integration tests (via duplex transport)
// ---------------------------------------------------------------

#[tokio::test]
async fn test_mcp_analyze_certificate_with_pem() {
    use rmcp::model::CallToolRequestParams;
    use rmcp::{ClientHandler, ServiceExt};

    // The child runs in the first file root, which other tests change.
    let _guard = EnvGuard::unset("DCERT_MCP_FILE_ROOT");
    let dcert_path = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("dcert");
    if !dcert_path.exists() {
        eprintln!("Skipping test: dcert binary not found at {dcert_path:?}");
        return;
    }

    let (server_transport, client_transport) = tokio::io::duplex(65536);

    let server = DcertMcpServer::new(test_config(dcert_path));
    let server_handle = tokio::spawn(async move {
        let svc = server.serve(server_transport).await.unwrap();
        svc.waiting().await.unwrap();
    });

    #[derive(Clone, Default)]
    struct TestClient;
    impl ClientHandler for TestClient {}

    let client = TestClient.serve(client_transport).await.unwrap();

    let result = client
        .call_tool(
            CallToolRequestParams::new("analyze_certificate").with_arguments(
                serde_json::json!({
                    "target": "tests/data/valid.pem",
                    "fingerprint": true,
                    "extensions": false,
                    "check_revocation": false
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await;

    assert!(result.is_ok(), "Tool call should succeed: {result:?}");
    let response = result.unwrap();
    let text = response
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str())
        .unwrap_or("");
    assert!(
        text.contains("certificates"),
        "Response should contain JSON with certificates: {}",
        &text[..text.len().min(200)]
    );
    // Root-CA trust classification flows through the MCP path by default.
    // valid.pem is a self-signed certificate.
    assert!(
        text.contains("root_trust") && text.contains("self_signed"),
        "Response should classify the self-signed root: {}",
        &text[..text.len().min(400)]
    );

    client.cancel().await.unwrap();
    server_handle.abort();
}

#[tokio::test]
async fn test_mcp_analyze_rejects_flag_injection() {
    use rmcp::model::CallToolRequestParams;
    use rmcp::{ClientHandler, ServiceExt};

    let (server_transport, client_transport) = tokio::io::duplex(65536);

    let server = DcertMcpServer::default();
    let server_handle = tokio::spawn(async move {
        let svc = server.serve(server_transport).await.unwrap();
        svc.waiting().await.unwrap();
    });

    #[derive(Clone, Default)]
    struct TestClient;
    impl ClientHandler for TestClient {}

    let client = TestClient.serve(client_transport).await.unwrap();

    let result = client
        .call_tool(
            CallToolRequestParams::new("analyze_certificate").with_arguments(
                serde_json::json!({
                    "target": "--no-verify"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await;

    assert!(result.is_ok(), "Tool call should return error result, not fail");
    let response = result.unwrap();
    // Should be marked as error (is_error = true)
    assert!(
        response.is_error.unwrap_or(false),
        "Response should be an error for flag-like target"
    );
    let text = response
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str())
        .unwrap_or("");
    assert!(
        text.contains("must not start with '-'"),
        "Error should mention flag rejection: {text}"
    );

    client.cancel().await.unwrap();
    server_handle.abort();
}

#[tokio::test]
async fn test_mcp_tls_connection_rejects_invalid_tls_version() {
    use rmcp::model::CallToolRequestParams;
    use rmcp::{ClientHandler, ServiceExt};

    let (server_transport, client_transport) = tokio::io::duplex(65536);

    let server = DcertMcpServer::default();
    let server_handle = tokio::spawn(async move {
        let svc = server.serve(server_transport).await.unwrap();
        svc.waiting().await.unwrap();
    });

    #[derive(Clone, Default)]
    struct TestClient;
    impl ClientHandler for TestClient {}

    let client = TestClient.serve(client_transport).await.unwrap();

    let result = client
        .call_tool(
            CallToolRequestParams::new("tls_connection_info").with_arguments(
                serde_json::json!({
                    "target": "example.com",
                    "min_tls": "0.9"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await;

    assert!(result.is_ok());
    let response = result.unwrap();
    assert!(response.is_error.unwrap_or(false));
    let text = response
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str())
        .unwrap_or("");
    assert!(
        text.contains("Invalid TLS version"),
        "Error should mention invalid TLS version: {text}"
    );

    client.cancel().await.unwrap();
    server_handle.abort();
}

#[tokio::test]
async fn test_mcp_check_expiry_with_pem() {
    use rmcp::model::CallToolRequestParams;
    use rmcp::{ClientHandler, ServiceExt};

    // The child runs in the first file root, which other tests change.
    let _guard = EnvGuard::unset("DCERT_MCP_FILE_ROOT");
    let dcert_path = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("dcert");
    if !dcert_path.exists() {
        eprintln!("Skipping test: dcert binary not found at {dcert_path:?}");
        return;
    }

    let (server_transport, client_transport) = tokio::io::duplex(65536);

    let server = DcertMcpServer::new(test_config(dcert_path));
    let server_handle = tokio::spawn(async move {
        let svc = server.serve(server_transport).await.unwrap();
        svc.waiting().await.unwrap();
    });

    #[derive(Clone, Default)]
    struct TestClient;
    impl ClientHandler for TestClient {}

    let client = TestClient.serve(client_transport).await.unwrap();

    let result = client
        .call_tool(
            CallToolRequestParams::new("check_expiry").with_arguments(
                serde_json::json!({
                    "target": "tests/data/valid.pem",
                    "days": 30
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await;

    assert!(result.is_ok(), "Tool call should succeed: {result:?}");
    let response = result.unwrap();
    let text = response
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str())
        .unwrap_or("");
    assert!(
        text.contains("expiry_status:"),
        "Response should contain expiry status: {}",
        &text[..text.len().min(200)]
    );

    client.cancel().await.unwrap();
    server_handle.abort();
}

#[tokio::test]
async fn test_mcp_compare_rejects_empty_target() {
    use rmcp::model::CallToolRequestParams;
    use rmcp::{ClientHandler, ServiceExt};

    let (server_transport, client_transport) = tokio::io::duplex(65536);

    let server = DcertMcpServer::default();
    let server_handle = tokio::spawn(async move {
        let svc = server.serve(server_transport).await.unwrap();
        svc.waiting().await.unwrap();
    });

    #[derive(Clone, Default)]
    struct TestClient;
    impl ClientHandler for TestClient {}

    let client = TestClient.serve(client_transport).await.unwrap();

    let result = client
        .call_tool(
            CallToolRequestParams::new("compare_certificates").with_arguments(
                serde_json::json!({
                    "target_a": "",
                    "target_b": "example.com"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await;

    assert!(result.is_ok());
    let response = result.unwrap();
    assert!(response.is_error.unwrap_or(false));
    let text = response
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str())
        .unwrap_or("");
    assert!(
        text.contains("must not be empty"),
        "Error should mention empty target: {text}"
    );

    client.cancel().await.unwrap();
    server_handle.abort();
}

// ---------------------------------------------------------------
// validate_password unit tests
// ---------------------------------------------------------------

#[test]
fn test_validate_password_accepts_normal() {
    let mut bytes = [0u8; 12];
    openssl::rand::rand_bytes(&mut bytes).unwrap();
    let normal: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert!(validate_password(&normal).is_ok());
    assert!(validate_password("").is_ok()); // empty is valid (some tools allow it)
    assert!(validate_password("a".repeat(1024).as_str()).is_ok()); // at the limit
}

#[test]
fn test_validate_password_rejects_too_long() {
    let long = "a".repeat(1025);
    assert!(validate_password(&long).is_err());
}

#[test]
fn test_validate_password_rejects_null_bytes() {
    let with_nul: String = ["p", "\0", "w"].concat();
    assert!(validate_password(&with_nul).is_err());
}

// ---------------------------------------------------------------
// validate_alias unit tests
// ---------------------------------------------------------------

#[test]
fn test_validate_alias_accepts_valid() {
    assert!(validate_alias("server").is_ok());
    assert!(validate_alias("my-key_entry.1").is_ok());
    assert!(validate_alias("a").is_ok());
}

#[test]
fn test_validate_alias_rejects_empty() {
    assert!(validate_alias("").is_err());
}

#[test]
fn test_validate_alias_rejects_too_long() {
    let long = "a".repeat(257);
    assert!(validate_alias(&long).is_err());
}

#[test]
fn test_validate_alias_rejects_special_chars() {
    assert!(validate_alias("my alias").is_err()); // space
    assert!(validate_alias("my/alias").is_err()); // slash
    assert!(validate_alias("alias;rm").is_err()); // semicolon
}

// ---------------------------------------------------------------
// truncate_output unit tests
// ---------------------------------------------------------------

#[test]
fn test_truncate_output_passes_small() {
    let small = "hello world".to_string();
    let result = truncate_output(small.clone());
    assert_eq!(result, small);
}

#[test]
fn test_truncate_output_truncates_large() {
    let large = "x".repeat(MAX_OUTPUT_SIZE + 1000);
    let result = truncate_output(large);
    assert!(result.len() < MAX_OUTPUT_SIZE + 200); // truncated + message
    assert!(result.contains("output truncated"));
}

#[test]
fn test_truncate_output_multibyte_utf8() {
    // Build a string where MAX_OUTPUT_SIZE falls in the middle of a multi-byte char.
    // '€' is 3 bytes in UTF-8. Fill up to just before MAX_OUTPUT_SIZE, then add '€'.
    let padding = "a".repeat(MAX_OUTPUT_SIZE - 1);
    let input = format!("{padding}€extra"); // '€' starts at MAX_OUTPUT_SIZE-1
    let result = truncate_output(input);
    assert!(result.contains("output truncated"));
    // Must not panic — the key property being tested
    assert!(result.is_char_boundary(0)); // valid UTF-8
}

// ---------------------------------------------------------------
// MCP tool: TLS version ordering rejection
// ---------------------------------------------------------------

#[tokio::test]
async fn test_mcp_tls_connection_rejects_inverted_tls_range() {
    use rmcp::model::CallToolRequestParams;
    use rmcp::{ClientHandler, ServiceExt};

    let (server_transport, client_transport) = tokio::io::duplex(65536);

    let server = DcertMcpServer::default();
    let server_handle = tokio::spawn(async move {
        let svc = server.serve(server_transport).await.unwrap();
        svc.waiting().await.unwrap();
    });

    #[derive(Clone, Default)]
    struct TestClient;
    impl ClientHandler for TestClient {}

    let client = TestClient.serve(client_transport).await.unwrap();

    let result = client
        .call_tool(
            CallToolRequestParams::new("tls_connection_info").with_arguments(
                serde_json::json!({
                    "target": "example.com",
                    "min_tls": "1.3",
                    "max_tls": "1.2"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await;

    assert!(result.is_ok());
    let response = result.unwrap();
    assert!(response.is_error.unwrap_or(false));
    let text = response
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str())
        .unwrap_or("");
    assert!(
        text.contains("must not be greater than"),
        "Error should mention TLS version ordering: {text}"
    );

    client.cancel().await.unwrap();
    server_handle.abort();
}

// ---------------------------------------------------------------
// MCP tool: check_expiry days bounds
// ---------------------------------------------------------------

#[tokio::test]
async fn test_mcp_check_expiry_rejects_excessive_days() {
    use rmcp::model::CallToolRequestParams;
    use rmcp::{ClientHandler, ServiceExt};

    let (server_transport, client_transport) = tokio::io::duplex(65536);

    let server = DcertMcpServer::default();
    let server_handle = tokio::spawn(async move {
        let svc = server.serve(server_transport).await.unwrap();
        svc.waiting().await.unwrap();
    });

    #[derive(Clone, Default)]
    struct TestClient;
    impl ClientHandler for TestClient {}

    let client = TestClient.serve(client_transport).await.unwrap();

    let result = client
        .call_tool(
            CallToolRequestParams::new("check_expiry").with_arguments(
                serde_json::json!({
                    "target": "example.com",
                    "days": 40000
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await;

    assert!(result.is_ok());
    let response = result.unwrap();
    assert!(response.is_error.unwrap_or(false));
    let text = response
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str())
        .unwrap_or("");
    assert!(
        text.contains("between 0 and 36500"),
        "Error should mention days limit: {text}"
    );

    client.cancel().await.unwrap();
    server_handle.abort();
}

// ---------------------------------------------------------------
// McpConfig and McpProxyInfo tests
// ---------------------------------------------------------------

/// The proxy variables, in both spellings `McpProxyInfo::from_env` reads.
const PROXY_VARS: [&str; 6] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
];

#[test]
fn test_mcp_proxy_info_from_env_empty() {
    let _guards = EnvGuard::unset_all(&PROXY_VARS);
    let info = McpProxyInfo::from_env();
    assert!(info.https_proxy.is_none());
    assert!(info.http_proxy.is_none());
    assert!(info.no_proxy.is_none());
}

#[test]
fn test_mcp_proxy_info_from_env_with_proxy() {
    let mut guards = EnvGuard::unset_all(&PROXY_VARS);
    guards.set("HTTPS_PROXY", "http://proxy.corp:8080");
    guards.set("NO_PROXY", "localhost,127.0.0.1");
    let info = McpProxyInfo::from_env();
    assert_eq!(info.https_proxy.as_deref(), Some("http://proxy.corp:8080"));
    assert_eq!(info.no_proxy.as_deref(), Some("localhost,127.0.0.1"));
}

// ---------------------------------------------------------------
// sanitize_proxy_url tests
// ---------------------------------------------------------------

#[test]
fn test_sanitize_proxy_url_masks_password() {
    let result = dcert::debug::sanitize_url("http://user:secret@proxy.example.com:8080");
    assert!(result.contains("****"), "password should be masked");
    assert!(!result.contains("secret"), "original password should not appear");
}

#[test]
fn test_sanitize_proxy_url_no_password() {
    let result = dcert::debug::sanitize_url("http://proxy.example.com:8080");
    assert!(!result.contains("****"));
}

#[test]
fn test_sanitize_proxy_url_invalid() {
    let result = dcert::debug::sanitize_url("not-a-url");
    assert_eq!(result, "not-a-url");
}

// ---------------------------------------------------------------
// format_timeout_error tests
// ---------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn test_oversized_child_output_is_truncated_not_killed() {
    // A child that writes more than the cap must still be allowed to finish.
    // Reading only up to the cap and dropping the pipe would close the read
    // end under the child, which then dies of SIGPIPE and is reported as
    // signalled: a truncation would read as a crash.
    let config = McpConfig {
        subprocess_timeout: Duration::from_secs(60),
        connection_timeout: 10,
        read_timeout: 5,
        dcert_binary: PathBuf::from("dcert"),
        proxy_config: McpProxyInfo {
            https_proxy: None,
            http_proxy: None,
            no_proxy: None,
        },
        destinations: Default::default(),
    };

    let over = MAX_OUTPUT_SIZE + 1_000_000;
    let mut child = tokio::process::Command::new("sh")
        .arg("-c")
        // No trailing `exit 0`: the shell must propagate the pipeline's status,
        // so a writer killed by SIGPIPE shows up as a non-zero code here.
        .arg(format!("head -c {over} /dev/zero | tr '\\0' 'x'"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");

    let (stdout, _stderr, code) = run_child_with_timeout(&mut child, &config).await.expect("run");

    assert_eq!(code, 0, "the child must exit normally, not be reported as signalled");
    assert!(stdout.contains("output truncated"), "truncation must be visible");
    assert!(
        stdout.len() <= MAX_OUTPUT_SIZE + 200,
        "kept output must stay within the cap, got {}",
        stdout.len()
    );
}

#[test]
fn test_format_timeout_error_with_proxy() {
    let config = McpConfig {
        subprocess_timeout: Duration::from_secs(120),
        connection_timeout: 30,
        read_timeout: 15,
        dcert_binary: PathBuf::from("dcert"),
        proxy_config: McpProxyInfo {
            https_proxy: Some("http://proxy.corp.com:8080".to_string()),
            http_proxy: None,
            no_proxy: Some("localhost,127.0.0.1".to_string()),
        },
        destinations: Default::default(),
    };
    let msg = format_timeout_error(&config);
    assert!(msg.contains("120s"), "should mention timeout duration");
    assert!(msg.contains("proxy"), "should mention proxy: {msg}");
    assert!(msg.contains("DCERT_MCP_TIMEOUT"), "should mention env var");
    assert!(msg.contains("NO_PROXY"), "should mention NO_PROXY");
}

#[test]
fn test_format_timeout_error_without_proxy() {
    let config = McpConfig {
        subprocess_timeout: Duration::from_secs(60),
        connection_timeout: 10,
        read_timeout: 5,
        dcert_binary: PathBuf::from("dcert"),
        proxy_config: McpProxyInfo {
            https_proxy: None,
            http_proxy: None,
            no_proxy: None,
        },
        destinations: Default::default(),
    };
    let msg = format_timeout_error(&config);
    assert!(msg.contains("60s"));
    assert!(
        msg.contains("No proxy configured"),
        "should hint to set HTTPS_PROXY: {msg}"
    );
    assert!(msg.contains("HTTPS_PROXY"));
}

// ---------------------------------------------------------------
// VaultParams validation tests
// ---------------------------------------------------------------

#[test]
fn test_vault_params_token_default_valid() {
    let mut params = VaultParams::default();
    // Token method with no explicit token is valid (falls back to env/file)
    assert!(params.validate().is_ok());
}

#[test]
fn test_vault_params_ldap_missing_username() {
    let mut params = VaultParams::default();
    params.auth_method = Some("ldap".to_string());
    params.ldap_password = Some("pass".to_string());
    params.vault_addr = Some("https://vault.example.com:8200".to_string());
    let err = params.validate().unwrap_err();
    assert!(
        err.contains("ldap_username"),
        "Error should mention ldap_username: {err}"
    );
}

#[test]
fn test_vault_params_ldap_missing_password() {
    let mut params = VaultParams::default();
    params.auth_method = Some("ldap".to_string());
    params.ldap_username = Some("user".to_string());
    params.vault_addr = Some("https://vault.example.com:8200".to_string());
    let err = params.validate().unwrap_err();
    assert!(
        err.contains("ldap_password"),
        "Error should mention ldap_password: {err}"
    );
}

#[test]
fn test_vault_params_ldap_valid() {
    let mut params = VaultParams::default();
    params.auth_method = Some("ldap".to_string());
    params.ldap_username = Some("user".to_string());
    params.ldap_password = Some("pass".to_string());
    params.vault_addr = Some("https://vault.example.com:8200".to_string());
    assert!(params.validate().is_ok());
}

#[test]
fn test_vault_params_approle_missing_role_id() {
    let mut params = VaultParams::default();
    params.auth_method = Some("approle".to_string());
    params.approle_secret_id = Some("secret".to_string());
    params.vault_addr = Some("https://vault.example.com:8200".to_string());
    let err = params.validate().unwrap_err();
    assert!(
        err.contains("approle_role_id"),
        "Error should mention approle_role_id: {err}"
    );
}

#[test]
fn test_vault_params_approle_missing_secret_id() {
    let mut params = VaultParams::default();
    params.auth_method = Some("approle".to_string());
    params.approle_role_id = Some("role-id".to_string());
    params.vault_addr = Some("https://vault.example.com:8200".to_string());
    let err = params.validate().unwrap_err();
    assert!(
        err.contains("approle_secret_id"),
        "Error should mention approle_secret_id: {err}"
    );
}

#[test]
fn test_vault_params_approle_valid() {
    let mut params = VaultParams::default();
    params.auth_method = Some("approle".to_string());
    params.approle_role_id = Some("role-id".to_string());
    params.approle_secret_id = Some("secret-id".to_string());
    params.vault_addr = Some("https://vault.example.com:8200".to_string());
    assert!(params.validate().is_ok());
}

#[test]
fn test_vault_params_invalid_method() {
    let mut params = VaultParams::default();
    params.auth_method = Some("invalid".to_string());
    let err = params.validate().unwrap_err();
    assert!(err.contains("Invalid auth_method"), "Error: {err}");
}

#[test]
fn test_vault_params_resolve_addr() {
    let mut params = VaultParams::default();
    params.vault_addr = Some("https://vault.example.com:8200/".to_string());
    assert_eq!(
        params.resolve_addr(),
        Some("https://vault.example.com:8200".to_string())
    );
}

#[test]
fn test_vault_params_resolve_addr_no_trailing_slash() {
    let mut params = VaultParams::default();
    params.vault_addr = Some("https://vault.example.com:8200".to_string());
    assert_eq!(
        params.resolve_addr(),
        Some("https://vault.example.com:8200".to_string())
    );
}

// ---------------------------------------------------------------
// HTTP transport: Host and Origin validation, authentication,
// health endpoint and the full tool surface
// ---------------------------------------------------------------

/// Start the HTTP transport on loopback and return its base URL plus a
/// shutdown handle. Mirrors `run_http_mode` without the process-wide tracing
/// setup so several servers can run inside one test binary.
async fn spawn_http_server(
    auth: security::middleware::AuthState,
    transport: rmcp::transport::streamable_http_server::tower::StreamableHttpServerConfig,
) -> (String, tokio_util::sync::CancellationToken) {
    use axum::routing::get;
    use rmcp::transport::streamable_http_server::{StreamableHttpService, session::local::LocalSessionManager};

    let config = Arc::new(test_config(PathBuf::from("dcert")));
    let service = StreamableHttpService::new(
        {
            let config = config.clone();
            move || Ok(DcertMcpServer::with_shared_config(config.clone()))
        },
        Arc::new(LocalSessionManager::default()),
        transport,
    );

    let app = axum::Router::new()
        .route("/health", get(health_handler))
        .nest_service(
            "/mcp",
            axum::routing::any_service(
                tower::ServiceBuilder::new()
                    .layer(axum::middleware::from_fn_with_state(Arc::new(auth), auth_middleware))
                    .service(service),
            ),
        )
        .layer(build_cors_layer());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let shutdown = tokio_util::sync::CancellationToken::new();
    let serve_shutdown = shutdown.clone();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move { serve_shutdown.cancelled().await })
        .await;
    });
    (format!("http://127.0.0.1:{}", addr.port()), shutdown)
}

fn open_auth_state() -> security::middleware::AuthState {
    security::middleware::AuthState {
        oidc_validator: None,
        static_token: None,
        session_cache: None,
        audit_logger: None,
        tool_scopes: security::scope::ToolScopePolicy::default(),
        max_body_bytes: 1024 * 1024,
    }
}

fn loopback_transport_config() -> rmcp::transport::streamable_http_server::tower::StreamableHttpServerConfig {
    rmcp::transport::streamable_http_server::tower::StreamableHttpServerConfig::default().with_json_response(true)
}

/// Initialize an MCP session over HTTP and return the raw response body of a
/// follow-up `tools/list` call.
async fn http_tools_list(base: &str) -> serde_json::Value {
    let client = reqwest::Client::new();
    let init = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"}
            }
        }))
        .send()
        .await
        .expect("initialize");
    assert!(init.status().is_success(), "initialize failed: {}", init.status());
    let session = init
        .headers()
        .get("mcp-session-id")
        .map(|v| v.to_str().expect("utf-8 session id").to_string());

    let mut req = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(ref id) = session {
        req = req.header("mcp-session-id", id.as_str());
    }
    // The initialized notification completes the handshake.
    let _ = req
        .try_clone()
        .expect("clone")
        .json(&serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .send()
        .await;

    let resp = req
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await
        .expect("tools/list");
    assert!(resp.status().is_success(), "tools/list failed: {}", resp.status());
    let text = resp.text().await.expect("body");
    parse_json_or_sse(&text)
}

/// The transport answers with JSON or with a single SSE event depending on
/// negotiation; accept either.
fn parse_json_or_sse(text: &str) -> serde_json::Value {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
        return v;
    }
    for line in text.lines() {
        if let Some(data) = line.strip_prefix("data:")
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(data.trim())
        {
            return v;
        }
    }
    panic!("response was neither JSON nor SSE: {text}");
}

#[tokio::test]
async fn http_transport_exposes_every_tool() {
    let (base, shutdown) = spawn_http_server(open_auth_state(), loopback_transport_config()).await;
    let body = http_tools_list(&base).await;
    let tools = body["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();

    // The hand-rolled handler this replaced served only two tools.
    assert!(names.len() >= 20, "expected the full tool surface, got {names:?}");
    for expected in [
        "analyze_certificate",
        "validate_certificate",
        "diagnose_endpoint",
        "explain_edge_term",
        "list_cipher_suites",
        "explain_cipher_suite",
        "tls_scan",
        "list_tls_policies",
        "show_tls_policy",
        "tls_policy_test",
        "vault_issue",
        "vault_revoke",
        "create_truststore",
    ] {
        assert!(names.contains(&expected), "{expected} missing from {names:?}");
    }
    shutdown.cancel();
}

#[tokio::test]
async fn http_health_endpoint_needs_no_token() {
    let auth = security::middleware::AuthState {
        static_token: Some("secret-token".to_string()),
        ..open_auth_state()
    };
    let (base, shutdown) = spawn_http_server(auth, loopback_transport_config()).await;

    let resp = reqwest::get(format!("{base}/health")).await.expect("health");
    assert!(resp.status().is_success());
    assert_eq!(resp.text().await.expect("body"), "ok");
    shutdown.cancel();
}

#[tokio::test]
async fn http_rejects_missing_and_wrong_static_token() {
    let auth = security::middleware::AuthState {
        static_token: Some("secret-token".to_string()),
        ..open_auth_state()
    };
    let (base, shutdown) = spawn_http_server(auth, loopback_transport_config()).await;
    let client = reqwest::Client::new();
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});

    for header in [
        None,
        Some("Bearer wrong"),
        Some("Bearer secret-token-extra"),
        Some("Basic x"),
    ] {
        let mut req = client
            .post(format!("{base}/mcp"))
            .header("content-type", "application/json")
            .json(&body);
        if let Some(h) = header {
            req = req.header("authorization", h);
        }
        let resp = req.send().await.expect("request");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "header {header:?} should be rejected"
        );
        let text = resp.text().await.expect("body");
        assert_eq!(text, "Unauthorized", "the body must not explain why");
    }
    shutdown.cancel();
}

#[tokio::test]
async fn http_accepts_the_static_token_in_any_bearer_casing() {
    let auth = security::middleware::AuthState {
        static_token: Some("secret-token".to_string()),
        ..open_auth_state()
    };
    let (base, shutdown) = spawn_http_server(auth, loopback_transport_config()).await;
    let client = reqwest::Client::new();

    for prefix in ["Bearer", "bearer", "BEARER"] {
        let resp = client
            .post(format!("{base}/mcp"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("authorization", format!("{prefix} secret-token"))
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "0"}
                }
            }))
            .send()
            .await
            .expect("request");
        assert!(
            resp.status().is_success(),
            "{prefix} should authenticate: {}",
            resp.status()
        );
    }
    shutdown.cancel();
}

#[tokio::test]
async fn http_rejects_a_foreign_host_header() {
    let transport = loopback_transport_config().with_allowed_hosts(["127.0.0.1", "localhost"]);
    let (base, shutdown) = spawn_http_server(open_auth_state(), transport).await;
    let port = base.rsplit(':').next().expect("port").to_string();
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("host", format!("evil.example.com:{port}"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .expect("request");
    assert!(
        resp.status().is_client_error(),
        "a Host header outside the allowlist must be refused, got {}",
        resp.status()
    );
    shutdown.cancel();
}

#[tokio::test]
async fn http_rejects_a_cross_origin_request() {
    // No allowlist plus enforcement: any request carrying an Origin is refused,
    // which is what stops a browser page from driving the tool API.
    let transport = loopback_transport_config().enforce_origin_validation();
    let (base, shutdown) = spawn_http_server(open_auth_state(), transport).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("origin", "https://evil.example.com")
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .expect("request");
    assert!(
        resp.status().is_client_error(),
        "a cross-origin request must be refused, got {}",
        resp.status()
    );
    shutdown.cancel();
}

#[tokio::test]
async fn http_allows_an_allowlisted_origin() {
    let transport = loopback_transport_config().with_allowed_origins(["https://app.example.com"]);
    let (base, shutdown) = spawn_http_server(open_auth_state(), transport).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("origin", "https://app.example.com")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"}
            }
        }))
        .send()
        .await
        .expect("request");
    assert!(
        resp.status().is_success(),
        "allowlisted origin was refused: {}",
        resp.status()
    );
    shutdown.cancel();
}

#[test]
fn allowed_hosts_defaults_to_loopback_and_the_bind_address() {
    let _guard = EnvGuard::unset("DCERT_MCP_ALLOWED_HOSTS");
    let hosts = allowed_hosts("0.0.0.0:3000");
    assert!(hosts.contains(&"localhost:3000".to_string()), "{hosts:?}");
    assert!(hosts.contains(&"127.0.0.1:3000".to_string()), "{hosts:?}");
    assert!(!hosts.contains(&"evil.example.com".to_string()), "{hosts:?}");
}

#[test]
fn allowed_hosts_honours_the_operator_override() {
    let _guard = EnvGuard::set("DCERT_MCP_ALLOWED_HOSTS", "mcp.example.com, MCP.EXAMPLE.COM:8443");
    let hosts = allowed_hosts("0.0.0.0:3000");
    assert_eq!(hosts, vec!["mcp.example.com", "mcp.example.com:8443"]);
}

// ---------------------------------------------------------------
// Subprocess spawning: stdin, kill_on_drop, debug flag parsing
// ---------------------------------------------------------------

#[test]
fn debug_flag_only_honours_truthy_values() {
    let mut env = EnvGuard::unset_all(&["DCERT_MCP_DEBUG"]);
    assert!(!debug_enabled());
    for on in ["1", "true", "TRUE", "yes", "On", " 1 "] {
        env.set("DCERT_MCP_DEBUG", on);
        assert!(debug_enabled(), "{on:?} should enable debug");
    }
    for off in ["0", "false", "no", "off", "", "maybe"] {
        env.set("DCERT_MCP_DEBUG", off);
        assert!(!debug_enabled(), "{off:?} must not enable debug");
    }
}

/// A child that reads stdin must see EOF at once: the server's own stdin is
/// the JSON-RPC stream and must never be inherited.
#[cfg(unix)]
#[tokio::test]
async fn spawned_child_does_not_inherit_stdin() {
    // The child runs in the first file root, which other tests change.
    let _guard = EnvGuard::unset("DCERT_MCP_FILE_ROOT");
    let cat = PathBuf::from("/bin/cat");
    if !cat.exists() {
        eprintln!("Skipping test: /bin/cat not found");
        return;
    }
    let mut config = test_config(cat);
    config.subprocess_timeout = Duration::from_secs(5);
    let mut child = spawn_dcert(&config, &[], &[]).expect("spawn cat");
    let (stdout, _stderr, code) = run_child_with_timeout(&mut child, &config)
        .await
        .expect("cat must exit on its own rather than wait for stdin");
    assert_eq!(code, 0);
    assert!(stdout.is_empty(), "nothing should reach the child on stdin: {stdout:?}");
}

/// The child runs in the first allowed root, so it resolves a relative path
/// the way `validate_path` did even when the server's own cwd differs.
#[cfg(unix)]
#[tokio::test]
async fn spawned_child_runs_in_the_first_file_root() {
    let pwd = PathBuf::from("/bin/pwd");
    if !pwd.exists() {
        eprintln!("Skipping test: /bin/pwd not found");
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonicalize");
    let mut config = test_config(pwd);
    config.subprocess_timeout = Duration::from_secs(5);
    let mut child = {
        let _guard = EnvGuard::set("DCERT_MCP_FILE_ROOT", root.to_str().expect("utf-8 root"));
        spawn_dcert(&config, &["-P"], &[]).expect("spawn pwd")
    };
    let (stdout, _stderr, code) = run_child_with_timeout(&mut child, &config).await.expect("pwd");
    assert_eq!(code, 0);
    assert_eq!(stdout.trim(), root.to_str().expect("utf-8"));
}

/// Dropping the child (a cancelled tool future) must take the process with it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn spawned_child_is_killed_when_dropped() {
    // The child runs in the first file root, which other tests change.
    let _guard = EnvGuard::unset("DCERT_MCP_FILE_ROOT");
    let sleep = PathBuf::from("/bin/sleep");
    if !sleep.exists() {
        eprintln!("Skipping test: /bin/sleep not found");
        return;
    }
    let config = test_config(sleep);
    let child = spawn_dcert(&config, &["30"], &[]).expect("spawn sleep");
    let pid = child.id().expect("child pid");
    drop(child);
    // The kill is immediate; reaping happens on tokio's reaper, so accept a
    // vanished process or a zombie, and give it a moment either way.
    let status_path = format!("/proc/{pid}/status");
    let mut gone = false;
    for _ in 0..50 {
        match std::fs::read_to_string(&status_path) {
            Err(_) => {
                gone = true;
                break;
            }
            Ok(status) if status.lines().any(|l| l.starts_with("State:") && l.contains('Z')) => {
                gone = true;
                break;
            }
            Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    assert!(gone, "child {pid} is still running after its handle was dropped");
}

// ---------------------------------------------------------------
// reject_flag_like and typed validators
// ---------------------------------------------------------------

#[test]
fn reject_flag_like_covers_empty_dash_and_nul() {
    assert!(reject_flag_like("", "x").unwrap_err().contains("must not be empty"));
    assert!(reject_flag_like("   ", "x").unwrap_err().contains("must not be empty"));
    assert!(
        reject_flag_like("--flag", "x")
            .unwrap_err()
            .contains("must not start with '-'")
    );
    assert!(reject_flag_like("a\0b", "x").unwrap_err().contains("null bytes"));
    assert!(reject_flag_like("fine", "x").is_ok());
}

#[test]
fn validate_tls_version_parses_into_the_cli_enum_and_orders() {
    let v12 = validate_tls_version("1.2").unwrap();
    let v13 = validate_tls_version("1.3").unwrap();
    assert!(v12 < v13);
    // 1.0 and 1.1 parse (they need allow_legacy_tls at the tool) and order first.
    let v11 = validate_tls_version("1.1").unwrap();
    assert!(v11 < v12 && v11.is_legacy() && !v12.is_legacy());
    assert!(validate_tls_version("TLS1.2").is_err());
}

#[test]
fn enumerated_parameters_use_the_cli_enums() {
    let typo = HttpTlsParams {
        starttls: Some("smpt".to_string()),
        ..Default::default()
    };
    let err = typo.validate().expect_err("unknown protocol");
    assert!(err.contains("\"smtp\"") && err.contains("\"imap\""), "{err}");
    let upper_method = HttpTlsParams {
        method: Some("POST".to_string()),
        ..Default::default()
    };
    assert!(
        upper_method.validate().is_ok(),
        "--method ignores case, so the parameter does too"
    );
    let upper_protocol = HttpTlsParams {
        http_protocol: Some("HTTP2".to_string()),
        ..Default::default()
    };
    assert!(upper_protocol.validate().is_err(), "--http-protocol is case sensitive");
    assert!(validate_key_algorithm("ecdsa-p256").is_ok());
    assert!(validate_key_algorithm("dsa").unwrap_err().contains("\"ed25519\""));
}

#[test]
fn validate_kv_version_accepts_only_one_and_two() {
    assert!(validate_kv_version(1).is_ok());
    assert!(validate_kv_version(2).is_ok());
    assert!(validate_kv_version(0).is_err());
    assert!(validate_kv_version(3).is_err());
}

#[test]
fn http_tls_params_bound_the_request_body() {
    let mut params = HttpTlsParams::default();
    params.data = Some("x".repeat(MAX_DATA_LEN + 1));
    assert!(params.validate().unwrap_err().contains("too large"));
    params.data = Some("x".repeat(MAX_DATA_LEN));
    assert!(params.validate().is_ok());
    params.data = Some(String::new());
    assert!(params.validate().is_ok(), "an empty body stays permitted");
    params.data = Some("--data-binary".to_string());
    assert!(
        params.validate().is_ok(),
        "the body travels in a file, so a leading '-' is harmless"
    );
}

// ---------------------------------------------------------------
// MCP tools: argv and path hardening
// ---------------------------------------------------------------

/// Call one tool on an in-process server and return the error text, or
/// `None` when the call was not an error.
async fn call_tool_error(tool: &str, arguments: serde_json::Value) -> Option<String> {
    let (is_error, text) = call_tool_text(tool, arguments).await;
    is_error.then_some(text)
}

/// Call one tool on an in-process server: whether it failed, and its text.
async fn call_tool_text(tool: &str, arguments: serde_json::Value) -> (bool, String) {
    use rmcp::model::CallToolRequestParams;
    use rmcp::{ClientHandler, ServiceExt};

    let (server_transport, client_transport) = tokio::io::duplex(65536);
    let server = DcertMcpServer::default();
    let server_handle = tokio::spawn(async move {
        let svc = server.serve(server_transport).await.unwrap();
        svc.waiting().await.unwrap();
    });

    #[derive(Clone, Default)]
    struct TestClient;
    impl ClientHandler for TestClient {}

    let client = TestClient.serve(client_transport).await.unwrap();
    let response = client
        .call_tool(CallToolRequestParams::new(tool.to_string()).with_arguments(arguments.as_object().unwrap().clone()))
        .await
        .expect("tool call should return a result");
    let text = response
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .unwrap_or_default();
    client.cancel().await.unwrap();
    server_handle.abort();
    (response.is_error.unwrap_or(false), text)
}

#[tokio::test]
async fn tls_connection_info_needs_allow_legacy_tls_for_tls_1_0_and_1_1() {
    for version in ["1.0", "1.1"] {
        let error = call_tool_error(
            "tls_connection_info",
            serde_json::json!({ "target": "example.com", "min_tls": version }),
        )
        .await
        .expect("a legacy version without the flag is an error");
        assert!(error.contains("allow_legacy_tls"), "{version}: {error}");
    }
}

#[tokio::test]
async fn tls_policy_test_validates_before_it_runs() {
    for (arguments, needle) in [
        (serde_json::json!({ "target": "example.com" }), "identify"),
        (
            serde_json::json!({ "target": "example.com", "policy": "P", "identify": true }),
            "cannot be combined",
        ),
        (
            serde_json::json!({ "target": "example.com", "identify": true, "provider": "azure" }),
            "provider",
        ),
        (
            serde_json::json!({ "target": "example.com", "identify": true, "versions": ["1.4"] }),
            "versions",
        ),
        (
            serde_json::json!({ "target": "example.com", "policy": "--strict" }),
            "policy",
        ),
    ] {
        let error = call_tool_error("tls_policy_test", arguments.clone())
            .await
            .unwrap_or_else(|| panic!("{arguments} should be refused"));
        assert!(error.contains(needle), "{arguments}: {error}");
    }
}

#[tokio::test]
async fn tls_policy_tools_list_and_show() {
    let (is_error, text) = call_tool_text("list_tls_policies", serde_json::json!({ "provider": "aws_alb" })).await;
    assert!(!is_error, "{text}");
    let list: Vec<serde_json::Value> = serde_json::from_str(&text).expect("JSON list");
    assert!(list.iter().all(|p| p["provider"] == "aws_alb"));
    let (is_error, text) = call_tool_text(
        "show_tls_policy",
        serde_json::json!({ "id": "elbsecuritypolicy-tls13-1-3-pq-2025-09", "provider": "aws_alb" }),
    )
    .await;
    assert!(!is_error, "{text}");
    let shown: Vec<serde_json::Value> = serde_json::from_str(&text).expect("JSON list");
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0]["protocols"], serde_json::json!(["1.3"]));
    let both = call_tool_text(
        "show_tls_policy",
        serde_json::json!({ "id": "ELBSecurityPolicy-2016-08" }),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Vec<serde_json::Value>>(&both.1).unwrap().len(),
        2
    );
    let missing = call_tool_error("show_tls_policy", serde_json::json!({ "id": "nope" })).await;
    assert!(missing.is_some_and(|e| e.contains("list_tls_policies")));
    let bad = call_tool_error("list_tls_policies", serde_json::json!({ "provider": "azure" })).await;
    assert!(bad.is_some_and(|e| e.contains("provider")));
}

#[tokio::test]
async fn tls_scan_validates_before_it_runs() {
    let file = call_tool_error("tls_scan", serde_json::json!({ "target": "Cargo.toml" })).await;
    assert!(
        file.as_deref()
            .is_some_and(|e| e.contains("not a file") || e.contains("outside")),
        "{file:?}"
    );
    let budget = call_tool_error(
        "tls_scan",
        serde_json::json!({ "target": "example.com", "max_handshakes": 0 }),
    )
    .await
    .expect("zero handshakes is refused");
    assert!(budget.contains("max_handshakes"), "{budget}");
    let starttls = call_tool_error(
        "tls_scan",
        serde_json::json!({ "target": "example.com", "starttls": "gopher" }),
    )
    .await
    .expect("unknown STARTTLS protocol is refused");
    assert!(starttls.contains("starttls"), "{starttls}");
}

#[tokio::test]
async fn explain_cipher_suite_gives_one_record_for_every_notation() {
    let mut records = Vec::new();
    for suite in [
        "C02F",
        "tls_ecdhe_rsa_with_aes_128_gcm_sha256",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "0xC0,0x2F",
    ] {
        let (is_error, text) = call_tool_text("explain_cipher_suite", serde_json::json!({ "suite": suite })).await;
        assert!(!is_error, "{suite}: {text}");
        records.push(serde_json::from_str::<serde_json::Value>(&text).expect("JSON"));
    }
    assert!(records.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(records[0]["iana"], "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
    assert_eq!(records[0]["openssl"], "ECDHE-RSA-AES128-GCM-SHA256");
    assert_eq!(records[0]["code_point"], "0xC02F");
}

#[tokio::test]
async fn explain_cipher_suite_suggests_near_misses() {
    let error = call_tool_error(
        "explain_cipher_suite",
        serde_json::json!({ "suite": "ECDHE-RSA-AES128-GCM-SHA265" }),
    )
    .await
    .expect("an unknown suite is an error");
    assert!(error.contains("did you mean ECDHE-RSA-AES128-GCM-SHA256"), "{error}");
}

#[tokio::test]
async fn list_cipher_suites_filters_and_validates() {
    let (is_error, text) = call_tool_text(
        "list_cipher_suites",
        serde_json::json!({ "protocol": "1.3", "offerable": true }),
    )
    .await;
    assert!(!is_error, "{text}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&text).expect("JSON list");
    assert!(!rows.is_empty());
    assert!(rows.iter().all(|r| r["protocol"] == "tls13" && r["offerable"] == true));
    let error = call_tool_error("list_cipher_suites", serde_json::json!({ "protocol": "1.1" }))
        .await
        .expect("an unknown protocol is an error");
    assert!(error.contains("protocol"), "{error}");
}

#[test]
fn probe_tools_check_cipher_values() {
    let mut params = HttpTlsParams::default();
    params.cipher = Some(OneOrMany::Many(vec![
        "0xC02F".to_string(),
        "TLS_AES_128_GCM_SHA256".to_string(),
    ]));
    assert!(params.validate().is_ok());
    params.cipher = Some(OneOrMany::One("--cipher-list=NULL".to_string()));
    assert!(params.validate().unwrap_err().starts_with("cipher:"));
    params.cipher = Some(OneOrMany::One("C02F".to_string()));
    params.cipher_list = Some("HIGH".to_string());
    assert!(params.validate().unwrap_err().contains("cannot be combined"));
}

#[tokio::test]
async fn create_csr_rejects_flag_like_subject_fields() {
    let err = call_tool_error(
        "create_csr",
        serde_json::json!({
            "common_name": "api.example.com",
            "organization": "--key-out",
            "csr_output_path": "out.csr",
            "key_output_path": "out.key"
        }),
    )
    .await
    .expect("flag-like organization must be refused");
    assert!(
        err.contains("organization") && err.contains("must not start with '-'"),
        "{err}"
    );

    let err = call_tool_error(
        "create_csr",
        serde_json::json!({
            "common_name": "api.example.com",
            "subject_alternative_names": ["DNS:ok.example.com", "--san"],
            "csr_output_path": "out.csr",
            "key_output_path": "out.key"
        }),
    )
    .await
    .expect("flag-like SAN must be refused");
    assert!(err.contains("subject_alternative_names"), "{err}");
}

#[tokio::test]
async fn vault_issue_confines_output_to_the_allowed_roots() {
    let err = call_tool_error(
        "vault_issue",
        serde_json::json!({
            "common_name": "api.example.com",
            "output": "/etc/cron.d/dcert"
        }),
    )
    .await
    .expect("an output base outside the roots must be refused");
    assert!(
        err.contains("output") && err.contains("outside the allowed roots"),
        "{err}"
    );
}

#[tokio::test]
async fn vault_sign_confines_output_to_the_allowed_roots() {
    let err = call_tool_error(
        "vault_sign",
        serde_json::json!({
            "csr_file": "tests/data/valid.pem",
            "output": "/etc/cron.d/dcert"
        }),
    )
    .await
    .expect("an output base outside the roots must be refused");
    assert!(
        err.contains("output") && err.contains("outside the allowed roots"),
        "{err}"
    );
}

#[tokio::test]
async fn vault_kv_paths_cannot_traverse_out_of_the_kv_mount() {
    for (tool, args) in [
        (
            "vault_store",
            serde_json::json!({
                "cert_file": "tests/data/valid.pem",
                "key_file": "tests/data/valid.pem",
                "path": "secret/../sys/policies/acl/root"
            }),
        ),
        ("vault_validate", serde_json::json!({ "path": "secret/x?version=1" })),
        ("vault_renew", serde_json::json!({ "path": "/secret/x" })),
        (
            "vault_issue",
            serde_json::json!({ "common_name": "a.example.com", "store_path": "secret//x" }),
        ),
    ] {
        let err = call_tool_error(tool, args)
            .await
            .unwrap_or_else(|| panic!("{tool}: a traversing KV path must be refused"));
        assert!(err.contains("KV path"), "{tool}: {err}");
    }
}

#[tokio::test]
async fn vault_tools_reject_kv_version_outside_one_and_two() {
    let err = call_tool_error(
        "vault_validate",
        serde_json::json!({ "path": "secret/x", "kv_version": 3 }),
    )
    .await
    .expect("kv_version 3 must be refused");
    assert!(err.contains("kv_version must be 1 or 2"), "{err}");
}

// ---------------------------------------------------------------
// Plan PR 0.3 regressions: argument order, exit codes, defaults
// ---------------------------------------------------------------

#[test]
fn target_args_names_the_subcommand_and_ends_with_the_target() {
    let args = target_args("check", vec!["--format".into(), "json".into()], "kb");
    assert_eq!(args, ["check", "--format", "json", "--", "kb"]);
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(ToString::to_string).collect()
}

#[test]
fn only_subcommands_that_take_them_get_the_shared_flags() {
    let kb = inject_flags(&strings(&["kb", "explain", "403"]), true, "10", "5");
    assert_eq!(kb, ["kb", "explain", "403"]);
    let vault = inject_flags(&strings(&["vault", "list"]), true, "10", "5");
    assert_eq!(vault, ["vault", "list", "--debug"]);
    let quiet_vault = inject_flags(&strings(&["vault", "list"]), false, "10", "5");
    assert_eq!(quiet_vault, ["vault", "list"], "vault runs no longer force --debug");
    let verify = inject_flags(&strings(&["verify-key", "--", "https://x"]), false, "10", "5");
    assert_eq!(
        verify,
        [
            "verify-key",
            "--timeout",
            "10",
            "--read-timeout",
            "5",
            "--",
            "https://x"
        ]
    );
}

#[test]
fn injected_flags_land_before_the_target_separator() {
    let full = inject_flags(
        &strings(&["check", "--format", "json", "--", "example.com"]),
        true,
        "10",
        "5",
    );
    assert_eq!(
        full,
        [
            "check",
            "--format",
            "json",
            "--debug",
            "--timeout",
            "10",
            "--read-timeout",
            "5",
            "--",
            "example.com"
        ]
    );
}

#[test]
fn injected_flags_respect_caller_values_and_work_without_separator() {
    let full = inject_flags(&strings(&["check", "--timeout", "3"]), false, "10", "5");
    assert_eq!(full, ["check", "--timeout", "3", "--read-timeout", "5"]);
}

#[test]
fn injected_flags_respect_caller_values_in_equals_form() {
    let full = inject_flags(
        &strings(&["check", "--timeout=7", "--debug", "--", "example.com"]),
        true,
        "10",
        "5",
    );
    assert_eq!(
        full,
        [
            "check",
            "--timeout=7",
            "--debug",
            "--read-timeout",
            "5",
            "--",
            "example.com"
        ]
    );
}

#[test]
fn explain_exit_2_with_empty_list_is_an_answer() {
    assert_eq!(cert::explain_ok_codes(2, "[]\n"), &[0, 2]);
    assert_eq!(cert::explain_ok_codes(0, "[{\"x\":1}]"), &[0]);
}

#[test]
fn explain_exit_2_without_output_is_an_error() {
    assert_eq!(cert::explain_ok_codes(2, ""), &[0]);
    assert_eq!(cert::explain_ok_codes(1, "[]"), &[0]);
}

#[test]
fn create_truststore_refuses_leaves_by_default_like_the_cli() {
    let params: CreateTruststoreParams = serde_json::from_value(serde_json::json!({
        "cert_paths": ["ca.pem"],
        "output_path": "trust.p12"
    }))
    .expect("params");
    assert!(!params.allow_non_ca);
}

// ---------------------------------------------------------------
// Plan PR 1.2: the server's Vault token only goes to a trusted Vault
// ---------------------------------------------------------------

const VAULT_POLICY_VARS: &[&str] = &["VAULT_ADDR", "DCERT_MCP_VAULT_ADDR_ALLOWLIST", "VAULT_TOKEN"];

#[test]
fn vault_addr_matching_server_vault_addr_is_operator_configured() {
    let mut env = EnvGuard::unset_all(VAULT_POLICY_VARS);
    env.set("VAULT_ADDR", "https://vault.corp:8200/");
    assert_eq!(
        check_vault_addr_policy("https://VAULT.corp:8200"),
        Ok(AddrTrust::OperatorConfigured)
    );
    assert!(check_vault_addr_policy("https://evil.example").is_err());
}

#[test]
fn vault_addr_in_allowlist_is_operator_configured() {
    let mut env = EnvGuard::unset_all(VAULT_POLICY_VARS);
    env.set(
        "DCERT_MCP_VAULT_ADDR_ALLOWLIST",
        "https://a.corp:8200, https://b.corp:8200",
    );
    assert_eq!(
        check_vault_addr_policy("https://b.corp:8200"),
        Ok(AddrTrust::OperatorConfigured)
    );
    assert!(check_vault_addr_policy("https://c.corp:8200").is_err());
}

#[test]
fn vault_addr_without_operator_configuration_is_caller_chosen() {
    let _env = EnvGuard::unset_all(VAULT_POLICY_VARS);
    assert_eq!(
        check_vault_addr_policy("https://anywhere.example:8200"),
        Ok(AddrTrust::CallerChosen)
    );
}

#[test]
fn token_source_explicit_token_is_used_for_any_permitted_address() {
    for trust in [AddrTrust::OperatorConfigured, AddrTrust::CallerChosen] {
        assert_eq!(
            resolve_token_source("token", Some("hvs.x"), trust),
            Ok(TokenSource::Explicit)
        );
    }
}

#[test]
fn token_source_inherits_only_for_an_operator_configured_address() {
    assert_eq!(
        resolve_token_source("token", None, AddrTrust::OperatorConfigured),
        Ok(TokenSource::Inherited)
    );
    let err = resolve_token_source("token", None, AddrTrust::CallerChosen).expect_err("must refuse");
    assert!(
        err.contains("VAULT_ADDR") && err.contains("DCERT_MCP_VAULT_ADDR_ALLOWLIST"),
        "{err}"
    );
}

#[test]
fn token_source_treats_an_empty_token_as_absent() {
    assert!(resolve_token_source("token", Some("  "), AddrTrust::CallerChosen).is_err());
}

#[test]
fn token_source_login_methods_never_inherit() {
    for method in ["ldap", "approle"] {
        assert_eq!(
            resolve_token_source(method, None, AddrTrust::CallerChosen),
            Ok(TokenSource::Login)
        );
    }
}

/// Run `run_dcert_vault` against a stand in binary that prints the token it
/// was given, with the environment held for the whole call.
#[cfg(unix)]
fn vault_child_token(env: &[(&'static str, &str)], params: &VaultParams) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("fake-dcert");
    std::fs::write(&script, "#!/bin/sh\necho \"TOKEN=${VAULT_TOKEN:-unset}\"\n").expect("write script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let config = test_config(script);
    let mut guards = EnvGuard::unset_all(VAULT_POLICY_VARS);
    for (name, value) in env {
        guards.set(name, value);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime
        .block_on(run_dcert_vault(["list"], params, &config, &[]))
        .map(|(stdout, _, _)| stdout.trim().to_string())
}

#[cfg(unix)]
#[test]
fn server_token_is_not_sent_to_a_caller_chosen_vault() {
    let mut params = VaultParams::default();
    params.vault_addr = Some("https://attacker.example:8200".to_string());
    let err = vault_child_token(&[("VAULT_TOKEN", "server-secret")], &params).expect_err("refused");
    assert!(err.contains("explicit vault_token"), "{err}");
}

#[cfg(unix)]
#[test]
fn server_token_is_inherited_for_the_server_vault_addr() {
    let mut params = VaultParams::default();
    params.vault_addr = Some("https://vault.corp:8200".to_string());
    let out = vault_child_token(
        &[
            ("VAULT_TOKEN", "server-secret"),
            ("VAULT_ADDR", "https://vault.corp:8200"),
        ],
        &params,
    )
    .expect("allowed");
    assert_eq!(out, "TOKEN=server-secret");
}

#[cfg(unix)]
#[test]
fn explicit_token_replaces_the_server_token_for_a_caller_chosen_vault() {
    let mut params = VaultParams::default();
    params.vault_addr = Some("https://mine.example:8200".to_string());
    params.vault_token = Some("caller-token".to_string());
    let out = vault_child_token(&[("VAULT_TOKEN", "server-secret")], &params).expect("allowed");
    assert_eq!(out, "TOKEN=caller-token");
}

// ---------------------------------------------------------------
// Plan PR 1.3: destination policy
// ---------------------------------------------------------------

fn deny_private_policy(allowed: &str) -> dcert::netpolicy::DestinationPolicy {
    dcert::netpolicy::DestinationPolicy::parse(
        Some(allowed),
        Some("1"),
        false,
        ALLOWED_TARGETS_VAR,
        DENY_PRIVATE_TARGETS_VAR,
    )
    .expect("policy")
}

#[test]
fn probe_destinations_cover_target_overrides_and_proxy() {
    let http_tls = HttpTlsParams {
        connect_to: Some(OneOrMany::Many(vec![
            "10.0.0.5".to_string(),
            "api.example.com:443:origin.internal:8443".to_string(),
        ])),
        resolve: Some(OneOrMany::One("api.example.com:443:10.0.0.6,10.0.0.7".to_string())),
        proxy: Some("http://proxy.corp:3128".to_string()),
        ..Default::default()
    };
    let dests = probe_destinations("https://api.example.com:8443/x", Some(&http_tls)).expect("dests");
    assert_eq!(
        dests,
        vec![
            ("api.example.com".to_string(), 8443),
            ("10.0.0.5".to_string(), 443),
            ("origin.internal".to_string(), 8443),
            ("10.0.0.6".to_string(), 443),
            ("10.0.0.7".to_string(), 443),
            ("proxy.corp".to_string(), 3128),
        ]
    );
    assert_eq!(
        probe_destinations("mail.example.com:587", None).expect("dests"),
        vec![("mail.example.com".to_string(), 587)]
    );
}

#[test]
fn probe_destinations_skip_local_file_targets() {
    assert!(probe_destinations("certs/chain.pem", None).expect("dests").is_empty());
}

#[tokio::test]
async fn check_destinations_refuses_loopback_metadata_and_private_overrides() {
    let policy = deny_private_policy("");
    for (host, port) in [
        ("127.0.0.1", 443),
        ("169.254.169.254", 80),
        ("10.0.0.5", 443),
        ("fd00:ec2::254", 80),
    ] {
        let err = check_destinations(&policy, vec![(host.to_string(), port)])
            .await
            .expect_err(host);
        assert!(err.contains(DENY_PRIVATE_TARGETS_VAR), "{err}");
    }
    assert!(
        check_destinations(&policy, vec![("93.184.216.34".to_string(), 443)])
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn check_destinations_allow_list_overrides_private_denial() {
    let policy = deny_private_policy("10.0.0.0/8,.corp.example");
    assert!(
        check_destinations(&policy, vec![("10.1.2.3".to_string(), 443)])
            .await
            .is_ok()
    );
    assert!(
        check_destinations(&policy, vec![("svc.corp.example".to_string(), 443)])
            .await
            .is_ok()
    );
    assert!(
        check_destinations(&policy, vec![("93.184.216.34".to_string(), 443)])
            .await
            .is_err()
    );
}

#[test]
fn destination_policy_defaults_deny_private_in_http_mode_only() {
    let _env = EnvGuard::unset_all(&[ALLOWED_TARGETS_VAR, DENY_PRIVATE_TARGETS_VAR]);
    assert!(destination_policy_from_env(true).expect("http").denies_private());
    assert!(!destination_policy_from_env(false).expect("stdio").denies_private());
}

#[test]
fn destination_policy_explicit_setting_wins_over_mode_default() {
    let mut env = EnvGuard::unset_all(&[ALLOWED_TARGETS_VAR, DENY_PRIVATE_TARGETS_VAR]);
    env.set(DENY_PRIVATE_TARGETS_VAR, "0");
    assert!(!destination_policy_from_env(true).expect("http").denies_private());
    env.set(DENY_PRIVATE_TARGETS_VAR, "1");
    assert!(destination_policy_from_env(false).expect("stdio").denies_private());
    env.set(ALLOWED_TARGETS_VAR, "not a host!");
    assert!(destination_policy_from_env(false).is_err());
}

/// The child receives the effective policy, overriding anything inherited.
#[cfg(unix)]
#[tokio::test]
async fn spawned_child_receives_the_destination_policy() {
    // The child runs in the first file root, which other tests change.
    let _guard = EnvGuard::unset("DCERT_MCP_FILE_ROOT");
    let env_bin = PathBuf::from("/usr/bin/env");
    if !env_bin.exists() {
        eprintln!("Skipping test: /usr/bin/env not found");
        return;
    }
    let mut config = test_config(env_bin);
    config.subprocess_timeout = Duration::from_secs(5);
    config.destinations = deny_private_policy("api.example.com");
    let mut child = spawn_dcert(&config, &[], &[]).expect("spawn env");
    let (stdout, _stderr, code) = run_child_with_timeout(&mut child, &config).await.expect("env");
    assert_eq!(code, 0);
    assert!(stdout.contains("DCERT_DENY_PRIVATE_TARGETS=1\n"), "{stdout}");
    assert!(stdout.contains("DCERT_ALLOWED_TARGETS=api.example.com\n"), "{stdout}");
}

// ---------------------------------------------------------------
// Plan PR 1.5: secrets stay off argv
// ---------------------------------------------------------------

/// The child's own command line, as other local users see it in /proc, must
/// carry neither header values nor the body; both arrive in files.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn headers_and_body_never_reach_the_child_command_line() {
    // The child runs in the first file root, which other tests change.
    let _guard = EnvGuard::unset("DCERT_MCP_FILE_ROOT");
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("fake-dcert");
    std::fs::write(
        &script,
        "#!/bin/sh\n\
         printf 'CMDLINE:'; tr '\\0' ' ' < /proc/$$/cmdline; echo\n\
         while [ $# -gt 0 ]; do\n\
           case \"$1\" in\n\
             --headers-file) printf 'HEADERS:'; cat \"$2\"; stat -c 'MODE:%a' \"$2\";;\n\
             --data-file) printf 'DATA_BYTES:'; wc -c < \"$2\";;\n\
           esac\n\
           shift\n\
         done\n",
    )
    .expect("write script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let mut config = test_config(script);
    config.subprocess_timeout = Duration::from_secs(10);
    let server = DcertMcpServer::new(config);
    let body = "B".repeat(200 * 1024);
    let mut params: CheckRevocationParams = serde_json::from_value(serde_json::json!({
        "target": "https://example.com",
        "headers": ["Authorization: Bearer sekrit-token"],
        "data": body,
    }))
    .expect("params");
    let (stdout, _stderr, _code) = server.run_probe(&mut params).await.expect("run");
    let cmdline = stdout
        .lines()
        .find(|l| l.starts_with("CMDLINE:"))
        .expect("cmdline line");
    // The messages never echo the child's output: it carries the header value.
    assert!(
        !cmdline.contains("sekrit-token"),
        "the header value must not be on argv"
    );
    assert!(!cmdline.contains("BBBB"), "body must not be on argv");
    assert!(
        cmdline.contains("--headers-file") && cmdline.contains("--data-file"),
        "headers and body must be passed as files"
    );
    assert!(
        stdout.contains("HEADERS:Authorization: Bearer sekrit-token"),
        "the headers file must carry the header"
    );
    assert!(stdout.contains("MODE:600"), "the files must be private (0600)");
    assert!(
        stdout.contains(&format!("DATA_BYTES:{}", 200 * 1024)),
        "the data file must carry the whole body"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn server_settings_are_stripped_from_the_child_environment() {
    let env_bin = PathBuf::from("/usr/bin/env");
    if !env_bin.exists() {
        eprintln!("Skipping test: /usr/bin/env not found");
        return;
    }
    let mut config = test_config(env_bin);
    config.subprocess_timeout = Duration::from_secs(5);
    let mut child = {
        let mut env = EnvGuard::unset_all(&["DCERT_MCP_AUTH_TOKEN", "DCERT_MCP_OIDC_ISSUER"]);
        env.set("DCERT_MCP_AUTH_TOKEN", "server-only-secret");
        env.set("DCERT_MCP_OIDC_ISSUER", "https://idp.example.com");
        spawn_dcert(&config, &[], &[]).expect("spawn env")
    };
    let (stdout, _stderr, _code) = run_child_with_timeout(&mut child, &config).await.expect("env");
    assert!(
        !stdout.contains("server-only-secret"),
        "DCERT_MCP_AUTH_TOKEN reached the child"
    );
    assert!(
        !stdout.contains("DCERT_MCP_OIDC_ISSUER"),
        "DCERT_MCP_OIDC_ISSUER reached the child"
    );
}

#[test]
fn http_tls_args_never_carry_headers_or_body() {
    let http_tls = HttpTlsParams {
        headers: Some(vec!["X-Api-Key: abc123".to_string()]),
        data: Some("-starts-with-a-dash".to_string()),
        ..Default::default()
    };
    assert!(
        http_tls.validate().is_ok(),
        "a body may start with '-' now it is in a file"
    );
    let args = argv(&http_tls);
    assert!(
        !args
            .iter()
            .any(|a| a.contains("abc123") || a.starts_with("--header=") || a.starts_with("--data=")),
        "{args:?}"
    );
    let (file_args, files) = http_tls.secret_files().expect("files");
    assert_eq!(files.len(), 2);
    assert_eq!(file_args[0], "--headers-file");
    assert_eq!(file_args[2], "--data-file");
}

// ---------------------------------------------------------------
// Plan PR 1.7: authorization fails closed, no_verify gate, TLS warning
// ---------------------------------------------------------------

#[test]
fn no_verify_needs_the_operator_switch() {
    let mut env = EnvGuard::unset_all(&["DCERT_MCP_ALLOW_NO_VERIFY"]);
    assert!(!cert::no_verify_allowed());
    env.set("DCERT_MCP_ALLOW_NO_VERIFY", "1");
    assert!(cert::no_verify_allowed());
    env.set("DCERT_MCP_ALLOW_NO_VERIFY", "0");
    assert!(!cert::no_verify_allowed());
}

#[tokio::test]
async fn diagnose_endpoint_refuses_no_verify_by_default() {
    if std::env::var_os("DCERT_MCP_ALLOW_NO_VERIFY").is_some() {
        return;
    }
    let err = call_tool_error(
        "diagnose_endpoint",
        serde_json::json!({"target": "https://example.invalid", "no_verify": true}),
    )
    .await
    .expect("refused");
    assert!(err.contains("DCERT_MCP_ALLOW_NO_VERIFY"), "{err}");
}

#[test]
fn bearer_tls_warning_only_for_authenticated_non_loopback_binds_without_confirmation() {
    assert!(bearer_needs_tls_warning(true, false, false));
    assert!(!bearer_needs_tls_warning(true, false, true));
    assert!(!bearer_needs_tls_warning(true, true, false));
    assert!(!bearer_needs_tls_warning(false, false, false));
}

// ---------------------------------------------------------------
// Plan PR 2.4: bounded waits and input ranges
// ---------------------------------------------------------------

#[tokio::test]
async fn waiting_for_a_subprocess_slot_is_bounded() {
    let full = tokio::sync::Semaphore::new(0);
    let err = acquire_within(&full, Duration::from_millis(100))
        .await
        .expect_err("no slot ever frees");
    assert!(err.contains("server busy"), "{err}");
    let free = tokio::sync::Semaphore::new(1);
    assert!(acquire_within(&free, Duration::from_millis(100)).await.is_ok());
}

#[test]
fn http_tls_timeouts_use_the_shared_ranges() {
    let params = HttpTlsParams {
        timeout: Some(0),
        ..Default::default()
    };
    assert!(params.validate().unwrap_err().contains("between 1 and 300"));
    let params = HttpTlsParams {
        read_timeout: Some(301),
        ..Default::default()
    };
    assert!(params.validate().is_err());
}

#[tokio::test]
async fn issuer_timeout_out_of_range_is_refused() {
    let err = call_tool_error(
        "analyze_certificate",
        serde_json::json!({"target": "https://example.invalid", "issuer_timeout": 0}),
    )
    .await
    .expect("refused");
    assert!(err.contains("issuer_timeout"), "{err}");
}

// ---------------------------------------------------------------
// OIDC misconfiguration refuses to start instead of disabling auth
// ---------------------------------------------------------------

const OIDC_VARS: &[&str] = &[
    "DCERT_MCP_OIDC_ISSUER",
    "DCERT_MCP_OIDC_AUDIENCE",
    "DCERT_MCP_OIDC_JWKS_URL",
];

#[test]
fn oidc_is_off_without_an_issuer() {
    let _env = EnvGuard::unset_all(OIDC_VARS);
    assert!(matches!(
        build_oidc_validator(&HttpSettings::from_env().expect("settings")),
        Ok(None)
    ));
}

#[test]
fn oidc_issuer_without_audience_is_an_error() {
    let mut env = EnvGuard::unset_all(OIDC_VARS);
    env.set("DCERT_MCP_OIDC_ISSUER", "https://idp.example.com");
    let err = build_oidc_validator(&HttpSettings::from_env().expect("settings"))
        .err()
        .expect("refused");
    assert!(err.contains("DCERT_MCP_OIDC_AUDIENCE"), "{err}");
}

#[test]
fn oidc_validator_that_cannot_be_built_is_an_error() {
    let mut env = EnvGuard::unset_all(OIDC_VARS);
    env.set("DCERT_MCP_OIDC_ISSUER", "http://idp.example.com");
    env.set("DCERT_MCP_OIDC_AUDIENCE", "dcert");
    let err = build_oidc_validator(&HttpSettings::from_env().expect("settings"))
        .err()
        .expect("refused");
    assert!(err.starts_with("refusing to start"), "{err}");
}

// ---------------------------------------------------------------
// A caller chosen vault_addr is a destination like any other
// ---------------------------------------------------------------

#[test]
fn vault_destination_takes_host_and_port_from_the_address() {
    assert_eq!(
        vault_destination("https://vault.corp:8443"),
        Ok(("vault.corp".to_string(), 8443))
    );
    assert_eq!(vault_destination("https://[fd00::7]"), Ok(("fd00::7".to_string(), 443)));
    assert!(vault_destination("not a url").is_err());
}

#[cfg(unix)]
#[test]
fn caller_chosen_vault_addr_is_checked_against_the_destination_policy() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("fake-dcert");
    std::fs::write(&script, "#!/bin/sh\necho ran\n").expect("write script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let mut config = test_config(script);
    config.destinations = deny_private_policy("");
    let _env = EnvGuard::unset_all(VAULT_POLICY_VARS);
    let mut params = VaultParams::default();
    params.vault_addr = Some("https://10.0.0.7:8443".to_string());
    params.vault_token = Some("caller-token".to_string());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let err = runtime
        .block_on(run_dcert_vault(["list"], &params, &config, &[]))
        .expect_err("refused");
    assert!(
        err.contains("10.0.0.7") && err.contains(DENY_PRIVATE_TARGETS_VAR),
        "{err}"
    );
}

// ---------------------------------------------------------------
// compare_certificates and verify_key_match confine file targets
// ---------------------------------------------------------------

fn tool_error_text(result: Result<rmcp::model::CallToolResult, rmcp::ErrorData>) -> String {
    let result = result.expect("tool result");
    assert!(result.is_error.unwrap_or(false), "expected a tool error");
    result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .unwrap_or_default()
}

#[tokio::test]
async fn compare_certificates_confines_file_targets() {
    use rmcp::handler::server::wrapper::Parameters;
    let server = DcertMcpServer::default();
    let params: CompareCertificatesParams =
        serde_json::from_value(serde_json::json!({"target_a": "/etc/hosts", "target_b": "example.com"}))
            .expect("params");
    let text = tool_error_text(server.compare_certificates(Parameters(params)).await);
    assert!(text.contains("outside the allowed roots"), "{text}");
}

#[tokio::test]
async fn verify_key_match_confines_the_target_and_checks_destinations() {
    use rmcp::handler::server::wrapper::Parameters;
    let server = DcertMcpServer::default();
    let params: VerifyKeyMatchParams =
        serde_json::from_value(serde_json::json!({"target": "/etc/hosts", "key_path": "key.pem"})).expect("params");
    let text = tool_error_text(server.verify_key_match(Parameters(params)).await);
    assert!(text.contains("outside the allowed roots"), "{text}");

    let mut config = test_config(PathBuf::from("/nonexistent/dcert"));
    config.destinations = deny_private_policy("");
    let server = DcertMcpServer::new(config);
    let params: VerifyKeyMatchParams =
        serde_json::from_value(serde_json::json!({"target": "https://169.254.169.254/", "key_path": "Cargo.toml"}))
            .expect("params");
    let text = tool_error_text(server.verify_key_match(Parameters(params)).await);
    assert!(text.contains(DENY_PRIVATE_TARGETS_VAR), "{text}");
}

/// Every variable `HttpSettings` reads.
const HTTP_SETTINGS_VARS: &[&str] = &[
    "DCERT_MCP_MAX_BODY_BYTES",
    "DCERT_MCP_MAX_CONCURRENT_REQUESTS",
    "DCERT_MCP_MAX_QUEUED_REQUESTS",
    "DCERT_MCP_MAX_CONCURRENT_PER_CLIENT",
    "DCERT_MCP_REQUEST_TIMEOUT",
    "DCERT_MCP_SESSION_TTL",
    "DCERT_MCP_JWKS_TTL",
    "DCERT_MCP_JWKS_MAX_STALE",
    "DCERT_MCP_ALLOW_INSECURE",
    "DCERT_MCP_BEHIND_TLS",
];

/// Start HTTP mode with one variable set and return why it did not start. The
/// bind address is invalid, so an accepted value fails later, on the bind.
fn http_start_error(name: &'static str, value: &str) -> String {
    let mut env = EnvGuard::unset_all(HTTP_SETTINGS_VARS);
    env.set("DCERT_MCP_AUTH_TOKEN", "");
    env.set("DCERT_MCP_OIDC_ISSUER", "");
    env.set(name, value);
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let config = test_config(PathBuf::from("dcert"));
    runtime
        .block_on(run_http_mode(config, "not an address"))
        .expect_err("the server must not start")
        .to_string()
}

#[test]
fn static_token_under_32_chars_refuses_to_start() {
    let err = http_start_error("DCERT_MCP_AUTH_TOKEN", &"x".repeat(31));
    assert!(
        err.starts_with("refusing to start: ") && err.contains("DCERT_MCP_AUTH_TOKEN") && err.contains("32"),
        "{err}"
    );
}

#[test]
fn static_token_of_32_chars_is_accepted() {
    let err = http_start_error("DCERT_MCP_AUTH_TOKEN", &"x".repeat(32));
    assert!(!err.contains("DCERT_MCP_AUTH_TOKEN"), "{err}");
}

#[test]
fn whitespace_only_token_is_refused() {
    let err = http_start_error("DCERT_MCP_AUTH_TOKEN", &" ".repeat(40));
    assert!(err.contains("DCERT_MCP_AUTH_TOKEN"), "{err}");
}

#[test]
fn invalid_body_limit_refuses_to_start() {
    let err = http_start_error("DCERT_MCP_MAX_BODY_BYTES", "1mb");
    assert!(
        err.starts_with("refusing to start: ") && err.contains("DCERT_MCP_MAX_BODY_BYTES") && err.contains("'1mb'"),
        "{err}"
    );
}

#[test]
fn zero_request_timeout_is_refused() {
    let err = http_start_error("DCERT_MCP_REQUEST_TIMEOUT", "0");
    assert!(
        err.contains("DCERT_MCP_REQUEST_TIMEOUT") && err.contains("between 1 and 3600"),
        "{err}"
    );
}

#[test]
fn every_http_setting_refuses_a_value_it_cannot_use() {
    for name in HTTP_SETTINGS_VARS {
        let err = http_start_error(name, "maybe");
        assert!(err.contains(name), "{name}: {err}");
    }
    let err = http_start_error("DCERT_MCP_MAX_CONCURRENT_REQUESTS", "1025");
    assert!(err.contains("between 1 and 1024"), "{err}");
}

#[test]
fn flag_accepts_all_eight_spellings() {
    let mut env = EnvGuard::unset_all(&["DCERT_MCP_BEHIND_TLS"]);
    for (raw, expected) in [
        ("1", true),
        ("true", true),
        ("YES", true),
        ("On", true),
        ("0", false),
        ("false", false),
        ("no", false),
        ("OFF", false),
    ] {
        env.set("DCERT_MCP_BEHIND_TLS", raw);
        assert_eq!(env_flag("DCERT_MCP_BEHIND_TLS", !expected), Ok(expected), "{raw}");
    }
    env.set("DCERT_MCP_BEHIND_TLS", " ");
    assert_eq!(env_flag("DCERT_MCP_BEHIND_TLS", true), Ok(true));
}

#[test]
fn flag_rejects_maybe() {
    let mut env = EnvGuard::unset_all(&["DCERT_MCP_ALLOW_NO_VERIFY"]);
    assert_eq!(check_tool_flags(), Ok(()));
    env.set("DCERT_MCP_ALLOW_NO_VERIFY", "maybe");
    let err = check_tool_flags().expect_err("refused");
    assert!(
        err.contains("DCERT_MCP_ALLOW_NO_VERIFY") && err.contains("maybe"),
        "{err}"
    );
}

#[test]
fn unset_values_take_documented_defaults() {
    let _env = EnvGuard::unset_all(HTTP_SETTINGS_VARS);
    let settings = HttpSettings::from_env().expect("defaults");
    assert_eq!(settings.max_body_bytes, 1_048_576);
    assert_eq!(settings.max_concurrent, 64);
    assert_eq!(settings.max_queue, 128);
    assert_eq!(settings.per_principal_concurrent, 16);
    assert_eq!(settings.request_timeout, Duration::from_secs(120));
    assert_eq!(settings.session_ttl, Duration::from_secs(300));
    assert_eq!(settings.jwks_ttl, Duration::from_secs(3600));
    assert_eq!(settings.jwks_max_stale, Duration::from_secs(86_400));
    assert!(!settings.allow_insecure && !settings.behind_tls);
}

#[test]
fn child_environment_rules() {
    for name in ["VAULT_TOKEN", "VAULT_ADDR", "vault_token"] {
        assert!(child_env_denied(name, "check"), "{name}");
        assert!(!child_env_denied(name, "vault"), "{name}");
    }
    for subcommand in ["check", "vault"] {
        assert!(child_env_denied("DCERT_MCP_AUTH_TOKEN", subcommand));
        assert!(!child_env_denied("HTTPS_PROXY", subcommand));
        assert!(!child_env_denied("SSL_CERT_FILE", subcommand));
    }
}

/// What a child running `subcommand` sees when the server holds Vault settings.
#[cfg(unix)]
async fn child_environment(subcommand: &str, env_vars: &[(&str, &str)]) -> String {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("fake-dcert");
    std::fs::write(&script, "#!/bin/sh\nenv\n").expect("write script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let mut config = test_config(script);
    config.subprocess_timeout = Duration::from_secs(5);
    let mut env = EnvGuard::unset_all(&["DCERT_MCP_FILE_ROOT"]);
    env.set("VAULT_TOKEN", "server-vault-token");
    env.set("VAULT_ADDR", "https://vault.example.com");
    let mut child = spawn_dcert(&config, &[subcommand], env_vars).expect("spawn the stub");
    let (stdout, _stderr, code) = run_child_with_timeout(&mut child, &config).await.expect("run");
    assert_eq!(code, 0);
    stdout
}

#[cfg(unix)]
#[tokio::test]
async fn check_child_does_not_inherit_vault_token() {
    for subcommand in ["check", "tls-scan"] {
        let env = child_environment(subcommand, &[]).await;
        // The message does not echo the environment, which holds secrets.
        assert!(
            !env.contains("VAULT_"),
            "a Vault variable reached the {subcommand} child"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn vault_child_still_inherits_vault_addr() {
    let env = child_environment("vault", &[]).await;
    assert!(env.contains("VAULT_ADDR=https://vault.example.com\n"));
    assert!(env.contains("VAULT_TOKEN=server-vault-token\n"));
}

#[cfg(unix)]
#[tokio::test]
async fn a_per_call_vault_token_replaces_the_inherited_one() {
    let env = child_environment("vault", &[("VAULT_TOKEN", "caller-token")]).await;
    assert!(env.contains("VAULT_TOKEN=caller-token\n") && !env.contains("server-vault-token"));
}

// ---------------------------------------------------------------
// Load limits of the HTTP transport
// ---------------------------------------------------------------

/// The application with the real layer order around a tool API that holds
/// every request until `release` has a permit for it. A `GET /mcp/stream`
/// and a `POST /mcp/stream` answer at once with a body that never ends.
struct LoadedApp {
    app: axum::Router,
    release: Arc<tokio::sync::Semaphore>,
    entered: Arc<tokio::sync::Semaphore>,
}

impl LoadedApp {
    fn new(max_concurrent: usize, max_queue: usize, per_client: usize) -> Self {
        Self::with_auth(max_concurrent, max_queue, per_client, open_auth_state())
    }

    fn with_auth(
        max_concurrent: usize,
        max_queue: usize,
        per_client: usize,
        auth: security::middleware::AuthState,
    ) -> Self {
        use axum::routing::{any, get};
        let mut settings = {
            let _env = EnvGuard::unset_all(HTTP_SETTINGS_VARS);
            HttpSettings::from_env().expect("defaults")
        };
        settings.max_concurrent = max_concurrent;
        settings.max_queue = max_queue;
        settings.per_principal_concurrent = per_client;

        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let entered = Arc::new(tokio::sync::Semaphore::new(0));
        let (gate, seen) = (release.clone(), entered.clone());
        let routes = axum::Router::new()
            .route(
                "/mcp",
                any(move || {
                    let (gate, seen) = (gate.clone(), seen.clone());
                    async move {
                        seen.add_permits(1);
                        gate.acquire().await.expect("gate").forget();
                        "done"
                    }
                }),
            )
            .route("/mcp/stream", any(|| async { axum::body::Body::new(EndlessBody) }));
        let failure_limit = Arc::new(security::middleware::AuthFailureLimitState {
            limiter: security::middleware::AuthFailureLimiter::new(0, Duration::from_secs(60)),
            audit_logger: None,
        });
        let app = axum::Router::new()
            .route("/health", get(health_handler))
            .merge(protect_mcp(routes, failure_limit, Arc::new(auth), &settings));
        Self { app, release, entered }
    }

    /// Send a request from the client `10.0.0.<client>`.
    async fn send(&self, method: &str, path: &str, client: u8) -> axum::response::Response {
        use tower::ServiceExt;
        let mut request = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .body(axum::body::Body::empty())
            .expect("request");
        let peer = std::net::SocketAddr::from(([10, 0, 0, client], 40_000));
        request.extensions_mut().insert(axum::extract::ConnectInfo(peer));
        tokio::time::timeout(Duration::from_secs(10), self.app.clone().oneshot(request))
            .await
            .expect("no request may hang")
            .expect("response")
    }

    /// Start a tool call in the background.
    fn start_call(self: &Arc<Self>, client: u8) -> tokio::task::JoinHandle<axum::http::StatusCode> {
        let this = self.clone();
        tokio::spawn(async move { this.send("POST", "/mcp", client).await.status() })
    }

    /// Wait until `count` calls run in the tool API.
    async fn wait_until_running(&self, count: u32) {
        tokio::time::timeout(Duration::from_secs(5), self.entered.acquire_many(count))
            .await
            .expect("the calls must start")
            .expect("semaphore")
            .forget();
    }
}

struct EndlessBody;

impl axum::body::HttpBody for EndlessBody {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

fn retry_after(response: &axum::response::Response) -> Option<&str> {
    response.headers().get("retry-after").and_then(|v| v.to_str().ok())
}

#[tokio::test]
async fn queue_overflow_answers_503_with_retry_after() {
    let app = Arc::new(LoadedApp::new(1, 1, 0));
    let running = app.start_call(1);
    app.wait_until_running(1).await;
    let waiting = app.start_call(2);
    // The waiting call never reaches the tool API, so poll for the overflow.
    // A probe that is let in would hang, hence the short timeout.
    let mut refused = None;
    for _ in 0..100 {
        tokio::task::yield_now().await;
        if let Ok(response) = tokio::time::timeout(Duration::from_millis(50), app.send("POST", "/mcp", 3)).await {
            refused = Some(response);
            break;
        }
    }
    let refused = refused.expect("a third call must be refused");
    assert_eq!(refused.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(retry_after(&refused), Some("1"));

    app.release.add_permits(10);
    assert_eq!(running.await.expect("running"), axum::http::StatusCode::OK);
    assert_eq!(waiting.await.expect("waiting"), axum::http::StatusCode::OK);
    assert_eq!(app.send("POST", "/mcp", 3).await.status(), axum::http::StatusCode::OK);
}

#[tokio::test]
async fn one_principal_cannot_exceed_its_share() {
    let app = Arc::new(LoadedApp::new(64, 128, 16));
    let calls: Vec<_> = (0..16).map(|_| app.start_call(1)).collect();
    app.wait_until_running(16).await;

    let refused = app.send("POST", "/mcp", 1).await;
    assert_eq!(refused.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(retry_after(&refused), Some("1"));

    let other = app.start_call(2);
    app.wait_until_running(1).await;
    app.release.add_permits(17);
    assert_eq!(other.await.expect("other"), axum::http::StatusCode::OK);
    for call in calls {
        assert_eq!(call.await.expect("call"), axum::http::StatusCode::OK);
    }
}

#[tokio::test]
async fn health_answers_while_mcp_is_saturated() {
    let app = Arc::new(LoadedApp::new(1, 0, 0));
    let running = app.start_call(1);
    app.wait_until_running(1).await;
    let refused = app.send("POST", "/mcp", 2).await;
    assert_eq!(refused.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(app.send("GET", "/health", 2).await.status(), axum::http::StatusCode::OK);
    running.abort();
}

/// A request without a valid token is refused at once, also when every slot
/// is taken: it must not wait for one, nor take one.
#[tokio::test]
async fn a_bad_token_is_refused_while_every_slot_is_taken() {
    let auth = security::middleware::AuthState {
        static_token: Some("t".repeat(32)),
        ..open_auth_state()
    };
    // No request can ever get a slot.
    let app = LoadedApp::with_auth(0, 1, 0, auth);
    let response = app.send("POST", "/mcp", 1).await;
    assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
}

/// The head of an event stream is sent before the tool has run, so the call
/// must count until its body ends. A session's `GET` stream must not count.
#[tokio::test]
async fn a_streamed_call_counts_until_its_body_ends() {
    let app = LoadedApp::new(64, 128, 1);
    let _session = app.send("GET", "/mcp/stream", 1).await;
    let call = app.send("POST", "/mcp/stream", 1).await;
    assert_eq!(call.status(), axum::http::StatusCode::OK);
    assert_eq!(
        app.send("POST", "/mcp/stream", 1).await.status(),
        axum::http::StatusCode::TOO_MANY_REQUESTS
    );
    drop(call);
    assert_eq!(
        app.send("POST", "/mcp/stream", 1).await.status(),
        axum::http::StatusCode::OK
    );
}

#[test]
fn startup_warns_when_request_timeout_is_below_subprocess_budget() {
    let _env = EnvGuard::unset_all(HTTP_SETTINGS_VARS);
    let settings = HttpSettings::from_env().expect("defaults");
    assert_eq!(
        settings.timeout_warning(Duration::from_secs(60)),
        None,
        "the defaults fit"
    );
    let warning = settings
        .timeout_warning(Duration::from_secs(61))
        .expect("120 is below twice 61");
    assert!(
        warning.contains("DCERT_MCP_REQUEST_TIMEOUT")
            && warning.contains("DCERT_MCP_TIMEOUT")
            && warning.contains("122"),
        "{warning}"
    );
}

mod argument_properties {
    use super::inject_flags;
    use proptest::prelude::*;

    fn argument() -> impl Strategy<Value = String> {
        prop_oneof![
            any::<String>(),
            prop::sample::select(vec![
                "--",
                "--debug",
                "--timeout",
                "--timeout=3",
                "--read-timeout",
                "https://x",
                "-",
            ])
            .prop_map(ToString::to_string),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// What follows the first `--` is a target and must stay one: kept in
        /// order, at the end, with nothing added behind it.
        #[test]
        fn targets_stay_behind_the_separator(
            subcommand in prop::sample::select(vec!["check", "vault", "kb", "verify-key", "policy", ""]),
            rest in proptest::collection::vec(argument(), 0..8),
            debug in any::<bool>(),
        ) {
            let args: Vec<String> = std::iter::once(subcommand.to_string()).chain(rest).collect();
            let full = inject_flags(&args, debug, "10", "5");
            let split = args.iter().position(|a| a == "--").unwrap_or(args.len());
            prop_assert!(full.ends_with(&args[split..]));
            prop_assert!(full.starts_with(&args[..split]));
            let added = &full[split..full.len() - (args.len() - split)];
            prop_assert!(added.iter().all(|a| a != "--"));
        }
    }
}

#[test]
fn stderr_is_marked_as_untrusted_only_on_request() {
    let out = |untrusted| format_tool_output("{}".into(), "Server: x", 1, "stderr", &[0], untrusted);
    assert_eq!(out(false), "{}\n--- stderr ---\nServer: x\n--- exit code: 1 ---");
    let marked = out(true);
    assert!(
        marked.starts_with("{}\n--- stderr ---\n[untrusted content: "),
        "{marked}"
    );
    assert!(marked.ends_with("]\nServer: x\n--- exit code: 1 ---"), "{marked}");
    let quiet = format_tool_output("{}".into(), "", 0, "stderr", &[0], true);
    assert_eq!(quiet, "{}", "nothing to mark without stderr");
}

#[test]
fn mark_untrusted_is_off_by_default_and_checked_at_startup() {
    let mut env = EnvGuard::unset_all(&["DCERT_MCP_MARK_UNTRUSTED"]);
    assert!(!mark_untrusted());
    env.set("DCERT_MCP_MARK_UNTRUSTED", "1");
    assert!(mark_untrusted());
    env.set("DCERT_MCP_MARK_UNTRUSTED", "maybe");
    let err = check_tool_flags().expect_err("an invalid value stops the server");
    assert!(err.contains("DCERT_MCP_MARK_UNTRUSTED"), "{err}");
}
