//! KV secrets: store, read, validate and renew.

use anyhow::{Context, Result};
use colored::*;
use std::io::IsTerminal;

use super::{VaultClient, build_full_chain, encode_path_segment, issue_certificate, parse_chain};
use crate::cert::{CertInfo, CertProcessOpts, parse_cert_infos_from_pem};
use crate::csr::prompt_with_default;

// ---------------------------------------------------------------------------
// Vault KV Operations
// ---------------------------------------------------------------------------

/// Check a user supplied KV path and split it into its segments.
///
/// The path is interpolated into a Vault API URL with the caller's token, so
/// it must not be able to name anything but a KV secret: no empty, `.` or
/// `..` segments (which would let `secret/../sys/policies/acl/root` reach a
/// system endpoint), no leading `/`, and no `?` or `#`, which would start a
/// query string or fragment. Control characters are refused as well. The
/// segments are returned raw; [`kv_api_path`] percent encodes each one.
pub fn validate_kv_path(user_path: &str) -> Result<Vec<&str>> {
    if user_path.trim().is_empty() {
        anyhow::bail!("KV path must not be empty");
    }
    if user_path.starts_with('/') {
        anyhow::bail!("KV path '{user_path}' must not start with '/'");
    }
    if let Some(c) = user_path.chars().find(|c| matches!(c, '?' | '#') || c.is_control()) {
        anyhow::bail!("KV path '{user_path}' must not contain {c:?}");
    }
    let segments: Vec<&str> = user_path.split('/').collect();
    for segment in &segments {
        match *segment {
            "" => anyhow::bail!("KV path '{user_path}' must not contain empty segments"),
            "." | ".." => anyhow::bail!("KV path '{user_path}' must not contain '.' or '..' segments"),
            _ => {}
        }
    }
    Ok(segments)
}

/// Build the Vault KV API path based on the KV version, with every segment
/// percent encoded. KV v1: the path as given. KV v2: `/data/` is inserted
/// after the mount point. Fails for a path [`validate_kv_path`] refuses or a
/// version other than 1 or 2.
fn kv_api_path(user_path: &str, kv_version: u8) -> Result<String> {
    let mut segments: Vec<String> = validate_kv_path(user_path)?
        .into_iter()
        .map(encode_path_segment)
        .collect();
    match kv_version {
        1 => {}
        2 => segments.insert(1, "data".to_string()),
        other => anyhow::bail!("Unsupported KV version {other}: must be 1 or 2"),
    }
    Ok(segments.join("/"))
}

/// Extract data from a KV response based on version.
/// KV v1: `resp["data"]`. KV v2: `resp["data"]["data"]`.
fn kv_extract_data(resp: &serde_json::Value, kv_version: u8) -> serde_json::Value {
    if kv_version == 2 {
        resp["data"]["data"].clone()
    } else {
        resp["data"].clone()
    }
}

/// Build the JSON body for a KV write. KV v2 wraps the fields in a `data`
/// envelope; KV v1 stores them flat.
pub fn kv_write_body(
    kv_version: u8,
    cert_key: &str,
    cert_pem: &str,
    key_key: &str,
    key_pem: &str,
) -> serde_json::Value {
    let fields = serde_json::json!({ cert_key: cert_pem, key_key: key_pem });
    if kv_version == 2 {
        serde_json::json!({ "data": fields })
    } else {
        fields
    }
}

/// Split a comma separated prompt answer into trimmed, non empty items.
pub fn parse_csv_list(input: Option<String>) -> Vec<String> {
    input
        .map(|s| {
            s.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// The answer to whether a secret at a KV path may be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteDecision {
    /// Nothing is stored at the path.
    Free,
    /// A secret exists and may be replaced.
    Replace,
    /// A secret exists and the user keeps it.
    Keep,
}

/// Whether to go ahead with something that cannot be undone: `yes` answers
/// for the user, a terminal is asked, and anything else is refused. Queued
/// bytes on a pipe are not an answer. `refusal` says what was not done.
pub fn confirm(question: &str, default_yes: bool, yes: bool, refusal: &str) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("{refusal}: stdin is not a terminal, so this cannot be confirmed. Pass --yes to go ahead.");
    }
    let (choices, default) = if default_yes { ("[Y/n]", "Y") } else { ("[y/N]", "N") };
    let answer = prompt_with_default(&format!("{question} {choices}"), default)?;
    Ok(answer.to_lowercase().starts_with('y'))
}

/// Settle, before anything else is done, whether `kv_path` may be written.
pub fn decide_kv_write(client: &VaultClient, kv_path: &str, kv_version: u8, yes: bool) -> Result<WriteDecision> {
    let api_path = kv_api_path(kv_path, kv_version)?;
    if client.get_optional(&api_path)?.is_none() {
        return Ok(WriteDecision::Free);
    }
    warnln!(
        "{} Secret already exists at path '{}'.",
        "WARNING:".yellow().bold(),
        kv_path
    );
    let replace = confirm(
        &format!("Overwrite '{kv_path}'?"),
        true,
        yes,
        &format!("A secret already exists at '{kv_path}' and was not changed"),
    )?;
    Ok(if replace {
        WriteDecision::Replace
    } else {
        WriteDecision::Keep
    })
}

/// What [`kv_store`] writes, and where.
#[derive(Debug, Clone, Copy)]
pub struct StoreRequest<'a> {
    pub kv_path: &'a str,
    pub kv_version: u8,
    pub cert_pem: &'a str,
    pub key_pem: &'a str,
    pub cert_key_name: &'a str,
    pub key_key_name: &'a str,
}

/// What happened to a secret.
#[derive(Debug, Clone, serde::Serialize)]
pub struct StoreOutcome {
    pub path: String,
    pub kv_version: u8,
    /// False when the user kept the secret that was there.
    pub stored: bool,
    /// Whether an existing secret was replaced.
    pub replaced: bool,
}

/// Store a certificate and key in Vault KV, following `decision`.
pub fn kv_store(client: &VaultClient, req: &StoreRequest<'_>, decision: WriteDecision) -> Result<StoreOutcome> {
    let stored = decision != WriteDecision::Keep;
    if stored {
        let api_path = kv_api_path(req.kv_path, req.kv_version)?;
        let body = kv_write_body(
            req.kv_version,
            req.cert_key_name,
            req.cert_pem,
            req.key_key_name,
            req.key_pem,
        );
        client.post(&api_path, &body)?;
    }
    Ok(StoreOutcome {
        path: req.kv_path.to_string(),
        kv_version: req.kv_version,
        stored,
        replaced: decision == WriteDecision::Replace,
    })
}

/// Read certificate and key from Vault KV.
pub fn kv_read_cert_key(
    client: &VaultClient,
    kv_path: &str,
    cert_key_name: &str,
    key_key_name: &str,
    kv_version: u8,
) -> Result<(String, Option<zeroize::Zeroizing<String>>)> {
    let api_path = kv_api_path(kv_path, kv_version)?;
    let resp = client.get(&api_path)?;

    let data = kv_extract_data(&resp, kv_version);
    if data.is_null() {
        return Err(anyhow::anyhow!("No data found at path '{kv_path}'"));
    }

    let cert = data[cert_key_name].as_str().map(ToString::to_string);

    let key = data[key_key_name]
        .as_str()
        .map(|key| zeroize::Zeroizing::new(key.to_string()));

    match cert {
        Some(c) => Ok((c, key)),
        None => Err(anyhow::anyhow!(
            "'{}' key not found in Vault secret at '{}'.\n\
             Available keys: {}",
            cert_key_name,
            kv_path,
            data.as_object()
                .map(|m| m.keys().cloned().collect::<Vec<_>>().join(", "))
                .unwrap_or_else(|| "(none)".to_string())
        )),
    }
}

// ---------------------------------------------------------------------------
// Validate (read from KV and display)
// ---------------------------------------------------------------------------

/// How the stored private key relates to the stored certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyCheck {
    Matches,
    DoesNotMatch,
    /// The secret has no field with the key name.
    NotFound,
    /// The key could not be read; see `key_error`.
    Unreadable,
}

/// What [`validate_from_kv`] found.
#[derive(Debug, Clone, serde::Serialize)]
pub struct StoredCertificate {
    pub path: String,
    pub certificates: Vec<CertInfo>,
    pub private_key: KeyCheck,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_error: Option<String>,
}

pub fn validate_from_kv(
    client: &VaultClient,
    kv_path: &str,
    cert_key_name: &str,
    key_key_name: &str,
    kv_version: u8,
) -> Result<StoredCertificate> {
    let (cert_pem, key_pem) = kv_read_cert_key(client, kv_path, cert_key_name, key_key_name, kv_version)?;
    let (private_key, key_error) = match key_pem {
        None => (KeyCheck::NotFound, None),
        Some(key) => match crate::cert::key_matches_cert_pem(key.as_bytes(), cert_pem.as_bytes()) {
            Ok(result) if result.matches => (KeyCheck::Matches, None),
            Ok(_) => (KeyCheck::DoesNotMatch, None),
            Err(e) => (KeyCheck::Unreadable, Some(format!("{e:#}"))),
        },
    };
    Ok(StoredCertificate {
        path: kv_path.to_string(),
        certificates: parse_chain(&cert_pem),
        private_key,
        key_error,
    })
}

// ---------------------------------------------------------------------------
// Renew (read existing cert from KV, re-issue, overwrite)
// ---------------------------------------------------------------------------

/// Inputs for [`renew_certificate`].
#[derive(Debug, Clone)]
pub struct RenewRequest<'a> {
    pub kv_path: &'a str,
    pub mount: &'a str,
    pub role: &'a str,
    pub ttl: &'a str,
    pub cert_key_name: &'a str,
    pub key_key_name: &'a str,
    pub kv_version: u8,
    pub san_overrides: &'a [String],
    pub ip_san_overrides: &'a [String],
}

/// What [`renew_certificate`] did.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Renewal {
    pub path: String,
    pub kv_version: u8,
    /// False when the user declined; nothing was issued then.
    pub renewed: bool,
    /// The certificate that was stored before.
    pub previous: CertInfo,
    /// The new chain, leaf first.
    pub certificates: Vec<CertInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
}

/// Issue a new certificate for the one stored at a KV path and replace it.
///
/// `yes` answers for the overwrite. The answer is settled before the PKI
/// mount is contacted, so a run that may not store never issues.
pub fn renew_certificate(client: &VaultClient, req: &RenewRequest<'_>, yes: bool) -> Result<Renewal> {
    let RenewRequest {
        kv_path,
        mount,
        role,
        ttl,
        cert_key_name,
        key_key_name,
        kv_version,
        san_overrides,
        ip_san_overrides,
    } = *req;
    warnln!("Reading existing certificate from '{kv_path}'...");
    let (cert_pem, _) = kv_read_cert_key(client, kv_path, cert_key_name, key_key_name, kv_version)?;
    let opts = CertProcessOpts {
        expired_only: false,
        fingerprint: true,
        extensions: true,
    };
    let previous = parse_cert_infos_from_pem(&cert_pem, &opts)
        .with_context(|| "Failed to parse existing certificate")?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("No certificates found in the stored PEM data"))?;
    let cn = previous
        .common_name
        .clone()
        .ok_or_else(|| anyhow::anyhow!("Existing certificate has no Common Name"))?;

    // Overrides win; otherwise the names of the existing certificate stay.
    let names = |overrides: &[String], prefix: &str| -> Vec<String> {
        if !overrides.is_empty() {
            return overrides.to_vec();
        }
        previous
            .subject_alternative_names
            .iter()
            .filter_map(|san| san.strip_prefix(prefix).map(ToString::to_string))
            .collect()
    };
    let sans = names(san_overrides, "DNS:");
    let ip_sans = names(ip_san_overrides, "IP:");

    warnln!(
        "{} This replaces the certificate for {} (expires {}) and its private key at '{}'.",
        "WARNING:".yellow().bold(),
        crate::debug::display_safe(&cn),
        previous.not_after,
        kv_path
    );
    let mut renewal = Renewal {
        path: kv_path.to_string(),
        kv_version,
        renewed: false,
        previous,
        certificates: Vec::new(),
        serial_number: None,
    };
    if !confirm(
        &format!("Replace the certificate and key at '{kv_path}'?"),
        true,
        yes,
        &format!("The certificate at '{kv_path}' was not renewed and none was issued"),
    )? {
        return Ok(renewal);
    }

    warnln!("Issuing new certificate from {mount}/issue/{role} ...");
    let new_data = issue_certificate(client, mount, role, &cn, &sans, &ip_sans, ttl)?;
    let full_chain = build_full_chain(client, &new_data.certificate, &new_data.ca_chain, mount);
    let key_pem = new_data
        .private_key
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Vault did not return a private key for the new certificate"))?;
    kv_store(
        client,
        &StoreRequest {
            kv_path,
            kv_version,
            cert_pem: &full_chain,
            key_pem,
            cert_key_name,
            key_key_name,
        },
        WriteDecision::Replace,
    )
    .with_context(|| {
        format!(
            "The new certificate (serial {}) was issued but not stored at '{kv_path}'; revoke it if it is not needed",
            new_data.serial_number.as_deref().unwrap_or("unknown")
        )
    })?;

    renewal.renewed = true;
    renewal.certificates = parse_chain(&full_chain);
    renewal.serial_number = new_data.serial_number.clone();
    Ok(renewal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::test_support::{fake_vault, server_pair, test_client};

    #[test]
    fn kv_write_body_wraps_v2_in_data_envelope() {
        let v2 = kv_write_body(2, "cert", "C", "key", "K");
        assert_eq!(v2["data"]["cert"], "C");
        assert_eq!(v2["data"]["key"], "K");
        let v1 = kv_write_body(1, "cert", "C", "key", "K");
        assert_eq!(v1["cert"], "C");
        assert!(v1.get("data").is_none());
    }

    #[test]
    fn parse_csv_list_trims_and_drops_empties() {
        assert_eq!(parse_csv_list(Some(" a, b ,,c ".to_string())), vec!["a", "b", "c"]);
        assert!(parse_csv_list(None).is_empty());
        assert!(parse_csv_list(Some("  ".to_string())).is_empty());
    }

    #[test]
    fn test_parse_kv_read_response() {
        let json = serde_json::json!({
            "data": {
                "data": {
                    "cert": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
                    "key": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"
                },
                "metadata": {
                    "version": 1
                }
            }
        });
        let inner = &json["data"]["data"];
        assert!(inner["cert"].as_str().is_some());
        assert!(inner["key"].as_str().is_some());
    }

    #[test]
    fn test_kv_api_path_v1() {
        assert_eq!(kv_api_path("secret/my-cert", 1).unwrap(), "secret/my%2Dcert");
        assert_eq!(kv_api_path("secret/team/app/cert", 1).unwrap(), "secret/team/app/cert");
        assert_eq!(kv_api_path("secret", 1).unwrap(), "secret");
    }

    #[test]
    fn test_kv_api_path_v2() {
        assert_eq!(kv_api_path("secret/my-cert", 2).unwrap(), "secret/data/my%2Dcert");
        assert_eq!(
            kv_api_path("secret/team/app/cert", 2).unwrap(),
            "secret/data/team/app/cert"
        );
        assert_eq!(kv_api_path("secret", 2).unwrap(), "secret/data");
    }

    #[test]
    fn test_kv_api_path_rejects_unknown_version() {
        assert!(kv_api_path("secret/x", 0).is_err());
        assert!(kv_api_path("secret/x", 3).is_err());
    }

    #[test]
    fn test_kv_api_path_encodes_each_segment() {
        // Characters Vault would read as delimiters are encoded, so the path
        // names exactly one secret rather than a query string or fragment.
        assert_eq!(kv_api_path("secret/a b/c:d", 2).unwrap(), "secret/data/a%20b/c%3Ad");
    }

    #[test]
    fn validate_kv_path_rejects_traversal_and_delimiters() {
        for bad in [
            "",
            "   ",
            "/secret/x",
            "secret/",
            "secret//x",
            "secret/../sys/policies/acl/root",
            "secret/./x",
            "..",
            "secret/x?version=1",
            "secret/x#frag",
            "secret/x\ny",
        ] {
            assert!(validate_kv_path(bad).is_err(), "{bad:?} should be refused");
        }
        for bad in ["secret/../sys/policies/acl/root", "secret/x?version=1"] {
            assert!(kv_api_path(bad, 1).is_err(), "{bad:?} must never reach the API");
        }
    }

    #[test]
    fn validate_kv_path_accepts_ordinary_paths() {
        assert_eq!(
            validate_kv_path("secret/certs/my-cert").unwrap(),
            vec!["secret", "certs", "my-cert"]
        );
        assert_eq!(validate_kv_path("secret").unwrap(), vec!["secret"]);
        assert_eq!(validate_kv_path("kv/a.b/c_d").unwrap(), vec!["kv", "a.b", "c_d"]);
    }

    #[test]
    fn kv_helpers_treat_only_version_two_as_v2() {
        let resp = serde_json::json!({ "data": { "data": { "cert": "inner" }, "cert": "outer" } });
        assert_eq!(kv_extract_data(&resp, 2)["cert"], "inner");
        assert_eq!(kv_extract_data(&resp, 1)["cert"], "outer");
        assert_eq!(kv_extract_data(&resp, 3)["cert"], "outer");
        assert!(kv_write_body(3, "cert", "C", "key", "K").get("data").is_none());
    }

    #[test]
    fn test_kv_extract_data_v1() {
        let resp = serde_json::json!({
            "data": {
                "cert": "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----",
                "key": "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----"
            }
        });
        let data = kv_extract_data(&resp, 1);
        assert_eq!(
            data["cert"].as_str().unwrap(),
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----"
        );
        assert_eq!(
            data["key"].as_str().unwrap(),
            "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----"
        );
    }

    #[test]
    fn test_kv_extract_data_v2() {
        let resp = serde_json::json!({
            "data": {
                "data": {
                    "cert": "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----",
                    "key": "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----"
                },
                "metadata": {
                    "version": 1
                }
            }
        });
        let data = kv_extract_data(&resp, 2);
        assert_eq!(
            data["cert"].as_str().unwrap(),
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----"
        );
        assert_eq!(
            data["key"].as_str().unwrap(),
            "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----"
        );
    }

    #[test]
    fn kv_store_refuses_to_overwrite_without_a_terminal() {
        if std::io::stdin().is_terminal() {
            eprintln!("Skipping: stdin is a terminal, the prompt path would block");
            return;
        }
        let posted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = posted.clone();
        let addr = fake_vault(move |method, path| {
            assert_eq!(
                path, "/v1/secret/data/certs/app",
                "KV path must be encoded and versioned"
            );
            if method == "POST" {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            (200, r#"{"data":{"data":{"cert":"old"}}}"#.to_string())
        });
        let client = test_client(&addr);
        let err = decide_kv_write(&client, "secret/certs/app", 2, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("stdin is not a terminal"), "{err}");
        assert!(err.contains("secret/certs/app"), "{err}");
        assert_eq!(
            posted.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "nothing may be written when the overwrite cannot be confirmed"
        );

        // `--yes` answers for the user.
        let decision = decide_kv_write(&client, "secret/certs/app", 2, true).unwrap();
        assert_eq!(decision, WriteDecision::Replace);
        let outcome = kv_store(&client, &store("secret/certs/app", 2), decision).unwrap();
        assert!(outcome.stored && outcome.replaced);
        assert_eq!(posted.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Keeping the secret writes nothing.
        let outcome = kv_store(&client, &store("secret/certs/app", 2), WriteDecision::Keep).unwrap();
        assert!(!outcome.stored);
        assert_eq!(posted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn kv_store_writes_when_the_secret_is_new() {
        let posted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = posted.clone();
        let addr = fake_vault(move |method, _path| match method {
            "GET" => (404, r#"{"errors":[]}"#.to_string()),
            _ => {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                (200, "{}".to_string())
            }
        });
        let client = test_client(&addr);
        let decision = decide_kv_write(&client, "secret/certs/new", 1, false).unwrap();
        assert_eq!(decision, WriteDecision::Free);
        kv_store(&client, &store("secret/certs/new", 1), decision).unwrap();
        assert_eq!(posted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn kv_store_never_sends_a_traversing_path() {
        let addr = fake_vault(|_, path| panic!("no request should be made, got {path}"));
        let client = test_client(&addr);
        let bad = "secret/../sys/policies/acl/root";
        let err = decide_kv_write(&client, bad, 1, true).unwrap_err().to_string();
        assert!(err.contains("'..'"), "{err}");
        let err = kv_store(&client, &store(bad, 1), WriteDecision::Free)
            .unwrap_err()
            .to_string();
        assert!(err.contains("'..'"), "{err}");
    }

    fn store(kv_path: &str, kv_version: u8) -> StoreRequest<'_> {
        StoreRequest {
            kv_path,
            kv_version,
            cert_pem: "CERT",
            key_pem: "KEY",
            cert_key_name: "cert",
            key_key_name: "key",
        }
    }

    /// Renew against a fake Vault; returns the result and every request made.
    fn renew(yes: bool, kv_write_status: u16) -> (Result<Renewal>, Vec<String>) {
        let (cert, key) = server_pair();
        let stored = serde_json::json!({ "data": { "cert": cert, "key": key } }).to_string();
        let issued = serde_json::json!({
            "data": { "certificate": cert, "private_key": key, "ca_chain": [], "serial_number": "0a:0b" }
        })
        .to_string();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = requests.clone();
        let addr = fake_vault(move |method, path| {
            seen.lock().unwrap().push(format!("{method} {path}"));
            match (method, path) {
                ("GET", "/v1/secret/app") => (200, stored.clone()),
                ("POST", "/v1/pki/issue/web") => (200, issued.clone()),
                ("POST", "/v1/secret/app") => (kv_write_status, "{}".to_string()),
                _ => (404, "{}".to_string()),
            }
        });
        let result = renew_certificate(
            &test_client(&addr),
            &RenewRequest {
                kv_path: "secret/app",
                mount: "pki",
                role: "web",
                ttl: "24h",
                cert_key_name: "cert",
                key_key_name: "key",
                kv_version: 1,
                san_overrides: &[],
                ip_san_overrides: &[],
            },
            yes,
        );
        let requests = requests.lock().unwrap().clone();
        (result, requests)
    }

    #[test]
    fn renew_without_an_answer_issues_nothing() {
        if std::io::stdin().is_terminal() {
            return;
        }
        let (result, requests) = renew(false, 200);
        let err = result.unwrap_err().to_string();
        assert!(err.contains("none was issued") && err.contains("--yes"), "{err}");
        assert_eq!(requests, ["GET /v1/secret/app"], "the PKI mount is never contacted");
    }

    #[test]
    fn renew_with_yes_issues_and_stores() {
        let (result, requests) = renew(true, 200);
        let renewal = result.unwrap();
        assert!(renewal.renewed);
        assert_eq!(renewal.serial_number.as_deref(), Some("0a:0b"));
        assert!(!renewal.certificates.is_empty());
        assert!(requests.contains(&"POST /v1/secret/app".to_string()), "{requests:?}");
    }

    #[test]
    fn renew_names_the_certificate_it_could_not_store() {
        let (result, _) = renew(true, 403);
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("0a:0b") && err.contains("not stored"), "{err}");
    }
}
