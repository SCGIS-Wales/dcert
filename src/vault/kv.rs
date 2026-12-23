//! KV secrets: store, read, validate and renew.

use anyhow::{Context, Result};
use colored::*;
use std::io::IsTerminal;

use super::{VaultClient, build_full_chain, display_certificate, encode_path_segment, issue_certificate};
use crate::cert::{CertProcessOpts, parse_cert_infos_from_pem};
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

/// Store certificate and key in Vault KV.
pub fn kv_store(
    client: &VaultClient,
    kv_path: &str,
    cert_pem: &str,
    key_pem: &str,
    cert_key_name: &str,
    key_key_name: &str,
    kv_version: u8,
) -> Result<()> {
    let api_path = kv_api_path(kv_path, kv_version)?;

    // Check if secret already exists
    let exists = client.get_optional(&api_path)?.is_some();
    if exists {
        eprintln!(
            "{} Secret already exists at path '{}'.",
            "WARNING:".yellow().bold(),
            kv_path
        );
        // Overwriting needs a deliberate answer from a person. With piped
        // stdin the queued bytes are not that answer, so refuse outright.
        if !std::io::stdin().is_terminal() {
            return Err(anyhow::anyhow!(
                "A secret already exists at '{kv_path}' and stdin is not a terminal, so the overwrite cannot be confirmed. \
                 Nothing was stored. Run interactively to confirm, or store at a path that is not in use."
            ));
        }
        let overwrite = prompt_with_default("Overwrite? [Y/n]", "Y")?;
        if overwrite.to_lowercase().starts_with('n') {
            println!("Skipping storage.");
            return Ok(());
        }
    }

    let body = kv_write_body(kv_version, cert_key_name, cert_pem, key_key_name, key_pem);

    client.post(&api_path, &body)?;

    println!(
        "{}",
        format!("Certificate and key stored at '{kv_path}' (KV v{kv_version})").green()
    );
    println!("  Format: base64 PEM certificate, unencrypted private key");

    Ok(())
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

pub fn validate_from_kv(
    client: &VaultClient,
    kv_path: &str,
    cert_key_name: &str,
    key_key_name: &str,
    kv_version: u8,
) -> Result<()> {
    let (cert_pem, key_pem) = kv_read_cert_key(client, kv_path, cert_key_name, key_key_name, kv_version)?;

    println!("{}", format!("=== Certificate from Vault KV: {kv_path} ===").bold());
    println!();

    display_certificate(&cert_pem);

    // If we have a private key, verify it matches
    if let Some(ref key) = key_pem {
        match crate::cert::key_matches_cert_pem(key.as_bytes(), cert_pem.as_bytes()) {
            Ok(result) => {
                if result.matches {
                    println!(
                        "  {} {}",
                        "Key verification:".bold(),
                        "Private key matches certificate".green().bold()
                    );
                } else {
                    println!(
                        "  {} {}",
                        "Key verification:".bold(),
                        "Private key does NOT match certificate".red().bold()
                    );
                }
            }
            Err(e) => {
                eprintln!("  {} Failed to verify key: {}", "Key verification:".bold(), e);
            }
        }
    } else {
        println!(
            "  {} '{}' key not found — skipping key verification",
            "Note:".cyan().bold(),
            key_key_name
        );
    }

    Ok(())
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

pub fn renew_certificate(client: &VaultClient, req: &RenewRequest<'_>) -> Result<()> {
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
    // Step 1: Read existing cert from KV
    println!("{}", "=== Certificate Renewal ===".bold());
    println!();
    println!("Reading existing certificate from '{kv_path}'...");

    let (cert_pem, _) = kv_read_cert_key(client, kv_path, cert_key_name, key_key_name, kv_version)?;

    // Step 2: Parse existing cert to extract CN and SANs
    let opts = CertProcessOpts {
        expired_only: false,
        fingerprint: true,
        extensions: true,
    };
    let infos = parse_cert_infos_from_pem(&cert_pem, &opts).with_context(|| "Failed to parse existing certificate")?;

    let info = infos
        .first()
        .ok_or_else(|| anyhow::anyhow!("No certificates found in the stored PEM data"))?;

    let cn = info
        .common_name
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Existing certificate has no Common Name"))?;

    // Use SAN overrides if provided, otherwise extract from existing cert
    let sans: Vec<String> = if !san_overrides.is_empty() {
        san_overrides.to_vec()
    } else {
        info.subject_alternative_names
            .iter()
            .filter_map(|san| san.strip_prefix("DNS:").map(ToString::to_string))
            .collect()
    };

    let ip_sans: Vec<String> = if !ip_san_overrides.is_empty() {
        ip_san_overrides.to_vec()
    } else {
        info.subject_alternative_names
            .iter()
            .filter_map(|san| san.strip_prefix("IP:").map(ToString::to_string))
            .collect()
    };

    // Step 3: Display current cert details
    println!();
    println!("{}", "Current certificate:".bold());
    println!("  Common Name  : {}", crate::debug::display_safe(cn));
    if !sans.is_empty() {
        println!("  SANs         : {}", crate::debug::display_safe_list(&sans));
    }
    if !ip_sans.is_empty() {
        println!("  IP SANs      : {}", crate::debug::display_safe_list(&ip_sans));
    }
    println!("  Issuer       : {}", crate::debug::display_safe(&info.issuer));
    println!("  Not After    : {}", info.not_after);
    let status = if info.is_expired {
        "EXPIRED".red().to_string()
    } else {
        "valid".green().to_string()
    };
    println!("  Status       : {status}");
    println!();

    // Step 4: Issue new certificate with same CN + SANs
    println!("Issuing new certificate from {mount}/issue/{role} ...");

    let new_data = issue_certificate(client, mount, role, cn, &sans, &ip_sans, ttl)?;

    // Step 5: Build full chain
    let full_chain = build_full_chain(client, &new_data.certificate, &new_data.ca_chain, mount);

    // Step 6: Display new cert
    println!();
    println!("{}", "New certificate:".bold());
    display_certificate(&full_chain);

    // Step 7: Warn and ask for confirmation
    println!(
        "{} This will overwrite the existing certificate and private key at '{}'.",
        "WARNING:".yellow().bold(),
        kv_path
    );
    println!("  The private key will be replaced.");
    println!("  Format: base64 PEM certificate, unencrypted private key.");

    // The overwrite needs a deliberate answer from a person; with piped
    // stdin the queued bytes are not that answer, so abort instead.
    if !std::io::stdin().is_terminal() {
        return Err(anyhow::anyhow!(
            "Renewal needs confirmation to overwrite '{kv_path}', and stdin is not a terminal. \
             The new certificate was issued but not stored; run interactively to confirm the overwrite."
        ));
    }
    let confirm = prompt_with_default("Continue? [Y/n]", "Y")?;
    if confirm.to_lowercase().starts_with('n') {
        println!("Renewal cancelled.");
        return Ok(());
    }

    // Step 8: Overwrite in Vault KV
    let key_pem = new_data
        .private_key
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Vault did not return a private key for the new certificate"))?;

    let api_path = kv_api_path(kv_path, kv_version)?;
    let body = kv_write_body(kv_version, cert_key_name, &full_chain, key_key_name, key_pem);

    client.post(&api_path, &body)?;

    println!();
    println!(
        "{}",
        format!("Certificate and key successfully renewed and stored at '{kv_path}'")
            .green()
            .bold()
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::test_support::{fake_vault, test_client};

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
        let err = kv_store(&client, "secret/certs/app", "CERT", "KEY", "cert", "key", 2)
            .unwrap_err()
            .to_string();
        assert!(err.contains("stdin is not a terminal"), "{err}");
        assert!(err.contains("secret/certs/app"), "{err}");
        assert_eq!(
            posted.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "nothing may be written when the overwrite cannot be confirmed"
        );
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
        kv_store(&client, "secret/certs/new", "CERT", "KEY", "cert", "key", 1).unwrap();
        assert_eq!(posted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn kv_store_never_sends_a_traversing_path() {
        let addr = fake_vault(|_, path| panic!("no request should be made, got {path}"));
        let client = test_client(&addr);
        let err = kv_store(&client, "secret/../sys/policies/acl/root", "C", "K", "cert", "key", 1)
            .unwrap_err()
            .to_string();
        assert!(err.contains("'..'"), "{err}");
    }
}
