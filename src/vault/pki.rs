//! The PKI engine: issue, sign, revoke, list, and the issue and sign wizards.

use anyhow::{Context, Result};
use colored::*;
use serde::{Deserialize, Serialize};
use std::io::IsTerminal;

use super::{VaultClient, encode_path_segment, parse_csv_list, resolve_role, sanitise_cn, truncate_upstream_error};
use crate::cert::{CertProcessOpts, parse_cert_infos_from_pem};
use crate::csr::{prompt_optional, prompt_required, prompt_secret, prompt_with_default};
use crate::secret::Secret;

// ---------------------------------------------------------------------------
// Vault PKI Response Types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct VaultPkiIssueData {
    pub certificate: String,
    pub private_key: Option<String>,
    pub private_key_type: Option<String>,
    pub issuing_ca: Option<String>,
    #[serde(default)]
    pub ca_chain: Vec<String>,
    pub serial_number: Option<String>,
    pub expiration: Option<serde_json::Value>,
}

impl Drop for VaultPkiIssueData {
    /// Wipe the issued private key from memory when this struct drops, so the
    /// freshly minted key material doesn't linger on the heap after use.
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(pk) = self.private_key.as_mut() {
            pk.zeroize();
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultCertListEntry {
    pub serial_number: String,
    pub common_name: Option<String>,
    pub not_before: String,
    pub not_after: String,
    pub status: String,
}

// ---------------------------------------------------------------------------
// Issue Certificate
// ---------------------------------------------------------------------------

pub fn issue_certificate(
    client: &VaultClient,
    mount: &str,
    role: &str,
    common_name: &str,
    alt_names: &[String],
    ip_sans: &[String],
    ttl: &str,
) -> Result<VaultPkiIssueData> {
    let mut body = serde_json::json!({
        "common_name": common_name,
        "ttl": ttl,
        "format": "pem",
    });

    if !alt_names.is_empty() {
        body["alt_names"] = serde_json::json!(alt_names.join(","));
    }
    if !ip_sans.is_empty() {
        body["ip_sans"] = serde_json::json!(ip_sans.join(","));
    }

    let path = format!("{}/issue/{}", encode_path_segment(mount), encode_path_segment(role));
    let resp = client.post(&path, &body)?;
    let data: VaultPkiIssueData =
        serde_json::from_value(resp["data"].clone()).with_context(|| "Failed to parse Vault PKI issue response")?;
    Ok(data)
}

// ---------------------------------------------------------------------------
// Sign CSR
// ---------------------------------------------------------------------------

/// Inputs for [`sign_csr`].
#[derive(Debug, Clone)]
pub struct SignRequest<'a> {
    pub mount: &'a str,
    pub role: &'a str,
    pub csr_pem: &'a str,
    pub common_name: Option<&'a str>,
    pub alt_names: &'a [String],
    pub ip_sans: &'a [String],
    pub ttl: &'a str,
}

pub fn sign_csr(client: &VaultClient, req: &SignRequest<'_>) -> Result<VaultPkiIssueData> {
    let SignRequest {
        mount,
        role,
        csr_pem,
        common_name,
        alt_names,
        ip_sans,
        ttl,
    } = *req;
    let mut body = serde_json::json!({
        "csr": csr_pem,
        "ttl": ttl,
        "format": "pem",
    });

    if let Some(cn) = common_name {
        body["common_name"] = serde_json::json!(cn);
    }
    if !alt_names.is_empty() {
        body["alt_names"] = serde_json::json!(alt_names.join(","));
    }
    if !ip_sans.is_empty() {
        body["ip_sans"] = serde_json::json!(ip_sans.join(","));
    }

    let path = format!("{}/sign/{}", encode_path_segment(mount), encode_path_segment(role));
    let resp = client.post(&path, &body)?;
    let data: VaultPkiIssueData =
        serde_json::from_value(resp["data"].clone()).with_context(|| "Failed to parse Vault PKI sign response")?;
    Ok(data)
}

// ---------------------------------------------------------------------------
// Revoke Certificate
// ---------------------------------------------------------------------------

pub fn revoke_certificate(
    client: &VaultClient,
    mount: &str,
    serial: Option<&str>,
    cert_pem: Option<&str>,
) -> Result<()> {
    let body = if let Some(serial) = serial {
        serde_json::json!({ "serial_number": serial })
    } else if let Some(cert) = cert_pem {
        serde_json::json!({ "certificate": cert })
    } else {
        return Err(anyhow::anyhow!("Either --serial or --cert-file must be provided"));
    };

    let path = format!("{}/revoke", encode_path_segment(mount));
    let resp = client.post(&path, &body)?;

    let revocation_time = resp["data"]["revocation_time"].as_i64();
    if let Some(ts) = revocation_time {
        let dt = time::OffsetDateTime::from_unix_timestamp(ts).unwrap_or(time::OffsetDateTime::now_utc());
        let formatted = dt
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| dt.to_string());
        println!("{}", "Certificate revoked successfully".green().bold());
        println!("  Revocation time: {formatted}");
    } else {
        println!("{}", "Certificate revoked successfully".green().bold());
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// List Certificates
// ---------------------------------------------------------------------------

/// Upper bound on the per certificate detail fetches `list --show-details`
/// performs. Each one is a sequential GET against Vault, so an unbounded
/// mount would turn a listing into thousands of requests on a single token.
pub const MAX_LIST_DETAIL_FETCHES: usize = 500;

/// List the certificates issued by a PKI mount.
///
/// Without `show_details` this is a single LIST request and every serial is
/// returned. With it, each serial is fetched to read its CN, validity and
/// status, up to [`MAX_LIST_DETAIL_FETCHES`] of them; the remainder are
/// returned as plain serial entries with status `not fetched`, and a note
/// of the form `truncated, N more` is written to stderr so the operator
/// knows the detail pass was capped.
pub fn list_certificates(
    client: &VaultClient,
    mount: &str,
    show_details: bool,
    expired_only: bool,
    valid_only: bool,
) -> Result<Vec<VaultCertListEntry>> {
    let path = format!("{}/certs", encode_path_segment(mount));
    let resp = client.list(&path)?;

    let serials: Vec<String> = resp["data"]["keys"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();

    if serials.is_empty() {
        println!("No certificates found in {mount}");
        return Ok(Vec::new());
    }

    if !show_details {
        let mut entries = Vec::new();
        for serial in &serials {
            entries.push(VaultCertListEntry {
                serial_number: serial.clone(),
                common_name: None,
                not_before: String::new(),
                not_after: String::new(),
                status: "unknown".to_string(),
            });
        }
        return Ok(entries);
    }

    let (detailed, remainder) = serials.split_at(serials.len().min(MAX_LIST_DETAIL_FETCHES));
    if !remainder.is_empty() {
        eprintln!(
            "{} --show-details fetched the first {} of {} certificates (truncated, {} more); \
             the rest are listed without details",
            "WARNING:".yellow().bold(),
            detailed.len(),
            serials.len(),
            remainder.len()
        );
    }

    let mut entries = Vec::new();
    for serial in detailed {
        let cert_path = format!("{}/cert/{}", encode_path_segment(mount), encode_path_segment(serial));
        match client.get(&cert_path) {
            Ok(cert_resp) => {
                if let Some(cert_pem) = cert_resp["data"]["certificate"].as_str() {
                    let opts = CertProcessOpts {
                        expired_only: false,
                        fingerprint: false,
                        extensions: false,
                    };
                    if let Ok(infos) = parse_cert_infos_from_pem(cert_pem, &opts)
                        && let Some(info) = infos.first()
                    {
                        let status = if info.is_expired {
                            "expired".to_string()
                        } else {
                            "valid".to_string()
                        };

                        // Apply filters
                        if expired_only && !info.is_expired {
                            continue;
                        }
                        if valid_only && info.is_expired {
                            continue;
                        }

                        entries.push(VaultCertListEntry {
                            serial_number: serial.clone(),
                            common_name: info.common_name.clone(),
                            not_before: info.not_before.clone(),
                            not_after: info.not_after.clone(),
                            status,
                        });
                    }
                }
            }
            Err(e) => {
                let first_line = e.to_string().lines().next().unwrap_or("unknown error").to_string();
                entries.push(VaultCertListEntry {
                    serial_number: serial.clone(),
                    common_name: None,
                    not_before: String::new(),
                    not_after: String::new(),
                    status: format!("error reading: {}", truncate_upstream_error(&first_line)),
                });
            }
        }
    }

    // Past the cap the filters cannot be applied (status is unknown), so the
    // remainder is only listed when no status filter was asked for.
    if !expired_only && !valid_only {
        for serial in remainder {
            entries.push(VaultCertListEntry {
                serial_number: serial.clone(),
                common_name: None,
                not_before: String::new(),
                not_after: String::new(),
                status: "not fetched".to_string(),
            });
        }
    }

    Ok(entries)
}

// ---------------------------------------------------------------------------
// Chain Assembly
// ---------------------------------------------------------------------------

/// Build the full PEM chain: leaf + CA chain (intermediate → root).
/// Falls back to reading CA certs directly from Vault mounts if ca_chain is empty.
pub fn build_full_chain(client: &VaultClient, leaf_cert: &str, ca_chain: &[String], mount: &str) -> String {
    let mut full_pem = leaf_cert.trim().to_string();
    full_pem.push('\n');

    if !ca_chain.is_empty() {
        for ca in ca_chain {
            let ca = ca.trim();
            if !ca.is_empty() {
                full_pem.push_str(ca);
                full_pem.push('\n');
            }
        }
    } else {
        // Fallback: read intermediate CA from mount
        let intermediate_path = format!("{}/cert/ca", encode_path_segment(mount));
        if let Ok(intermediate_pem) = client.read_pki_cert(&intermediate_path) {
            full_pem.push_str(intermediate_pem.trim());
            full_pem.push('\n');
        }
    }

    // Try to read root CA from vault_root/cert/ca
    if let Ok(root_pem) = client.read_pki_cert("vault_root/cert/ca") {
        // Only add root if it's not already in the chain
        let root_trimmed = root_pem.trim();
        if !full_pem.contains(root_trimmed) {
            full_pem.push_str(root_trimmed);
            full_pem.push('\n');
        }
    }

    full_pem
}

// ---------------------------------------------------------------------------
// Interactive Wizards
// ---------------------------------------------------------------------------

/// Answers collected by [`interactive_issue`].
#[derive(Debug, Clone)]
pub struct IssueWizardResult {
    pub mount: String,
    pub role: String,
    pub cn: String,
    pub sans: Vec<String>,
    pub ip_sans: Vec<String>,
    pub ttl: String,
    pub pfx_password: Option<Secret>,
    pub output: String,
    pub store_path: Option<String>,
}

/// Answers collected by [`interactive_sign`].
#[derive(Debug, Clone)]
pub struct SignWizardResult {
    pub mount: String,
    pub role: String,
    pub csr_file: String,
    pub cn_override: Option<String>,
    pub sans: Vec<String>,
    pub ttl: String,
    pub pfx_password: Option<Secret>,
    pub output: String,
    pub store_path: Option<String>,
}

/// Interactive wizard for issuing a certificate.
pub fn interactive_issue(client: &VaultClient) -> Result<IssueWizardResult> {
    if !std::io::stdin().is_terminal() {
        return Err(anyhow::anyhow!(
            "Interactive mode requires a terminal. Use --cn, --role, and other flags for non-interactive mode."
        ));
    }

    eprintln!("{}", "=== Vault PKI Certificate Issuance ===".bold());
    eprintln!();

    let mount = prompt_with_default("PKI mount point", "vault_intermediate")?;
    let role = resolve_role(client, None)?;
    let cn = prompt_required("Common Name (CN) [e.g., www.example.com]")?;

    eprintln!();
    let san_str = prompt_optional("Subject Alternative Names (comma-separated, press Enter to skip)")?;
    let sans: Vec<String> = parse_csv_list(san_str);

    let ip_san_str = prompt_optional("IP SANs (comma-separated, press Enter to skip)")?;
    let ip_sans: Vec<String> = parse_csv_list(ip_san_str);

    let ttl = prompt_with_default("TTL", "8760h")?;

    eprintln!();
    eprintln!("{}", "--- Output Format ---".bold());
    eprintln!("  1. PEM files (default) — cert.crt + key file");
    eprintln!("  2. PFX/PKCS12 — bundled with passphrase");
    let format_choice = prompt_with_default("Output format [1-2]", "1")?;
    let pfx_password = if format_choice == "2" {
        Some(prompt_secret("PFX passphrase")?)
    } else {
        None
    };

    let default_output = sanitise_cn(&cn);
    let output = prompt_with_default("Output file base name", &default_output)?;

    eprintln!();
    let store_str = prompt_optional("Store certificate and key in Vault KV? Enter path or press Enter to skip")?;

    Ok(IssueWizardResult {
        mount,
        role,
        cn,
        sans,
        ip_sans,
        ttl,
        pfx_password,
        output,
        store_path: store_str,
    })
}

/// Interactive wizard for signing a CSR.
pub fn interactive_sign(client: &VaultClient) -> Result<SignWizardResult> {
    if !std::io::stdin().is_terminal() {
        return Err(anyhow::anyhow!(
            "Interactive mode requires a terminal. Use --csr-file, --role, and other flags for non-interactive mode."
        ));
    }

    eprintln!("{}", "=== Vault PKI CSR Signing ===".bold());
    eprintln!();

    let mount = prompt_with_default("PKI mount point", "vault_intermediate")?;
    let role = resolve_role(client, None)?;
    let csr_file = prompt_required("CSR file path")?;

    let cn = prompt_optional("Common Name override (press Enter to use CN from CSR)")?;

    let san_str = prompt_optional("Additional SANs (comma-separated, press Enter to skip)")?;
    let sans: Vec<String> = parse_csv_list(san_str);

    let ttl = prompt_with_default("TTL", "8760h")?;

    eprintln!();
    eprintln!("{}", "--- Output Format ---".bold());
    eprintln!("  1. PEM files (default) — cert.crt file");
    eprintln!("  2. PFX/PKCS12 — bundled with passphrase (requires local private key)");
    let format_choice = prompt_with_default("Output format [1-2]", "1")?;
    let pfx_password = if format_choice == "2" {
        Some(prompt_secret("PFX passphrase")?)
    } else {
        None
    };

    let output = prompt_with_default("Output file base name", "signed-cert")?;

    let store_str = prompt_optional("Store certificate in Vault KV? Enter path or press Enter to skip")?;

    Ok(SignWizardResult {
        mount,
        role,
        csr_file,
        cn_override: cn,
        sans,
        ttl,
        pfx_password,
        output,
        store_path: store_str,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::test_support::{fake_vault, server_pair, test_client};

    #[test]
    fn test_parse_issue_response() {
        let json = serde_json::json!({
            "data": {
                "certificate": "-----BEGIN CERTIFICATE-----\nMIIC...\n-----END CERTIFICATE-----",
                "private_key": "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
                "private_key_type": "rsa",
                "issuing_ca": "-----BEGIN CERTIFICATE-----\nCA...\n-----END CERTIFICATE-----",
                "ca_chain": [
                    "-----BEGIN CERTIFICATE-----\nINTER...\n-----END CERTIFICATE-----",
                    "-----BEGIN CERTIFICATE-----\nROOT...\n-----END CERTIFICATE-----"
                ],
                "serial_number": "39:dd:2e:90:b7:23:1f:8d",
                "expiration": 1654105687
            }
        });

        let data: VaultPkiIssueData = serde_json::from_value(json["data"].clone()).unwrap();
        assert!(data.certificate.contains("BEGIN CERTIFICATE"));
        assert!(data.private_key.as_deref().unwrap().contains("BEGIN RSA PRIVATE KEY"));
        assert_eq!(data.ca_chain.len(), 2);
        assert_eq!(data.serial_number, Some("39:dd:2e:90:b7:23:1f:8d".to_string()));
    }

    #[test]
    fn test_parse_sign_response() {
        let json = serde_json::json!({
            "data": {
                "certificate": "-----BEGIN CERTIFICATE-----\nSIGNED...\n-----END CERTIFICATE-----",
                "issuing_ca": "-----BEGIN CERTIFICATE-----\nCA...\n-----END CERTIFICATE-----",
                "ca_chain": [
                    "-----BEGIN CERTIFICATE-----\nINTER...\n-----END CERTIFICATE-----"
                ],
                "serial_number": "aa:bb:cc:dd"
            }
        });

        let data: VaultPkiIssueData = serde_json::from_value(json["data"].clone()).unwrap();
        assert!(data.certificate.contains("SIGNED"));
        assert!(data.private_key.is_none());
        assert_eq!(data.ca_chain.len(), 1);
    }

    #[test]
    fn test_parse_revoke_response() {
        let json = serde_json::json!({
            "data": {
                "revocation_time": 1654105687
            }
        });
        let revocation_time = json["data"]["revocation_time"].as_i64();
        assert_eq!(revocation_time, Some(1654105687));
    }

    #[test]
    fn test_parse_list_response() {
        let json = serde_json::json!({
            "data": {
                "keys": ["39:dd:2e:90", "aa:bb:cc:dd", "11:22:33:44"]
            }
        });
        let keys: Vec<String> = json["data"]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        assert_eq!(keys.len(), 3);
    }

    #[test]
    fn test_chain_assembly_from_ca_chain() {
        let leaf = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----";
        let ca_chain = vec![
            "-----BEGIN CERTIFICATE-----\nINTERMEDIATE\n-----END CERTIFICATE-----".to_string(),
            "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----".to_string(),
        ];

        // We can't test with a real VaultClient, so test the chain ordering logic directly
        let mut full_pem = leaf.trim().to_string();
        full_pem.push('\n');
        for ca in &ca_chain {
            full_pem.push_str(ca.trim());
            full_pem.push('\n');
        }

        assert!(full_pem.starts_with("-----BEGIN CERTIFICATE-----\nLEAF"));
        assert!(full_pem.contains("INTERMEDIATE"));
        assert!(full_pem.contains("ROOT"));

        // Verify ordering: LEAF comes before INTERMEDIATE comes before ROOT
        let leaf_pos = full_pem.find("LEAF").unwrap();
        let inter_pos = full_pem.find("INTERMEDIATE").unwrap();
        let root_pos = full_pem.find("ROOT").unwrap();
        assert!(leaf_pos < inter_pos);
        assert!(inter_pos < root_pos);
    }

    #[test]
    fn test_chain_with_single_ca() {
        let leaf = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----";
        let ca_chain = vec!["-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----".to_string()];

        let mut full_pem = leaf.trim().to_string();
        full_pem.push('\n');
        for ca in &ca_chain {
            full_pem.push_str(ca.trim());
            full_pem.push('\n');
        }

        assert!(full_pem.contains("LEAF"));
        assert!(full_pem.contains("CA"));
    }

    #[test]
    fn test_chain_empty_ca() {
        let leaf = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----";
        let ca_chain: Vec<String> = vec![];

        let mut full_pem = leaf.trim().to_string();
        full_pem.push('\n');
        for ca in &ca_chain {
            full_pem.push_str(ca.trim());
            full_pem.push('\n');
        }

        assert!(full_pem.contains("LEAF"));
        // No CA certs in chain
        assert_eq!(full_pem.matches("BEGIN CERTIFICATE").count(), 1);
    }

    #[test]
    fn list_certificates_caps_the_detail_fetches() {
        let total = MAX_LIST_DETAIL_FETCHES + 7;
        let fetched = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = fetched.clone();
        let (cert, _) = server_pair();
        let addr = fake_vault(move |method, path| {
            if method == "LIST" {
                let keys: Vec<String> = (0..total).map(|i| format!("{i:02x}")).collect();
                return (200, serde_json::json!({ "data": { "keys": keys } }).to_string());
            }
            assert!(path.starts_with("/v1/pki/cert/"), "{path}");
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (200, serde_json::json!({ "data": { "certificate": cert } }).to_string())
        });
        let client = test_client(&addr);
        let entries = list_certificates(&client, "pki", true, false, false).unwrap();
        assert_eq!(
            fetched.load(std::sync::atomic::Ordering::SeqCst),
            MAX_LIST_DETAIL_FETCHES,
            "exactly the cap may be fetched"
        );
        assert_eq!(entries.len(), total, "every serial is still listed");
        assert_eq!(entries[0].status, "valid");
        assert_eq!(entries[MAX_LIST_DETAIL_FETCHES].status, "not fetched");
        assert_eq!(entries.iter().filter(|e| e.status == "not fetched").count(), 7);

        // With a status filter the unfetched remainder cannot be classified
        // and is left out rather than reported with a guessed status.
        let valid_only = list_certificates(&client, "pki", true, false, true).unwrap();
        assert_eq!(valid_only.len(), MAX_LIST_DETAIL_FETCHES);
    }
}
