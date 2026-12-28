//! The `dcert vault` commands: arguments in, one report on stdout out.

use std::path::Path;

use anyhow::Result;
use colored::*;
use dcert::cert::CertInfo;
use dcert::cli::{self, HttpProtocol, OutputFormat, exit_code};
use dcert::convert::{OnExisting, check_output_path};
use dcert::fileio::read_capped_string;
use dcert::limits::MAX_INPUT_FILE_BYTES;
use dcert::output::{PrettyDebugInfo, print_pretty, print_structured};
use dcert::vault::{self, KeyCheck, StoreOutcome};
use dcert::{errln, outln};

use crate::warn_secret_on_argv;

pub fn run_vault(args: cli::VaultArgs) -> Result<i32> {
    warn_secret_on_argv("--ldap-password", "DCERT_LDAP_PASSWORD", args.ldap_password.is_some());
    warn_secret_on_argv(
        "--approle-secret-id",
        "DCERT_APPROLE_SECRET_ID",
        args.approle_secret_id.is_some(),
    );
    let pfx_on_argv = match &args.mode {
        cli::VaultMode::Issue(a) => a.pfx_password.is_some(),
        cli::VaultMode::Sign(a) => a.pfx_password.is_some(),
        _ => false,
    };
    warn_secret_on_argv("--pfx-password", "DCERT_CERT_PASSWORD", pfx_on_argv);

    // Discover Vault token and address
    let addr = vault::vault_addr()?;
    let auth_method = args.auth_method;
    let tls = vault::VaultTlsSettings::resolve(args.vault_cacert.as_deref(), args.skip_verify);
    let token = match auth_method {
        vault::VaultAuthMethod::Ldap | vault::VaultAuthMethod::AppRole => vault::vault_authenticate(
            &addr,
            auth_method,
            &vault::VaultLogin {
                ldap_username: args.ldap_username.as_deref(),
                ldap_password: args.ldap_password.as_deref(),
                ldap_mount: &args.ldap_mount,
                approle_role_id: args.approle_role_id.as_deref(),
                approle_secret_id: args.approle_secret_id.as_deref(),
                approle_mount: &args.approle_mount,
            },
            &tls,
        )?,
        vault::VaultAuthMethod::Token => zeroize::Zeroizing::new(vault::discover_vault_token()?),
    };

    let config = vault::VaultClientConfig {
        cacert: args.vault_cacert.clone(),
        skip_verify: args.skip_verify,
        debug: args.debug,
    };

    let client = vault::VaultClient::new(&addr, &token, &config)?;

    let token_source = match auth_method {
        vault::VaultAuthMethod::Token => vault::TokenSource::infer(&token),
        method => vault::TokenSource::Login(method),
    };
    vault::print_vault_connectivity_from(&client, &addr, &token, token_source);

    match args.mode {
        cli::VaultMode::Issue(args) => run_vault_issue(&client, *args),
        cli::VaultMode::Sign(args) => run_vault_sign(&client, args),
        cli::VaultMode::Revoke(args) => run_vault_revoke(&client, args),
        cli::VaultMode::List(args) => run_vault_list(&client, args),
        cli::VaultMode::Store(args) => run_vault_store(&client, args),
        cli::VaultMode::Validate(args) => run_vault_validate(&client, args),
        cli::VaultMode::Renew(args) => run_vault_renew(&client, args),
    }
}

fn read_input(path: &str, what: &str) -> Result<String> {
    read_capped_string(Path::new(path), MAX_INPUT_FILE_BYTES, what)
}

/// The certificates as `dcert check` shows them.
fn print_certificates(certificates: &[CertInfo]) {
    print_pretty(
        certificates,
        &PrettyDebugInfo {
            hostname: None,
            conn: None,
            http_protocol: &HttpProtocol::Http1_1,
        },
    );
}

fn print_store_outcome(outcome: &StoreOutcome) {
    if !outcome.stored {
        outln!("Skipping storage.");
        return;
    }
    outln!(
        "{}",
        format!(
            "Certificate and key stored at '{}' (KV v{})",
            outcome.path, outcome.kv_version
        )
        .green()
    );
    outln!("  Format: base64 PEM certificate, unencrypted private key");
}

fn print_issued(issued: &vault::IssuedCertificate) {
    print_certificates(&issued.certificates);
    if let Some(pfx) = issued.output_files.iter().find(|f| f.ends_with(".pfx")) {
        outln!("{}", format!("PFX written to {pfx}").green());
    }
    if let Some(stored) = &issued.stored {
        print_store_outcome(stored);
    }
}

fn run_vault_issue(client: &vault::VaultClient, args: cli::VaultIssueArgs) -> Result<i32> {
    let wizard = if let Some(cn) = args.cn {
        let role = vault::resolve_role(client, args.role)?;
        let output = args.output.unwrap_or_else(|| vault::sanitise_cn(&cn));
        vault::IssueWizardResult {
            mount: args.mount,
            role,
            cn,
            sans: args.san,
            ip_sans: args.ip_san,
            ttl: args.ttl,
            pfx_password: args.pfx_password,
            output,
            store_path: args.store_path,
        }
    } else {
        vault::interactive_issue(client, &args.mount)?
    };
    let output = vault::IssuedOutput {
        mount: &wizard.mount,
        output_base: &wizard.output,
        pfx_password: wizard.pfx_password.as_deref(),
        has_key: true,
        on_existing: OnExisting::from_force(args.force),
        store_path: wizard.store_path.as_deref(),
        kv_version: args.kv_version,
    };

    let decision = output.prepare(client, args.yes)?;
    let data = vault::issue_certificate(
        client,
        &wizard.mount,
        &wizard.role,
        &wizard.cn,
        &wizard.sans,
        &wizard.ip_sans,
        &wizard.ttl,
    )?;
    let issued = vault::finish_issued_cert(client, &data, &output, decision)?;
    print_structured(args.format, &issued, || print_issued(&issued))?;
    Ok(exit_code::SUCCESS)
}

fn run_vault_sign(client: &vault::VaultClient, args: cli::VaultSignArgs) -> Result<i32> {
    let (wizard, ip_sans) = if let Some(csr_file) = args.csr_file {
        let role = vault::resolve_role(client, args.role)?;
        let output = args.output.unwrap_or_else(|| "signed-cert".to_string());
        (
            vault::SignWizardResult {
                mount: args.mount,
                role,
                csr_file,
                cn_override: args.cn,
                sans: args.san,
                ttl: args.ttl,
                pfx_password: args.pfx_password,
                output,
                store_path: args.store_path,
            },
            args.ip_san,
        )
    } else {
        (vault::interactive_sign(client, &args.mount)?, Vec::new())
    };
    let csr_pem = read_input(&wizard.csr_file, "CSR file")?;
    let output = vault::IssuedOutput {
        mount: &wizard.mount,
        output_base: &wizard.output,
        // Signing never returns a private key, so a PFX request degrades to
        // PEM output with a warning inside finish_issued_cert.
        pfx_password: wizard.pfx_password.as_deref(),
        has_key: false,
        on_existing: OnExisting::from_force(args.force),
        store_path: wizard.store_path.as_deref(),
        kv_version: args.kv_version,
    };

    let decision = output.prepare(client, args.yes)?;
    let data = vault::sign_csr(
        client,
        &vault::SignRequest {
            mount: &wizard.mount,
            role: &wizard.role,
            csr_pem: &csr_pem,
            common_name: wizard.cn_override.as_deref(),
            alt_names: &wizard.sans,
            ip_sans: &ip_sans,
            ttl: &wizard.ttl,
        },
    )?;
    let issued = vault::finish_issued_cert(client, &data, &output, decision)?;
    print_structured(args.format, &issued, || print_issued(&issued))?;
    Ok(exit_code::SUCCESS)
}

fn run_vault_revoke(client: &vault::VaultClient, args: cli::VaultRevokeArgs) -> Result<i32> {
    let cert_pem = args
        .cert_file
        .as_deref()
        .map(|path| read_input(path, "certificate file"))
        .transpose()?;
    let subject = match (&args.serial, &args.cert_file) {
        (Some(serial), _) => format!("certificate {serial}"),
        (None, Some(file)) => format!("the certificate in {file}"),
        (None, None) => anyhow::bail!("Either --serial or --cert-file must be provided"),
    };
    if !vault::confirm(
        &format!("Revoke {subject}? This cannot be undone."),
        false,
        args.yes,
        &format!("Not revoked: {subject}"),
    )? {
        let kept = vault::Revocation {
            revoked: false,
            revocation_time: None,
        };
        print_structured(args.format, &kept, || outln!("Not revoked."))?;
        return Ok(exit_code::SUCCESS);
    }

    let revocation = vault::revoke_certificate(client, &args.mount, args.serial.as_deref(), cert_pem.as_deref())?;
    print_structured(args.format, &revocation, || {
        outln!("{}", "Certificate revoked successfully".green().bold());
        if let Some(time) = &revocation.revocation_time {
            outln!("  Revocation time: {time}");
        }
    })?;
    Ok(exit_code::SUCCESS)
}

fn run_vault_list(client: &vault::VaultClient, args: cli::VaultListArgs) -> Result<i32> {
    let on_existing = OnExisting::from_force(args.force);
    if let Some(export_path) = &args.export {
        check_output_path(Path::new(export_path), on_existing)?;
    }
    let entries = vault::list_certificates(
        client,
        &args.mount,
        args.show_details,
        args.expired_only,
        args.valid_only,
    )?;
    let pretty = matches!(args.format, OutputFormat::Pretty);
    if pretty && entries.is_empty() {
        outln!("No certificates found in {}", args.mount);
    }

    // Export to file if requested
    if let Some(export_path) = &args.export {
        vault::export_cert_list(&entries, export_path, on_existing)?;
        let exported = serde_json::json!({ "exported_to": export_path, "count": entries.len() });
        print_structured(args.format, &exported, || {
            outln!("Certificate list exported to {export_path}");
        })?;
        return Ok(exit_code::SUCCESS);
    }

    print_structured(args.format, &entries, || {
        outln!("{} {} certificates", "Vault PKI:".bold(), entries.len());
        for entry in &entries {
            let status = if entry.status == "expired" {
                "EXPIRED".red().to_string()
            } else {
                entry.status.green().to_string()
            };
            let cn = entry.common_name.as_deref().unwrap_or("(unknown)");
            outln!("  {} [{}] {}", entry.serial_number, status, cn);
            if !entry.not_after.is_empty() {
                outln!("    Not After: {}", entry.not_after);
            }
        }
    })?;

    Ok(exit_code::SUCCESS)
}

fn run_vault_store(client: &vault::VaultClient, args: cli::VaultStoreArgs) -> Result<i32> {
    let cert_pem = read_input(&args.cert_file, "certificate file")?;
    let key_pem = zeroize::Zeroizing::new(read_input(&args.key_file, "key file")?);

    let decision = vault::decide_kv_write(client, &args.path, args.kv_version, args.yes)?;
    let outcome = vault::kv_store(
        client,
        &vault::StoreRequest {
            kv_path: &args.path,
            kv_version: args.kv_version,
            cert_pem: &cert_pem,
            key_pem: &key_pem,
            cert_key_name: &args.cert_key,
            key_key_name: &args.key_key,
        },
        decision,
    )?;
    print_structured(args.format, &outcome, || print_store_outcome(&outcome))?;
    Ok(exit_code::SUCCESS)
}

fn run_vault_validate(client: &vault::VaultClient, args: cli::VaultValidateArgs) -> Result<i32> {
    let stored = vault::validate_from_kv(client, &args.path, &args.cert_key, &args.key_key, args.kv_version)?;
    print_structured(args.format, &stored, || {
        outln!(
            "{}",
            format!("=== Certificate from Vault KV: {} ===", stored.path).bold()
        );
        outln!();
        print_certificates(&stored.certificates);
        let label = "Key verification:".bold();
        match stored.private_key {
            KeyCheck::Matches => outln!("  {label} {}", "Private key matches certificate".green().bold()),
            KeyCheck::DoesNotMatch => {
                outln!("  {label} {}", "Private key does NOT match certificate".red().bold());
            }
            KeyCheck::NotFound => outln!(
                "  {} '{}' key not found — skipping key verification",
                "Note:".cyan().bold(),
                args.key_key
            ),
            KeyCheck::Unreadable => errln!(
                "  {label} Failed to verify key: {}",
                stored.key_error.as_deref().unwrap_or("unknown error")
            ),
        }
    })?;
    Ok(exit_code::SUCCESS)
}

fn run_vault_renew(client: &vault::VaultClient, args: cli::VaultRenewArgs) -> Result<i32> {
    let role = vault::resolve_role(client, args.role)?;
    let renewal = vault::renew_certificate(
        client,
        &vault::RenewRequest {
            kv_path: &args.path,
            mount: &args.mount,
            role: &role,
            ttl: &args.ttl,
            cert_key_name: &args.cert_key,
            key_key_name: &args.key_key,
            kv_version: args.kv_version,
            san_overrides: &args.san,
            ip_san_overrides: &args.ip_san,
        },
        args.yes,
    )?;
    print_structured(args.format, &renewal, || print_renewal(&renewal))?;
    Ok(exit_code::SUCCESS)
}

fn print_renewal(renewal: &vault::Renewal) {
    let previous = &renewal.previous;
    let names = |prefix: &str| -> Vec<String> {
        previous
            .subject_alternative_names
            .iter()
            .filter_map(|san| san.strip_prefix(prefix).map(ToString::to_string))
            .collect()
    };
    outln!("{}", "=== Certificate Renewal ===".bold());
    outln!();
    outln!("{}", "Current certificate:".bold());
    outln!(
        "  Common Name  : {}",
        dcert::debug::display_safe(previous.common_name.as_deref().unwrap_or("(none)"))
    );
    for (label, prefix) in [("SANs         ", "DNS:"), ("IP SANs      ", "IP:")] {
        let names = names(prefix);
        if !names.is_empty() {
            outln!("  {label}: {}", dcert::debug::display_safe_list(&names));
        }
    }
    outln!("  Issuer       : {}", dcert::debug::display_safe(&previous.issuer));
    outln!("  Not After    : {}", previous.not_after);
    let status = if previous.is_expired {
        "EXPIRED".red()
    } else {
        "valid".green()
    };
    outln!("  Status       : {status}");
    outln!();
    if !renewal.renewed {
        outln!("Renewal cancelled.");
        return;
    }
    outln!("{}", "New certificate:".bold());
    print_certificates(&renewal.certificates);
    outln!(
        "{}",
        format!(
            "Certificate and key successfully renewed and stored at '{}'",
            renewal.path
        )
        .green()
        .bold()
    );
}
