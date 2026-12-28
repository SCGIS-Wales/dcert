use anyhow::{Context, Result};
use clap::{CommandFactory, FromArgMatches};
use colored::*;
use dcert::convert::OnExisting;
use dcert::{cert, cli, convert, csr, diagnose, kbref, output, term, tlsopts, trust};
use dcert::{errln, outln, warnln};
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

mod vaultcmd;
mod watch;

use cli::{CheckArgs, Cli, Command, HttpMethod, OutputFormat, exit_code};
use dcert::fileio::{read_capped, read_capped_string};
use dcert::limits::MAX_INPUT_FILE_BYTES;
use dcert::tls::ClientIdentity;
use output::{StructuredOutput, export_pem_chain, export_pem_text, output_results, print_diff, print_structured};
use tlsopts::ProbeOptions;
use watch::{
    CheckContext, CheckPass, TargetDocument, final_exit_code, print_diagnose_output_pretty, register_sigint_handler,
    run_once, run_watch,
};

/// Warn when a secret was supplied on the command line rather than through
/// its environment variable, since argv is visible to every local user.
fn warn_secret_on_argv(flag: &str, env_var: &str, provided: bool) {
    if provided && std::env::var_os(env_var).is_none() {
        warnln!(
            "{} {}",
            "WARNING:".yellow().bold(),
            format!("Secret passed via {flag} is visible in process listings. Set {env_var} instead.").yellow()
        );
    }
}

fn run_check(args: CheckArgs) -> Result<i32> {
    run_check_with_stdin(args, None)
}

fn run_check_with_stdin(mut args: CheckArgs, pre_read_stdin: Option<String>) -> Result<i32> {
    if args.schema {
        outln!("{}", serde_json::to_string_pretty(&output::check_schema())?);
        return Ok(exit_code::SUCCESS);
    }

    // Warn prominently when certificate verification is disabled
    if args.connection.no_verify {
        warnln!(
            "{} {}",
            "WARNING:".yellow().bold(),
            "TLS certificate verification is disabled (--no-verify). Connection is NOT secure.".yellow()
        );
    }

    // Validate min_tls <= max_tls ordering if both are set
    args.tls.validate()?;

    warn_secret_on_argv("--cert-password", "DCERT_CERT_PASSWORD", args.cert_password.is_some());

    // Headers from --headers-file join the --header values.
    if let Some(ref path) = args.headers_file {
        let text = read_capped_string(Path::new(path), MAX_INPUT_FILE_BYTES, "headers file")?;
        let extra = cli::parse_headers_file(&text).map_err(|e| anyhow::anyhow!("--headers-file {path}: {e}"))?;
        args.header.extend(extra);
    }

    // Resolve request body from --data or --data-file
    let body_data: Option<Vec<u8>> = if let Some(ref data) = args.data {
        Some(data.as_bytes().to_vec())
    } else if let Some(ref path) = args.data_file {
        Some(read_capped(Path::new(path), MAX_INPUT_FILE_BYTES, "data file")?)
    } else {
        None
    };

    // Auto-promote method to POST when body is provided and method is at default (GET)
    if body_data.is_some() && matches!(args.method, HttpMethod::Get) {
        args.method = HttpMethod::Post;
    }

    // Diff and watch mode compare fingerprints, so they always compute them.
    if args.diff || args.watch.is_some() {
        args.fingerprint = true;
    }

    // Resolve the TLS profile, the proxy (--proxy/--noproxy layered over the
    // standard environment variables) and the --resolve/--connect-to table
    // once per run.
    let probe_opts = ProbeOptions::new(&args.tls, &args.connection, output::client_identity(&args), args.debug)?;
    let proxy_config = &probe_opts.proxy;

    // Build the public root set once per invocation (offline by default;
    // optionally refreshed from the upstream Mozilla/CCADB bundle). Reused
    // across every target so classifying 50+ certs stays fast.
    let public_roots = trust::PublicRoots::load(
        args.refresh_public_roots,
        proxy_config,
        Duration::from_secs(args.issuer_timeout),
        args.debug,
    )?;

    // Resolve targets (support stdin via '-')
    let mut targets: Vec<String> = Vec::new();
    let mut stdin_pem: Option<String> = None;
    for t in &args.targets {
        if t == "-" {
            // Use pre-read stdin data if available, otherwise read now
            let content = if let Some(ref data) = pre_read_stdin {
                data.clone()
            } else {
                use std::io::Read as _;
                let mut buf = Vec::new();
                std::io::stdin()
                    .lock()
                    .take(MAX_INPUT_FILE_BYTES as u64 + 1)
                    .read_to_end(&mut buf)
                    .with_context(|| "Failed to read from stdin")?;
                if buf.len() > MAX_INPUT_FILE_BYTES {
                    return Err(anyhow::anyhow!(
                        "Stdin input exceeds {} MB limit",
                        MAX_INPUT_FILE_BYTES / (1024 * 1024)
                    ));
                }
                String::from_utf8_lossy(&buf).to_string()
            };

            let trimmed = content.trim();

            if trimmed.starts_with("-----BEGIN ") {
                // Stdin contains PEM data — process it directly
                stdin_pem = Some(content);
                targets.push("-".to_string());
            } else {
                // Stdin contains target names (one per line)
                for line in trimmed.lines() {
                    let line = line.trim();
                    if !line.is_empty() {
                        targets.push(line.to_string());
                    }
                }
            }
        } else {
            targets.push(t.clone());
        }
    }

    if targets.is_empty() {
        return Err(anyhow::anyhow!("No targets specified"));
    }

    // An export that cannot be written stops the run before any probe.
    if let Some(path) = args.export_pem.as_deref().filter(|p| *p != "-") {
        convert::check_output_path(Path::new(path), OnExisting::from_force(args.force))?;
    }

    // Validate diff mode
    if args.diff && targets.len() != 2 {
        return Err(anyhow::anyhow!("--diff requires exactly 2 targets"));
    }

    // Diagnostics: load the knowledge base once, and describe the probe so
    // signals about the proxy and client identity can be evaluated.
    let kb = if args.no_diagnose {
        None
    } else {
        Some(diagnose::KnowledgeBase::load(args.kb_file.as_deref().map(Path::new))?)
    };
    // The reference base explains what a CloudFront or API Gateway response
    // means; it rides along with the diagnostics pass and is skipped with it.
    let reference = if args.no_diagnose {
        None
    } else {
        Some(kbref::ReferenceBase::builtin()?)
    };
    let probe = diagnose::ProbeContext {
        proxy: Some(proxy_config),
        client_cert_supplied: args.client_cert.is_some() || args.pkcs12.is_some(),
        sni_overridden: args.tls.sni.is_some(),
        overrides: Some(&probe_opts.connect_overrides),
    };
    let ctx = CheckContext {
        args: &args,
        probe_opts: &probe_opts,
        public_roots: &public_roots,
        body: body_data.as_deref(),
        stdin_pem: stdin_pem.as_deref(),
        kb: kb.as_ref(),
        reference: reference.as_ref(),
        probe: &probe,
    };

    // Watch mode
    if let Some(interval) = args.watch {
        return run_watch(&ctx, &targets, interval);
    }

    // Normal (non-watch) mode
    let multi_target = targets.len() > 1;
    let CheckPass {
        results: mut all_results,
        diagnose_outputs,
        failures,
        mut exit_code,
    } = run_once(&ctx, &targets);

    if args.diagnose_only {
        print_structured(args.format, &diagnose_outputs, || {
            print_diagnose_output_pretty(&diagnose_outputs);
        })?;
        return Ok(exit_code);
    }

    // Diff mode
    if args.diff {
        if all_results.len() == 2 {
            // Enable fingerprint for diff comparison
            print_diff(
                &all_results[0].target,
                &all_results[0].infos,
                &all_results[1].target,
                &all_results[1].infos,
            );
        } else {
            return Err(anyhow::anyhow!("Failed to fetch both targets for diff comparison"));
        }
        return Ok(exit_code);
    }

    // `--export-pem -` puts the chain in the output itself, so it is attached
    // before anything is printed.
    if args.export_pem.as_deref() == Some("-") {
        match all_results.as_mut_slice() {
            [only] => only.pem_export = export_pem_text(&only.pem_data, args.exclude_expired)?,
            _ => warnln!("Warning: --export-pem only supported for a single target"),
        }
    }

    // Several targets in JSON or YAML: one document keyed by target.
    if multi_target && !matches!(args.format, OutputFormat::Pretty) {
        let mut map: std::collections::BTreeMap<&str, TargetDocument<'_>> = all_results
            .iter()
            .map(|r| {
                (
                    r.target.as_str(),
                    TargetDocument::Ok(Box::new(StructuredOutput::from(r))),
                )
            })
            .collect();
        for f in &failures {
            map.insert(f.target.as_str(), TargetDocument::Failed(f));
        }
        print_structured(args.format, &map, || {})?;
    } else {
        for result in &all_results {
            output_results(result, args.format, &args.http_protocol, multi_target)?;
        }
        for failure in &failures {
            print_structured(args.format, failure, || {})?;
        }
    }

    exit_code = final_exit_code(&args, &all_results, exit_code);

    // Export PEM
    if let Some(ref export_path) = args.export_pem
        && export_path != "-"
    {
        if all_results.len() == 1 {
            export_pem_chain(
                &all_results[0].pem_data,
                export_path,
                args.exclude_expired,
                OnExisting::from_force(args.force),
            )?;
        } else {
            warnln!("Warning: --export-pem only supported for a single target");
        }
    }

    // Check for empty results
    if all_results.iter().all(|r| r.infos.is_empty()) && exit_code < exit_code::ERROR {
        errln!("{}", "No valid certificates found in the input".red());
        return Ok(exit_code::ERROR);
    }

    Ok(exit_code)
}

/// Beginner primer printed by `--explain` on `create-truststore`.
const TRUSTSTORE_EXPLAIN: &str = "About truststores\n  \
- A truststore holds the CA certificates you trust (root + intermediates).\n  \
- It does NOT contain the website's own (leaf) certificate, and it never\n    \
  contains a private key.\n  \
- Java picks server identity from the keystore, and decides whether to\n    \
  trust a server's CA chain by checking against the truststore.\n  \
- To rotate CAs: add the new CA, deploy, verify, then remove the old one.\n";

/// Beginner primer printed by `--explain` on `create-keystore`.
const KEYSTORE_EXPLAIN: &str = "About keystores\n  \
- A keystore holds an identity: a private key plus the matching certificate\n    \
  (and its issuer chain).\n  \
- The leaf certificate must be FIRST in the cert PEM, followed by the\n    \
  intermediate CAs that issued it. Java needs the chain to present to\n    \
  remote clients.\n  \
- The keystore password protects the private key — keep it private.\n  \
- A keystore is NOT a truststore: that's a separate file that lists which\n    \
  CAs you trust.\n";

fn run_convert(args: cli::ConvertArgs) -> Result<i32> {
    // Warn when passwords are passed via CLI args (visible in process listing)
    match &args.mode {
        cli::ConvertMode::PfxToPem { .. } | cli::ConvertMode::PemToPfx { .. } => {
            warn_secret_on_argv("--password", "DCERT_CERT_PASSWORD", true);
        }
        cli::ConvertMode::CreateKeystore { .. } => {
            warn_secret_on_argv("--password", "DCERT_KEYSTORE_PASSWORD", true);
        }
        cli::ConvertMode::CreateTruststore { .. } => {} // truststore password is low-sensitivity
    }

    let format = args.format;
    match args.mode {
        cli::ConvertMode::PfxToPem {
            input,
            password,
            output_dir,
            force,
        } => {
            let result = convert::pfx_to_pem(&input, &password, &output_dir, OnExisting::from_force(force))?;
            output::render_convert_result(&result, format)?;
            Ok(exit_code::SUCCESS)
        }
        cli::ConvertMode::PemToPfx {
            cert,
            key,
            output,
            password,
            ca,
            force,
        } => {
            let result = convert::pem_to_pfx(
                &cert,
                &key,
                &password,
                &output,
                ca.as_deref(),
                OnExisting::from_force(force),
            )?;
            output::render_convert_result(&result, format)?;
            Ok(exit_code::SUCCESS)
        }
        cli::ConvertMode::CreateKeystore {
            cert,
            key,
            output,
            password,
            alias,
            explain,
            force,
        } => {
            if explain && matches!(format, OutputFormat::Pretty) {
                errln!("{KEYSTORE_EXPLAIN}");
            }
            let result =
                convert::create_keystore(&cert, &key, &password, &output, &alias, OnExisting::from_force(force))?;
            output::render_convert_result(&result, format)?;
            Ok(exit_code::SUCCESS)
        }
        cli::ConvertMode::CreateTruststore {
            certs,
            output,
            password,
            allow_non_ca,
            explain,
            force,
        } => {
            if explain && matches!(format, OutputFormat::Pretty) {
                errln!("{TRUSTSTORE_EXPLAIN}");
            }
            let result =
                convert::create_truststore(&certs, &password, &output, allow_non_ca, OnExisting::from_force(force))?;
            output::render_convert_result(&result, format)?;
            Ok(exit_code::SUCCESS)
        }
    }
}

/// Discover matching certificate/key pairs in a directory.
///
/// Scans for files with `.crt` or `.pem` extensions that have a corresponding `.key`
/// file with the same base name (e.g. `server.crt` + `server.key`, `app.pem` + `app.key`).
fn discover_cert_key_pairs(dir: &str) -> Result<Vec<(String, String)>> {
    let dir_path = Path::new(dir);
    if !dir_path.is_dir() {
        return Err(anyhow::anyhow!("'{dir}' is not a directory"));
    }

    let entries = std::fs::read_dir(dir_path).with_context(|| format!("Failed to read directory '{dir}'"))?;

    let mut pairs: Vec<(String, String)> = Vec::new();

    for entry in entries {
        let entry = entry?;
        let path = entry.path();

        // Skip symlinks to prevent symlink-based attacks in shared directories
        if path
            .symlink_metadata()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            continue;
        }

        // Only consider .crt and .pem files as certificate candidates
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "crt" && ext != "pem" {
            continue;
        }

        // Build the expected key path: same base name with .key extension
        let key_path = path.with_extension("key");
        // Also skip symlinked key files
        if key_path
            .symlink_metadata()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            continue;
        }
        if key_path.exists() {
            pairs.push((
                path.to_string_lossy().to_string(),
                key_path.to_string_lossy().to_string(),
            ));
        }
    }

    // Sort for deterministic output
    pairs.sort();
    Ok(pairs)
}

fn print_single_result(result: &cert::KeyMatchResult, cert_path: Option<&str>, key_path: Option<&str>) {
    if let (Some(cert), Some(key)) = (cert_path, key_path) {
        outln!("  Cert file      : {cert}");
        outln!("  Key file       : {key}");
    }
    if result.matches {
        outln!("{}", "  Key matches certificate".green().bold());
    } else {
        outln!("{}", "  Key does NOT match certificate".red().bold());
    }
    outln!("  Key type       : {}", result.key_type);
    outln!("  Key size       : {} bits", result.key_size_bits);
    outln!(
        "  Cert subject   : {}",
        dcert::debug::display_safe(&result.cert_subject)
    );
    outln!("  Cert key algo  : {}", result.cert_public_key_algorithm);
    outln!("  Cert key size  : {} bits", result.cert_public_key_size_bits);
    if !result.details.is_empty() {
        outln!("  Details        : {}", result.details);
    }
}

fn run_verify_key(args: cli::VerifyKeyArgs) -> Result<i32> {
    // verify-key compares keys; it reports nothing about the handshake.
    if args.tls.pq_probe || args.tls.cipher_notation.is_some() {
        return Err(anyhow::anyhow!(
            "--pq-probe and --cipher-notation describe the handshake and apply to `dcert check` only"
        ));
    }
    if args.connection.no_verify {
        warnln!(
            "{} {}",
            "WARNING:".yellow().bold(),
            "TLS certificate verification is disabled (--no-verify). Connection is NOT secure.".yellow()
        );
    }
    let probe = ProbeOptions::new(&args.tls, &args.connection, ClientIdentity::default(), args.debug)?;

    // If both target and key are provided, run single-pair verification
    if let (Some(target), Some(key)) = (&args.target, &args.key) {
        let result = cert::verify_key_matches_cert(key, target, &probe)?;

        print_structured(args.format, &result, || print_single_result(&result, None, None))?;

        return if result.matches {
            Ok(exit_code::SUCCESS)
        } else {
            Ok(exit_code::KEY_MISMATCH)
        };
    }

    // If only one of target/key is provided, that's an error
    if args.target.is_some() || args.key.is_some() {
        return Err(anyhow::anyhow!(
            "Both target and --key must be provided together, or omit both to auto-discover cert/key pairs in the directory"
        ));
    }

    // Auto-discovery mode: scan directory for matching cert/key pairs
    let pairs = discover_cert_key_pairs(&args.dir)?;
    if pairs.is_empty() {
        return Err(anyhow::anyhow!(
            "No matching cert/key pairs found in '{}'. \
             Looking for .crt/.pem files with a matching .key file (same base name, e.g. server.crt + server.key)",
            args.dir
        ));
    }

    errln!("Found {} cert/key pair(s) in '{}'", pairs.len(), args.dir);

    /// One discovered pair's result, with the files it came from.
    #[derive(serde::Serialize)]
    struct PairResult<'a> {
        #[serde(flatten)]
        result: cert::KeyMatchResult,
        cert_file: &'a str,
        key_file: &'a str,
    }

    let mut exit_code = exit_code::SUCCESS;
    let mut all_results: Vec<PairResult<'_>> = Vec::new();

    for (cert_path, key_path) in &pairs {
        match cert::verify_key_matches_cert(key_path, cert_path, &probe) {
            Ok(result) => {
                if !result.matches && exit_code < exit_code::KEY_MISMATCH {
                    exit_code = exit_code::KEY_MISMATCH;
                }
                all_results.push(PairResult {
                    result,
                    cert_file: cert_path,
                    key_file: key_path,
                });
            }
            Err(e) => {
                errln!(
                    "{} {} + {}: {}",
                    "Error:".red().bold(),
                    cert_path,
                    key_path,
                    format_args!("{e:#}")
                );
                if exit_code < exit_code::ERROR {
                    exit_code = exit_code::ERROR;
                }
            }
        }
    }

    print_structured(args.format, &all_results, || {
        for pair in &all_results {
            if pairs.len() > 1 {
                outln!("---");
            }
            print_single_result(&pair.result, Some(pair.cert_file), Some(pair.key_file));
        }
    })?;

    Ok(exit_code)
}

fn run_csr(args: cli::CsrArgs) -> Result<i32> {
    match args.mode {
        cli::CsrMode::Create(create_args) => run_csr_create(*create_args),
        cli::CsrMode::Validate(validate_args) => run_csr_validate(validate_args),
    }
}

fn run_csr_create(args: cli::CsrCreateArgs) -> Result<i32> {
    use csr::{CsrCreateOptions, CsrSubject, KeyAlgorithm};

    let key_algo = match args.key_algo {
        cli::KeyAlgorithmArg::Rsa4096 => KeyAlgorithm::Rsa4096,
        cli::KeyAlgorithmArg::Rsa2048 => KeyAlgorithm::Rsa2048,
        cli::KeyAlgorithmArg::EcdsaP256 => KeyAlgorithm::EcdsaP256,
        cli::KeyAlgorithmArg::EcdsaP384 => KeyAlgorithm::EcdsaP384,
        cli::KeyAlgorithmArg::Ed25519 => KeyAlgorithm::Ed25519,
    };

    // If no CN is provided, enter interactive mode
    let (opts, csr_path, key_path) = if let Some(cn) = args.cn {
        // Build SANs — auto-add CN as DNS SAN if no SANs provided
        let mut sans = args.san;
        if sans.is_empty() {
            sans.push(format!("DNS:{cn}"));
        }

        // Validate key password requirement
        if args.encrypt_key && args.key_password.is_none() {
            return Err(anyhow::anyhow!("--key-password is required when --encrypt-key is set"));
        }

        // Determine output paths
        let base = csr::sanitise_cn(&cn);
        let csr_path = args.csr_out.unwrap_or_else(|| format!("{base}.csr"));
        let key_path = args.key_out.unwrap_or_else(|| format!("{base}.key"));

        let subject = CsrSubject {
            common_name: cn,
            organization: args.org,
            organizational_units: args.ou,
            country: args.country,
            state: args.state,
            locality: args.locality,
            email: args.email,
        };

        let opts = CsrCreateOptions {
            subject,
            san: sans,
            key_algo,
            encrypt_key: args.encrypt_key,
            key_password: args.key_password,
        };

        (opts, csr_path, key_path)
    } else {
        csr::interactive_create()?
    };

    // Warn about OU deprecation for public CAs
    if !opts.subject.organizational_units.is_empty() {
        warnln!(
            "{} {}",
            "NOTE:".cyan().bold(),
            "OU fields are deprecated for publicly-trusted certificates (CA/B Forum, Sep 2022). \
             For internal/private PKI, OU with metadata identifiers (e.g., AppId:xxx) is valid."
                .cyan()
        );
    }

    warn_secret_on_argv(
        "--key-password",
        "DCERT_KEY_PASSWORD",
        opts.encrypt_key && opts.key_password.is_some(),
    );

    let result = csr::create_csr(&opts, &csr_path, &key_path, OnExisting::from_force(args.force))?;

    print_structured(args.format, &result, || {
        outln!("{}", "CSR created successfully".green().bold());
        outln!("  CSR file          : {}", result.csr_file);
        outln!("  Key file          : {}", result.key_file);
        outln!("  Key algorithm     : {}", result.key_algorithm);
        outln!("  Key size          : {} bits", result.key_size_bits);
        outln!("  Signature algo    : {}", result.signature_algorithm);
        outln!("  Subject           : {}", dcert::debug::display_safe(&result.subject));
        if !result.sans.is_empty() {
            outln!(
                "  SANs              : {}",
                dcert::debug::display_safe_list(&result.sans)
            );
        }
        outln!(
            "  Key encrypted     : {}",
            if result.key_encrypted { "yes" } else { "no" }
        );
    })?;

    Ok(exit_code::SUCCESS)
}

fn run_csr_validate(args: cli::CsrValidateArgs) -> Result<i32> {
    let pem_data = read_capped_string(Path::new(&args.csr_file), MAX_INPUT_FILE_BYTES, "CSR file")?;

    let result = csr::validate_csr(&pem_data)?;

    print_structured(args.format, &result, || print_csr_validation_pretty(&result))?;

    if !result.compliant {
        return Ok(exit_code::ERROR);
    }

    if args.warnings_as_errors && result.findings.iter().any(|f| f.severity == csr::Severity::Warning) {
        warnln!(
            "{} {}",
            "WARNING:".yellow().bold(),
            "Strict mode: warnings treated as errors".yellow()
        );
        return Ok(exit_code::EXPIRY_WARNING);
    }

    Ok(exit_code::SUCCESS)
}

fn print_csr_validation_pretty(result: &csr::CsrValidationResult) {
    outln!("{}", "=== CSR Validation Report ===".bold());
    outln!();

    outln!("{}", "Subject:".bold());
    let subject = &result.subject;
    let rows: [(&str, Option<&str>); 6] = [
        ("Common Name   ", subject.common_name.as_deref()),
        ("Organization  ", subject.organization.as_deref()),
        ("Country       ", subject.country.as_deref()),
        ("State         ", subject.state.as_deref()),
        ("Locality      ", subject.locality.as_deref()),
        ("Email         ", subject.email.as_deref()),
    ];
    for (label, value) in rows {
        if let Some(v) = value {
            outln!("  {label} : {}", dcert::debug::display_safe(v));
        }
    }
    for ou in &subject.organizational_units {
        outln!("  Org Unit       : {}", dcert::debug::display_safe(ou));
    }
    outln!();

    outln!("{}", "Public Key:".bold());
    outln!("  Algorithm      : {}", result.public_key_algorithm);
    outln!("  Size           : {} bits", result.public_key_size_bits);
    outln!("  Signature algo : {}", result.signature_algorithm);
    outln!();

    if !result.subject_alternative_names.is_empty() {
        outln!("{}", "Subject Alternative Names:".bold());
        for san in &result.subject_alternative_names {
            outln!("  {}", dcert::debug::display_safe(san));
        }
        outln!();
    }

    outln!("{}", "Compliance Findings:".bold());
    output::print_findings(&result.findings, "  ");
    outln!();

    if result.compliant {
        outln!("{}", "Result: COMPLIANT".green().bold());
    } else {
        outln!("{}", "Result: NON-COMPLIANT".red().bold());
    }
}

/// Parse the command line, with `check` filled in where it was left out.
/// A usage error, `--help` and `--version` end the process here.
fn parse_args(args: Vec<OsString>) -> Cli {
    let lone_word = cli::first_argument(&args)
        .and_then(|at| args[at].to_str())
        .filter(|a| cli::looks_like_hostname(a))
        .map(str::to_string);
    // clap prints its errors before the parsed `--color` is known.
    let no_colour = args
        .windows(2)
        .any(|w| w[0] == "--color=never" || (w[0] == "--color" && w[1] == "never"));
    let mut command = Cli::command();
    if no_colour {
        command = command.color(clap::ColorChoice::Never);
    }
    let parsed = command
        .try_get_matches_from(cli::default_to_check(args))
        .and_then(|m| Cli::from_arg_matches(&m));
    match parsed {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            if e.kind() == clap::error::ErrorKind::InvalidSubcommand
                && let Some(word) = lone_word
            {
                errln!("\nTo check a host named '{word}', run: dcert check {word}");
            }
            std::process::exit(e.exit_code());
        }
    }
}

fn run(command: Command) -> Result<i32> {
    match command {
        Command::Check(args) => run_check(*args),
        Command::Convert(args) => run_convert(args),
        Command::VerifyKey(args) => run_verify_key(*args),
        Command::Csr(args) => run_csr(args),
        Command::Vault(args) => vaultcmd::run_vault(*args),
        Command::Diagnose(mut args) => {
            args.diagnose_only = true;
            run_check(*args)
        }
        Command::Kb(args) => run_kb(args),
        Command::Ciphers(args) => run_ciphers(args),
        Command::TlsScan(args) => run_tls_scan(*args),
        Command::Policy(args) => run_policy(args),
        Command::Completions { shell } => {
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "dcert", &mut script);
            dcert::out!("{}", String::from_utf8_lossy(&script));
            Ok(exit_code::SUCCESS)
        }
        Command::Man { command } => run_man(&command),
    }
}

/// `dcert man`: the manual page of the tool, or of one command.
fn run_man(path: &[String]) -> Result<i32> {
    let mut root = Cli::command();
    root.build();
    let mut command = &root;
    for name in path {
        command = command
            .find_subcommand(name)
            .ok_or_else(|| anyhow::anyhow!("no command '{}'; see `dcert --help`", path.join(" ")))?;
    }
    let mut page = Vec::new();
    clap_mangen::Man::new(command.clone()).render(&mut page)?;
    dcert::out!("{}", String::from_utf8_lossy(&page));
    Ok(exit_code::SUCCESS)
}

/// `dcert policy`: list, show and describe the TLS policy catalogue.
fn run_policy(args: cli::PolicyArgs) -> Result<i32> {
    use dcert::tlspolicy::{PolicyCatalogue, TlsPolicy};
    let catalogue = PolicyCatalogue::builtin()?;
    match args.mode {
        cli::PolicyMode::List { provider, format } => {
            let policies: Vec<&TlsPolicy> = catalogue.by_provider(provider).collect();
            print_structured(format, &policies, || {
                outln!("{} policies", policies.len());
                for p in &policies {
                    let mut tags: Vec<&str> = Vec::new();
                    if p.post_quantum {
                        tags.push("PQ");
                    }
                    if p.fips {
                        tags.push("FIPS");
                    }
                    outln!(
                        "  {:<16} {:<52} TLS {:<15} {}",
                        p.provider.label(),
                        p.id,
                        p.protocols.join(", "),
                        tags.join(" ")
                    );
                }
            })?;
            Ok(exit_code::SUCCESS)
        }
        cli::PolicyMode::Show { id, provider, format } => {
            let found = catalogue.find(&id, provider);
            if found.is_empty() {
                return Err(anyhow::anyhow!(
                    "no catalogued TLS policy named '{id}'; `dcert policy list` shows them"
                ));
            }
            print_structured(format, &found, || {
                for p in &found {
                    print_policy_pretty(p);
                }
            })?;
            Ok(exit_code::SUCCESS)
        }
        cli::PolicyMode::Schema => {
            outln!("{}", serde_json::to_string_pretty(&PolicyCatalogue::json_schema())?);
            Ok(exit_code::SUCCESS)
        }
        cli::PolicyMode::Test(args) => run_policy_test(*args),
    }
}

/// `dcert policy test`: one policy against the endpoint, or `--identify`.
fn run_policy_test(args: cli::PolicyTestArgs) -> Result<i32> {
    use dcert::tlspolicy::conformance::{self, Outcome, PolicyReport, Verdict};
    use dcert::tlspolicy::{PolicyCatalogue, TlsPolicy};
    let catalogue = PolicyCatalogue::builtin()?;
    let chosen: Option<&TlsPolicy> =
        match args.policy.as_deref() {
            Some(id) => Some(catalogue.find(id, args.provider).into_iter().next().ok_or_else(|| {
                anyhow::anyhow!("no catalogued TLS policy named '{id}'; `dcert policy list` shows them")
            })?),
            None => None,
        };
    let tls = tlsopts::TlsOptions {
        sni: args.sni.clone(),
        starttls: args.starttls,
        allow_legacy_tls: args.allow_legacy_tls,
        ..Default::default()
    };
    let probe = ProbeOptions::new(&tls, &args.connection, args.identity.identity(), args.debug)?;
    let (host, port, transport) = probe_target(&args.target, args.starttls)?;
    let request = dcert::tls::PqProbeRequest {
        host: &host,
        port,
        transport,
        proxy_config: Some(&probe.proxy),
        identity: args.identity.identity(),
        alpn: None,
    };
    let versions = conformance::versions_or_all(&args.versions);
    let targets: Vec<&TlsPolicy> = match chosen {
        Some(p) => vec![p],
        None => catalogue.policies.iter().collect(),
    };
    let plan = conformance::plan_for(
        &targets,
        catalogue,
        &versions,
        args.allow_legacy_tls,
        dcert::limits::SCAN_CONCURRENCY,
    );
    let observation = conformance::observe(&request, &probe.tls_probe(), &plan);
    if !observation
        .versions
        .values()
        .any(|p| matches!(p, conformance::Probe::Accepted { .. }))
    {
        let why = observation
            .versions
            .values()
            .find_map(|p| match p {
                conformance::Probe::Rejected { alert } => Some(alert.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "no version could be tested".to_string());
        return Err(anyhow::anyhow!(
            "{}: no protocol version was accepted ({why})",
            args.target
        ));
    }

    #[derive(serde::Serialize)]
    struct Single<'a> {
        target: &'a str,
        versions: Vec<&'static str>,
        handshakes: usize,
        #[serde(flatten)]
        report: &'a PolicyReport,
    }
    #[derive(serde::Serialize)]
    struct Candidate<'a> {
        policy: &'a str,
        provider: dcert::tlspolicy::PolicyProvider,
        verdict: Verdict,
        failed: usize,
        not_testable: usize,
        deviations: &'a [String],
    }
    #[derive(serde::Serialize)]
    struct Identified<'a> {
        target: &'a str,
        versions: Vec<&'static str>,
        handshakes: usize,
        best_fit: Vec<String>,
        candidates: Vec<Candidate<'a>>,
        best: &'a PolicyReport,
    }

    let version_names: Vec<&'static str> = versions.iter().map(|v| v.number()).collect();
    match chosen {
        Some(policy) => {
            let report = conformance::evaluate(policy, &observation, &versions, catalogue);
            let output = Single {
                target: &args.target,
                versions: version_names,
                handshakes: observation.handshakes,
                report: &report,
            };
            print_structured(args.format, &output, || {
                print_policy_report(&args.target, &report, observation.handshakes);
            })?;
            Ok(match report.verdict {
                Verdict::Conformant => exit_code::SUCCESS,
                Verdict::NonConformant => exit_code::POLICY_NON_CONFORMANT,
                Verdict::Inconclusive if args.strict => exit_code::POLICY_INCONCLUSIVE,
                Verdict::Inconclusive => exit_code::SUCCESS,
            })
        }
        None => {
            let ranked = conformance::rank(&observation, &versions, catalogue);
            let best = &ranked[0];
            let best_fit: Vec<String> = ranked
                .iter()
                .take_while(|r| r.rank_key() == best.rank_key())
                .map(|r| format!("{} ({})", r.policy, r.provider.label()))
                .collect();
            let candidates: Vec<Candidate<'_>> = ranked
                .iter()
                .take(best_fit.len().max(5) + 3)
                .map(|r| Candidate {
                    policy: &r.policy,
                    provider: r.provider,
                    verdict: r.verdict,
                    failed: r.count(Outcome::Fail),
                    not_testable: r.count(Outcome::NotTestable),
                    deviations: &r.deviations,
                })
                .collect();
            let output = Identified {
                target: &args.target,
                versions: version_names,
                handshakes: observation.handshakes,
                best_fit,
                candidates,
                best,
            };
            print_structured(args.format, &output, || {
                outln!(
                    "{} {} ({} handshakes)",
                    "Closest TLS policies for".bold(),
                    args.target,
                    observation.handshakes
                );
                for c in &output.candidates {
                    let mark = if c.failed == 0 {
                        "match".green()
                    } else {
                        format!("{} deviations", c.failed).yellow()
                    };
                    outln!("  {:<52} {:<16} {mark}", c.policy, c.provider.label());
                    for d in c.deviations.iter().take(3) {
                        outln!("      {d}");
                    }
                }
            })?;
            Ok(exit_code::SUCCESS)
        }
    }
}

/// Pretty output of a policy test: verdict, deviations, then every check.
fn print_policy_report(target: &str, report: &dcert::tlspolicy::conformance::PolicyReport, handshakes: usize) {
    use dcert::tlspolicy::conformance::{Outcome, Verdict};
    let verdict = match report.verdict {
        Verdict::Conformant => "CONFORMANT".green().bold(),
        Verdict::NonConformant => "NON CONFORMANT".red().bold(),
        Verdict::Inconclusive => "INCONCLUSIVE".yellow().bold(),
    };
    outln!(
        "{} against {} ({}): {verdict}",
        target.bold(),
        report.policy,
        report.provider.label()
    );
    let keys: Vec<String> = report
        .key_types
        .iter()
        .map(|k| format!("{k:?}").to_uppercase())
        .collect();
    outln!(
        "  Certificates: {}   Handshakes: {handshakes}",
        if keys.is_empty() {
            "unknown".to_string()
        } else {
            keys.join(" and ")
        }
    );
    if !report.deviations.is_empty() {
        outln!("  Deviations:");
        for d in &report.deviations {
            outln!("    {} {d}", "FAIL".red());
        }
    }
    outln!("  Checks:");
    for c in &report.checks {
        let badge = match c.outcome {
            Outcome::Pass => "PASS".green(),
            Outcome::Fail => "FAIL".red(),
            Outcome::NotTestable => "N/T ".yellow(),
            Outcome::NotApplicable => "N/A ".normal(),
        };
        let subject = c
            .cipher
            .as_ref()
            .map_or_else(|| c.subject.clone(), dcert::ciphers::NegotiatedCipher::display);
        let expected = match c.expected {
            dcert::tlspolicy::conformance::Expected::Accept => "accept",
            dcert::tlspolicy::conformance::Expected::Reject => "reject",
        };
        outln!(
            "    {badge} {:<16} {}: expected {expected}, observed {}{}",
            format!("{:?}", c.kind),
            dcert::debug::display_safe(&subject),
            c.observed,
            if c.evidence.is_empty() {
                String::new()
            } else {
                format!(" ({})", c.evidence)
            }
        );
    }
}

/// One policy, with each suite in every notation.
fn print_policy_pretty(p: &dcert::tlspolicy::TlsPolicy) {
    outln!("{} ({})", p.id.bold(), p.provider.label());
    outln!("  Protocols : TLS {}", p.protocols.join(", TLS "));
    let suite_line = |name: &str| match dcert::ciphers::Cipher::parse(name) {
        Ok(c) => format!("{}  {:<44} {}", c.code_point(), c.iana, c.openssl.unwrap_or("-")),
        Err(_) => name.to_string(),
    };
    if !p.tls13_suites.is_empty() {
        outln!("  TLS 1.3 suites:");
        for s in &p.tls13_suites {
            outln!("    {}", suite_line(s));
        }
    }
    if !p.tls12_ciphers.is_empty() {
        outln!("  TLS 1.2 ciphers:");
        for s in &p.tls12_ciphers {
            outln!("    {}", suite_line(s));
        }
    }
    let mut groups = p.groups.join(", ");
    if p.unspecified_classical {
        groups = if groups.is_empty() {
            "not listed by the provider".to_string()
        } else {
            format!("{groups}, plus classical groups the provider does not list")
        };
    }
    outln!("  Groups    : {groups}");
    outln!("  FIPS      : {}", if p.fips { "yes" } else { "no" });
    outln!("  Post quantum: {}", if p.post_quantum { "yes" } else { "no" });
    if !p.default_for.is_empty() {
        outln!("  Default for: {}", p.default_for.join(", "));
    }
    if let Some(notes) = &p.notes {
        outln!("  Notes     : {notes}");
    }
    outln!("  Source    : {} (retrieved {})", p.source_url, p.retrieved);
}

/// Host, port and transport of a probe target: an HTTPS URL, or
/// `host[:port]` with STARTTLS.
fn probe_target(
    target: &str,
    starttls: Option<cli::StarttlsProtocol>,
) -> Result<(String, u16, dcert::tls::ProbeTransport)> {
    use dcert::tls::ProbeTransport;
    Ok(match starttls {
        Some(protocol) => {
            let (host, port) = output::starttls_host_port(target, protocol.default_port());
            (host, port, ProbeTransport::Starttls(protocol))
        }
        None => {
            let url = url::Url::parse(target)
                .ok()
                .filter(|u| u.scheme() == "https")
                .ok_or_else(|| anyhow::anyhow!("expected an HTTPS URL or hostname, got '{target}'"))?;
            let host = url
                .host_str()
                .ok_or_else(|| anyhow::anyhow!("'{target}' has no host"))?
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            (host, url.port().unwrap_or(443), ProbeTransport::Tls)
        }
    })
}

/// `dcert tls-scan`: enumerate versions, suites and groups.
fn run_tls_scan(args: cli::TlsScanArgs) -> Result<i32> {
    use dcert::tls::PqProbeRequest;
    let tls = tlsopts::TlsOptions {
        sni: args.sni.clone(),
        starttls: args.starttls,
        allow_legacy_tls: args.allow_legacy_tls,
        ..Default::default()
    };
    let probe = ProbeOptions::new(&tls, &args.connection, ClientIdentity::default(), args.debug)?;
    let (host, port, transport) = probe_target(&args.target, args.starttls)?;
    let request = PqProbeRequest {
        host: &host,
        port,
        transport,
        proxy_config: Some(&probe.proxy),
        identity: ClientIdentity::default(),
        alpn: None,
    };
    let limits = dcert::tlsscan::ScanLimits {
        allow_legacy_tls: args.allow_legacy_tls,
        max_handshakes: usize::try_from(args.max_handshakes).unwrap_or(usize::MAX),
        concurrency: dcert::limits::SCAN_CONCURRENCY,
    };
    let report = dcert::tlsscan::scan(&args.target, &request, &probe.tls_probe(), limits);
    print_structured(args.format, &report, || print_scan_pretty(&report))?;
    Ok(if report.reachable() {
        exit_code::SUCCESS
    } else {
        exit_code::ERROR
    })
}

/// Pretty output of a scan: versions, accepted suites, groups.
fn print_scan_pretty(report: &dcert::tlsscan::ScanReport) {
    use dcert::tlsscan::GroupStatus;
    outln!(
        "{} {} ({} of at most {} handshakes)",
        "TLS scan of".bold(),
        report.target,
        report.handshakes,
        report.max_handshakes
    );
    for v in &report.versions {
        if !v.accepted {
            let why = v.alert.as_deref().unwrap_or("refused");
            outln!("  TLS {:<4} {} ({why})", v.version, "rejected".red());
            continue;
        }
        outln!("  TLS {:<4} {}", v.version, "accepted".green());
        for c in v.ciphers.iter().filter(|c| c.accepted) {
            let code = c.cipher.code.map(|n| format!("0x{n:04X}")).unwrap_or_default();
            outln!(
                "    {code:<7} {:<48} {:<32} {:<12} {}",
                c.cipher.iana.as_deref().unwrap_or("-"),
                c.cipher.openssl,
                c.group.as_deref().unwrap_or("-"),
                c.leaf_key.as_deref().unwrap_or("-")
            );
        }
        let rejected = v.ciphers.iter().filter(|c| !c.accepted).count();
        if rejected > 0 {
            outln!("    {rejected} other suites offered and refused");
        }
    }
    if let Some(version) = report.groups_version {
        let list = |status: GroupStatus| {
            report
                .groups
                .iter()
                .filter(|g| g.status == status)
                .map(|g| g.group)
                .collect::<Vec<_>>()
                .join(", ")
        };
        outln!("  Groups at TLS {version}:");
        outln!("    accepted     : {}", list(GroupStatus::Accepted).green());
        outln!("    refused      : {}", list(GroupStatus::Rejected));
        let untestable = list(GroupStatus::NotTestable);
        if !untestable.is_empty() {
            outln!(
                "    not testable : {untestable} (linked {})",
                openssl::version::version()
            );
        }
    }
    if report.truncated {
        outln!(
            "  {} the scan stopped at --max-handshakes {}; raise it to try every suite and group",
            "Note:".yellow(),
            report.max_handshakes
        );
    }
}

/// Pretty output of one suite: one line per field.
fn print_cipher_details(d: &dcert::ciphers::CipherDetails) {
    let c = d.cipher;
    let yes_no = |b: bool| if b { "yes" } else { "no" };
    outln!("{}", c.iana.bold());
    outln!("  Code point      : {}", d.code_point);
    outln!(
        "  OpenSSL name    : {}",
        c.openssl.unwrap_or("none (not implemented by OpenSSL)")
    );
    outln!(
        "  Protocol        : {}",
        match c.protocol {
            dcert::ciphers::Protocol::Tls12 => "TLS 1.2 and earlier",
            dcert::ciphers::Protocol::Tls13 => "TLS 1.3",
        }
    );
    outln!("  Key exchange    : {}", c.kx);
    outln!("  Authentication  : {}", c.au);
    outln!("  Encryption      : {}", c.enc);
    outln!("  MAC             : {}", c.mac);
    outln!("  AEAD            : {}", yes_no(c.aead));
    outln!("  Forward secrecy : {}", yes_no(c.pfs));
    outln!("  FIPS approved   : {}", yes_no(c.fips));
    let status = if c.recommended {
        "recommended".green()
    } else if c.discouraged {
        "discouraged".red()
    } else {
        "not recommended".normal()
    };
    outln!("  IANA status     : {status}");
    let weak: Vec<&str> = [
        (c.null, "NULL encryption"),
        (c.anonymous, "anonymous"),
        (c.export, "export grade"),
    ]
    .into_iter()
    .filter_map(|(on, label)| on.then_some(label))
    .collect();
    if !weak.is_empty() {
        outln!("  Weakness        : {}", weak.join(", ").red());
    }
    outln!(
        "  Offerable here  : {} (linked {})",
        yes_no(d.offerable),
        openssl::version::version()
    );
}

fn run_ciphers(args: cli::CiphersArgs) -> Result<i32> {
    use cli::CiphersMode;
    match args.mode {
        CiphersMode::List {
            protocol,
            offerable,
            format,
        } => {
            let rows = dcert::ciphers::list(protocol.map(Into::into), offerable);
            print_structured(format, &rows, || {
                outln!("{} cipher suites", rows.len());
                for d in &rows {
                    let flags = [
                        (d.cipher.pfs, "PFS"),
                        (d.cipher.aead, "AEAD"),
                        (d.offerable, "offerable"),
                    ]
                    .into_iter()
                    .filter_map(|(on, label)| on.then_some(label))
                    .collect::<Vec<_>>()
                    .join(" ");
                    outln!(
                        "  {}  {:<48} {:<34} {}",
                        d.code_point,
                        d.cipher.iana,
                        d.cipher.openssl.unwrap_or("-"),
                        flags
                    );
                }
            })?;
            Ok(exit_code::SUCCESS)
        }
        CiphersMode::Explain { suite, format } => {
            let cipher = dcert::ciphers::Cipher::parse(&suite)?;
            let details = dcert::ciphers::CipherDetails::from(cipher);
            print_structured(format, &details, || print_cipher_details(&details))?;
            Ok(exit_code::SUCCESS)
        }
    }
}

fn run_kb(args: cli::KbArgs) -> Result<i32> {
    use cli::KbMode;
    match args.mode {
        KbMode::List { format, kb_file } => {
            let kb = diagnose::KnowledgeBase::load(kb_file.as_deref().map(Path::new))?;
            #[derive(serde::Serialize)]
            struct Row<'a> {
                id: &'a str,
                layer: diagnose::Layer,
                category: diagnose::Category,
                title: &'a str,
            }
            let rows: Vec<Row<'_>> = kb
                .entries
                .iter()
                .map(|e| Row {
                    id: &e.id,
                    layer: e.layer,
                    category: e.category,
                    title: &e.title,
                })
                .collect();
            print_structured(format, &rows, || {
                outln!("{} entries (knowledge base version {})", kb.entries.len(), kb.version);
                for e in &kb.entries {
                    outln!("  {:<46} {:<24} {}", e.id, e.layer.label(), e.title);
                }
            })?;
            Ok(exit_code::SUCCESS)
        }
        KbMode::Show { id, format, kb_file } => {
            let kb = diagnose::KnowledgeBase::load(kb_file.as_deref().map(Path::new))?;
            let entry = kb
                .get(&id)
                .ok_or_else(|| anyhow::anyhow!("no knowledge base entry with id '{id}'"))?;
            // An entry has no prose rendering: pretty output is its YAML.
            let format = if matches!(format, OutputFormat::Pretty) {
                OutputFormat::Yaml
            } else {
                format
            };
            print_structured(format, entry, || {})?;
            Ok(exit_code::SUCCESS)
        }
        KbMode::Validate { file } => {
            let text = read_capped_string(Path::new(&file), MAX_INPUT_FILE_BYTES, "knowledge base file")?;
            let kb = diagnose::KnowledgeBase::parse(&text)
                .with_context(|| format!("{file} is not a valid knowledge base"))?;
            let mut merged = diagnose::KnowledgeBase::builtin()?;
            let builtin_count = merged.entries.len();
            let file_count = kb.entries.len();
            merged.merge(kb);
            let replaced = builtin_count + file_count - merged.entries.len();
            outln!(
                "{} {file}: {file_count} entries ({replaced} override built in entries, {} new)",
                "OK".green().bold(),
                file_count - replaced
            );
            Ok(exit_code::SUCCESS)
        }
        KbMode::Schema { reference } => {
            let schema = if reference {
                kbref::ReferenceBase::json_schema()
            } else {
                diagnose::KnowledgeBase::json_schema()
            };
            print_structured(OutputFormat::Json, &schema, || {})?;
            Ok(exit_code::SUCCESS)
        }
        KbMode::Explain { query, service, format } => {
            let rb = kbref::ReferenceBase::builtin()?;
            if let Some(id) = service.as_deref()
                && rb.service(id).is_none()
            {
                let known: Vec<&str> = rb.services.iter().map(|s| s.id.as_str()).collect();
                anyhow::bail!("unknown service '{id}'; known services: {}", known.join(", "));
            }
            let answers = kbref::explain(&rb, &query, service.as_deref());
            // An empty answer is still printed in structured formats so callers
            // (the MCP tool included) get a well formed empty list, but the exit
            // code says nothing matched.
            print_structured(format, &answers, || print_explanations_pretty(&answers))?;
            if answers.is_empty() {
                warnln!(
                    "{} nothing in the reference base matches '{query}'; try `dcert kb topics` for what can be looked up",
                    "Note:".yellow().bold()
                );
                return Ok(exit_code::ERROR);
            }
            Ok(exit_code::SUCCESS)
        }
        KbMode::Topics { format } => {
            let rb = kbref::ReferenceBase::builtin()?;
            let idx = kbref::index(&rb);
            print_structured(format, &idx, || {
                for svc in &idx {
                    outln!("{} {}", svc.name.bold(), format!("[{}]", svc.service).dimmed());
                    let codes: Vec<String> = svc.statuses.iter().map(ToString::to_string).collect();
                    outln!("  status codes: {}", codes.join(" "));
                    outln!("  headers:      {}", svc.headers.join(", "));
                    outln!(
                        "  api errors:   {} names (try `dcert kb explain <ExceptionName>`)",
                        svc.error_count
                    );
                    outln!("  topics:       {}", svc.topics.join(", "));
                    outln!();
                }
            })?;
            Ok(exit_code::SUCCESS)
        }
    }
}

/// Render `dcert kb explain` answers for humans.
fn print_explanations_pretty(answers: &[kbref::Explanation]) {
    for a in answers {
        outln!(
            "{} {} {}",
            a.kind.to_uppercase().cyan().bold(),
            dcert::debug::display_safe(&a.subject).bold(),
            format!("[{}]", a.service).dimmed()
        );
        for line in output::wrap_lines(&a.summary, 96) {
            outln!("    {line}");
        }
        for d in &a.details {
            let mut lines = output::wrap_lines(d, 92).into_iter();
            if let Some(first) = lines.next() {
                outln!("      - {first}");
            }
            for rest in lines {
                outln!("        {rest}");
            }
        }
        for r in &a.references {
            outln!("      {}", r.dimmed());
        }
        outln!();
    }
}

/// PEM or a list of targets piped to `dcert` without a command. `None` when
/// stdin is a terminal, empty or larger than the input limit.
fn piped_input() -> Option<String> {
    use std::io::{IsTerminal, Read as _};
    if std::io::stdin().is_terminal() {
        return None;
    }
    let mut buf = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_INPUT_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .ok()?;
    (!buf.is_empty() && buf.len() <= MAX_INPUT_FILE_BYTES).then(|| String::from_utf8_lossy(&buf).into_owned())
}

fn main() {
    // One process wide Ctrl+C handler, registered before any command runs.
    register_sigint_handler();

    let mut args: Vec<OsString> = std::env::args_os().collect();
    let mut stdin = None;
    if cli::first_argument(&args).is_none() {
        stdin = piped_input();
        if stdin.is_none() {
            let _ = Cli::command().print_help();
            std::process::exit(exit_code::SUCCESS);
        }
        args.extend(["check".into(), "-".into()]);
    }

    let cli = parse_args(args);
    term::init(cli.color, cli.quiet);
    let result = match (stdin, cli.command) {
        (Some(content), Command::Check(args)) => run_check_with_stdin(*args, Some(content)),
        (_, command) => run(command),
    };
    std::process::exit(result.unwrap_or_else(|e| {
        // The whole chain of causes, as JSON output has it.
        errln!(
            "{} {}",
            "Error:".red().bold(),
            dcert::debug::display_safe(&format!("{e:#}"))
        );
        exit_code::ERROR
    }));
}
