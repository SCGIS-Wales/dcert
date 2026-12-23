use anyhow::{Context, Result};
use clap::CommandFactory;
use clap::Parser;
use colored::*;
use dcert::{cert, cli, convert, csr, diagnose, kbref, output, tlsopts, trust, vault};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use cli::{CheckArgs, Cli, Command, HttpMethod, KNOWN_SUBCOMMANDS, OutputFormat, exit_code};
use dcert::tls::ClientIdentity;
use output::{
    StructuredOutput, TargetResult, check_expiry_warnings, export_pem_chain, export_pem_text, output_results,
    print_diff, print_structured, process_target,
};
use tlsopts::ProbeOptions;

/// Maximum size for stdin input (10 MB). Prevents OOM from accidentally
/// piping huge files. 10 MB is generous enough for large PEM bundles
/// containing 50+ certificates.
const MAX_STDIN_SIZE: usize = 10 * 1024 * 1024;

/// Conventional Unix exit code for SIGINT-terminated processes (128 + SIGINT(2)).
const EXIT_INTERRUPTED: i32 = 130;

/// Warn when a secret was supplied on the command line rather than through
/// its environment variable, since argv is visible to every local user.
fn warn_secret_on_argv(flag: &str, env_var: &str, provided: bool) {
    if provided && std::env::var_os(env_var).is_none() {
        eprintln!(
            "{} {}",
            "WARNING:".yellow().bold(),
            format!("Secret passed via {flag} is visible in process listings. Set {env_var} instead.").yellow()
        );
    }
}

/// Cleared by the Ctrl+C handler. Watch mode polls it to stop between
/// iterations.
static RUNNING: AtomicBool = AtomicBool::new(true);

/// Set while watch mode runs, so the first Ctrl+C stops the loop between
/// iterations instead of exiting in the middle of a report.
static COOPERATIVE_STOP: AtomicBool = AtomicBool::new(false);

/// Whether a Ctrl+C must end the process at once. Only the first Ctrl+C in
/// watch mode is cooperative; a second one, or any Ctrl+C elsewhere, exits.
fn sigint_exits_now(cooperative: bool, was_running: bool) -> bool {
    !(cooperative && was_running)
}

/// Register the single, process wide Ctrl+C handler.
///
/// Most dcert flows are blocked inside OpenSSL `connect()` or TCP I/O when
/// SIGINT arrives and cannot poll a flag until the syscall returns, so the
/// handler exits with code 130 there. Watch mode owns its loop: the first
/// Ctrl+C clears [`RUNNING`] and the loop stops cleanly after the current
/// iteration; a second Ctrl+C exits immediately.
fn register_sigint_handler() {
    if let Err(e) = ctrlc::set_handler(|| {
        let was_running = RUNNING.swap(false, Ordering::SeqCst);
        if sigint_exits_now(COOPERATIVE_STOP.load(Ordering::SeqCst), was_running) {
            eprintln!("\n{} Interrupted (Ctrl+C). Exiting cleanly.", "^C".yellow().bold());
            std::process::exit(EXIT_INTERRUPTED);
        }
        eprintln!(
            "\n{} Stopping watch after this iteration (Ctrl+C again to exit now).",
            "^C".yellow().bold()
        );
    }) {
        eprintln!(
            "{} Failed to register Ctrl+C handler: {}. Ctrl+C may not exit cleanly.",
            "WARNING:".yellow().bold(),
            e
        );
    }
}

/// Sleep for `interval`, waking early when Ctrl+C cleared [`RUNNING`].
fn sleep_while_running(interval: Duration) {
    let slice = Duration::from_millis(200);
    let deadline = std::time::Instant::now() + interval;
    while RUNNING.load(Ordering::SeqCst) {
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        std::thread::sleep(slice.min(deadline - now));
    }
}

fn run_check(args: CheckArgs) -> Result<i32> {
    run_check_with_stdin(args, None)
}

fn run_check_with_stdin(mut args: CheckArgs, pre_read_stdin: Option<String>) -> Result<i32> {
    // Warn prominently when certificate verification is disabled
    if args.connection.no_verify {
        eprintln!(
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
        let text = std::fs::read_to_string(path).with_context(|| format!("Failed to read headers file: {path}"))?;
        let extra = cli::parse_headers_file(&text).map_err(|e| anyhow::anyhow!("--headers-file {path}: {e}"))?;
        args.header.extend(extra);
    }

    // Resolve request body from --data or --data-file
    let body_data: Option<Vec<u8>> = if let Some(ref data) = args.data {
        Some(data.as_bytes().to_vec())
    } else if let Some(ref path) = args.data_file {
        Some(std::fs::read(path).with_context(|| format!("Failed to read data file: {path}"))?)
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
                    .take(MAX_STDIN_SIZE as u64 + 1)
                    .read_to_end(&mut buf)
                    .with_context(|| "Failed to read from stdin")?;
                if buf.len() > MAX_STDIN_SIZE {
                    return Err(anyhow::anyhow!(
                        "Stdin input exceeds {} MB limit",
                        MAX_STDIN_SIZE / (1024 * 1024)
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

    // Validate diff mode
    if args.diff && targets.len() != 2 {
        return Err(anyhow::anyhow!("--diff requires exactly 2 targets"));
    }

    // Diagnostics: load the knowledge base once, and describe the probe so
    // signals about the proxy and client identity can be evaluated.
    let kb = if args.no_diagnose {
        None
    } else {
        Some(diagnose::KnowledgeBase::load(
            args.kb_file.as_deref().map(std::path::Path::new),
        )?)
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
        // The first Ctrl+C stops the loop between iterations (see
        // `register_sigint_handler`).
        COOPERATIVE_STOP.store(true, Ordering::SeqCst);

        let mut iteration = 0u64;
        let mut prev_fingerprints: std::collections::HashMap<String, Vec<Option<String>>> =
            std::collections::HashMap::new();

        while RUNNING.load(Ordering::SeqCst) {
            iteration += 1;
            let now = OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_else(|_| "unknown time".to_string());
            println!(
                "{}",
                format!("=== Watch iteration {iteration} at {now} ===").bold().cyan()
            );

            let pass = run_once(&ctx, &targets);
            if args.diagnose_only {
                print_structured(args.format, &pass.diagnose_outputs, || {
                    print_diagnose_output_pretty(&pass.diagnose_outputs);
                })?;
            }
            for result in pass.results.iter().filter(|_| !args.diagnose_only) {
                // Check for changes
                let current_fps: Vec<Option<String>> =
                    result.infos.iter().map(|c| c.sha256_fingerprint.clone()).collect();
                if let Some(prev) = prev_fingerprints.get(&result.target)
                    && prev != &current_fps
                {
                    println!("{}", format!("CHANGE DETECTED for {}", result.target).red().bold());
                }
                prev_fingerprints.insert(result.target.clone(), current_fps);

                output_results(result, args.format, &args.http_protocol, targets.len() > 1)?;
            }
            if !args.diagnose_only {
                for failure in &pass.failures {
                    print_structured(args.format, failure, || {})?;
                }
            }

            sleep_while_running(Duration::from_secs(interval));
        }

        println!("\nWatch stopped.");
        return Ok(0);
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
            _ => eprintln!("Warning: --export-pem only supported for a single target"),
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

    // Check for expired certificates
    for result in &all_results {
        if result.infos.iter().any(|c| c.is_expired) && exit_code < exit_code::CERT_EXPIRED {
            exit_code = exit_code::CERT_EXPIRED;
        }
        // Check for revoked certificates
        if result
            .infos
            .iter()
            .any(|c| c.revocation_status.as_deref() == Some("revoked"))
            && exit_code < exit_code::CERT_REVOKED
        {
            exit_code = exit_code::CERT_REVOKED;
        }
        // A revocation check that could not complete is not a clean result.
        if result
            .infos
            .iter()
            .any(|c| c.revocation_status.as_deref().is_some_and(|s| s.starts_with("error")))
            && exit_code < exit_code::REVOCATION_CHECK_FAILED
        {
            exit_code = exit_code::REVOCATION_CHECK_FAILED;
        }
    }

    // Check expiry warnings (overrides lower exit codes)
    if let Some(warn_days) = args.expiry_warn {
        for result in &all_results {
            if multi_target {
                eprintln!("--- Expiry check: {} ---", result.target);
            }
            let warn_code = check_expiry_warnings(&result.infos, warn_days);
            if warn_code > 0 && exit_code < exit_code::EXPIRY_WARNING {
                exit_code = exit_code::EXPIRY_WARNING;
            }
        }
    }

    // Export PEM
    if let Some(ref export_path) = args.export_pem
        && export_path != "-"
    {
        if all_results.len() == 1 {
            export_pem_chain(&all_results[0].pem_data, export_path, args.exclude_expired)?;
        } else {
            eprintln!("Warning: --export-pem only supported for a single target");
        }
    }

    // Check for empty results
    if all_results.iter().all(|r| r.infos.is_empty()) && exit_code < exit_code::ERROR {
        eprintln!("{}", "No valid certificates found in the input".red());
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
        } => {
            let result = convert::pfx_to_pem(&input, &password, &output_dir)?;
            output::render_convert_result(&result, format)?;
            Ok(exit_code::SUCCESS)
        }
        cli::ConvertMode::PemToPfx {
            cert,
            key,
            output,
            password,
            ca,
        } => {
            let result = convert::pem_to_pfx(&cert, &key, &password, &output, ca.as_deref())?;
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
        } => {
            if explain && matches!(format, OutputFormat::Pretty) {
                eprintln!("{KEYSTORE_EXPLAIN}");
            }
            let result = convert::create_keystore(&cert, &key, &password, &output, &alias)?;
            output::render_convert_result(&result, format)?;
            Ok(exit_code::SUCCESS)
        }
        cli::ConvertMode::CreateTruststore {
            certs,
            output,
            password,
            allow_non_ca,
            explain,
        } => {
            if explain && matches!(format, OutputFormat::Pretty) {
                eprintln!("{TRUSTSTORE_EXPLAIN}");
            }
            let result = convert::create_truststore(&certs, &password, &output, allow_non_ca)?;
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
    let dir_path = std::path::Path::new(dir);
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
        println!("  Cert file      : {cert}");
        println!("  Key file       : {key}");
    }
    if result.matches {
        println!("{}", "  Key matches certificate".green().bold());
    } else {
        println!("{}", "  Key does NOT match certificate".red().bold());
    }
    println!("  Key type       : {}", result.key_type);
    println!("  Key size       : {} bits", result.key_size_bits);
    println!(
        "  Cert subject   : {}",
        dcert::debug::display_safe(&result.cert_subject)
    );
    println!("  Cert key algo  : {}", result.cert_public_key_algorithm);
    println!("  Cert key size  : {} bits", result.cert_public_key_size_bits);
    if !result.details.is_empty() {
        println!("  Details        : {}", result.details);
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
        eprintln!(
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

    eprintln!("Found {} cert/key pair(s) in '{}'", pairs.len(), args.dir);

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
                eprintln!("{} {} + {}: {}", "Error:".red().bold(), cert_path, key_path, e);
                if exit_code < exit_code::ERROR {
                    exit_code = exit_code::ERROR;
                }
            }
        }
    }

    print_structured(args.format, &all_results, || {
        for pair in &all_results {
            if pairs.len() > 1 {
                println!("---");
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
        eprintln!(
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

    let result = csr::create_csr(&opts, &csr_path, &key_path)?;

    print_structured(args.format, &result, || {
        println!("{}", "CSR created successfully".green().bold());
        println!("  CSR file          : {}", result.csr_file);
        println!("  Key file          : {}", result.key_file);
        println!("  Key algorithm     : {}", result.key_algorithm);
        println!("  Key size          : {} bits", result.key_size_bits);
        println!("  Signature algo    : {}", result.signature_algorithm);
        println!("  Subject           : {}", dcert::debug::display_safe(&result.subject));
        if !result.sans.is_empty() {
            println!(
                "  SANs              : {}",
                dcert::debug::display_safe_list(&result.sans)
            );
        }
        println!(
            "  Key encrypted     : {}",
            if result.key_encrypted { "yes" } else { "no" }
        );
    })?;

    Ok(exit_code::SUCCESS)
}

fn run_csr_validate(args: cli::CsrValidateArgs) -> Result<i32> {
    let pem_data = std::fs::read_to_string(&args.csr_file)
        .with_context(|| format!("Failed to read CSR file: {}", args.csr_file))?;

    let result = csr::validate_csr(&pem_data)?;

    print_structured(args.format, &result, || print_csr_validation_pretty(&result))?;

    if !result.compliant {
        return Ok(exit_code::ERROR);
    }

    if args.warnings_as_errors && result.findings.iter().any(|f| f.severity == csr::Severity::Warning) {
        eprintln!(
            "{} {}",
            "WARNING:".yellow().bold(),
            "Strict mode: warnings treated as errors".yellow()
        );
        return Ok(exit_code::EXPIRY_WARNING);
    }

    Ok(exit_code::SUCCESS)
}

fn print_csr_validation_pretty(result: &csr::CsrValidationResult) {
    println!("{}", "=== CSR Validation Report ===".bold());
    println!();

    println!("{}", "Subject:".bold());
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
            println!("  {label} : {}", dcert::debug::display_safe(v));
        }
    }
    for ou in &subject.organizational_units {
        println!("  Org Unit       : {}", dcert::debug::display_safe(ou));
    }
    println!();

    println!("{}", "Public Key:".bold());
    println!("  Algorithm      : {}", result.public_key_algorithm);
    println!("  Size           : {} bits", result.public_key_size_bits);
    println!("  Signature algo : {}", result.signature_algorithm);
    println!();

    if !result.subject_alternative_names.is_empty() {
        println!("{}", "Subject Alternative Names:".bold());
        for san in &result.subject_alternative_names {
            println!("  {}", dcert::debug::display_safe(san));
        }
        println!();
    }

    println!("{}", "Compliance Findings:".bold());
    output::print_findings(&result.findings, "  ");
    println!();

    if result.compliant {
        println!("{}", "Result: COMPLIANT".green().bold());
    } else {
        println!("{}", "Result: NON-COMPLIANT".red().bold());
    }
}

fn run_vault(args: cli::VaultArgs) -> Result<i32> {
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
    let auth_method: vault::VaultAuthMethod = args.auth_method.parse()?;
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

fn run_vault_issue(client: &vault::VaultClient, args: cli::VaultIssueArgs) -> Result<i32> {
    let kv_version = args.kv_version;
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
        vault::interactive_issue(client)?
    };
    let vault::IssueWizardResult {
        mount,
        role,
        cn,
        sans,
        ip_sans,
        ttl,
        pfx_password,
        output: output_base,
        store_path,
    } = wizard;

    let data = vault::issue_certificate(client, &mount, &role, &cn, &sans, &ip_sans, &ttl)?;

    vault::finish_issued_cert(
        client,
        &data,
        &vault::IssuedOutput {
            mount: &mount,
            output_base: &output_base,
            pfx_password: pfx_password.as_deref(),
            store_path: store_path.as_deref(),
            kv_version,
        },
    )?;

    Ok(exit_code::SUCCESS)
}

fn run_vault_sign(client: &vault::VaultClient, args: cli::VaultSignArgs) -> Result<i32> {
    let kv_version = args.kv_version;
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
        (vault::interactive_sign(client)?, Vec::new())
    };
    let vault::SignWizardResult {
        mount,
        role,
        csr_file,
        cn_override,
        sans,
        ttl,
        pfx_password,
        output: output_base,
        store_path,
    } = wizard;

    let csr_pem = std::fs::read_to_string(&csr_file).with_context(|| format!("Failed to read CSR file: {csr_file}"))?;

    let data = vault::sign_csr(
        client,
        &vault::SignRequest {
            mount: &mount,
            role: &role,
            csr_pem: &csr_pem,
            common_name: cn_override.as_deref(),
            alt_names: &sans,
            ip_sans: &ip_sans,
            ttl: &ttl,
        },
    )?;

    // Signing never returns a private key, so a PFX request degrades to PEM
    // output with a warning inside finish_issued_cert.
    vault::finish_issued_cert(
        client,
        &data,
        &vault::IssuedOutput {
            mount: &mount,
            output_base: &output_base,
            pfx_password: pfx_password.as_deref(),
            store_path: store_path.as_deref(),
            kv_version,
        },
    )?;

    Ok(exit_code::SUCCESS)
}

fn run_vault_revoke(client: &vault::VaultClient, args: cli::VaultRevokeArgs) -> Result<i32> {
    let cert_pem = if let Some(ref path) = args.cert_file {
        Some(std::fs::read_to_string(path).with_context(|| format!("Failed to read certificate file: {path}"))?)
    } else {
        None
    };

    vault::revoke_certificate(client, &args.mount, args.serial.as_deref(), cert_pem.as_deref())?;

    Ok(exit_code::SUCCESS)
}

fn run_vault_list(client: &vault::VaultClient, args: cli::VaultListArgs) -> Result<i32> {
    let entries = vault::list_certificates(
        client,
        &args.mount,
        args.show_details,
        args.expired_only,
        args.valid_only,
    )?;

    // Export to file if requested
    if let Some(ref export_path) = args.export {
        vault::export_cert_list(&entries, export_path)?;
        return Ok(exit_code::SUCCESS);
    }

    print_structured(args.format, &entries, || {
        println!("{} {} certificates", "Vault PKI:".bold(), entries.len());
        for entry in &entries {
            let status = if entry.status == "expired" {
                "EXPIRED".red().to_string()
            } else {
                entry.status.green().to_string()
            };
            let cn = entry.common_name.as_deref().unwrap_or("(unknown)");
            println!("  {} [{}] {}", entry.serial_number, status, cn);
            if !entry.not_after.is_empty() {
                println!("    Not After: {}", entry.not_after);
            }
        }
    })?;

    Ok(exit_code::SUCCESS)
}

fn run_vault_store(client: &vault::VaultClient, args: cli::VaultStoreArgs) -> Result<i32> {
    let cert_pem = std::fs::read_to_string(&args.cert_file)
        .with_context(|| format!("Failed to read certificate file: {}", args.cert_file))?;
    let key_pem = std::fs::read_to_string(&args.key_file)
        .with_context(|| format!("Failed to read key file: {}", args.key_file))?;

    vault::kv_store(
        client,
        &args.path,
        &cert_pem,
        &key_pem,
        &args.cert_key,
        &args.key_key,
        args.kv_version,
    )?;

    Ok(exit_code::SUCCESS)
}

fn run_vault_validate(client: &vault::VaultClient, args: cli::VaultValidateArgs) -> Result<i32> {
    vault::validate_from_kv(client, &args.path, &args.cert_key, &args.key_key, args.kv_version)?;
    Ok(exit_code::SUCCESS)
}

fn run_vault_renew(client: &vault::VaultClient, args: cli::VaultRenewArgs) -> Result<i32> {
    let role = vault::resolve_role(client, args.role)?;

    vault::renew_certificate(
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
    )?;

    Ok(exit_code::SUCCESS)
}

fn run() -> Result<i32> {
    let os_args: Vec<String> = std::env::args().collect();

    // Backward-compatible default: inject "check" when first arg isn't a known subcommand
    let cli = if os_args.len() > 1 {
        let first_arg = &os_args[1];
        if KNOWN_SUBCOMMANDS.contains(&first_arg.as_str()) {
            Cli::parse()
        } else {
            // Insert "check" after program name
            let mut new_args = vec![os_args[0].clone(), "check".to_string()];
            new_args.extend(os_args[1..].iter().cloned());
            Cli::parse_from(new_args)
        }
    } else {
        Cli::parse()
    };

    match cli.command {
        Command::Check(args) => run_check(*args),
        Command::Convert(args) => run_convert(args),
        Command::VerifyKey(args) => run_verify_key(*args),
        Command::Csr(args) => run_csr(args),
        Command::Vault(args) => run_vault(*args),
        Command::Diagnose(mut args) => {
            args.diagnose_only = true;
            run_check(*args)
        }
        Command::Kb(args) => run_kb(args),
        Command::Ciphers(args) => run_ciphers(args),
        Command::TlsScan(args) => run_tls_scan(*args),
        Command::Policy(args) => run_policy(args),
    }
}

/// `dcert policy`: list, show and describe the TLS policy catalogue.
fn run_policy(args: cli::PolicyArgs) -> Result<i32> {
    use dcert::tlspolicy::{PolicyCatalogue, TlsPolicy};
    let catalogue = PolicyCatalogue::builtin()?;
    match args.mode {
        cli::PolicyMode::List { provider, format } => {
            let policies: Vec<&TlsPolicy> = catalogue.by_provider(provider).collect();
            print_structured(format, &policies, || {
                println!("{} policies", policies.len());
                for p in &policies {
                    let mut tags: Vec<&str> = Vec::new();
                    if p.post_quantum {
                        tags.push("PQ");
                    }
                    if p.fips {
                        tags.push("FIPS");
                    }
                    println!(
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
            println!("{}", serde_json::to_string_pretty(&PolicyCatalogue::json_schema())?);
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
                println!(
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
                    println!("  {:<52} {:<16} {mark}", c.policy, c.provider.label());
                    for d in c.deviations.iter().take(3) {
                        println!("      {d}");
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
    println!(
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
    println!(
        "  Certificates: {}   Handshakes: {handshakes}",
        if keys.is_empty() {
            "unknown".to_string()
        } else {
            keys.join(" and ")
        }
    );
    if !report.deviations.is_empty() {
        println!("  Deviations:");
        for d in &report.deviations {
            println!("    {} {d}", "FAIL".red());
        }
    }
    println!("  Checks:");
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
        println!(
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
    println!("{} ({})", p.id.bold(), p.provider.label());
    println!("  Protocols : TLS {}", p.protocols.join(", TLS "));
    let suite_line = |name: &str| match dcert::ciphers::Cipher::parse(name) {
        Ok(c) => format!("{}  {:<44} {}", c.code_point(), c.iana, c.openssl.unwrap_or("-")),
        Err(_) => name.to_string(),
    };
    if !p.tls13_suites.is_empty() {
        println!("  TLS 1.3 suites:");
        for s in &p.tls13_suites {
            println!("    {}", suite_line(s));
        }
    }
    if !p.tls12_ciphers.is_empty() {
        println!("  TLS 1.2 ciphers:");
        for s in &p.tls12_ciphers {
            println!("    {}", suite_line(s));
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
    println!("  Groups    : {groups}");
    println!("  FIPS      : {}", if p.fips { "yes" } else { "no" });
    println!("  Post quantum: {}", if p.post_quantum { "yes" } else { "no" });
    if !p.default_for.is_empty() {
        println!("  Default for: {}", p.default_for.join(", "));
    }
    if let Some(notes) = &p.notes {
        println!("  Notes     : {notes}");
    }
    println!("  Source    : {} (retrieved {})", p.source_url, p.retrieved);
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
    println!(
        "{} {} ({} of at most {} handshakes)",
        "TLS scan of".bold(),
        report.target,
        report.handshakes,
        report.max_handshakes
    );
    for v in &report.versions {
        if !v.accepted {
            let why = v.alert.as_deref().unwrap_or("refused");
            println!("  TLS {:<4} {} ({why})", v.version, "rejected".red());
            continue;
        }
        println!("  TLS {:<4} {}", v.version, "accepted".green());
        for c in v.ciphers.iter().filter(|c| c.accepted) {
            let code = c.cipher.code.map(|n| format!("0x{n:04X}")).unwrap_or_default();
            println!(
                "    {code:<7} {:<48} {:<32} {:<12} {}",
                c.cipher.iana.as_deref().unwrap_or("-"),
                c.cipher.openssl,
                c.group.as_deref().unwrap_or("-"),
                c.leaf_key.as_deref().unwrap_or("-")
            );
        }
        let rejected = v.ciphers.iter().filter(|c| !c.accepted).count();
        if rejected > 0 {
            println!("    {rejected} other suites offered and refused");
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
        println!("  Groups at TLS {version}:");
        println!("    accepted     : {}", list(GroupStatus::Accepted).green());
        println!("    refused      : {}", list(GroupStatus::Rejected));
        let untestable = list(GroupStatus::NotTestable);
        if !untestable.is_empty() {
            println!(
                "    not testable : {untestable} (linked {})",
                openssl::version::version()
            );
        }
    }
    if report.truncated {
        println!(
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
    println!("{}", c.iana.bold());
    println!("  Code point      : {}", d.code_point);
    println!(
        "  OpenSSL name    : {}",
        c.openssl.unwrap_or("none (not implemented by OpenSSL)")
    );
    println!(
        "  Protocol        : {}",
        match c.protocol {
            dcert::ciphers::Protocol::Tls12 => "TLS 1.2 and earlier",
            dcert::ciphers::Protocol::Tls13 => "TLS 1.3",
        }
    );
    println!("  Key exchange    : {}", c.kx);
    println!("  Authentication  : {}", c.au);
    println!("  Encryption      : {}", c.enc);
    println!("  MAC             : {}", c.mac);
    println!("  AEAD            : {}", yes_no(c.aead));
    println!("  Forward secrecy : {}", yes_no(c.pfs));
    println!("  FIPS approved   : {}", yes_no(c.fips));
    let status = if c.recommended {
        "recommended".green()
    } else if c.discouraged {
        "discouraged".red()
    } else {
        "not recommended".normal()
    };
    println!("  IANA status     : {status}");
    let weak: Vec<&str> = [
        (c.null, "NULL encryption"),
        (c.anonymous, "anonymous"),
        (c.export, "export grade"),
    ]
    .into_iter()
    .filter_map(|(on, label)| on.then_some(label))
    .collect();
    if !weak.is_empty() {
        println!("  Weakness        : {}", weak.join(", ").red());
    }
    println!(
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
                println!("{} cipher suites", rows.len());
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
                    println!(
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

/// One target's diagnosis, the shape printed by `dcert diagnose`.
#[derive(Debug, serde::Serialize)]
struct DiagnoseOutput {
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// The structured form of `error` (`class`, `message`, `tcp`, `tls`,
    /// `openssl`) when the probe failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    failure: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
    diagnosis: Vec<diagnose::Diagnosis>,
    /// Products identified on the request path; scopes the vendor advice.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    platforms: Vec<diagnose::PlatformHint>,
    /// What the status, headers and body sentences mean, from the reference base.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    context: Vec<kbref::Note>,
    /// The response body the findings were matched against. Carried here
    /// because several entries tell the reader to look at it, so `--show-body`
    /// has to mean something on this subcommand and not only on `check`.
    #[serde(skip_serializing_if = "Option::is_none")]
    body_excerpt: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    body_truncated: bool,
    /// Follow-up probes: one per address and attempt (see `--repeat`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    probes: Vec<dcert::handshake::ProbeRecord>,
    /// How many follow-up probes ended in each outcome.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    outcomes: std::collections::BTreeMap<String, usize>,
    /// Set when probes pinned to different addresses disagree.
    #[serde(skip_serializing_if = "Option::is_none")]
    address_split: Option<String>,
}

/// Everything one pass over the targets needs, built once per run.
struct CheckContext<'a> {
    args: &'a CheckArgs,
    probe_opts: &'a ProbeOptions<'a>,
    public_roots: &'a trust::PublicRoots,
    body: Option<&'a [u8]>,
    stdin_pem: Option<&'a str>,
    kb: Option<&'a diagnose::KnowledgeBase>,
    reference: Option<&'a kbref::ReferenceBase>,
    probe: &'a diagnose::ProbeContext<'a>,
}

/// What one pass produced: the results, the `dcert diagnose` records and
/// the exit code so far.
struct CheckPass {
    results: Vec<TargetResult>,
    diagnose_outputs: Vec<DiagnoseOutput>,
    /// Targets that failed outright, printed on stdout for JSON and YAML.
    failures: Vec<FailureOutput>,
    exit_code: i32,
}

/// A target that failed outright: what `--format json` or `yaml` prints in
/// place of the certificate record.
#[derive(Debug, serde::Serialize)]
struct FailureOutput {
    target: String,
    error: serde_json::Value,
    diagnosis: Vec<diagnose::Diagnosis>,
}

/// The `error` object of a failure record: a classified handshake failure
/// (`class`, `message`, `tcp`, `tls`, `sni`, `openssl`), or `class` `other`
/// and the message.
fn error_object(e: &anyhow::Error) -> serde_json::Value {
    if let Some(h) = e.downcast_ref::<dcert::handshake::HandshakeFailureError>()
        && let Ok(v) = serde_json::to_value(h)
    {
        return v;
    }
    serde_json::json!({ "class": "other", "message": format!("{e:#}") })
}

/// One document per target in JSON or YAML: the record, or the failure.
#[derive(serde::Serialize)]
#[serde(untagged)]
enum TargetDocument<'a> {
    Ok(Box<StructuredOutput>),
    Failed(&'a FailureOutput),
}

/// The addresses to probe one by one: those of a multi address `--resolve`,
/// or what the name resolves to. Empty when a proxy dials for us (it
/// resolves the name itself) or a `--connect-to` names a host.
fn probe_addresses(target: &str, probe_opts: &ProbeOptions<'_>) -> Vec<std::net::IpAddr> {
    let host = diagnose::target_host(target);
    let port = diagnose::target_port(target);
    let mut addrs: Vec<std::net::IpAddr> = match probe_opts.connect_overrides.lookup(&host, port) {
        Some(o) => o.targets.iter().filter_map(|a| a.parse().ok()).collect(),
        None => {
            let proxied = probe_opts.proxy.get_proxy_url("https").is_some() && !probe_opts.proxy.should_bypass(&host);
            if proxied {
                return Vec::new();
            }
            use std::net::ToSocketAddrs;
            (host.as_str(), port)
                .to_socket_addrs()
                .map(|it| it.map(|a| a.ip()).collect())
                .unwrap_or_default()
        }
    };
    let mut seen = std::collections::HashSet::new();
    addrs.retain(|a| seen.insert(*a));
    addrs.truncate(dcert::limits::MAX_PROBE_ADDRESSES);
    addrs
}

/// `dcert diagnose` follow-up probes: after a handshake failure, each address
/// of a name that resolves to several; with `--repeat N`, N attempts (per
/// address). Empty when neither applies.
fn follow_up_probes(
    ctx: &CheckContext<'_>,
    target: &str,
    failure_class: Option<&str>,
) -> Vec<dcert::handshake::ProbeRecord> {
    let CheckContext {
        args,
        probe_opts,
        public_roots,
        body,
        stdin_pem,
        ..
    } = *ctx;
    let handshake_failed = failure_class.is_some_and(|c| c != "other");
    let addrs = if handshake_failed && target != "-" {
        probe_addresses(target, probe_opts)
    } else {
        Vec::new()
    };
    let repeat = u32::try_from(args.repeat).unwrap_or(1).max(1);
    if addrs.len() < 2 && repeat < 2 {
        return Vec::new();
    }
    let host = diagnose::target_host(target);
    let port = diagnose::target_port(target);
    let pinned: Vec<(Option<String>, Option<ProbeOptions<'_>>)> = if addrs.len() >= 2 {
        addrs
            .iter()
            .filter_map(|ip| {
                let literal = match ip {
                    std::net::IpAddr::V6(v6) => format!("[{v6}]"),
                    std::net::IpAddr::V4(v4) => v4.to_string(),
                };
                let entry = dcert::connect::parse_resolve(&format!("{host}:{port}:{literal}")).ok()?;
                Some((Some(ip.to_string()), Some(probe_opts.with_connect_override(entry))))
            })
            .collect()
    } else {
        vec![(None, None)]
    };
    let mut records = Vec::new();
    for (address, opts) in &pinned {
        let opts = opts.as_ref().unwrap_or(probe_opts);
        for attempt in 1..=repeat {
            let started = std::time::Instant::now();
            let result = process_target(target, args, opts, public_roots, body, stdin_pem);
            records.push(dcert::handshake::ProbeRecord::from_result(
                address.clone(),
                attempt,
                &result,
                started.elapsed().as_millis(),
            ));
        }
    }
    records
}

/// Probe and diagnose every target once. A normal run calls it once; watch
/// mode calls it on every iteration, so both share one implementation.
fn run_once(ctx: &CheckContext<'_>, targets: &[String]) -> CheckPass {
    let CheckContext {
        args,
        probe_opts,
        public_roots,
        body,
        stdin_pem,
        kb,
        reference,
        probe,
    } = *ctx;
    let mut exit_code = exit_code::SUCCESS;
    let mut all_results: Vec<TargetResult> = Vec::new();
    let mut diagnose_outputs: Vec<DiagnoseOutput> = Vec::new();
    let mut failures: Vec<FailureOutput> = Vec::new();
    let pretty = matches!(args.format, OutputFormat::Pretty);

    for target in targets {
        match process_target(target, args, probe_opts, public_roots, body, stdin_pem) {
            Ok(mut result) => {
                let mut keep_body = args.show_body;
                if let Some(kb) = kb {
                    let evidence = diagnose::Evidence::from_result(
                        target,
                        probe,
                        result.conn_info.as_ref(),
                        &result.infos,
                        result.root_trust.as_ref(),
                    );
                    let report = diagnose::diagnose(kb, &evidence);
                    keep_body |= report.body_matched;
                    result.diagnosis = report.findings;
                    result.platforms = report.platforms.clone();
                    if let Some(rb) = reference {
                        result.context = kbref::annotate(rb, &evidence);
                    }
                }
                // The body excerpt is evidence, not output: keep it only when
                // asked for or when a finding cites it.
                if !keep_body && let Some(conn) = result.conn_info.as_mut() {
                    conn.http_body_excerpt = None;
                    conn.http_body_truncated = false;
                }
                if args.diagnose_only {
                    diagnose_outputs.push(DiagnoseOutput {
                        target: target.clone(),
                        failure: None,
                        error: None,
                        http_status: result
                            .conn_info
                            .as_ref()
                            .map(|c| c.http_response_code)
                            .filter(|c| *c > 0),
                        diagnosis: result.diagnosis.clone(),
                        platforms: result.platforms.clone(),
                        context: result.context.clone(),
                        body_excerpt: result.conn_info.as_ref().and_then(|c| c.http_body_excerpt.clone()),
                        body_truncated: result.conn_info.as_ref().is_some_and(|c| c.http_body_truncated),
                        probes: Vec::new(),
                        outcomes: Default::default(),
                        address_split: None,
                    });
                }
                // Promote to CLIENT_CERT_ERROR when the server demanded an mTLS
                // client cert we didn't supply. This is more specific than the
                // generic VERIFY_FAILED and tells callers what to fix.
                if let Some(ref conn) = result.conn_info
                    && conn.client_auth_required
                    && exit_code < exit_code::CLIENT_CERT_ERROR
                {
                    exit_code = exit_code::CLIENT_CERT_ERROR;
                } else if let Some(ref conn) = result.conn_info
                    && conn.verify_result.is_some()
                    && exit_code < exit_code::VERIFY_FAILED
                {
                    exit_code = exit_code::VERIFY_FAILED;
                }
                all_results.push(result);
            }
            Err(e) => {
                // JSON and YAML carry the failure on stdout; stderr keeps the
                // human readable line for pretty output only.
                if pretty || args.diagnose_only {
                    eprintln!(
                        "{} {}: {}",
                        "Error:".red().bold(),
                        target,
                        dcert::debug::display_safe(&e.to_string())
                    );
                    if let Some(h) = e.downcast_ref::<dcert::handshake::HandshakeFailureError>() {
                        for line in h.detail_lines(args.debug) {
                            eprintln!("  {}", dcert::debug::display_safe(&line));
                        }
                    }
                }
                if exit_code < exit_code::ERROR {
                    exit_code = exit_code::ERROR;
                }
                let mut failure = FailureOutput {
                    target: target.clone(),
                    error: error_object(&e),
                    diagnosis: Vec::new(),
                };
                if let Some(kb) = kb {
                    let evidence = diagnose::Evidence::from_error(target, probe, &e);
                    let report = diagnose::diagnose(kb, &evidence);
                    failure.diagnosis = report.findings.clone();
                    if args.diagnose_only {
                        diagnose_outputs.push(DiagnoseOutput {
                            target: target.clone(),
                            failure: Some(failure.error.clone()),
                            error: Some(format!("{e:#}")),
                            http_status: None,
                            diagnosis: report.findings,
                            platforms: report.platforms,
                            context: Vec::new(),
                            // A probe that failed outright never read a body.
                            body_excerpt: None,
                            body_truncated: false,
                            probes: Vec::new(),
                            outcomes: Default::default(),
                            address_split: None,
                        });
                    } else if !report.findings.is_empty() && pretty {
                        // Failed probes have no stdout record; keep the
                        // diagnosis next to the error on stderr.
                        let _ = output::render_diagnosis(
                            &mut std::io::stderr().lock(),
                            &report.platforms,
                            &report.findings,
                            &[],
                        );
                    }
                }
                if !args.diagnose_only {
                    failures.push(failure);
                }
            }
        }
        if args.diagnose_only
            && let Some(last) = diagnose_outputs.last_mut()
            && last.target == *target
        {
            let class = last.failure.as_ref().and_then(|f| f["class"].as_str());
            last.probes = follow_up_probes(ctx, target, class);
            last.outcomes = dcert::handshake::outcome_counts(&last.probes);
            last.address_split = dcert::handshake::address_split(&last.probes);
        }
    }

    CheckPass {
        results: all_results,
        diagnose_outputs,
        failures,
        exit_code,
    }
}

/// The follow-up probes as a table, then the outcome distribution.
fn print_probe_table(item: &DiagnoseOutput) {
    println!("{}", "Probes:".bold());
    println!(
        "  {:<40} {:>3}  {:<28} {:>8} {:>8}",
        "ADDRESS", "#", "OUTCOME", "BYTES IN", "TIME"
    );
    for r in &item.probes {
        println!(
            "  {:<40} {:>3}  {:<28} {:>8} {:>6}ms",
            r.address.as_deref().unwrap_or("(as resolved)"),
            r.attempt,
            r.outcome,
            r.bytes_received
                .map(|b| b.to_string())
                .unwrap_or_else(|| "-".to_string()),
            r.elapsed_ms
        );
    }
    let total = item.probes.len();
    let dist: Vec<String> = item.outcomes.iter().map(|(o, n)| format!("{o} {n}/{total}")).collect();
    println!("Outcomes: {}", dist.join(", "));
    if let Some(split) = &item.address_split {
        println!("{}", split.yellow());
    }
    println!();
}

fn print_diagnose_output_pretty(items: &[DiagnoseOutput]) {
    for item in items {
        println!("{}", format!("--- {} ---", item.target).bold().cyan());
        if let Some(e) = &item.error {
            println!("{} {e}", "Probe failed:".red().bold());
        } else if let Some(s) = item.http_status {
            println!("Probe completed: HTTP {s}");
        } else {
            println!("Probe completed");
        }
        if !item.probes.is_empty() {
            print_probe_table(item);
        }
        if item.diagnosis.is_empty() {
            println!("No knowledge base entry matched. Re-run with --debug for the raw exchange.");
            println!();
        }
        let _ = output::render_diagnosis(
            &mut std::io::stdout().lock(),
            &item.platforms,
            &item.diagnosis,
            &item.context,
        );
        if let Some(body) = &item.body_excerpt {
            println!("{}", "Response body:".bold());
            for line in body.lines() {
                println!("  {}", dcert::debug::display_safe(line));
            }
            if item.body_truncated {
                println!("  {}", "[truncated at --body-limit]".dimmed());
            }
            println!();
        }
    }
}

fn run_kb(args: cli::KbArgs) -> Result<i32> {
    use cli::KbMode;
    match args.mode {
        KbMode::List { format, kb_file } => {
            let kb = diagnose::KnowledgeBase::load(kb_file.as_deref().map(std::path::Path::new))?;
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
                println!("{} entries (knowledge base version {})", kb.entries.len(), kb.version);
                for e in &kb.entries {
                    println!("  {:<46} {:<24} {}", e.id, e.layer.label(), e.title);
                }
            })?;
            Ok(exit_code::SUCCESS)
        }
        KbMode::Show { id, format, kb_file } => {
            let kb = diagnose::KnowledgeBase::load(kb_file.as_deref().map(std::path::Path::new))?;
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
            let text = std::fs::read_to_string(&file).with_context(|| format!("Failed to read {file}"))?;
            let kb = diagnose::KnowledgeBase::parse(&text)
                .with_context(|| format!("{file} is not a valid knowledge base"))?;
            let mut merged = diagnose::KnowledgeBase::builtin()?;
            let builtin_count = merged.entries.len();
            let file_count = kb.entries.len();
            merged.merge(kb);
            let replaced = builtin_count + file_count - merged.entries.len();
            println!(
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
                eprintln!(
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
                    println!("{} {}", svc.name.bold(), format!("[{}]", svc.service).dimmed());
                    let codes: Vec<String> = svc.statuses.iter().map(ToString::to_string).collect();
                    println!("  status codes: {}", codes.join(" "));
                    println!("  headers:      {}", svc.headers.join(", "));
                    println!(
                        "  api errors:   {} names (try `dcert kb explain <ExceptionName>`)",
                        svc.error_count
                    );
                    println!("  topics:       {}", svc.topics.join(", "));
                    println!();
                }
            })?;
            Ok(exit_code::SUCCESS)
        }
    }
}

/// Render `dcert kb explain` answers for humans.
fn print_explanations_pretty(answers: &[kbref::Explanation]) {
    for a in answers {
        println!(
            "{} {} {}",
            a.kind.to_uppercase().cyan().bold(),
            dcert::debug::display_safe(&a.subject).bold(),
            format!("[{}]", a.service).dimmed()
        );
        for line in output::wrap_lines(&a.summary, 96) {
            println!("    {line}");
        }
        for d in &a.details {
            let mut lines = output::wrap_lines(d, 92).into_iter();
            if let Some(first) = lines.next() {
                println!("      - {first}");
            }
            for rest in lines {
                println!("        {rest}");
            }
        }
        for r in &a.references {
            println!("      {}", r.dimmed());
        }
        println!();
    }
}

fn main() {
    // One process wide Ctrl+C handler, registered before any command runs.
    register_sigint_handler();

    // When no arguments are provided and stdin has piped data, treat it as PEM input
    if std::env::args().len() == 1 {
        use std::io::{IsTerminal, Read as _};

        if !std::io::stdin().is_terminal() {
            // Try to read piped data — if non-empty, process as PEM content
            let mut buf = Vec::new();
            if std::io::stdin()
                .lock()
                .take(MAX_STDIN_SIZE as u64 + 1)
                .read_to_end(&mut buf)
                .is_ok()
                && !buf.is_empty()
                && buf.len() <= MAX_STDIN_SIZE
            {
                // Re-parse with "check -" injected so clap builds the default CheckArgs
                let new_args = vec![
                    std::env::args().next().unwrap_or_else(|| "dcert".to_string()),
                    "check".to_string(),
                    "-".to_string(),
                ];
                let cli = Cli::parse_from(new_args);
                let content = String::from_utf8_lossy(&buf).to_string();
                match cli.command {
                    Command::Check(args) => match run_check_with_stdin(*args, Some(content)) {
                        Ok(code) => std::process::exit(code),
                        Err(e) => {
                            eprintln!(
                                "{} {}",
                                "Error:".red().bold(),
                                dcert::debug::display_safe(&e.to_string())
                            );
                            std::process::exit(exit_code::ERROR);
                        }
                    },
                    // The stdin-pipe path injects `check -` above, so any other
                    // variant here would mean a clap mis-parse. Surface that
                    // as a friendly error rather than an `unreachable!()` panic
                    // so future subcommand additions don't crash users.
                    other => {
                        eprintln!(
                            "{} stdin pipe is only supported for `dcert check ...`; got: {:?}",
                            "Error:".red().bold(),
                            other
                        );
                        std::process::exit(exit_code::ERROR);
                    }
                }
            }
        }

        if let Err(e) = Cli::command().print_help() {
            eprintln!("{} failed to render help: {}", "Error:".red().bold(), e);
            std::process::exit(exit_code::ERROR);
        }
        println!();
        std::process::exit(0);
    }

    match run() {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!(
                "{} {}",
                "Error:".red().bold(),
                dcert::debug::display_safe(&e.to_string())
            );
            std::process::exit(exit_code::ERROR);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sigint_exits_now;

    #[test]
    fn first_ctrl_c_in_watch_mode_is_cooperative() {
        assert!(!sigint_exits_now(true, true));
    }

    #[test]
    fn second_ctrl_c_in_watch_mode_exits() {
        assert!(sigint_exits_now(true, false));
    }

    #[test]
    fn ctrl_c_outside_watch_mode_exits() {
        assert!(sigint_exits_now(false, true));
    }
}
