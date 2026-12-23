//! Watch mode, its Ctrl+C handling, and the pass over the targets it shares
//! with a normal run.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use colored::*;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use dcert::cli::{CheckArgs, OutputFormat, exit_code};
use dcert::output::{self, StructuredOutput, TargetResult, output_results, print_structured, process_target};
use dcert::tlsopts::ProbeOptions;
use dcert::{diagnose, kbref, trust};
/// Conventional Unix exit code for SIGINT-terminated processes (128 + SIGINT(2)).
const EXIT_INTERRUPTED: i32 = 130;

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
pub fn register_sigint_handler() {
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

/// Run [`run_once`] every `interval` seconds until Ctrl+C, and name each target
/// whose certificates changed since the previous pass.
pub fn run_watch(ctx: &CheckContext<'_>, targets: &[String], interval: u64) -> Result<()> {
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

        let pass = run_once(ctx, targets);
        if ctx.args.diagnose_only {
            print_structured(ctx.args.format, &pass.diagnose_outputs, || {
                print_diagnose_output_pretty(&pass.diagnose_outputs);
            })?;
        }
        for result in pass.results.iter().filter(|_| !ctx.args.diagnose_only) {
            // Check for changes
            let current_fps: Vec<Option<String>> = result.infos.iter().map(|c| c.sha256_fingerprint.clone()).collect();
            if let Some(prev) = prev_fingerprints.get(&result.target)
                && prev != &current_fps
            {
                println!("{}", format!("CHANGE DETECTED for {}", result.target).red().bold());
            }
            prev_fingerprints.insert(result.target.clone(), current_fps);

            output_results(result, ctx.args.format, &ctx.args.http_protocol, targets.len() > 1)?;
        }
        if !ctx.args.diagnose_only {
            for failure in &pass.failures {
                print_structured(ctx.args.format, failure, || {})?;
            }
        }

        sleep_while_running(Duration::from_secs(interval));
    }

    println!("\nWatch stopped.");
    Ok(())
}

/// One target's diagnosis, the shape printed by `dcert diagnose`.
#[derive(Debug, serde::Serialize)]
pub struct DiagnoseOutput {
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
pub struct CheckContext<'a> {
    pub args: &'a CheckArgs,
    pub probe_opts: &'a ProbeOptions<'a>,
    pub public_roots: &'a trust::PublicRoots,
    pub body: Option<&'a [u8]>,
    pub stdin_pem: Option<&'a str>,
    pub kb: Option<&'a diagnose::KnowledgeBase>,
    pub reference: Option<&'a kbref::ReferenceBase>,
    pub probe: &'a diagnose::ProbeContext<'a>,
}

/// What one pass produced: the results, the `dcert diagnose` records and
/// the exit code so far.
pub struct CheckPass {
    pub results: Vec<TargetResult>,
    pub diagnose_outputs: Vec<DiagnoseOutput>,
    /// Targets that failed outright, printed on stdout for JSON and YAML.
    pub failures: Vec<FailureOutput>,
    pub exit_code: i32,
}

/// A target that failed outright: what `--format json` or `yaml` prints in
/// place of the certificate record.
#[derive(Debug, serde::Serialize)]
pub struct FailureOutput {
    pub target: String,
    pub error: serde_json::Value,
    pub diagnosis: Vec<diagnose::Diagnosis>,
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
pub enum TargetDocument<'a> {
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
pub fn run_once(ctx: &CheckContext<'_>, targets: &[String]) -> CheckPass {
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

pub fn print_diagnose_output_pretty(items: &[DiagnoseOutput]) {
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
