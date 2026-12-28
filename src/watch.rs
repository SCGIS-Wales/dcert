//! Watch mode, its Ctrl+C handling, and the pass over the targets it shares
//! with a normal run.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use colored::*;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use dcert::cli::{CheckArgs, OutputFormat, exit_code};
use dcert::output::{self, StructuredOutput, TargetResult, output_results, print_structured, process_target};
use dcert::tlsopts::ProbeOptions;
use dcert::{diagnose, kbref, term, trust};
use dcert::{err, errln, outln, warnln};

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
            errln!("\n{} Interrupted (Ctrl+C). Exiting cleanly.", "^C".yellow().bold());
            std::process::exit(exit_code::INTERRUPTED);
        }
        errln!(
            "\n{} Stopping watch after this iteration (Ctrl+C again to exit now).",
            "^C".yellow().bold()
        );
    }) {
        warnln!(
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

/// One pass of watch mode in JSON (one line) or YAML (one document).
#[derive(serde::Serialize)]
struct WatchPass<'a> {
    iteration: u64,
    /// When the pass started, RFC 3339.
    at: &'a str,
    /// Targets whose certificates changed since the previous pass.
    changed: Vec<&'a str>,
    results: WatchResults<'a>,
    failures: &'a [FailureOutput],
}

#[derive(serde::Serialize)]
#[serde(untagged)]
enum WatchResults<'a> {
    Check(Vec<WatchResult<'a>>),
    Diagnose(&'a [DiagnoseOutput]),
}

#[derive(serde::Serialize)]
struct WatchResult<'a> {
    target: &'a str,
    #[serde(flatten)]
    output: StructuredOutput,
}

/// Run [`run_once`] every `interval` seconds until Ctrl+C and return the exit
/// code of the last pass.
///
/// Banners go to stderr, so stdout holds reports only: in JSON one document
/// on one line for each pass, in YAML one document after each `---`.
pub fn run_watch(ctx: &CheckContext<'_>, targets: &[String], interval: u64) -> Result<i32> {
    // The first Ctrl+C stops the loop between iterations (see
    // `register_sigint_handler`).
    COOPERATIVE_STOP.store(true, Ordering::SeqCst);

    let mut iteration = 0u64;
    let mut code = exit_code::SUCCESS;
    let mut previous: std::collections::HashMap<String, Vec<Option<String>>> = std::collections::HashMap::new();

    while RUNNING.load(Ordering::SeqCst) {
        iteration += 1;
        let at = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "unknown time".to_string());
        warnln!(
            "{}",
            format!("=== Watch iteration {iteration} at {at} ===").bold().cyan()
        );

        let pass = run_once(ctx, targets);
        let mut changed = Vec::new();
        for result in &pass.results {
            let fingerprints: Vec<Option<String>> = result.infos.iter().map(|c| c.sha256_fingerprint.clone()).collect();
            let before = previous.insert(result.target.clone(), fingerprints.clone());
            if before.is_some_and(|b| b != fingerprints) {
                errln!("{}", format!("CHANGE DETECTED for {}", result.target).red().bold());
                changed.push(result.target.as_str());
            }
        }
        print_watch_pass(ctx.args, &pass, iteration, &at, changed, targets.len() > 1)?;
        code = final_exit_code(ctx.args, &pass.results, pass.exit_code);

        // Nobody reads the reports any more (`dcert --watch ... | head`).
        if term::stdout_closed() {
            break;
        }
        sleep_while_running(Duration::from_secs(interval));
    }

    warnln!("Watch stopped.");
    Ok(code)
}

fn print_watch_pass(
    args: &CheckArgs,
    pass: &CheckPass,
    iteration: u64,
    at: &str,
    changed: Vec<&str>,
    multi_target: bool,
) -> Result<()> {
    if matches!(args.format, OutputFormat::Pretty) {
        if args.diagnose_only {
            print_diagnose_output_pretty(&pass.diagnose_outputs);
        }
        for result in pass.results.iter().filter(|_| !args.diagnose_only) {
            output_results(result, args.format, &args.http_protocol, multi_target)?;
        }
        return Ok(());
    }
    let document = WatchPass {
        iteration,
        at,
        changed,
        results: if args.diagnose_only {
            WatchResults::Diagnose(&pass.diagnose_outputs)
        } else {
            WatchResults::Check(
                pass.results
                    .iter()
                    .map(|r| WatchResult {
                        target: &r.target,
                        output: StructuredOutput::from(r),
                    })
                    .collect(),
            )
        },
        failures: &pass.failures,
    };
    if matches!(args.format, OutputFormat::Json) {
        outln!("{}", serde_json::to_string(&document)?);
    } else {
        outln!("---");
        print_structured(args.format, &document, || {})?;
    }
    Ok(())
}

/// The exit code of a pass once the certificates themselves are judged:
/// expired, revoked, a revocation check that failed, or `--expiry-warn`. The
/// highest code wins.
pub fn final_exit_code(args: &CheckArgs, results: &[TargetResult], code: i32) -> i32 {
    let mut code = code;
    let mut raise = |to: i32| code = code.max(to);
    for result in results {
        if result.infos.iter().any(|c| c.is_expired) {
            raise(exit_code::CERT_EXPIRED);
        }
        for status in result.infos.iter().filter_map(|c| c.revocation_status.as_deref()) {
            if status == "revoked" {
                raise(exit_code::CERT_REVOKED);
            } else if status.starts_with("error") {
                // A revocation check that could not complete is not a clean result.
                raise(exit_code::REVOCATION_CHECK_FAILED);
            }
        }
    }
    if let Some(warn_days) = args.expiry_warn {
        for result in results {
            if results.len() > 1 {
                warnln!("--- Expiry check: {} ---", result.target);
            }
            if output::check_expiry_warnings(&result.infos, warn_days) > 0 {
                raise(exit_code::EXPIRY_WARNING);
            }
        }
    }
    code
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

/// What one target gave.
#[derive(Default)]
struct TargetOutcome {
    result: Option<TargetResult>,
    diagnose: Option<DiagnoseOutput>,
    failure: Option<FailureOutput>,
    exit_code: i32,
}

/// Probe and diagnose every target once, `--jobs` of them at a time. A normal
/// run calls it once; watch mode calls it on every iteration, so both share
/// one implementation.
///
/// Everything keeps the order of the targets: the results, and the stderr
/// lines each target wrote, which appear as soon as every earlier target is
/// done.
pub fn run_once(ctx: &CheckContext<'_>, targets: &[String]) -> CheckPass {
    let mut pass = CheckPass {
        results: Vec::new(),
        diagnose_outputs: Vec::new(),
        failures: Vec::new(),
        exit_code: exit_code::SUCCESS,
    };
    let mut add = |outcome: TargetOutcome| {
        pass.results.extend(outcome.result);
        pass.diagnose_outputs.extend(outcome.diagnose);
        pass.failures.extend(outcome.failure);
        pass.exit_code = pass.exit_code.max(outcome.exit_code);
    };

    let jobs = usize::try_from(ctx.args.jobs).unwrap_or(1).min(targets.len());
    if jobs <= 1 {
        for target in targets {
            add(check_one(ctx, target));
        }
        return pass;
    }

    let next = AtomicUsize::new(0);
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            let sender = sender.clone();
            let next = &next;
            scope.spawn(move || {
                while let Some((index, target)) = {
                    let index = next.fetch_add(1, Ordering::SeqCst);
                    targets.get(index).map(|t| (index, t))
                } {
                    let done = term::capture_stderr(|| check_one(ctx, target));
                    if sender.send((index, done)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(sender);

        let mut waiting: std::collections::BTreeMap<usize, (TargetOutcome, String)> = std::collections::BTreeMap::new();
        let mut shown = 0;
        for (index, done) in receiver {
            waiting.insert(index, done);
            while let Some((outcome, stderr)) = waiting.remove(&shown) {
                err!("{stderr}");
                add(outcome);
                shown += 1;
            }
        }
    });
    pass
}

/// Probe one target and diagnose what came back.
fn check_one(ctx: &CheckContext<'_>, target: &str) -> TargetOutcome {
    let args = ctx.args;
    let mut outcome = match process_target(target, args, ctx.probe_opts, ctx.public_roots, ctx.body, ctx.stdin_pem) {
        Ok(result) => target_succeeded(ctx, target, result),
        Err(e) => target_failed(ctx, target, &e),
    };
    if let Some(diagnosed) = outcome.diagnose.as_mut() {
        let class = diagnosed.failure.as_ref().and_then(|f| f["class"].as_str());
        diagnosed.probes = follow_up_probes(ctx, target, class);
        diagnosed.outcomes = dcert::handshake::outcome_counts(&diagnosed.probes);
        diagnosed.address_split = dcert::handshake::address_split(&diagnosed.probes);
    }
    outcome
}

fn target_succeeded(ctx: &CheckContext<'_>, target: &str, mut result: TargetResult) -> TargetOutcome {
    let args = ctx.args;
    let mut keep_body = args.show_body;
    if let Some(kb) = ctx.kb {
        let evidence = diagnose::Evidence::from_result(
            target,
            ctx.probe,
            result.conn_info.as_ref(),
            &result.infos,
            result.root_trust.as_ref(),
        );
        let report = diagnose::diagnose(kb, &evidence);
        keep_body |= report.body_matched;
        result.diagnosis = report.findings;
        result.platforms = report.platforms.clone();
        if let Some(rb) = ctx.reference {
            result.context = kbref::annotate(rb, &evidence);
        }
    }
    // The body excerpt is evidence, not output: keep it only when asked for or
    // when a finding cites it.
    if !keep_body && let Some(conn) = result.conn_info.as_mut() {
        conn.http_body_excerpt = None;
        conn.http_body_truncated = false;
    }
    let conn = result.conn_info.as_ref();
    let diagnose = args.diagnose_only.then(|| DiagnoseOutput {
        target: target.to_string(),
        failure: None,
        error: None,
        http_status: conn.map(|c| c.http_response_code).filter(|c| *c > 0),
        diagnosis: result.diagnosis.clone(),
        platforms: result.platforms.clone(),
        context: result.context.clone(),
        body_excerpt: conn.and_then(|c| c.http_body_excerpt.clone()),
        body_truncated: conn.is_some_and(|c| c.http_body_truncated),
        probes: Vec::new(),
        outcomes: Default::default(),
        address_split: None,
    });
    // CLIENT_CERT_ERROR when the server demanded a client certificate we did
    // not supply: more specific than VERIFY_FAILED, and it says what to fix.
    let exit_code = match conn {
        Some(c) if c.client_auth_required => exit_code::CLIENT_CERT_ERROR,
        Some(c) if c.verify_result.is_some() => exit_code::VERIFY_FAILED,
        _ => exit_code::SUCCESS,
    };
    TargetOutcome {
        result: Some(result),
        diagnose,
        failure: None,
        exit_code,
    }
}

fn target_failed(ctx: &CheckContext<'_>, target: &str, e: &anyhow::Error) -> TargetOutcome {
    let args = ctx.args;
    let pretty = matches!(args.format, OutputFormat::Pretty);
    // JSON and YAML carry the failure on stdout; stderr keeps the human
    // readable line for pretty output only.
    if pretty || args.diagnose_only {
        errln!(
            "{} {}: {}",
            "Error:".red().bold(),
            target,
            dcert::debug::display_safe(&format!("{e:#}"))
        );
        if let Some(h) = e.downcast_ref::<dcert::handshake::HandshakeFailureError>() {
            for line in h.detail_lines(args.debug) {
                errln!("  {}", dcert::debug::display_safe(&line));
            }
        }
    }
    let mut failure = FailureOutput {
        target: target.to_string(),
        error: error_object(e),
        diagnosis: Vec::new(),
    };
    let mut diagnose = None;
    if let Some(kb) = ctx.kb {
        let evidence = diagnose::Evidence::from_error(target, ctx.probe, e);
        let report = diagnose::diagnose(kb, &evidence);
        failure.diagnosis = report.findings.clone();
        if args.diagnose_only {
            diagnose = Some(DiagnoseOutput {
                target: target.to_string(),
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
            // Failed probes have no stdout record; keep the diagnosis next to
            // the error on stderr.
            err!("{}", output::diagnosis_text(&report.platforms, &report.findings, &[]));
        }
    }
    TargetOutcome {
        result: None,
        diagnose,
        failure: (!args.diagnose_only).then_some(failure),
        exit_code: exit_code::ERROR,
    }
}

/// The follow-up probes as a table, then the outcome distribution.
fn print_probe_table(item: &DiagnoseOutput) {
    outln!("{}", "Probes:".bold());
    outln!(
        "  {:<40} {:>3}  {:<28} {:>8} {:>8}",
        "ADDRESS",
        "#",
        "OUTCOME",
        "BYTES IN",
        "TIME"
    );
    for r in &item.probes {
        outln!(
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
    outln!("Outcomes: {}", dist.join(", "));
    if let Some(split) = &item.address_split {
        outln!("{}", split.yellow());
    }
    outln!();
}

pub fn print_diagnose_output_pretty(items: &[DiagnoseOutput]) {
    for item in items {
        outln!("{}", format!("--- {} ---", item.target).bold().cyan());
        if let Some(e) = &item.error {
            outln!("{} {e}", "Probe failed:".red().bold());
        } else if let Some(s) = item.http_status {
            outln!("Probe completed: HTTP {s}");
        } else {
            outln!("Probe completed");
        }
        if !item.probes.is_empty() {
            print_probe_table(item);
        }
        if item.diagnosis.is_empty() {
            outln!("No knowledge base entry matched. Re-run with --debug for the raw exchange.");
            outln!();
        }
        dcert::out!(
            "{}",
            output::diagnosis_text(&item.platforms, &item.diagnosis, &item.context)
        );
        if let Some(body) = &item.body_excerpt {
            outln!("{}", "Response body:".bold());
            for line in body.lines() {
                outln!("  {}", dcert::debug::display_safe(line));
            }
            if item.body_truncated {
                outln!("  {}", "[truncated at --body-limit]".dimmed());
            }
            outln!();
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
