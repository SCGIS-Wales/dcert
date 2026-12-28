use anyhow::{Context, Result};
use colored::*;
use pem_rfc7468::LineEnding;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

use crate::cert::{CertInfo, CertProcessOpts, extract_ocsp_url, parse_cert_infos_from_pem};
use crate::cli::{CheckArgs, CipherNotation, HttpProtocol, OutputFormat, SortOrder};
use crate::compliance::{self, ChainComplianceReport, Severity};
use crate::convert::{CertRole, ConvertResult, OnExisting, write_public_file};
use crate::debug::debug_log;
use crate::debug::display_safe;
use crate::diagnose::{Diagnosis, PlatformHint};
use crate::keyex::{self, KeyExchangeClass, PqProbeStatus};
use crate::mtls::ClientAuthStatus;
use crate::ocsp::check_ocsp_status;
use crate::tls::{
    ClientIdentity, PqProbeRequest, ProbeTransport, StarttlsFetchOptions, TlsConnectionInfo, TlsFetchOptions,
    fetch_tls_chain_openssl, fetch_tls_chain_starttls, probe_post_quantum,
};
use crate::tlsopts::ProbeOptions;
use crate::trust::{PublicRoots, RootTrustClass, RootTrustInfo, TrustOpts, assess_root_trust};

/// Debug/connection info for pretty output.
#[derive(Debug)]
pub struct PrettyDebugInfo<'a> {
    pub hostname: Option<&'a str>,
    pub conn: Option<&'a TlsConnectionInfo>,
    pub http_protocol: &'a HttpProtocol,
}

/// Key exchange group, its post quantum classification and the optional
/// `--pq-probe` verdict.
fn print_key_exchange(conn: &TlsConnectionInfo) {
    match conn.tls_key_exchange_group.as_deref() {
        Some(group) => {
            let class = conn.key_exchange_class;
            let label = match class {
                KeyExchangeClass::HybridPq | KeyExchangeClass::PurePq => class.label().green(),
                KeyExchangeClass::ObsoletePq => class.label().yellow(),
                KeyExchangeClass::Classical | KeyExchangeClass::Unknown => class.label().normal(),
            };
            outln!("  TLS key exchange: {group} ({label})");
            if let Some(replacement) = keyex::obsolete_group_replacement(group) {
                outln!(
                    "    {} pre standard draft group; the server should offer {replacement}",
                    "Warning:".yellow().bold()
                );
            }
        }
        None => outln!(
            "  TLS key exchange: not reported by the linked {} (needs OpenSSL 3.2 or later)",
            openssl::version::version()
        ),
    }
    if let Some(ref pq) = conn.post_quantum_probe {
        let status = match pq.status {
            PqProbeStatus::Supported => "supported".green(),
            PqProbeStatus::NotSupported => "not supported".red(),
            PqProbeStatus::NotTestable => "not testable".yellow(),
        };
        outln!("  Post quantum key exchange (RFC 10024 hybrids): {status}");
        outln!("    {}", crate::debug::redact_key_material(&pq.detail));
    }
}

/// CA names from the server's CertificateRequest, if it sent any.
fn print_acceptable_cas(conn: &TlsConnectionInfo) {
    if conn.acceptable_client_cas.is_empty() {
        outln!("  The server did not list which CAs it accepts.");
    } else {
        outln!("  Client certificates must be issued by one of:");
        for ca in &conn.acceptable_client_cas {
            outln!("    - {}", display_safe(ca));
        }
    }
}

pub fn print_pretty(infos: &[CertInfo], debug: &PrettyDebugInfo<'_>) {
    // mTLS-required servers: print a high-visibility banner before anything
    // else, then fall through to render the captured chain. The chain was
    // received during the handshake (server's Certificate flight arrives
    // before any CertificateRequest) so the user can inspect the server
    // identity even though the handshake aborted.
    if let Some(conn) = debug.conn
        && conn.client_auth_required
    {
        outln!();
        outln!(
            "{} {}",
            "[mTLS REQUIRED]".red().bold(),
            "This server requires client certificate authentication.".bold()
        );
        if !conn.tls_version.starts_with("unknown") {
            outln!(
                "  The {} handshake completed, then the server refused the connection because no client certificate was sent.",
                conn.tls_version
            );
        }
        print_acceptable_cas(conn);
        outln!(
            "  Re-run with {} or {} to authenticate.",
            "--client-cert <pem> --client-key <pem>".cyan(),
            "--pkcs12 <p12> --cert-password ...".cyan()
        );
        outln!("  The server's certificate chain is shown below for reference.");
        outln!();
    } else if let Some(conn) = debug.conn
        && conn.client_auth == ClientAuthStatus::Optional
    {
        outln!();
        outln!(
            "{} {}",
            "[mTLS OPTIONAL]".yellow().bold(),
            "The server asked for a client certificate but accepted the connection without one.".bold()
        );
        print_acceptable_cas(conn);
        outln!(
            "  The application behind it may still require one; re-run with {} to authenticate.",
            "--client-cert <pem> --client-key <pem>".cyan()
        );
        outln!();
    }

    if let (Some(host), Some(conn)) = (debug.hostname, debug.conn)
        && let Some(leaf) = infos.first()
        && !conn.client_auth_required
    {
        let matched = cert_matches_hostname(leaf, host);
        let status = if matched { "true".green() } else { "false".red() };
        outln!();
        outln!("{}", "Debug".bold());
        // Show the negotiated ALPN protocol if available, otherwise the requested protocol
        let proto_display = match &conn.negotiated_protocol {
            Some(proto) => match proto.as_str() {
                "h2" => "HTTP/2 (h2)".to_string(),
                "http/1.1" => "HTTP/1.1".to_string(),
                other => other.to_string(),
            },
            None => match debug.http_protocol {
                HttpProtocol::Http2 => "HTTP/2 (requested, ALPN not supported by server)".to_string(),
                HttpProtocol::Http1_1 => "HTTP/1.1".to_string(),
            },
        };
        outln!("  HTTP protocol: {proto_display}");
        if let Some(ref override_desc) = conn.connect_override {
            outln!("  Connection override: {}", override_desc.cyan());
        } else if let Some(ref peer) = conn.peer_address {
            outln!("  Connected to: {peer}");
        }
        if conn.http_response_code > 0 {
            let code_color = match conn.http_response_code {
                200..=299 => conn.http_response_code.to_string().green(),
                300..=399 => conn.http_response_code.to_string().yellow(),
                400..=499 => conn.http_response_code.to_string().red(),
                500..=599 => conn.http_response_code.to_string().red().bold(),
                _ => conn.http_response_code.to_string().normal(),
            };
            outln!("  HTTP response code: {code_color}");
        } else {
            outln!("  HTTP response code: not available");
        }
        outln!("  Hostname matches certificate SANs/CN: {status}");
        outln!("  TLS version used: {}", conn.tls_version);
        let label = match conn.tls_cipher.notation {
            CipherNotation::Iana => " (IANA)",
            CipherNotation::Openssl => " (OpenSSL)",
            CipherNotation::All => "",
        };
        outln!("  TLS ciphersuite agreed{label}: {}", conn.tls_cipher.display());
        print_key_exchange(conn);
        outln!("  Client certificate (mTLS): {}", conn.client_auth.label());
        let ct_str = if leaf.ct_present { "true".green() } else { "false".red() };
        outln!("  Certificate transparency: {ct_str}");

        // Verification result
        if conn.verification_disabled {
            outln!(
                "  Chain verification: {}",
                "DISABLED (--no-verify; result not trustworthy)".yellow().bold()
            );
            for detail in &conn.chain_validation_errors {
                outln!("    {}", detail.yellow());
            }
        } else if let Some(ref err) = conn.verify_result {
            outln!("  Chain verification: {}", err.red());
            for detail in &conn.chain_validation_errors {
                outln!("    {}", detail.red());
            }
        } else {
            outln!("  Chain verification: {}", "ok".green());
        }

        outln!();
        outln!("  Network latency (DNS resolution):      {} ms", conn.dns_latency);
        outln!("  Network latency (layer 4/TCP connect): {} ms", conn.l4_latency);
        outln!("  Network latency (layer 7/TLS+HTTP):    {} ms", conn.l7_latency);
        outln!();
        outln!(
            "Note: DNS, Layer 4, and Layer 7 latencies are measured separately and should not be summed. \
DNS covers name resolution only; Layer 4 covers DNS + TCP connection; \
Layer 7 covers TLS handshake, sending the HTTP request, and reading the \
HTTP status line (not the full response body)."
        );
        outln!();
    }
    for info in infos {
        outln!("{}", "Certificate".bold());
        outln!("  Index        : {}", info.index);
        if let Some(cn) = &info.common_name {
            outln!("  Common Name  : {}", display_safe(cn));
        }
        outln!("  Subject      : {}", display_safe(&info.subject));
        outln!("  Issuer       : {}", display_safe(&info.issuer));
        outln!("  Serial       : {}", info.serial_number);
        outln!("  Not Before   : {}", info.not_before);
        outln!("  Not After    : {}", info.not_after);

        if !info.subject_alternative_names.is_empty() {
            outln!("  SANs         :");
            for san in &info.subject_alternative_names {
                outln!("    - {}", display_safe(san));
            }
        }

        if let Some(ref fp) = info.sha256_fingerprint {
            outln!("  SHA-256      : {fp}");
        }

        if let Some(ref alg) = info.signature_algorithm {
            outln!("  Sig Algorithm: {alg}");
        }

        if let Some(ref alg) = info.public_key_algorithm {
            let size_str = info
                .public_key_size_bits
                .map(|s| format!(" ({s} bits)"))
                .unwrap_or_default();
            outln!("  Public Key   : {alg}{size_str}");
        }

        if let Some(ref ku) = info.key_usage {
            outln!("  Key Usage    : {}", ku.join(", "));
        }

        if let Some(ref eku) = info.extended_key_usage {
            outln!("  Ext Key Usage: {}", eku.join(", "));
        }

        if let Some(ref bc) = info.basic_constraints {
            let ca_str = if bc.ca { "true" } else { "false" };
            let path_str = bc
                .path_len_constraint
                .map(|p| format!(", pathLen={p}"))
                .unwrap_or_default();
            outln!("  Basic Constr : CA={ca_str}{path_str}");
        }

        if let Some(ref aia) = info.authority_info_access {
            outln!("  Auth Info    :");
            for entry in aia {
                outln!("    - {}", display_safe(entry));
            }
        }

        if let Some(ref rev) = info.revocation_status {
            let colored_status = match rev.as_str() {
                "good" => rev.green(),
                "revoked" => rev.red().bold(),
                r if r.starts_with("error") => rev.red(),
                _ => rev.yellow(),
            };
            outln!("  Revocation   : {colored_status}");
        }

        let status = if info.is_expired {
            "expired".red()
        } else {
            "valid".green()
        };
        outln!("  Status       : {status}");
        outln!();
    }
}

/// Render the chain-level root-CA trust classification.
pub fn print_root_trust_pretty(trust: &RootTrustInfo) {
    let colored_label = match trust.classification {
        RootTrustClass::PubliclyTrusted => "Publicly trusted CA".green().bold(),
        RootTrustClass::PubliclyTrustedEmail => "Publicly trusted for email (S/MIME) only".cyan().bold(),
        RootTrustClass::IndustryPki => "Industry PKI (not trusted by browsers)".cyan().bold(),
        RootTrustClass::PubliclyTrustedOther => "Publicly trusted, but not by Mozilla".yellow().bold(),
        RootTrustClass::CloudServiceCa => "Cloud provider service CA".cyan().bold(),
        RootTrustClass::PrivatePki => "Private PKI".yellow().bold(),
        RootTrustClass::SelfSigned => "Self-signed".red().bold(),
        RootTrustClass::Incomplete => "Incomplete chain".yellow().bold(),
        RootTrustClass::Unknown => "Unknown".normal(),
    };

    outln!("{}", "Root CA trust".bold());
    outln!("  Classification : {colored_label}");
    if let Some(ref subject) = trust.trust_anchor_subject {
        let in_chain = if trust.anchor_present_in_chain {
            " (present in chain)"
        } else {
            " (resolved from trust store)"
        };
        outln!("  Trust anchor   : {}{}", display_safe(subject), in_chain.dimmed());
    }
    if let Some(ref fp) = trust.trust_anchor_sha256 {
        outln!("  Anchor SHA-256 : {fp}");
    }
    if let Some(program) = trust.trust_program {
        let operator = trust.operator.map(|o| format!(" ({o})")).unwrap_or_default();
        outln!("  Trust program  : {program}{}", operator.dimmed());
    }
    if let Some(ref stores) = trust.root_stores {
        outln!(
            "  Root stores    : {}",
            if stores.is_empty() {
                "none for this certificate".to_string()
            } else {
                stores.join(", ")
            }
        );
    }
    if let Some(ref hint) = trust.service_hint {
        outln!("  {} {hint}", "Service:".cyan().bold());
    }
    for note in trust.store_notes.iter().flatten() {
        outln!("  {} {note}", "Store limit:".yellow().bold());
    }
    if trust.preproduction == Some(true) {
        outln!("  Preproduction  : {}", "yes (test root)".yellow());
    }
    if let Some(ref note) = trust.purpose_note {
        outln!("  {} {note}", "Purpose:".yellow().bold());
    }
    if trust.chain_completed_via_aia {
        outln!("  Chain completed via AIA: {}", "yes".cyan());
    }
    if let Some(reachable) = trust.private_backend_reachable {
        let r = if reachable {
            "reachable".green()
        } else {
            "unreachable".red()
        };
        outln!("  Private CA backend: {r}");
    }
    if let Some(ref detail) = trust.detail {
        outln!("  {}", detail.dimmed());
    }
    outln!("  Public root source: {}", trust.source.dimmed());
    outln!();
}

pub fn cert_matches_hostname(cert: &CertInfo, host: &str) -> bool {
    let host = host.trim().to_lowercase();

    // An IP literal (bracketed when it came from a URL) matches an IP SAN.
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&host);
    if let Ok(ip) = bare.parse::<std::net::IpAddr>()
        && cert
            .subject_alternative_names
            .iter()
            .filter_map(|san| san.strip_prefix("IP:"))
            .any(|san| san.trim().parse::<std::net::IpAddr>() == Ok(ip))
    {
        return true;
    }

    // Helper for wildcard matching
    fn matches_wildcard(pattern: &str, hostname: &str) -> bool {
        // Only allow wildcard at the start, e.g. *.example.com
        if let Some(stripped) = pattern.strip_prefix("*.") {
            let host_labels: Vec<&str> = hostname.split('.').collect();
            let pattern_labels: Vec<&str> = stripped.split('.').collect();
            if host_labels.len() < pattern_labels.len() + 1 {
                return false;
            }
            let host_suffix = host_labels[1..].join(".");
            return host_suffix == stripped;
        }
        false
    }

    // Check Common Name
    if let Some(cn) = &cert.common_name {
        let cn = cn.trim().to_lowercase();
        if cn == host {
            return true;
        }
        if cn.starts_with("*.") && matches_wildcard(&cn, &host) {
            return true;
        }
    }
    // Check SANs
    for san in &cert.subject_alternative_names {
        if let Some(san_host) = san.strip_prefix("DNS:") {
            let san_host = san_host.trim().to_lowercase();
            if san_host == host {
                return true;
            }
            if san_host.starts_with("*.") && matches_wildcard(&san_host, &host) {
                return true;
            }
        }
    }
    false
}

/// Result of processing a single target.
#[derive(Debug)]
pub struct TargetResult {
    pub target: String,
    pub conn_info: Option<TlsConnectionInfo>,
    pub infos: Vec<CertInfo>,
    pub pem_data: String,
    /// The chain `--export-pem -` asked to include in the output.
    pub pem_export: Option<String>,
    pub compliance_report: Option<ChainComplianceReport>,
    pub root_trust: Option<RootTrustInfo>,
    /// Proxy, TLS, mTLS and platform findings, earliest layer first.
    pub diagnosis: Vec<Diagnosis>,
    /// Products identified on the request path (CloudFront, Apigee, Envoy,
    /// ...). Empty when nothing named a vendor.
    pub platforms: Vec<PlatformHint>,
    /// Context notes from the reference knowledge base (what the status,
    /// headers and body sentences of the response mean).
    pub context: Vec<crate::kbref::Note>,
}

/// JSON/YAML wrapper that includes both certificates and connection metadata.
#[derive(serde::Serialize, Debug)]
pub struct StructuredOutput {
    pub certificates: Vec<CertInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection: Option<TlsConnectionInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compliance: Option<ChainComplianceReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_trust: Option<RootTrustInfo>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnosis: Vec<Diagnosis>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub platforms: Vec<PlatformHint>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<crate::kbref::Note>,
    /// PEM chain, present only with `--export-pem -`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pem_data: Option<String>,
}

/// The JSON schema of `dcert check --format json`, a checked-in file.
/// `tests/output_schema.rs` holds real output against it.
pub fn check_schema() -> serde_json::Value {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/kb/check.schema.json"
    )))
    .unwrap_or_default()
}

impl From<&TargetResult> for StructuredOutput {
    fn from(result: &TargetResult) -> Self {
        Self {
            certificates: result.infos.clone(),
            connection: result.conn_info.clone(),
            compliance: result.compliance_report.clone(),
            root_trust: result.root_trust.clone(),
            diagnosis: result.diagnosis.clone(),
            platforms: result.platforms.clone(),
            context: result.context.clone(),
            pem_data: result.pem_export.clone(),
        }
    }
}

/// The client certificate configured on the command line, if any.
pub fn client_identity(args: &CheckArgs) -> ClientIdentity<'_> {
    ClientIdentity {
        client_cert_path: args.client_cert.as_deref(),
        client_key_path: args.client_key.as_deref(),
        pkcs12_path: args.pkcs12.as_deref(),
        cert_password: args.cert_password.as_deref(),
    }
}

/// Split a STARTTLS target into host and port.
///
/// The target parser prepends `https://` to bare hostnames, and a user may
/// paste a URL, so any scheme, path, query and userinfo are dropped first.
/// IPv6 literals keep working in their bracketed form (`[::1]:587`). A
/// missing or unparsable port falls back to the protocol default.
pub fn starttls_host_port(target: &str, default_port: u16) -> (String, u16) {
    let rest = target.split_once("://").map_or(target, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    if let Some(inner) = authority.strip_prefix('[')
        && let Some((host, tail)) = inner.split_once(']')
    {
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return (host.to_string(), port);
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => match port.parse() {
            Ok(p) => (host.to_string(), p),
            Err(_) => (host.to_string(), default_port),
        },
        _ => (authority.to_string(), default_port),
    }
}

/// Process a single target (PEM file, HTTPS URL, or stdin PEM data) and return results.
///
/// When `target` is `"-"`, the PEM data should be passed via `stdin_pem`.
#[allow(clippy::too_many_arguments)]
pub fn process_target(
    target: &str,
    args: &CheckArgs,
    probe_opts: &ProbeOptions<'_>,
    public_roots: &PublicRoots,
    body: Option<&[u8]>,
    stdin_pem: Option<&str>,
) -> Result<TargetResult> {
    debug_log!(args.debug, "Processing target: {}", target);

    // Auto-enable extensions and fingerprint for compliance mode (needed for full analysis)
    let compliance_mode = args.compliance;
    let opts = CertProcessOpts {
        expired_only: args.expired_only,
        fingerprint: args.fingerprint || compliance_mode,
        extensions: args.extensions || compliance_mode,
    };

    let proxy_config = &probe_opts.proxy;
    let identity = probe_opts.identity;
    if let Some(profile) = args.tls.tls_profile {
        warnln!(
            "Note: --tls-profile {profile:?} offers groups {} (ML-KEM hybrids need OpenSSL 3.5+; linked: {})",
            probe_opts.settings.groups.as_deref().unwrap_or("default"),
            openssl::version::version()
        );
    }

    let (pem_data, conn_info) = if target == "-" {
        let pem = stdin_pem
            .ok_or_else(|| anyhow::anyhow!("No PEM data received from stdin"))?
            .to_string();
        (pem, None)
    } else if let Some(protocol) = args.tls.starttls {
        // STARTTLS mode: target is host[:port]. The target parser adds
        // `https://` to bare hostnames, so the scheme is stripped here.
        let (host, port) = starttls_host_port(target, protocol.default_port());
        let host = host.as_str();
        let probe = probe_opts.tls_probe();
        let mut conn = fetch_tls_chain_starttls(&StarttlsFetchOptions {
            probe,
            host,
            port,
            protocol,
            identity,
        })?;
        if args.tls.pq_probe {
            conn.post_quantum_probe = Some(probe_post_quantum(
                &PqProbeRequest {
                    host,
                    port,
                    transport: ProbeTransport::Starttls(protocol),
                    proxy_config: None,
                    identity,
                    alpn: None,
                },
                &probe,
            ));
        }
        let pem = conn.pem_data.clone();
        (pem, Some(conn))
    } else if target.starts_with("https://") {
        let method_str = args.method.to_string();
        let probe = probe_opts.tls_probe();
        let mut conn = fetch_tls_chain_openssl(&TlsFetchOptions {
            probe,
            endpoint: target,
            method: &method_str,
            headers: &args.header,
            body,
            http_protocol: args.http_protocol,
            proxy_config,
            identity,
            body_limit: args.body_limit,
        })?;
        if args.tls.pq_probe
            && let Ok(url) = Url::parse(target)
            && let Some(host) = url.host_str()
        {
            conn.post_quantum_probe = Some(probe_post_quantum(
                &PqProbeRequest {
                    host,
                    port: url.port().unwrap_or(443),
                    transport: ProbeTransport::Tls,
                    proxy_config: Some(proxy_config),
                    identity,
                    alpn: Some(args.http_protocol),
                },
                &probe,
            ));
        }
        let pem = conn.pem_data.clone();
        (pem, Some(conn))
    } else {
        let pem = crate::fileio::read_capped_string(
            std::path::Path::new(target),
            crate::limits::MAX_INPUT_FILE_BYTES,
            "PEM file",
        )?;
        (pem, None)
    };

    let mut infos = parse_cert_infos_from_pem(&pem_data, &opts).with_context(|| "Failed to parse PEM certificates")?;

    // The chain as DER, in presentation order (leaf first), parsed once and
    // shared by revocation checking and root trust classification.
    let chain_ders: Vec<Vec<u8>> = pem::parse_many(&pem_data)
        .unwrap_or_default()
        .into_iter()
        .filter(|b| b.tag() == "CERTIFICATE")
        .map(|b| b.contents().to_vec())
        .collect();

    // OCSP revocation checking
    if args.check_revocation {
        // Pair each info with its DER by the original chain index, not by
        // position: `--expired-only` drops entries from `infos`.
        for info in infos.iter_mut() {
            if let Some(der) = chain_ders.get(info.index)
                && let Ok((_, cert)) = X509Certificate::from_der(der)
            {
                if let Some(ocsp_url) = extract_ocsp_url(&cert) {
                    let issuer_der = chain_ders.get(info.index + 1).map(Vec::as_slice);
                    let net = crate::ocsp::OcspNetwork {
                        proxy: Some(proxy_config),
                        timeout: std::time::Duration::from_secs(args.connection.timeout),
                        debug: args.debug,
                    };
                    info.revocation_status = Some(check_ocsp_status(der, issuer_der, &ocsp_url, &net));
                } else {
                    info.revocation_status = Some("unknown (no OCSP responder)".to_string());
                }
            }
        }
    }

    // Root-CA trust classification (publicly trusted vs private PKI vs
    // self-signed). On by default; offline unless --resolve-issuers is set.
    // Computed before any sort so per-cert flags map to the original chain
    // order, and the chain DERs are in issuance order (leaf first).
    let root_trust = if args.no_trust_check {
        None
    } else {
        // Per-cert: flag any presented cert that is itself a public root.
        for info in infos.iter_mut() {
            if let Some(der) = chain_ders.get(info.index)
                && public_roots.is_public_root_der(der)
            {
                info.is_public_root = Some(true);
            }
        }

        let trust_opts = TrustOpts {
            resolve_issuers: args.resolve_issuers,
            issuer_timeout: std::time::Duration::from_secs(args.issuer_timeout),
            debug: args.debug,
        };
        Some(assess_root_trust(public_roots, &chain_ders, &trust_opts, proxy_config))
    };

    // Sort certificates by expiry if requested
    if let Some(sort_order) = args.sort_expiry {
        sort_certs_by_expiry(&mut infos, sort_order);
    }

    // Run compliance checks if requested
    let compliance_report = if compliance_mode {
        // Judged from the chain as presented: `infos` may be sorted or
        // filtered by now, and `--no-trust-check` leaves no trust verdict.
        let scope = match compliance::ChainScope::from_trust(root_trust.as_ref()) {
            compliance::ChainScope::Unknown => chain_ders.last().map_or(compliance::ChainScope::Unknown, |top| {
                compliance::ChainScope::from_top(top, public_roots.is_public_root_der(top))
            }),
            known => known,
        };
        Some(compliance::check_chain_compliance_in(&infos, scope))
    } else {
        None
    };

    let conn_info = conn_info.map(|mut conn| {
        conn.tls_cipher.notation = args.tls.notation();
        conn
    });

    Ok(TargetResult {
        target: target.to_string(),
        conn_info,
        infos,
        pem_data,
        pem_export: None,
        compliance_report,
        root_trust,
        diagnosis: Vec::new(),
        platforms: Vec::new(),
        context: Vec::new(),
    })
}

/// Sort certificates by expiry date.
pub fn sort_certs_by_expiry(infos: &mut [CertInfo], sort_order: SortOrder) {
    infos.sort_by(|a, b| {
        let parse_date = |date_str: &str| -> Option<OffsetDateTime> { OffsetDateTime::parse(date_str, &Rfc3339).ok() };

        let ordering = match (parse_date(&a.not_after), parse_date(&b.not_after)) {
            (Some(date_a), Some(date_b)) => date_a.cmp(&date_b),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.not_after.cmp(&b.not_after),
        };

        match sort_order {
            SortOrder::Asc => ordering,
            SortOrder::Desc => ordering.reverse(),
        }
    });
}

/// Check expiry warning threshold and return exit code.
pub fn check_expiry_warnings(infos: &[CertInfo], warn_days: u64) -> i32 {
    let now = OffsetDateTime::now_utc();
    // `--expiry-warn` is range-checked by clap, so the conversion cannot fail
    // in practice; saturate rather than wrap if it ever does.
    let threshold = now + time::Duration::days(i64::try_from(warn_days).unwrap_or(i64::MAX).min(36_500));
    let mut has_warning = false;

    for info in infos {
        if let Ok(not_after) = OffsetDateTime::parse(&info.not_after, &Rfc3339) {
            if info.is_expired {
                warnln!(
                    "{} Certificate {} ({}) is EXPIRED (expired {})",
                    "WARNING:".yellow().bold(),
                    info.index,
                    display_safe(info.common_name.as_deref().unwrap_or(&info.subject)),
                    info.not_after,
                );
                has_warning = true;
            } else if not_after <= threshold {
                let days_left = (not_after - now).whole_days();
                warnln!(
                    "{} Certificate {} ({}) expires in {} days ({})",
                    "WARNING:".yellow().bold(),
                    info.index,
                    display_safe(info.common_name.as_deref().unwrap_or(&info.subject)),
                    days_left,
                    info.not_after,
                );
                has_warning = true;
            }
        }
    }

    if has_warning { 1 } else { 0 }
}

/// Print diff between two sets of certificate infos.
pub fn print_diff(target_a: &str, infos_a: &[CertInfo], target_b: &str, infos_b: &[CertInfo]) {
    outln!("{}", "Certificate Diff".bold());
    outln!("  A: {target_a}");
    outln!("  B: {target_b}");
    outln!();

    let max_len = infos_a.len().max(infos_b.len());
    for i in 0..max_len {
        let a = infos_a.get(i);
        let b = infos_b.get(i);

        match (a, b) {
            (Some(ca), Some(cb)) => {
                outln!("{}", format!("Certificate [{i}]").bold());
                diff_field("Subject", &ca.subject, &cb.subject);
                diff_field("Issuer", &ca.issuer, &cb.issuer);
                diff_field(
                    "Common Name",
                    ca.common_name.as_deref().unwrap_or("(none)"),
                    cb.common_name.as_deref().unwrap_or("(none)"),
                );
                diff_field("Serial", &ca.serial_number, &cb.serial_number);
                diff_field("Not Before", &ca.not_before, &cb.not_before);
                diff_field("Not After", &ca.not_after, &cb.not_after);
                diff_field("Expired", &ca.is_expired.to_string(), &cb.is_expired.to_string());
                if let (Some(fa), Some(fb)) = (&ca.sha256_fingerprint, &cb.sha256_fingerprint) {
                    diff_field("SHA-256", fa, fb);
                }
                let sans_a = ca.subject_alternative_names.join(", ");
                let sans_b = cb.subject_alternative_names.join(", ");
                diff_field("SANs", &sans_a, &sans_b);
                outln!();
            }
            (Some(ca), None) => {
                outln!(
                    "{} Only in A: index={} subject={}",
                    "-".red(),
                    ca.index,
                    display_safe(&ca.subject)
                );
            }
            (None, Some(cb)) => {
                outln!(
                    "{} Only in B: index={} subject={}",
                    "+".green(),
                    cb.index,
                    display_safe(&cb.subject)
                );
            }
            (None, None) => {}
        }
    }
}

pub fn diff_field(name: &str, a: &str, b: &str) {
    let (a, b) = (display_safe(a), display_safe(b));
    if a == b {
        outln!("  {name:<14}: {a}");
    } else {
        outln!("  {:<14}: {} → {}", name, a.to_string().red(), b.to_string().green());
    }
}

/// The PEM text `--export-pem` writes: the chain as fetched, or only the
/// unexpired certificates with `exclude_expired`. `None` when every
/// certificate was filtered out.
pub fn export_pem_text(pem_data: &str, exclude_expired: bool) -> Result<Option<String>> {
    if !exclude_expired {
        return Ok(Some(pem_data.to_string()));
    }
    let blocks = pem::parse_many(pem_data).map_err(|e| anyhow::anyhow!("Failed to parse PEM for export: {e}"))?;
    let now = OffsetDateTime::now_utc();
    let mut filtered_pem = String::new();
    for block in blocks {
        if block.tag() != "CERTIFICATE" {
            continue;
        }
        if let Ok((_, cert)) = X509Certificate::from_der(block.contents()) {
            let not_after: OffsetDateTime = cert.validity().not_after.to_datetime();
            if not_after >= now {
                let pem_str = pem_rfc7468::encode_string("CERTIFICATE", LineEnding::LF, block.contents())
                    .map_err(|e| anyhow::anyhow!("PEM encoding failed: {e}"))?;
                filtered_pem.push_str(&pem_str);
                if !filtered_pem.ends_with('\n') {
                    filtered_pem.push('\n');
                }
            }
        }
    }
    Ok((!filtered_pem.is_empty()).then_some(filtered_pem))
}

/// Export PEM chain to a file, optionally excluding expired certs.
///
/// The confirmation goes to stderr so it never corrupts JSON or YAML on stdout.
pub fn export_pem_chain(
    pem_data: &str,
    export_path: &str,
    exclude_expired: bool,
    on_existing: OnExisting,
) -> Result<()> {
    let Some(export_data) = export_pem_text(pem_data, exclude_expired)? else {
        warnln!("Warning: All certificates were expired. No certificates exported to {export_path}");
        return Ok(());
    };
    write_public_file(export_path, export_data.as_bytes(), on_existing)
        .with_context(|| format!("Failed to write PEM file: {export_path}"))?;
    warnln!("PEM chain exported to {export_path}");
    Ok(())
}

/// Print `value` as JSON or YAML, or run `pretty` for the human readable
/// format. Every subcommand routes its final output through here so the
/// three formats cannot drift apart.
pub fn print_structured<T: serde::Serialize>(format: OutputFormat, value: &T, pretty: impl FnOnce()) -> Result<()> {
    match format {
        OutputFormat::Json => outln!("{}", serde_json::to_string_pretty(value)?),
        OutputFormat::Yaml => outln!("{}", serde_norway::to_string(value)?),
        OutputFormat::Pretty => pretty(),
    }
    Ok(())
}

/// Print compliance findings with a severity badge, one per line.
pub fn print_findings(findings: &[compliance::Finding], indent: &str) {
    for finding in findings {
        let badge = match finding.severity {
            Severity::Error => "ERROR".red().bold(),
            Severity::Warning => "WARN ".yellow(),
            Severity::Info => "INFO ".cyan(),
        };
        outln!(
            "{indent}{badge} [{}] {}",
            finding.category,
            display_safe(&finding.message)
        );
    }
}

/// Output results for a target in the requested format.
pub fn output_results(
    result: &TargetResult,
    format: OutputFormat,
    http_protocol: &HttpProtocol,
    multi_target: bool,
) -> Result<()> {
    if multi_target {
        outln!("{}", format!("--- {} ---", result.target).bold().cyan());
    }

    let hostname = if result.target.starts_with("https://") {
        Url::parse(&result.target)
            .ok()
            .and_then(|u| u.host_str().map(str::to_lowercase))
    } else {
        None
    };

    let output = StructuredOutput::from(result);
    print_structured(format, &output, || {
        let debug = PrettyDebugInfo {
            hostname: hostname.as_deref(),
            conn: result.conn_info.as_ref(),
            http_protocol,
        };
        print_pretty(&result.infos, &debug);

        // Print the root-CA trust classification if available
        if let Some(ref trust) = result.root_trust {
            print_root_trust_pretty(trust);
        }

        // Print compliance report if available
        if let Some(ref report) = result.compliance_report {
            print_compliance_pretty(report);
        }

        out!(
            "{}",
            diagnosis_text(&result.platforms, &result.diagnosis, &result.context)
        );
        if let Some(pem) = &result.pem_export {
            out!("{pem}");
        }
    })
}

/// The one human rendering of a diagnosis, used for check, diagnose and
/// failed probes alike: the platform line and the findings when there are
/// any, then the reference context notes when there are any.
pub fn render_diagnosis(
    w: &mut impl std::io::Write,
    platforms: &[PlatformHint],
    findings: &[Diagnosis],
    context: &[crate::kbref::Note],
) -> std::io::Result<()> {
    if !findings.is_empty() {
        write_platforms(w, platforms)?;
        write_diagnosis(w, findings)?;
    }
    if !context.is_empty() {
        write_context(w, context)?;
    }
    Ok(())
}

/// [`render_diagnosis`] as text.
pub fn diagnosis_text(platforms: &[PlatformHint], findings: &[Diagnosis], context: &[crate::kbref::Note]) -> String {
    let mut text = Vec::new();
    // Writing to memory does not fail.
    let _ = render_diagnosis(&mut text, platforms, findings, context);
    String::from_utf8_lossy(&text).into_owned()
}

/// Render diagnostics findings for humans. The first finding is the primary
/// attribution; the rest are secondary possibilities in path order.
pub fn write_diagnosis(w: &mut impl std::io::Write, findings: &[Diagnosis]) -> std::io::Result<()> {
    writeln!(w, "{}", "=== Diagnosis ===".bold())?;
    for (i, d) in findings.iter().enumerate() {
        let badge = if i == 0 {
            "PRIMARY  ".red().bold()
        } else {
            "SECONDARY".yellow()
        };
        let pct = (d.confidence * 100.0).round();
        writeln!(
            w,
            "{badge} {} {} ({}, {pct}% confidence)",
            d.title.bold(),
            format!("[{}]", d.id).dimmed(),
            d.layer.label()
        )?;
        for line in textwrap_lines(&d.root_cause, 96) {
            writeln!(w, "    {line}")?;
        }
        if !d.evidence.is_empty() {
            writeln!(w, "    {}", "Evidence:".bold())?;
            for e in &d.evidence {
                writeln!(w, "      - {e}")?;
            }
        }
        if !d.remediation.is_empty() {
            writeln!(w, "    {}", "Next steps:".bold())?;
            for r in &d.remediation {
                writeln!(w, "      - {r}")?;
            }
        }
        if !d.references.is_empty() {
            writeln!(w, "    {}", "References:".bold())?;
            for r in &d.references {
                writeln!(w, "      {}", r.dimmed())?;
            }
        }
        writeln!(w)?;
    }
    Ok(())
}

/// One line naming the platforms the diagnosis is scoped to. Printed with
/// every diagnosis so a reader can see why vendor specific advice is (or is
/// not) included.
pub fn write_platforms(w: &mut impl std::io::Write, platforms: &[PlatformHint]) -> std::io::Result<()> {
    if platforms.is_empty() {
        writeln!(
            w,
            "{} not identified (no vendor fingerprint in headers, body, host or chain); vendor specific advice is omitted",
            "Platform:".bold()
        )
    } else {
        let list: Vec<String> = platforms
            .iter()
            .map(|h| format!("{} ({})", h.platform.label(), h.reason))
            .collect();
        writeln!(w, "{} {}", "Platform:".bold(), list.join("; "))
    }
}

/// Render reference notes: what the status, body sentences and headers of the
/// response mean, grouped under one heading after the diagnosis.
pub fn write_context(w: &mut impl std::io::Write, notes: &[crate::kbref::Note]) -> std::io::Result<()> {
    use crate::kbref::NoteKind;
    writeln!(w, "{}", "=== Context ===".bold())?;
    for n in notes {
        let label = match n.kind {
            NoteKind::Status => "status",
            NoteKind::Body => "body  ",
            NoteKind::Header => "header",
        };
        writeln!(
            w,
            "  {} {} {}",
            label.dimmed(),
            n.subject.bold(),
            format!("[{}]", n.service).dimmed()
        )?;
        for line in textwrap_lines(&n.text, 92) {
            writeln!(w, "      {line}")?;
        }
    }
    writeln!(w)?;
    Ok(())
}

/// Greedy word wrap for callers outside this module.
pub fn wrap_lines(text: &str, width: usize) -> Vec<String> {
    textwrap_lines(text, width)
}

/// Greedy word wrap, so long root cause paragraphs stay readable in a terminal.
fn textwrap_lines(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if !current.is_empty() && current.len() + 1 + word.len() > width {
            lines.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

/// Render the result of a `dcert convert ...` operation in the requested
/// output format.
///
/// `pretty` (the default for human use) prints a pre-flight table with role
/// labels (`[ROOT]` / `[INTERMEDIATE]` / `[LEAF]`), warnings, and a final
/// "wrote N file(s)" line. `json` and `yaml` emit the `ConvertResult` struct
/// verbatim, preserving the machine-readable shape that scripts and the MCP
/// layer rely on.
pub fn render_convert_result(result: &ConvertResult, format: OutputFormat) -> Result<()> {
    print_structured(format, result, || print_convert_result_pretty(result))
}

fn print_convert_result_pretty(result: &ConvertResult) {
    outln!(
        "{} → {}",
        result.input_format.bold(),
        result.output_format.bold().green()
    );

    // Pre-flight table: cert roles. Only relevant for keystore/truststore
    // operations; pfx-to-pem and pem-to-pfx leave `cert_roles` empty.
    if !result.cert_roles.is_empty() {
        outln!();
        outln!("Certificates ({}):", result.cert_roles.len());
        for s in &result.cert_roles {
            let label = match s.role {
                CertRole::RootCa => format!("[{}]", s.role.label()).green().bold(),
                CertRole::IntermediateCa => format!("[{}]", s.role.label()).cyan().bold(),
                CertRole::Leaf => format!("[{}]", s.role.label()).red().bold(),
            };
            let expiry = if s.expired {
                format!("[EXPIRED on {}]", s.not_after).red().to_string()
            } else {
                format!("expires {}", s.not_after)
            };
            let fp_short = if s.fingerprint_sha256.len() >= 11 {
                &s.fingerprint_sha256[..11]
            } else {
                &s.fingerprint_sha256
            };
            outln!(
                "  {:<14} {:<46} {:<22} fp:{}..",
                label,
                display_safe(&s.subject),
                expiry,
                fp_short
            );
        }
    }

    if !result.warnings.is_empty() {
        outln!();
        outln!("{}", "Warnings:".yellow().bold());
        for w in &result.warnings {
            outln!("  {} {}", "•".yellow(), w);
        }
    }

    if let Some(ref subj) = result.cert_subject {
        outln!();
        outln!("Identity subject : {}", display_safe(subj));
    }
    if let Some(ref kt) = result.key_type {
        outln!("Key type         : {kt}");
    }
    if result.ca_certs_count > 0 {
        outln!("CA certs in chain: {}", result.ca_certs_count);
    }

    outln!();
    let plural = if result.output_files.len() == 1 {
        "file"
    } else {
        "files"
    };
    outln!("Wrote {} {}:", result.output_files.len(), plural);
    for f in &result.output_files {
        outln!("  {} {}", "→".green(), f);
    }
}

/// Print compliance report in pretty format.
pub fn print_compliance_pretty(report: &ChainComplianceReport) {
    outln!("{}", "=== Compliance Report ===".bold());
    outln!();

    for cert_report in &report.certificates {
        let cn_display = cert_report.common_name.as_deref().unwrap_or(&cert_report.subject);
        outln!("{} [{}] {}", "Certificate".bold(), cert_report.index, cn_display);

        outln!("{}", "  Compliance Findings:".bold());
        print_findings(&cert_report.findings, "    ");

        if cert_report.compliant {
            outln!("  {}", "Status: COMPLIANT".green().bold());
        } else {
            outln!("  {}", "Status: NON-COMPLIANT".red().bold());
        }
        outln!();
    }

    // Overall chain result
    if report.chain_compliant {
        outln!("{}", "Overall Chain: COMPLIANT".green().bold());
    } else {
        outln!("{}", "Overall Chain: NON-COMPLIANT".red().bold());
    }
    outln!();
}

#[cfg(test)]
mod tests {

    #[test]
    fn starttls_target_strips_the_scheme_the_parser_added() {
        assert_eq!(
            starttls_host_port("https://mail.example.com", 587),
            ("mail.example.com".to_string(), 587)
        );
        assert_eq!(
            starttls_host_port("https://mail.example.com:2525", 587),
            ("mail.example.com".to_string(), 2525)
        );
    }

    #[test]
    fn starttls_target_accepts_bare_hosts_paths_and_ipv6() {
        assert_eq!(starttls_host_port("127.0.0.1:25", 587), ("127.0.0.1".to_string(), 25));
        assert_eq!(
            starttls_host_port("smtp://user@mx.example.com:465/x?y", 25),
            ("mx.example.com".to_string(), 465)
        );
        assert_eq!(starttls_host_port("[::1]:143", 993), ("::1".to_string(), 143));
        assert_eq!(starttls_host_port("[::1]", 993), ("::1".to_string(), 993));
        assert_eq!(starttls_host_port("::1", 993), ("::1".to_string(), 993));
        assert_eq!(starttls_host_port("host:notaport", 110), ("host".to_string(), 110));
    }

    #[test]
    fn export_pem_text_keeps_the_chain_unless_filtering() {
        let pem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
        assert_eq!(export_pem_text(pem, false).expect("export").as_deref(), Some(pem));
    }

    #[test]
    fn export_pem_text_drops_unparsable_and_expired_when_filtering() {
        let pem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
        assert_eq!(export_pem_text(pem, true).expect("export"), None);
    }
    use super::*;
    use crate::cert::tests::make_test_cert;
    use crate::cert::{CertProcessOpts, parse_cert_infos_from_pem};
    use crate::cli::SortOrder;

    // The multi-cert chain from tests/data/test.pem (Microsoft Azure)
    const CHAIN_PEM: &str = include_str!("../tests/data/test.pem");

    // A self-signed test certificate with CN=test.example.com and SANs
    const VALID_PEM: &str = include_str!("../tests/data/valid.pem");

    fn default_opts() -> CertProcessOpts {
        CertProcessOpts {
            expired_only: false,
            fingerprint: false,
            extensions: false,
        }
    }

    // ---------------------------------------------------------------
    // cert_matches_hostname tests
    // ---------------------------------------------------------------

    #[test]
    fn test_hostname_exact_match_cn() {
        let cert = make_test_cert(Some("test.example.com"), vec![]);
        assert!(cert_matches_hostname(&cert, "test.example.com"));
        assert!(!cert_matches_hostname(&cert, "other.example.com"));
    }

    #[test]
    fn test_hostname_case_insensitive() {
        let cert = make_test_cert(Some("Test.Example.COM"), vec![]);
        assert!(cert_matches_hostname(&cert, "test.example.com"));
        assert!(cert_matches_hostname(&cert, "TEST.EXAMPLE.COM"));
    }

    #[test]
    fn test_hostname_wildcard_san() {
        let cert = make_test_cert(None, vec!["DNS:*.example.com"]);
        assert!(cert_matches_hostname(&cert, "www.example.com"));
        assert!(cert_matches_hostname(&cert, "mail.example.com"));
        assert!(!cert_matches_hostname(&cert, "example.com"));
        assert!(!cert_matches_hostname(&cert, "sub.sub.example.com"));
    }

    #[test]
    fn test_hostname_san_exact_match() {
        let cert = make_test_cert(None, vec!["DNS:api.example.com", "DNS:www.example.com"]);
        assert!(cert_matches_hostname(&cert, "api.example.com"));
        assert!(cert_matches_hostname(&cert, "www.example.com"));
        assert!(!cert_matches_hostname(&cert, "other.example.com"));
    }

    #[test]
    fn test_hostname_ip_literal_matches_ip_san() {
        let cert = make_test_cert(None, vec!["IP:192.0.2.7", "IP:2001:db8::1"]);
        assert!(cert_matches_hostname(&cert, "192.0.2.7"));
        assert!(cert_matches_hostname(&cert, "[2001:db8::1]"));
        assert!(cert_matches_hostname(&cert, "2001:DB8:0::1"));
        assert!(!cert_matches_hostname(&cert, "192.0.2.8"));
        assert!(!cert_matches_hostname(&cert, "[2001:db8::2]"));
    }

    #[test]
    fn test_hostname_no_match() {
        let cert = make_test_cert(Some("other.example.com"), vec!["DNS:another.example.com"]);
        assert!(!cert_matches_hostname(&cert, "test.example.com"));
    }

    // ---------------------------------------------------------------
    // Expiry warning tests
    // ---------------------------------------------------------------

    #[test]
    fn test_expiry_warn_no_warning_for_distant_expiry() {
        let infos = parse_cert_infos_from_pem(VALID_PEM, &default_opts()).unwrap();
        // The certificate expires in 2049.
        let code = check_expiry_warnings(&infos, 7);
        assert_eq!(code, 0, "no warning should be triggered for distant expiry");
    }

    #[test]
    fn test_expiry_warn_warning_for_large_horizon() {
        let infos = parse_cert_infos_from_pem(VALID_PEM, &default_opts()).unwrap();
        // The longest horizon the CLI accepts, so the test does not depend on the date.
        let code = check_expiry_warnings(&infos, 36_500);
        assert_eq!(code, 1, "warning should be triggered for large horizon");
    }

    #[test]
    fn test_expiry_warn_expired_certs() {
        let all = parse_cert_infos_from_pem(CHAIN_PEM, &default_opts()).unwrap();
        let has_expired = all.iter().any(|c| c.is_expired);
        if has_expired {
            let code = check_expiry_warnings(&all, 1);
            assert_eq!(code, 1, "expired certs should trigger warning");
        }
    }

    // ---------------------------------------------------------------
    // Sort expiry tests
    // ---------------------------------------------------------------

    #[test]
    fn test_sort_certs_by_expiry_asc() {
        let mut infos = parse_cert_infos_from_pem(CHAIN_PEM, &default_opts()).unwrap();
        sort_certs_by_expiry(&mut infos, SortOrder::Asc);
        for i in 1..infos.len() {
            assert!(infos[i - 1].not_after <= infos[i].not_after, "expected ascending order");
        }
    }

    #[test]
    fn test_sort_certs_by_expiry_desc() {
        let mut infos = parse_cert_infos_from_pem(CHAIN_PEM, &default_opts()).unwrap();
        sort_certs_by_expiry(&mut infos, SortOrder::Desc);
        for i in 1..infos.len() {
            assert!(
                infos[i - 1].not_after >= infos[i].not_after,
                "expected descending order"
            );
        }
    }

    // ---------------------------------------------------------------
    // diff_field tests
    // ---------------------------------------------------------------

    #[test]
    fn test_diff_field_same_values() {
        // diff_field prints to stdout; just verify it doesn't panic
        diff_field("Test", "value", "value");
    }

    #[test]
    fn test_diff_field_different_values() {
        diff_field("Test", "old", "new");
    }
}
