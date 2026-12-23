//! Runtime configuration, binary discovery and startup diagnostics.

use std::path::PathBuf;
use std::time::Duration;

use dcert::debug::sanitize_url;
pub(crate) use dcert::limits::MIN_STATIC_TOKEN_LEN;

/// Canonical one sentence description of dcert-mcp (S2 in the post split
/// consistency plan), used by `--help`, `--version` and `serverInfo`.
pub(crate) const MCP_DESCRIPTION: &str =
    "dcert-mcp is a Model Context Protocol server that gives AI assistants the dcert certificate and TLS tools.";

/// Guidance sent to clients in the `initialize` result. MCP clients typically
/// add it to the model's context, so it says which tool fits which question
/// rather than repeating the per-tool descriptions.
pub(crate) const MCP_INSTRUCTIONS: &str = "dcert inspects and manages TLS certificates.\n\
- Start with `analyze_certificate` for a certificate or endpoint, `check_expiry` for a quick expiry check, \
and `diagnose_endpoint` when an HTTPS endpoint fails or misbehaves (any server: Apigee, Envoy/Istio, nginx, \
CloudFront, API Gateway and others). Its `platforms` field names the products it fingerprinted; vendor specific \
findings appear only for those, so do not suggest AWS fixes when `platforms` lists no AWS service.\n\
- mTLS: the `client_auth` connection field says whether the server sent a CertificateRequest (`not_requested`, \
`optional`, `required`, `presented`) and `acceptable_client_cas` lists the CAs it accepts. `required` with no \
HTTP status means supply `client_cert`/`client_key` (or `pkcs12`) and probe again.\n\
- Use `explain_edge_term` only for Amazon CloudFront or API Gateway terms, without contacting the network.\n\
- `target` accepts an HTTPS URL, a hostname, or a local PEM file path. To test a specific backend IP while \
validating the hostname, keep the hostname in `target` and set `connect_to` or `resolve`.\n\
- Tools marked openWorld contact remote hosts (the target, OCSP responders, or HashiCorp Vault); the others work \
only on local files.\n\
- `create_csr`, `vault_issue`, `vault_sign` and `vault_renew` create new keys or certificates on every call, and \
`vault_revoke` is irreversible: confirm with the user before calling them, and do not retry them blindly.\n\
- Results are JSON text. A tool error result explains what failed and usually how to fix the input.";

/// Return the version string from Cargo.toml.
pub(crate) fn dcert_mcp_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Long version string: version + description, for `dcert-mcp --version`.
pub(crate) fn dcert_mcp_long_version() -> &'static str {
    use std::sync::OnceLock;
    static LONG_VER: OnceLock<String> = OnceLock::new();
    let s = LONG_VER.get_or_init(|| format!("{}\n{}", dcert_mcp_version(), MCP_DESCRIPTION));
    s.as_str()
}

/// Refuse a static bearer token short enough to guess. White space at either
/// end does not count towards the length.
pub(crate) fn check_static_token(token: &str) -> Result<(), String> {
    let length = token.trim().chars().count();
    if length < MIN_STATIC_TOKEN_LEN {
        return Err(format!(
            "DCERT_MCP_AUTH_TOKEN must be at least {MIN_STATIC_TOKEN_LEN} characters, got {length}. \
             Generate one with: openssl rand -hex 32"
        ));
    }
    Ok(())
}

/// Default maximum time allowed for a single dcert subprocess invocation.
pub(crate) const DEFAULT_SUBPROCESS_TIMEOUT: u64 = 60;

/// Default TCP connection timeout (seconds) passed to the dcert subprocess via --timeout.
pub(crate) const DEFAULT_CONNECTION_TIMEOUT: u64 = dcert::limits::DEFAULT_TIMEOUT_SECS;

/// Default read timeout (seconds) passed to the dcert subprocess via --read-timeout.
pub(crate) const DEFAULT_READ_TIMEOUT: u64 = dcert::limits::DEFAULT_READ_TIMEOUT_SECS;

/// Default number of failed authentication attempts one client address may
/// make within the failure window before it is answered with `429`.
pub(crate) const DEFAULT_AUTH_FAILURE_LIMIT: u32 = 10;

/// Default length of the authentication failure window, in seconds.
pub(crate) const DEFAULT_AUTH_FAILURE_WINDOW_SECS: u64 = 60;

/// Longest failure window accepted: a day. Beyond that a typo would lock a
/// client out for longer than any operator intends.
const MAX_AUTH_FAILURE_WINDOW_SECS: u64 = 86_400;

/// How many authentication failures a client address may make, and over what
/// window, before the HTTP transport refuses it. Read from
/// `DCERT_MCP_AUTH_FAILURE_LIMIT` and `DCERT_MCP_AUTH_FAILURE_WINDOW`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthFailureLimitConfig {
    /// Failures allowed per window; zero disables the limiter.
    pub(crate) limit: u32,
    /// Length of the window.
    pub(crate) window: Duration,
}

impl Default for AuthFailureLimitConfig {
    fn default() -> Self {
        Self {
            limit: DEFAULT_AUTH_FAILURE_LIMIT,
            window: Duration::from_secs(DEFAULT_AUTH_FAILURE_WINDOW_SECS),
        }
    }
}

impl AuthFailureLimitConfig {
    /// Read the configuration from the environment. A value that cannot be
    /// used is an error, so a misconfigured limiter stops the server from
    /// starting rather than silently running with a different setting.
    pub(crate) fn from_env() -> Result<Self, String> {
        Self::from_values(
            std::env::var("DCERT_MCP_AUTH_FAILURE_LIMIT").ok().as_deref(),
            std::env::var("DCERT_MCP_AUTH_FAILURE_WINDOW").ok().as_deref(),
        )
    }

    /// Build the configuration from the raw variable values, so validation
    /// can be unit tested without touching the process environment.
    pub(crate) fn from_values(limit: Option<&str>, window: Option<&str>) -> Result<Self, String> {
        let defaults = Self::default();

        let limit = match limit.map(str::trim).filter(|v| !v.is_empty()) {
            None => defaults.limit,
            Some(raw) => raw.parse::<u32>().map_err(|_| {
                format!(
                    "DCERT_MCP_AUTH_FAILURE_LIMIT must be a whole number of attempts \
                     (0 disables the limiter), got {raw:?}"
                )
            })?,
        };

        let window_secs = match window.map(str::trim).filter(|v| !v.is_empty()) {
            None => defaults.window.as_secs(),
            Some(raw) => {
                let secs = raw.parse::<u64>().map_err(|_| {
                    format!("DCERT_MCP_AUTH_FAILURE_WINDOW must be a whole number of seconds, got {raw:?}")
                })?;
                if !(1..=MAX_AUTH_FAILURE_WINDOW_SECS).contains(&secs) {
                    return Err(format!(
                        "DCERT_MCP_AUTH_FAILURE_WINDOW must be between 1 and \
                         {MAX_AUTH_FAILURE_WINDOW_SECS} seconds, got {secs}"
                    ));
                }
                secs
            }
        };

        Ok(Self {
            limit,
            window: Duration::from_secs(window_secs),
        })
    }

    /// `true` when failures are counted at all.
    pub(crate) fn is_enabled(&self) -> bool {
        self.limit > 0
    }
}

/// The variable's value, or `None` when it is unset or blank. A value that is
/// not UTF-8 is an error rather than a setting that is quietly ignored.
fn env_value(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(raw) => Ok(Some(raw.trim().to_string()).filter(|v| !v.is_empty())),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid UTF-8")),
    }
}

/// `1|true|yes|on` and `0|false|no|off`, any case. Unset or empty gives
/// `default`; anything else is an error naming `name`.
pub(crate) fn env_flag(name: &str, default: bool) -> Result<bool, String> {
    env_value(name)?.map_or(Ok(default), |raw| dcert::netpolicy::parse_bool(&raw, name))
}

/// Unset or empty gives `default`. A value that does not parse or lies
/// outside `range` is an error naming `name`.
pub(crate) fn env_number<T>(name: &str, default: T, range: std::ops::RangeInclusive<T>) -> Result<T, String>
where
    T: std::str::FromStr + PartialOrd + std::fmt::Display + Copy,
{
    let Some(raw) = env_value(name)? else {
        return Ok(default);
    };
    raw.parse::<T>().ok().filter(|v| range.contains(v)).ok_or_else(|| {
        format!(
            "{name} must be a whole number between {} and {}, got '{raw}'",
            range.start(),
            range.end()
        )
    })
}

/// Lets tool calls disable certificate verification.
pub(crate) const ALLOW_NO_VERIFY_VAR: &str = "DCERT_MCP_ALLOW_NO_VERIFY";
/// Lets tool calls disable Vault TLS verification.
pub(crate) const VAULT_ALLOW_SKIP_VERIFY_VAR: &str = "DCERT_MCP_VAULT_ALLOW_SKIP_VERIFY";

/// Check, at startup and in both modes, the flags that are read again on
/// every tool call, so a typo is reported to the operator and not to a client.
pub(crate) fn check_tool_flags() -> Result<(), String> {
    for name in [ALLOW_NO_VERIFY_VAR, VAULT_ALLOW_SKIP_VERIFY_VAR, MARK_UNTRUSTED_VAR] {
        env_flag(name, false).map_err(|e| format!("refusing to start: {e}"))?;
    }
    Ok(())
}

/// Lets the operator mark the stderr section of tool results as untrusted.
pub(crate) const MARK_UNTRUSTED_VAR: &str = "DCERT_MCP_MARK_UNTRUSTED";

/// Settings of the HTTP transport, read once at startup. A value that cannot
/// be used stops the server.
#[derive(Debug, Clone)]
pub(crate) struct HttpSettings {
    /// `DCERT_MCP_MAX_BODY_BYTES`: largest request body. MCP requests are
    /// small; a large one is a mistake or an attempt to exhaust memory.
    pub(crate) max_body_bytes: usize,
    /// `DCERT_MCP_MAX_CONCURRENT_REQUESTS`: requests in flight at once.
    pub(crate) max_concurrent: usize,
    /// `DCERT_MCP_MAX_QUEUED_REQUESTS`: requests that may wait for a slot.
    pub(crate) max_queue: usize,
    /// `DCERT_MCP_MAX_CONCURRENT_PER_CLIENT`: requests in progress for one
    /// client; 0 means no limit.
    pub(crate) per_principal_concurrent: usize,
    /// `DCERT_MCP_REQUEST_TIMEOUT`: wall clock limit of one request.
    pub(crate) request_timeout: Duration,
    /// `DCERT_MCP_SESSION_TTL`: inactivity limit of a validated token.
    pub(crate) session_ttl: Duration,
    /// `DCERT_MCP_JWKS_TTL`: how long fetched JWKS keys stay cached.
    pub(crate) jwks_ttl: Duration,
    /// `DCERT_MCP_JWKS_MAX_STALE`: longest a cached key is served past its
    /// TTL while the identity provider is unreachable.
    pub(crate) jwks_max_stale: Duration,
    /// `DCERT_MCP_ALLOW_INSECURE`: no authentication on a non loopback bind.
    pub(crate) allow_insecure: bool,
    /// `DCERT_MCP_BEHIND_TLS`: TLS terminates in front of this server.
    pub(crate) behind_tls: bool,
}

impl HttpSettings {
    pub(crate) fn from_env() -> Result<Self, String> {
        let seconds = |name, default, range| env_number::<u64>(name, default, range).map(Duration::from_secs);
        Ok(Self {
            max_body_bytes: env_number("DCERT_MCP_MAX_BODY_BYTES", 1024 * 1024, 1024..=16 * 1024 * 1024)?,
            max_concurrent: env_number("DCERT_MCP_MAX_CONCURRENT_REQUESTS", 64, 1..=1024)?,
            max_queue: env_number("DCERT_MCP_MAX_QUEUED_REQUESTS", 128, 0..=4096)?,
            per_principal_concurrent: env_number("DCERT_MCP_MAX_CONCURRENT_PER_CLIENT", 16, 0..=1024)?,
            request_timeout: seconds("DCERT_MCP_REQUEST_TIMEOUT", 120, 1..=3600)?,
            session_ttl: seconds("DCERT_MCP_SESSION_TTL", 300, 1..=86_400)?,
            jwks_ttl: seconds("DCERT_MCP_JWKS_TTL", 3600, 60..=86_400)?,
            jwks_max_stale: seconds("DCERT_MCP_JWKS_MAX_STALE", 86_400, 0..=604_800)?,
            allow_insecure: env_flag("DCERT_MCP_ALLOW_INSECURE", false)?,
            behind_tls: env_flag("DCERT_MCP_BEHIND_TLS", false)?,
        })
    }

    /// Why the request timeout is too short for the subprocess timeout, if it
    /// is. A tool call may wait for a slot as long as a whole run before its
    /// own run starts.
    pub(crate) fn timeout_warning(&self, subprocess_timeout: Duration) -> Option<String> {
        let budget = subprocess_timeout.saturating_mul(2);
        (self.request_timeout < budget).then(|| {
            format!(
                "DCERT_MCP_REQUEST_TIMEOUT ({}s) is below twice DCERT_MCP_TIMEOUT ({}s): a tool call that \
                 waits for a slot can be answered 504 while it still runs. Set DCERT_MCP_REQUEST_TIMEOUT to \
                 at least {}.",
                self.request_timeout.as_secs(),
                subprocess_timeout.as_secs(),
                budget.as_secs()
            )
        })
    }
}

/// Proxy environment info detected at MCP startup (for diagnostic logging).
#[derive(Debug)]
pub(crate) struct McpProxyInfo {
    pub(crate) https_proxy: Option<String>,
    pub(crate) http_proxy: Option<String>,
    pub(crate) no_proxy: Option<String>,
}

impl McpProxyInfo {
    /// The proxy settings the dcert subprocess will apply, from the same
    /// reader the CLI uses ([`dcert::proxy::ProxyConfig::from_env`]).
    pub(crate) fn from_env() -> Self {
        let config = dcert::proxy::ProxyConfig::from_env();
        Self {
            https_proxy: config.https_proxy,
            http_proxy: config.http_proxy,
            no_proxy: Some(config.no_proxy).filter(|v| !v.is_empty()),
        }
    }
}

/// Runtime configuration for the dcert MCP server, resolved at startup.
#[derive(Debug)]
pub(crate) struct McpConfig {
    /// Subprocess timeout (default 60s, overridable via DCERT_MCP_TIMEOUT or --timeout).
    pub(crate) subprocess_timeout: Duration,
    /// TCP connection timeout in seconds passed to dcert subprocess via --timeout.
    pub(crate) connection_timeout: u64,
    /// Read timeout in seconds passed to dcert subprocess via --read-timeout.
    pub(crate) read_timeout: u64,
    /// Resolved path to the dcert binary.
    pub(crate) dcert_binary: PathBuf,
    /// Detected proxy configuration (for logging; env vars are inherited by subprocesses).
    pub(crate) proxy_config: McpProxyInfo,
    /// Which destinations tool calls may reach (`DCERT_MCP_ALLOWED_TARGETS`,
    /// `DCERT_MCP_DENY_PRIVATE_TARGETS`), also handed to every child.
    pub(crate) destinations: dcert::netpolicy::DestinationPolicy,
}

/// Operator variables for the destination policy.
pub(crate) const ALLOWED_TARGETS_VAR: &str = "DCERT_MCP_ALLOWED_TARGETS";
/// See [`ALLOWED_TARGETS_VAR`].
pub(crate) const DENY_PRIVATE_TARGETS_VAR: &str = "DCERT_MCP_DENY_PRIVATE_TARGETS";

/// The destination policy from the environment. Private ranges are denied by
/// default in HTTP mode, where callers are remote, and allowed in stdio mode,
/// where the caller is the local user.
pub(crate) fn destination_policy_from_env(http_mode: bool) -> Result<dcert::netpolicy::DestinationPolicy, String> {
    dcert::netpolicy::DestinationPolicy::parse(
        std::env::var(ALLOWED_TARGETS_VAR).ok().as_deref(),
        std::env::var(DENY_PRIVATE_TARGETS_VAR).ok().as_deref(),
        http_mode,
        ALLOWED_TARGETS_VAR,
        DENY_PRIVATE_TARGETS_VAR,
    )
}

/// Log MCP server startup diagnostics to stderr.
/// MCP servers communicate over stdio, so diagnostics go to stderr.
pub(crate) fn log_startup_diagnostics(config: &McpConfig) {
    eprintln!("[dcert-mcp] v{}", dcert_mcp_version());
    eprintln!("[dcert-mcp] dcert binary: {}", config.dcert_binary.display());
    eprintln!(
        "[dcert-mcp] subprocess timeout: {}s",
        config.subprocess_timeout.as_secs()
    );
    eprintln!(
        "[dcert-mcp] connection timeout: {}s (--timeout)",
        config.connection_timeout
    );
    eprintln!("[dcert-mcp] read timeout: {}s (--read-timeout)", config.read_timeout);

    match &config.proxy_config.https_proxy {
        Some(proxy) => eprintln!("[dcert-mcp] HTTPS proxy: {}", sanitize_url(proxy)),
        None => eprintln!("[dcert-mcp] HTTPS proxy: (none)"),
    }
    match &config.proxy_config.http_proxy {
        Some(proxy) => eprintln!("[dcert-mcp] HTTP proxy: {}", sanitize_url(proxy)),
        None => eprintln!("[dcert-mcp] HTTP proxy: (none)"),
    }
    match &config.proxy_config.no_proxy {
        Some(no_proxy) => eprintln!("[dcert-mcp] NO_PROXY: {no_proxy}"),
        None => eprintln!("[dcert-mcp] NO_PROXY: (none)"),
    }

    if config.destinations.is_open() {
        eprintln!("[dcert-mcp] destinations: unrestricted");
    } else {
        let allow = config.destinations.allow_list_env();
        eprintln!(
            "[dcert-mcp] destinations: private ranges {}; allow list: {}",
            if config.destinations.denies_private() {
                "denied"
            } else {
                "allowed"
            },
            if allow.is_empty() { "(none)" } else { allow.as_str() }
        );
    }

    // Warn if dcert binary not found at resolved path
    if config.dcert_binary != std::path::Path::new("dcert") && !config.dcert_binary.exists() {
        eprintln!(
            "[dcert-mcp] WARNING: dcert binary not found at {}",
            config.dcert_binary.display()
        );
    }
}

/// Build a detailed timeout error message with diagnostic hints for corporate environments.
pub(crate) fn format_timeout_error(config: &McpConfig) -> String {
    let mut msg = format!(
        "dcert subprocess timed out after {}s.",
        config.subprocess_timeout.as_secs()
    );

    msg.push_str("\n\nPossible causes:");

    if config.proxy_config.https_proxy.is_some() {
        msg.push_str(&format!(
            "\n  - Forward proxy detected ({}). The proxy may be blocking or slow to respond.",
            sanitize_url(config.proxy_config.https_proxy.as_deref().unwrap_or(""))
        ));
        msg.push_str("\n  - Check that the target host is allowed through your proxy.");
        if let Some(ref no_proxy) = config.proxy_config.no_proxy {
            msg.push_str(&format!(
                "\n  - NO_PROXY is set to '{no_proxy}'. Verify the target isn't incorrectly bypassed."
            ));
        }
    } else {
        msg.push_str("\n  - No proxy configured. If behind a corporate proxy, set HTTPS_PROXY.");
    }

    msg.push_str("\n  - DNS resolution may be slow or failing for the target host.");
    msg.push_str("\n  - The target host may be unreachable or its port may be filtered.");
    msg.push_str(&format!(
        "\n  - The connection timeout is {}s and read timeout is {}s.",
        config.connection_timeout, config.read_timeout
    ));

    msg.push_str("\n\nTo adjust timeouts:");
    msg.push_str(&format!(
        "\n  - Set DCERT_MCP_TIMEOUT to increase the subprocess timeout (current: {}s).",
        config.subprocess_timeout.as_secs()
    ));
    msg.push_str("\n  - Set DCERT_MCP_CONNECTION_TIMEOUT to increase the TCP connection timeout.");
    msg.push_str("\n  - Set DCERT_MCP_READ_TIMEOUT to increase the response read timeout.");

    msg
}

/// Locate the dcert binary. Checks DCERT_PATH env, then sibling directory
/// of the current executable, then falls back to "dcert" on $PATH.
pub(crate) fn find_dcert_binary() -> PathBuf {
    if let Ok(path) = std::env::var("DCERT_PATH") {
        return PathBuf::from(path);
    }

    if let Ok(exe) = std::env::current_exe() {
        let sibling = exe.with_file_name("dcert");
        if sibling.exists() {
            return sibling;
        }
    }

    PathBuf::from("dcert")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_failure_limit_defaults_when_unset_or_blank() {
        let cfg = AuthFailureLimitConfig::from_values(None, None).expect("defaults");
        assert_eq!(cfg, AuthFailureLimitConfig::default());
        assert_eq!(cfg.limit, 10);
        assert_eq!(cfg.window, Duration::from_secs(60));
        assert!(cfg.is_enabled());

        let blank = AuthFailureLimitConfig::from_values(Some("  "), Some("")).expect("blank is unset");
        assert_eq!(blank, cfg);
    }

    #[test]
    fn auth_failure_limit_reads_both_values() {
        let cfg = AuthFailureLimitConfig::from_values(Some(" 3 "), Some("120")).expect("valid");
        assert_eq!(cfg.limit, 3);
        assert_eq!(cfg.window, Duration::from_secs(120));
    }

    #[test]
    fn auth_failure_limit_zero_disables() {
        let cfg = AuthFailureLimitConfig::from_values(Some("0"), None).expect("valid");
        assert!(!cfg.is_enabled());
    }

    #[test]
    fn auth_failure_limit_rejects_bad_values() {
        let err = AuthFailureLimitConfig::from_values(Some("ten"), None).unwrap_err();
        assert!(err.contains("DCERT_MCP_AUTH_FAILURE_LIMIT"), "{err}");
        let err = AuthFailureLimitConfig::from_values(Some("-1"), None).unwrap_err();
        assert!(err.contains("DCERT_MCP_AUTH_FAILURE_LIMIT"), "{err}");

        let err = AuthFailureLimitConfig::from_values(None, Some("0")).unwrap_err();
        assert!(err.contains("DCERT_MCP_AUTH_FAILURE_WINDOW"), "{err}");
        let err = AuthFailureLimitConfig::from_values(None, Some("90000")).unwrap_err();
        assert!(err.contains("DCERT_MCP_AUTH_FAILURE_WINDOW"), "{err}");
        let err = AuthFailureLimitConfig::from_values(None, Some("1m")).unwrap_err();
        assert!(err.contains("DCERT_MCP_AUTH_FAILURE_WINDOW"), "{err}");
    }
}
