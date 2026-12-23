//! Token and address discovery, login, token lookup and the connectivity summary.

use anyhow::{Context, Result};
use colored::*;
use std::fs;
use std::io::IsTerminal;

use super::{VaultClient, read_json, read_text, truncate_upstream_error, vault_connection_error};
use crate::csr::prompt_required;

// ---------------------------------------------------------------------------
// Vault Token & Address Discovery
// ---------------------------------------------------------------------------

/// Discover the Vault token. Checks VAULT_TOKEN env var first, then ~/.vault-token file.
pub fn discover_vault_token() -> Result<String> {
    discover_vault_token_from(std::env::var("VAULT_TOKEN").ok(), home_dir())
}

/// Core token discovery logic, testable without env var manipulation.
fn discover_vault_token_from(env_token: Option<String>, home: Option<std::path::PathBuf>) -> Result<String> {
    // 1. VAULT_TOKEN environment variable
    if let Some(token) = env_token {
        let token = token.trim().to_string();
        if !token.is_empty() {
            return Ok(token);
        }
    }

    // 2. ~/.vault-token file
    if let Some(home) = home {
        let token_path = home.join(".vault-token");
        if token_path.exists() {
            // Zeroized once trimmed, so the raw file contents (which may carry
            // a trailing newline) do not linger on the heap.
            let token = zeroize::Zeroizing::new(
                fs::read_to_string(&token_path).with_context(|| format!("Failed to read {}", token_path.display()))?,
            );
            let token = token.trim().to_string();
            if !token.is_empty() {
                return Ok(token);
            }
        }
    }

    Err(anyhow::anyhow!(
        "No Vault token found.\n\
         Set the VAULT_TOKEN environment variable or write your token to ~/.vault-token"
    ))
}

/// TLS settings for talking to Vault, resolved from CLI flags and the standard
/// Vault environment variables (`VAULT_SKIP_VERIFY`, `VAULT_CACERT`,
/// `VAULT_CAPATH`, with `SSL_CERT_FILE` and `SSL_CERT_DIR` as fallbacks).
///
/// Every Vault HTTP client, including the one used for the LDAP and AppRole
/// login, is built from this one resolution so the login request never sees
/// weaker verification than the authenticated session that follows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultTlsSettings {
    pub skip_verify: bool,
    pub cacert: Option<String>,
    /// Where `cacert` came from, for debug output.
    pub cacert_source: Option<&'static str>,
    pub capath: Option<String>,
}

impl VaultTlsSettings {
    /// Resolve settings from explicit flags plus the environment.
    pub fn resolve(flag_cacert: Option<&str>, flag_skip_verify: bool) -> Self {
        let env_true = |name: &str| {
            std::env::var(name)
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes"))
                .unwrap_or(false)
        };
        let skip_verify = flag_skip_verify || env_true("VAULT_SKIP_VERIFY");

        let (cacert, cacert_source) = if let Some(p) = flag_cacert {
            (Some(p.to_string()), Some("--vault-cacert"))
        } else if let Ok(p) = std::env::var("VAULT_CACERT") {
            (Some(p), Some("VAULT_CACERT"))
        } else if let Ok(p) = std::env::var("SSL_CERT_FILE") {
            (Some(p), Some("SSL_CERT_FILE"))
        } else {
            (None, None)
        };

        let capath = std::env::var("VAULT_CAPATH")
            .ok()
            .or_else(|| std::env::var("SSL_CERT_DIR").ok());

        Self {
            skip_verify,
            cacert,
            cacert_source,
            capath,
        }
    }

    /// Print the insecure warning once, when verification is off.
    pub fn warn_if_insecure(&self) {
        if self.skip_verify {
            eprintln!(
                "{} {}",
                "WARNING:".yellow().bold(),
                "TLS certificate verification is disabled for Vault. Connection is NOT secure.".yellow()
            );
        }
    }

    pub(super) fn client(
        &self,
        timeout: std::time::Duration,
    ) -> Result<(crate::http::HttpClient, crate::http::CaDirSummary)> {
        crate::http::blocking_client_with_summary(&crate::http::HttpClientOptions {
            timeout: Some(timeout),
            proxy: None,
            accept_invalid_certs: self.skip_verify,
            ca_file: self.cacert.as_deref(),
            ca_dir: self.capath.as_deref(),
            // Every Vault request carries a token: never follow a redirect
            // to another server.
            same_origin_redirects: true,
            ..Default::default()
        })
    }
}

/// Which login method to use with Vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultAuthMethod {
    Token,
    Ldap,
    AppRole,
}

impl std::str::FromStr for VaultAuthMethod {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "token" => Ok(Self::Token),
            "ldap" => Ok(Self::Ldap),
            "approle" => Ok(Self::AppRole),
            other => Err(anyhow::anyhow!(
                "Invalid auth method '{other}': must be \"token\", \"ldap\", or \"approle\""
            )),
        }
    }
}

/// Credentials for a Vault LDAP or AppRole login.
#[derive(Debug, Clone, Default)]
pub struct VaultLogin<'a> {
    pub ldap_username: Option<&'a str>,
    pub ldap_password: Option<&'a str>,
    pub ldap_mount: &'a str,
    pub approle_role_id: Option<&'a str>,
    pub approle_secret_id: Option<&'a str>,
    pub approle_mount: &'a str,
}

/// Authenticate with Vault using LDAP or AppRole and return a client token.
///
/// The returned token is wrapped in `Zeroizing` so it is wiped when dropped.
/// The same TLS settings as the authenticated client are applied, and the
/// insecure warning is printed before any credential leaves the machine.
pub fn vault_authenticate(
    vault_addr: &str,
    method: VaultAuthMethod,
    login: &VaultLogin<'_>,
    tls: &VaultTlsSettings,
) -> Result<zeroize::Zeroizing<String>> {
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

    validate_vault_addr(vault_addr)?;
    tls.warn_if_insecure();
    let (client, _) = tls.client(std::time::Duration::from_secs(30))?;

    let (url, body, label) = match method {
        VaultAuthMethod::Ldap => {
            let username = login
                .ldap_username
                .ok_or_else(|| anyhow::anyhow!("--ldap-username is required for LDAP auth"))?;
            let password = login
                .ldap_password
                .ok_or_else(|| anyhow::anyhow!("--ldap-password is required for LDAP auth"))?;
            let encoded_mount = utf8_percent_encode(login.ldap_mount, NON_ALPHANUMERIC).to_string();
            let encoded_username = utf8_percent_encode(username, NON_ALPHANUMERIC).to_string();
            (
                format!("{vault_addr}/v1/auth/{encoded_mount}/login/{encoded_username}"),
                serde_json::json!({"password": password}),
                "LDAP",
            )
        }
        VaultAuthMethod::AppRole => {
            let role_id = login
                .approle_role_id
                .ok_or_else(|| anyhow::anyhow!("--approle-role-id is required for AppRole auth"))?;
            let secret_id = login
                .approle_secret_id
                .ok_or_else(|| anyhow::anyhow!("--approle-secret-id is required for AppRole auth"))?;
            let encoded_mount = utf8_percent_encode(login.approle_mount, NON_ALPHANUMERIC).to_string();
            (
                format!("{vault_addr}/v1/auth/{encoded_mount}/login"),
                serde_json::json!({"role_id": role_id, "secret_id": secret_id}),
                "AppRole",
            )
        }
        VaultAuthMethod::Token => {
            return Err(anyhow::anyhow!(
                "vault_authenticate called with the token method; use discover_vault_token"
            ));
        }
    };

    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .with_context(|| format!("{label} auth request failed"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let text = truncate_upstream_error(&read_text(resp));
        return Err(anyhow::anyhow!("{label} auth failed (HTTP {status}): {text}"));
    }

    let json = read_json(resp).with_context(|| format!("Failed to parse {label} auth response"))?;
    json["auth"]["client_token"]
        .as_str()
        .map(|t| zeroize::Zeroizing::new(t.to_string()))
        .ok_or_else(|| anyhow::anyhow!("{label} auth response did not contain a client_token"))
}

/// Reject Vault addresses that would send the token or login credentials in
/// cleartext. Only `https://` is accepted, except for loopback addresses which
/// are allowed over `http://` for local development servers.
pub fn validate_vault_addr(addr: &str) -> Result<()> {
    let url = url::Url::parse(addr).with_context(|| format!("VAULT_ADDR '{addr}' is not a valid URL"))?;
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = url
                .host_str()
                .unwrap_or("")
                .trim_start_matches('[')
                .trim_end_matches(']');
            let loopback = host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false);
            if loopback {
                Ok(())
            } else {
                Err(anyhow::anyhow!(
                    "VAULT_ADDR '{addr}' uses plain http; the Vault token and login credentials would be sent \
                     in cleartext. Use https:// (http:// is only accepted for loopback addresses)."
                ))
            }
        }
        other => Err(anyhow::anyhow!("VAULT_ADDR '{addr}' has unsupported scheme '{other}'")),
    }
}

/// Read the Vault address from VAULT_ADDR environment variable.
pub fn vault_addr() -> Result<String> {
    std::env::var("VAULT_ADDR")
        .map(|s| s.trim_end_matches('/').to_string())
        .map_err(|_| {
            anyhow::anyhow!(
                "VAULT_ADDR environment variable is not set.\n\
             Set it to your Vault server URL (e.g., https://vault.example.com:8200)"
            )
        })
}

fn home_dir() -> Option<std::path::PathBuf> {
    std::env::var("HOME").ok().map(std::path::PathBuf::from)
}

/// Mask a token for display. Only the token type prefix (`hvs.`, `hvb.`,
/// `s.`) is shown, so nothing usable is written to the terminal or a log.
fn mask_token(token: &str) -> String {
    let prefix = token
        .split_once('.')
        .filter(|(p, _)| p.len() <= 4 && p.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(|(p, _)| format!("{p}."))
        .unwrap_or_default();
    format!("{prefix}**** ({} chars)", token.chars().count())
}

// ---------------------------------------------------------------------------
// Token Lookup & Role Discovery
// ---------------------------------------------------------------------------

/// Look up the current token's metadata via Vault API (`/auth/token/lookup-self`).
pub fn token_lookup_self(client: &VaultClient) -> Result<serde_json::Value> {
    client.get("auth/token/lookup-self")
}

/// Extract unique role names from Vault token policies.
///
/// Policies follow a dotted naming convention (e.g., `prefix.rolename.permission`).
/// This function extracts the second segment from policies that have at least three
/// dot-separated parts, deduplicates, and sorts alphabetically.
pub fn extract_roles_from_policies(policies: &[String]) -> Vec<String> {
    let mut roles: Vec<String> = policies
        .iter()
        .filter_map(|p| {
            let parts: Vec<&str> = p.split('.').collect();
            if parts.len() >= 3 {
                Some(parts[1].to_string())
            } else {
                None
            }
        })
        .collect();

    roles.sort();
    roles.dedup();
    roles
}

/// Discover roles from the current Vault token's policies and prompt the user to select one.
/// Returns the selected role name.
pub fn discover_role_from_token(client: &VaultClient) -> Result<Option<String>> {
    let resp = match token_lookup_self(client) {
        Ok(r) => r,
        Err(e) => {
            // Only swallow 403/404 (permission denied or endpoint not found).
            // Propagate connection errors so TLS issues are surfaced.
            let err_str = format!("{e}");
            if err_str.contains("Permission denied") || err_str.contains("Not found") {
                if client.debug {
                    eprintln!("  {} token lookup-self failed (non-fatal): {}", "DEBUG:".dimmed(), e);
                }
                return Ok(None);
            }
            return Err(e);
        }
    };

    let policies: Vec<String> = resp["data"]["policies"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();

    if client.debug {
        eprintln!("  {} Token policies: {:?}", "DEBUG:".dimmed(), policies);
    }

    let roles = extract_roles_from_policies(&policies);

    if client.debug {
        eprintln!("  {} Extracted roles: {:?}", "DEBUG:".dimmed(), roles);
    }

    if roles.is_empty() {
        if client.debug {
            eprintln!(
                "  {} No roles found (expecting policies with 3+ dot-separated segments, e.g. prefix.rolename.permission)",
                "DEBUG:".dimmed()
            );
        }
        return Ok(None);
    }

    if roles.len() == 1 {
        eprintln!(
            "  {} Inferred role '{}' from token policies",
            "Auto:".cyan().bold(),
            roles[0]
        );
        return Ok(Some(roles[0].clone()));
    }

    // Several candidates: ask, but only a person at a terminal can answer.
    // Piped stdin (a script, the MCP server) would hand us whatever bytes
    // happen to be queued there, so refuse and name the flag instead.
    if !std::io::stdin().is_terminal() {
        return Err(anyhow::anyhow!(
            "Several PKI roles were inferred from the token policies ({}) and stdin is not a terminal, \
             so one cannot be chosen interactively.\n\
             Pass --role <name> to select the role explicitly.",
            roles.join(", ")
        ));
    }
    eprintln!("{}", "Available roles (from token policies):".bold());
    for (i, role) in roles.iter().enumerate() {
        eprintln!("  {}. {}", i + 1, role);
    }
    eprintln!();

    let selection = prompt_required(&format!("Select role [1-{}]", roles.len()))?;
    let idx: usize = selection
        .trim()
        .parse::<usize>()
        .map_err(|_| anyhow::anyhow!("Invalid selection: '{selection}'"))?;

    if idx < 1 || idx > roles.len() {
        return Err(anyhow::anyhow!("Selection out of range: {idx}"));
    }

    Ok(Some(roles[idx - 1].clone()))
}

/// Resolve the role name: use provided value, or discover from token policies, or prompt.
///
/// When no role is given and none can be inferred, the prompt only happens at
/// a terminal; with piped stdin the call fails and names `--role`, so a
/// script or the MCP server never has queued input read as a role name.
pub fn resolve_role(client: &VaultClient, role: Option<String>) -> Result<String> {
    if let Some(role) = role {
        return Ok(role);
    }

    // Try to discover from token policies. An ambiguity error (several
    // roles, no terminal) is the most useful message, so pass it on; other
    // failures fall through to the prompt or the --role hint below.
    match discover_role_from_token(client) {
        Ok(Some(role)) => return Ok(role),
        Err(e) if !std::io::stdin().is_terminal() => {
            return Err(e.context("No PKI role could be resolved; pass --role <name>"));
        }
        Ok(None) | Err(_) => {}
    }

    if !std::io::stdin().is_terminal() {
        return Err(anyhow::anyhow!(
            "No PKI role was given and none could be inferred from the token policies; \
             stdin is not a terminal, so the role cannot be prompted for.\n\
             Pass --role <name> to select the role explicitly."
        ));
    }

    // Fall back to manual prompt
    prompt_required("Role name")
}

// ---------------------------------------------------------------------------
// Connectivity Summary
// ---------------------------------------------------------------------------

/// Where the token in use came from, for the connectivity summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSource {
    /// `VAULT_TOKEN` in the environment.
    EnvVar,
    /// The `~/.vault-token` file the Vault CLI writes.
    TokenFile,
    /// A token obtained by logging in with the given method.
    Login(VaultAuthMethod),
    /// A token passed explicitly by the caller (a tool parameter).
    Explicit,
}

impl TokenSource {
    /// Work out where `token` came from by comparing it with the discovery
    /// sources, for callers that only hold the token itself.
    pub fn infer(token: &str) -> Self {
        Self::infer_from(token, std::env::var("VAULT_TOKEN").ok(), home_dir())
    }

    /// Pure form of [`TokenSource::infer`]: `env_token` is `VAULT_TOKEN`,
    /// `home` the directory holding `.vault-token`. A token that matches
    /// neither was obtained some other way, which in the CLI means a login.
    fn infer_from(token: &str, env_token: Option<String>, home: Option<std::path::PathBuf>) -> Self {
        if env_token.as_deref().map(str::trim) == Some(token) {
            return Self::EnvVar;
        }
        let file_token = home
            .map(|h| h.join(".vault-token"))
            .and_then(|p| fs::read_to_string(p).ok());
        if file_token.as_deref().map(str::trim) == Some(token) {
            return Self::TokenFile;
        }
        Self::Explicit
    }

    /// Label for display.
    pub fn label(self) -> &'static str {
        match self {
            Self::EnvVar => "VAULT_TOKEN env",
            Self::TokenFile => "~/.vault-token",
            Self::Login(VaultAuthMethod::Ldap) => "LDAP login",
            Self::Login(VaultAuthMethod::AppRole) => "AppRole login",
            Self::Login(VaultAuthMethod::Token) | Self::Explicit => "explicit token",
        }
    }
}

/// Print Vault connectivity info and optionally check server health.
///
/// The token source is inferred by comparing the token with `VAULT_TOKEN`
/// and `~/.vault-token`, so a token obtained by LDAP or AppRole login is no
/// longer mislabelled as one of those. Callers that know the source should
/// prefer [`print_vault_connectivity_from`].
pub fn print_vault_connectivity(client: &VaultClient, addr: &str, token: &str) {
    print_vault_connectivity_from(client, addr, token, TokenSource::infer(token));
}

/// Print Vault connectivity info with the token's known source.
pub fn print_vault_connectivity_from(client: &VaultClient, addr: &str, token: &str, source: TokenSource) {
    eprintln!("{}", "Vault connectivity:".bold());
    eprintln!("  VAULT_ADDR : {addr}");
    eprintln!("  Token      : {} (from {})", mask_token(token), source.label());

    // Query Vault health endpoint (unauthenticated) to verify connectivity and show version
    if client.debug {
        match vault_health_check(client) {
            Ok(health) => {
                if let Some(ref version) = health.version {
                    eprintln!("  Vault ver  : {}", version.green());
                }
                let status_str = if health.sealed {
                    "SEALED".red().bold().to_string()
                } else if !health.initialized {
                    "NOT INITIALIZED".red().bold().to_string()
                } else if health.performance_standby {
                    "perf-standby".yellow().to_string()
                } else if health.standby {
                    "standby".yellow().to_string()
                } else {
                    "active".green().to_string()
                };
                eprintln!("  Status     : {status_str}");
                if let Some(ref cluster) = health.cluster_name {
                    eprintln!("  Cluster    : {cluster}");
                }
                if let Some(ref cluster_id) = health.cluster_id {
                    eprintln!("  Cluster ID : {cluster_id}");
                }
                if let Some(ref dr_mode) = health.replication_dr_mode {
                    eprintln!("  DR mode    : {dr_mode}");
                }
                if let Some(ref perf_mode) = health.replication_perf_mode {
                    eprintln!("  Perf repl  : {perf_mode}");
                }
                if let Some(ref expiry) = health.license_expiry {
                    // Parse the expiry to check for warnings
                    match time::OffsetDateTime::parse(expiry, &time::format_description::well_known::Rfc3339) {
                        Ok(expiry_dt) => {
                            let now = time::OffsetDateTime::now_utc();
                            let days_left = (expiry_dt - now).whole_days();
                            if days_left < 0 {
                                eprintln!(
                                    "  License    : {} (expired {} days ago)",
                                    "EXPIRED".red().bold(),
                                    -days_left
                                );
                            } else if days_left <= 30 {
                                eprintln!(
                                    "  {} Vault license expires in {} days ({})",
                                    "WARNING:".yellow().bold(),
                                    days_left,
                                    expiry
                                );
                            } else {
                                eprintln!("  License    : expires {expiry} ({days_left} days)");
                            }
                        }
                        Err(_) => {
                            eprintln!("  License    : expires {expiry}");
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("  Health     : {} ({})", "unavailable".red(), e);
            }
        }
    }

    eprintln!();
}

/// Vault health check response fields.
struct VaultHealth {
    version: Option<String>,
    initialized: bool,
    sealed: bool,
    standby: bool,
    performance_standby: bool,
    cluster_name: Option<String>,
    cluster_id: Option<String>,
    replication_dr_mode: Option<String>,
    replication_perf_mode: Option<String>,
    license_expiry: Option<String>,
}

/// Query `/v1/sys/health` to verify connectivity and get server version.
/// This endpoint is unauthenticated and returns status even for sealed/standby nodes.
fn vault_health_check(client: &VaultClient) -> Result<VaultHealth> {
    // Use ?standbyok=true&sealedok=true to always get 200 status
    let url = format!("{}/v1/sys/health?standbyok=true&sealedok=true", client.base_url);
    let resp = client
        .client
        .get(&url)
        .send()
        .map_err(|e| vault_connection_error(e, &client.base_url, client.debug))?;

    let json = read_json(resp).with_context(|| "Failed to parse Vault health response")?;

    Ok(VaultHealth {
        version: json["version"].as_str().map(String::from),
        initialized: json["initialized"].as_bool().unwrap_or(false),
        sealed: json["sealed"].as_bool().unwrap_or(true),
        standby: json["standby"].as_bool().unwrap_or(false),
        performance_standby: json["performance_standby"].as_bool().unwrap_or(false),
        cluster_name: json["cluster_name"].as_str().map(String::from),
        cluster_id: json["cluster_id"].as_str().map(String::from),
        replication_dr_mode: json["replication_dr_mode"].as_str().map(String::from),
        replication_perf_mode: json["replication_performance_mode"].as_str().map(String::from),
        license_expiry: json["license"]["expiry_time"].as_str().map(String::from),
    })
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use crate::vault::test_support::{ENV_LOCK, fake_vault, test_client};

    #[test]
    fn test_token_from_env() {
        let result = discover_vault_token_from(Some("test-token-123".to_string()), None);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "test-token-123");
    }

    #[test]
    fn test_token_from_file() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        fs::write(temp_dir.path().join(".vault-token"), "file-token-456\n").unwrap();

        let result = discover_vault_token_from(None, Some(temp_dir.path().to_path_buf()));
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "file-token-456");
    }

    #[test]
    fn test_token_env_takes_precedence() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        fs::write(temp_dir.path().join(".vault-token"), "file-token").unwrap();

        let result = discover_vault_token_from(Some("env-token".to_string()), Some(temp_dir.path().to_path_buf()));
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "env-token");
    }

    #[test]
    fn test_token_missing_error() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        // Don't create .vault-token file

        let result = discover_vault_token_from(None, Some(temp_dir.path().to_path_buf()));
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("No Vault token found"), "Error: {err}");
        assert!(err.contains("VAULT_TOKEN"), "Error should mention VAULT_TOKEN: {err}");
    }

    #[test]
    fn validate_vault_addr_accepts_https_and_loopback_http_only() {
        assert!(validate_vault_addr("https://vault.example.com:8200").is_ok());
        assert!(validate_vault_addr("http://127.0.0.1:8200").is_ok());
        assert!(validate_vault_addr("http://localhost:8200").is_ok());
        assert!(validate_vault_addr("http://[::1]:8200").is_ok());
        let err = validate_vault_addr("http://vault.example.com:8200")
            .unwrap_err()
            .to_string();
        assert!(err.contains("cleartext"), "{err}");
        assert!(validate_vault_addr("ftp://vault.example.com").is_err());
        assert!(validate_vault_addr("not a url").is_err());
    }

    #[test]
    fn vault_tls_settings_prefer_flags_over_env() {
        let _env = ENV_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let settings = VaultTlsSettings::resolve(Some("/tmp/ca.pem"), true);
        assert!(settings.skip_verify);
        assert_eq!(settings.cacert.as_deref(), Some("/tmp/ca.pem"));
        assert_eq!(settings.cacert_source, Some("--vault-cacert"));
    }

    #[test]
    fn test_vault_addr_from_env() {
        let _env = ENV_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = std::env::var("VAULT_ADDR").ok();
        // Safe: ENV_LOCK guarantees no other test mutates the environment concurrently.
        unsafe { std::env::set_var("VAULT_ADDR", "https://vault.example.com:8200") };
        let result = vault_addr();
        match prev {
            Some(v) => unsafe { std::env::set_var("VAULT_ADDR", v) },
            None => unsafe { std::env::remove_var("VAULT_ADDR") },
        }
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "https://vault.example.com:8200");
    }

    #[test]
    fn test_vault_addr_strips_trailing_slash() {
        let _env = ENV_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = std::env::var("VAULT_ADDR").ok();
        // Safe: ENV_LOCK guarantees no other test mutates the environment concurrently.
        unsafe { std::env::set_var("VAULT_ADDR", "https://vault.example.com:8200/") };
        let result = vault_addr();
        match prev {
            Some(v) => unsafe { std::env::set_var("VAULT_ADDR", v) },
            None => unsafe { std::env::remove_var("VAULT_ADDR") },
        }
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "https://vault.example.com:8200");
    }

    #[test]
    fn test_vault_addr_missing_error() {
        let _env = ENV_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = std::env::var("VAULT_ADDR").ok();
        // Safe: ENV_LOCK guarantees no other test mutates the environment concurrently.
        unsafe { std::env::remove_var("VAULT_ADDR") };
        let result = vault_addr();
        if let Some(v) = prev {
            unsafe { std::env::set_var("VAULT_ADDR", v) };
        }
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("VAULT_ADDR"), "Error: {err}");
    }

    #[test]
    fn test_mask_token() {
        assert_eq!(mask_token("hvs.CAESIJabcdefghijklmnop"), "hvs.**** (26 chars)");
        assert_eq!(mask_token("s.abcdefgh"), "s.**** (10 chars)");
        assert_eq!(mask_token("short"), "**** (5 chars)");
        assert!(!mask_token("abcdefghijklmnop").contains("mnop"));
    }

    #[test]
    fn test_extract_roles_from_policies_basic() {
        let policies = vec![
            "default".to_string(),
            "team.app-alpha.admin".to_string(),
            "team.app-alpha.contributor".to_string(),
            "team.app-beta.deployer".to_string(),
            "team.app-gamma.admin".to_string(),
            "team.app-gamma.contributor".to_string(),
        ];
        let roles = extract_roles_from_policies(&policies);
        assert_eq!(roles, vec!["app-alpha", "app-beta", "app-gamma"]);
    }

    #[test]
    fn test_extract_roles_skips_short_policies() {
        let policies = vec!["default".to_string(), "admin".to_string(), "org.svc.read".to_string()];
        let roles = extract_roles_from_policies(&policies);
        assert_eq!(roles, vec!["svc"]);
    }

    #[test]
    fn test_extract_roles_deduplicates_and_sorts() {
        let policies = vec![
            "org.zebra.admin".to_string(),
            "org.alpha.contributor".to_string(),
            "org.zebra.deployer".to_string(),
            "org.alpha.admin".to_string(),
            "org.middle.viewer".to_string(),
        ];
        let roles = extract_roles_from_policies(&policies);
        assert_eq!(roles, vec!["alpha", "middle", "zebra"]);
    }

    #[test]
    fn test_extract_roles_empty_policies() {
        let policies: Vec<String> = vec!["default".to_string()];
        let roles = extract_roles_from_policies(&policies);
        assert!(roles.is_empty());
    }

    #[test]
    fn test_extract_roles_four_part_policies() {
        let policies = vec!["org.service.sub.admin".to_string(), "org.other.deployer".to_string()];
        let roles = extract_roles_from_policies(&policies);
        // Still extracts the 2nd part
        assert_eq!(roles, vec!["other", "service"]);
    }

    #[test]
    fn test_parse_token_lookup_policies() {
        let json = serde_json::json!({
            "data": {
                "policies": [
                    "default",
                    "team.app-one.admin",
                    "team.app-one.contributor",
                    "team.app-two.deployer",
                    "team.app-three.admin"
                ]
            }
        });

        let policies: Vec<String> = json["data"]["policies"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();

        let roles = extract_roles_from_policies(&policies);
        assert_eq!(roles, vec!["app-one", "app-three", "app-two"]);
    }

    #[test]
    fn token_source_is_inferred_from_where_the_token_matches() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        fs::write(temp_dir.path().join(".vault-token"), "file-token\n").unwrap();
        let home = Some(temp_dir.path().to_path_buf());
        assert_eq!(
            TokenSource::infer_from("env-token", Some("env-token".to_string()), home.clone()),
            TokenSource::EnvVar
        );
        assert_eq!(
            TokenSource::infer_from("file-token", Some("env-token".to_string()), home.clone()),
            TokenSource::TokenFile
        );
        // A token from an LDAP or AppRole login matches neither source and
        // must not be labelled as one of them.
        assert_eq!(
            TokenSource::infer_from("hvs.login-token", Some("env-token".to_string()), home),
            TokenSource::Explicit
        );
        assert_eq!(TokenSource::Login(VaultAuthMethod::Ldap).label(), "LDAP login");
        assert_eq!(TokenSource::Login(VaultAuthMethod::AppRole).label(), "AppRole login");
    }

    #[test]
    fn resolve_role_names_the_flag_without_a_terminal() {
        if std::io::stdin().is_terminal() {
            eprintln!("Skipping: stdin is a terminal, the prompt path would block");
            return;
        }
        // Explicit role: no lookup at all.
        let addr = fake_vault(|_, path| panic!("unexpected request {path}"));
        let client = test_client(&addr);
        assert_eq!(resolve_role(&client, Some("web".to_string())).unwrap(), "web");

        // No role, none inferable (403 on lookup-self): fail and name --role.
        let addr = fake_vault(|_, _| (403, r#"{"errors":["permission denied"]}"#.to_string()));
        let client = test_client(&addr);
        let err = resolve_role(&client, None).unwrap_err().to_string();
        assert!(err.contains("--role"), "{err}");

        // Several candidates: refuse to pick one from a pipe.
        let addr = fake_vault(|_, _| {
            (
                200,
                r#"{"data":{"policies":["pki.web.issue","pki.api.issue","default"]}}"#.to_string(),
            )
        });
        let client = test_client(&addr);
        let err = format!("{:#}", resolve_role(&client, None).unwrap_err());
        assert!(
            err.contains("--role") && err.contains("api") && err.contains("web"),
            "{err}"
        );
    }
}
