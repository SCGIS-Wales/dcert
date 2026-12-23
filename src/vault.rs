use anyhow::{Context, Result};
use colored::*;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::IsTerminal;
use std::path::Path;

use crate::cert::{CertProcessOpts, parse_cert_infos_from_pem};
use crate::convert;
use crate::csr::{prompt_optional, prompt_required, prompt_secret, prompt_with_default};
use crate::output::{PrettyDebugInfo, print_pretty};
use crate::secret::Secret;

/// Percent-encode an arbitrary string for use as a single Vault API path
/// segment. Vault treats `/`, `?`, `#` as path/query/fragment delimiters, so
/// any user-provided segment (mount point, role name, certificate serial,
/// CN-derived value, …) must be encoded before being interpolated into a
/// path. Uses the `NON_ALPHANUMERIC` set (RFC 3986 unreserved characters
/// passed through, everything else encoded) for maximum safety.
fn encode_path_segment(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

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

    fn client(&self, timeout: std::time::Duration) -> Result<(crate::http::HttpClient, crate::http::CaDirSummary)> {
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
// Vault HTTP Client
// ---------------------------------------------------------------------------

/// Configuration for the Vault HTTP client (TLS, debug, etc.).
#[derive(Debug, Clone, Default)]
pub struct VaultClientConfig {
    /// Custom CA certificate PEM file for TLS verification.
    pub cacert: Option<String>,
    /// Skip TLS certificate verification (insecure).
    pub skip_verify: bool,
    /// Enable verbose debug output.
    pub debug: bool,
}

/// A simple Vault HTTP client.
pub struct VaultClient {
    client: crate::http::HttpClient,
    base_url: String,
    /// Vault token. Wrapped in `Zeroizing` so the heap buffer is wiped when the
    /// client drops — important for the long-running MCP server.
    token: zeroize::Zeroizing<String>,
    debug: bool,
}

impl std::fmt::Debug for VaultClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultClient")
            .field("base_url", &self.base_url)
            .field("token", &"<redacted>")
            .field("debug", &self.debug)
            .finish_non_exhaustive()
    }
}

/// Describes the required Vault policy capability for an endpoint.
struct PolicyHint {
    path: String,
    capability: &'static str,
}

impl VaultClient {
    /// Create a new Vault client with TLS configuration.
    ///
    /// Supports:
    /// - `VAULT_SKIP_VERIFY=1` or `config.skip_verify` — disables TLS verification
    /// - `VAULT_CACERT` env var or `config.cacert` — custom CA certificate PEM
    /// - `VAULT_CAPATH` env var — directory of CA PEM files
    /// - System native root certificates (corporate CAs installed system-wide)
    pub fn new(addr: &str, token: &str, config: &VaultClientConfig) -> Result<Self> {
        validate_vault_addr(addr)?;
        let tls = VaultTlsSettings::resolve(config.cacert.as_deref(), config.skip_verify);

        if config.debug {
            eprintln!("{}", "  Vault TLS configuration:".dimmed());
            eprintln!("    skip_verify   : {}", tls.skip_verify);
            eprintln!("    native roots  : {} (system CA store)", "enabled".green());
            if let (Some(path), Some(source)) = (&tls.cacert, tls.cacert_source) {
                eprintln!("    CA cert       : {path} (from {source})");
            }
            if let Some(dir) = &tls.capath {
                eprintln!("    CA cert dir   : {dir}");
            }
        }

        tls.warn_if_insecure();

        let (client, ca_summary) = tls
            .client(std::time::Duration::from_secs(30))
            .with_context(|| "Failed to build HTTP client for Vault")?;

        if config.debug && tls.capath.is_some() {
            eprintln!("    CA certs loaded: {}", ca_summary.loaded);
        }

        if config.debug {
            eprintln!("    Target        : {}", crate::debug::sanitize_url(addr));
            eprintln!();
        }

        Ok(Self {
            client,
            base_url: addr.trim_end_matches('/').to_string(),
            token: zeroize::Zeroizing::new(token.to_string()),
            debug: config.debug,
        })
    }

    /// Make an authenticated GET request.
    fn get(&self, path: &str) -> Result<serde_json::Value> {
        self.get_optional(path)?
            .ok_or_else(|| anyhow::anyhow!("Not found: {path}\n\n  The path does not exist in Vault."))
    }

    /// Authenticated GET that distinguishes "does not exist" (`Ok(None)`)
    /// from permission and transport failures (`Err`), so callers never
    /// mistake a 403 or a network error for an absent secret.
    fn get_optional(&self, path: &str) -> Result<Option<serde_json::Value>> {
        let url = format!("{}/v1/{}", self.base_url, path);
        let hint = PolicyHint {
            path: path.to_string(),
            capability: "read",
        };
        let resp = self
            .client
            .get(&url)
            .header("X-Vault-Token", self.token.as_str())
            .send()
            .map_err(|e| vault_connection_error(e, &self.base_url, self.debug))?;

        if resp.status() == ureq::http::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        handle_vault_response(resp, &hint).map(Some)
    }

    /// Make an authenticated POST request with JSON body.
    fn post(&self, path: &str, body: &serde_json::Value) -> Result<serde_json::Value> {
        let url = format!("{}/v1/{}", self.base_url, path);
        let hint = PolicyHint {
            path: path.to_string(),
            capability: "create",
        };
        let resp = self
            .client
            .post(&url)
            .header("X-Vault-Token", self.token.as_str())
            .json(body)
            .send()
            .map_err(|e| vault_connection_error(e, &self.base_url, self.debug))?;

        handle_vault_response(resp, &hint)
    }

    /// Make an authenticated LIST request (uses custom HTTP method via GET + query).
    fn list(&self, path: &str) -> Result<serde_json::Value> {
        let url = format!("{}/v1/{}", self.base_url, path);
        let hint = PolicyHint {
            path: path.to_string(),
            capability: "list",
        };
        let resp = self
            .client
            .request(
                ureq::http::Method::from_bytes(b"LIST").unwrap_or(ureq::http::Method::GET),
                &url,
            )
            .header("X-Vault-Token", self.token.as_str())
            .send()
            .map_err(|e| vault_connection_error(e, &self.base_url, self.debug))?;

        handle_vault_response(resp, &hint)
    }

    /// Read a certificate from a PKI mount (unauthenticated endpoint, but we send token anyway).
    fn read_pki_cert(&self, path: &str) -> Result<String> {
        let url = format!("{}/v1/{}", self.base_url, path);
        let resp = self
            .client
            .get(&url)
            .header("X-Vault-Token", self.token.as_str())
            .send()
            .map_err(|e| vault_connection_error(e, &self.base_url, self.debug))?;

        let hint = PolicyHint {
            path: path.to_string(),
            capability: "read",
        };

        let json = handle_vault_response(resp, &hint)?;
        json["data"]["certificate"]
            .as_str()
            .map(ToString::to_string)
            .ok_or_else(|| anyhow::anyhow!("No certificate data returned from {path}"))
    }
}

fn vault_connection_error(e: crate::http::HttpError, base_url: &str, debug: bool) -> anyhow::Error {
    let debug_detail = if debug {
        format!("\n\n  Debug detail: {e:#}")
    } else {
        String::new()
    };

    if e.is_connect() {
        let tls_hint = if base_url.starts_with("https") {
            "\n\n  If using a corporate/internal CA, try one of:\n\
             \x20   export VAULT_CACERT=/path/to/ca.pem\n\
             \x20   export SSL_CERT_FILE=/path/to/ca-bundle.pem\n\
             \x20   dcert vault --vault-cacert /path/to/ca.pem ...\n\
             \x20   dcert vault --skip-verify ...  (insecure)\n\
             \x20   export VAULT_SKIP_VERIFY=1     (insecure)\n\n\
             \x20 Run with --debug for full error details."
        } else {
            ""
        };

        anyhow::anyhow!(
            "Failed to connect to Vault at {base_url}.\n\
             Check that VAULT_ADDR is correct and the Vault server is running.{tls_hint}{debug_detail}"
        )
    } else if e.is_timeout() {
        anyhow::anyhow!(
            "Connection to Vault at {base_url} timed out.\n\
             Check network connectivity and Vault server health.{debug_detail}"
        )
    } else {
        anyhow::anyhow!("Vault HTTP request failed: {e}{debug_detail}")
    }
}

/// Cap untrusted upstream text before echoing it into an error message.
///
/// Vault/LDAP HTTP error bodies can be large and may include request context
/// (e.g. submitted field values) we don't want dumped verbatim to the
/// terminal or logs. Trim whitespace and truncate to a sane bound. The MCP
/// server uses the same bound before echoing upstream text to its client.
pub fn truncate_upstream_error(s: &str) -> String {
    const MAX_CHARS: usize = 512;
    let trimmed = s.trim();
    if trimmed.chars().count() > MAX_CHARS {
        let head: String = trimmed.chars().take(MAX_CHARS).collect();
        format!("{head}… (truncated)")
    } else {
        trimmed.to_string()
    }
}

/// Largest Vault response body read. Generous enough for a PKI mount listing
/// hundreds of thousands of serials, small enough that a hostile or misdirected
/// server cannot exhaust memory within the request timeout.
const MAX_VAULT_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Parse a Vault response body as JSON, reading at most
/// [`MAX_VAULT_RESPONSE_BYTES`].
fn read_json(resp: crate::http::Response) -> Result<serde_json::Value> {
    let body = crate::http::read_capped(resp, MAX_VAULT_RESPONSE_BYTES, "Vault response")?;
    Ok(serde_json::from_slice(&body)?)
}

/// A Vault error body as text, capped like [`read_json`]; empty when it
/// cannot be read.
fn read_text(resp: crate::http::Response) -> String {
    crate::http::read_capped(resp, MAX_VAULT_RESPONSE_BYTES, "Vault response")
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

fn handle_vault_response(resp: crate::http::Response, hint: &PolicyHint) -> Result<serde_json::Value> {
    let status = resp.status();

    if status.is_success() {
        let body = read_json(resp).with_context(|| "Failed to parse Vault JSON response")?;
        return Ok(body);
    }

    // Try to read error body
    let body_text = read_text(resp);
    let vault_errors = serde_json::from_str::<serde_json::Value>(&body_text)
        .ok()
        .and_then(|v| {
            v["errors"].as_array().map(|arr| {
                arr.iter()
                    .filter_map(|e| e.as_str().map(String::from))
                    .collect::<Vec<_>>()
            })
        })
        .unwrap_or_default();

    let errors_str = if vault_errors.is_empty() {
        // No structured `errors` array: this is a raw, possibly large/sensitive
        // upstream body — truncate rather than echoing it verbatim.
        truncate_upstream_error(&body_text)
    } else {
        truncate_upstream_error(&vault_errors.join("; "))
    };

    match status.as_u16() {
        403 => Err(anyhow::anyhow!(
            "Permission denied by Vault.\n\n\
             \x20 Endpoint: {}\n\
             \x20 Required: {} capability on \"{}\"\n\n\
             \x20 Ask your Vault administrator to add this policy to your token:\n\
             \x20   path \"{}\" {{\n\
             \x20     capabilities = [\"{}\"]\n\
             \x20   }}\n\n\
             \x20 Vault error: {}",
            hint.path,
            hint.capability,
            hint.path,
            hint.path,
            hint.capability,
            errors_str
        )),
        404 => Err(anyhow::anyhow!(
            "Not found: {}\n\n\
             \x20 The mount point or role may not exist. Check that:\n\
             \x20   - The PKI mount is enabled (vault secrets enable pki)\n\
             \x20   - The role name is correct\n\
             \x20   - The path exists in Vault\n\n\
             \x20 Vault error: {}",
            hint.path,
            errors_str
        )),
        400 => Err(anyhow::anyhow!(
            "Bad request: {}\n\n\x20 Vault error: {}",
            hint.path,
            errors_str
        )),
        _ if status.is_server_error() => Err(anyhow::anyhow!(
            "Vault server error (HTTP {}): {}\n\n\
             \x20 The Vault server may be experiencing issues. Check Vault server logs.",
            status.as_u16(),
            errors_str
        )),
        _ => Err(anyhow::anyhow!(
            "Vault returned HTTP {}: {}",
            status.as_u16(),
            errors_str
        )),
    }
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

/// Escape a field value for RFC 4180 CSV output.
///
/// A field that starts with a character a spreadsheet reads as a formula
/// (`=`, `+`, `-`, `@`, tab or carriage return) gets a leading `'`, as OWASP
/// recommends: quoting alone does not help, since spreadsheet applications
/// strip the quotes and still evaluate the formula. Fields with commas,
/// quotes or line breaks are then quoted.
fn csv_escape(field: &str) -> String {
    let field = if field.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{field}")
    } else {
        field.to_string()
    };
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field
    }
}

pub fn export_cert_list(entries: &[VaultCertListEntry], export_path: &str) -> Result<()> {
    if export_path.ends_with(".xlsx") {
        #[cfg(feature = "xlsx")]
        export_cert_list_xlsx(entries, export_path)?;
        #[cfg(not(feature = "xlsx"))]
        anyhow::bail!(
            "Excel export is not available: this dcert was built without the `xlsx` feature. \
             Export to .csv or .json instead."
        );
    } else if export_path.ends_with(".csv") {
        let mut csv = String::from("serial_number,common_name,not_before,not_after,status\n");
        for entry in entries {
            csv.push_str(&format!(
                "{},{},{},{},{}\n",
                csv_escape(&entry.serial_number),
                csv_escape(entry.common_name.as_deref().unwrap_or("")),
                csv_escape(&entry.not_before),
                csv_escape(&entry.not_after),
                csv_escape(&entry.status),
            ));
        }
        convert::write_new_file(Path::new(export_path), csv.as_bytes(), false)
            .with_context(|| format!("Failed to write CSV file: {export_path}"))?;
    } else {
        // Default to JSON
        let json = serde_json::to_string_pretty(entries).with_context(|| "Failed to serialize certificate list")?;
        convert::write_new_file(Path::new(export_path), json.as_bytes(), false)
            .with_context(|| format!("Failed to write JSON file: {export_path}"))?;
    }

    println!("Certificate list exported to {export_path}");
    Ok(())
}

#[cfg(feature = "xlsx")]
fn export_cert_list_xlsx(entries: &[VaultCertListEntry], export_path: &str) -> Result<()> {
    use rust_xlsxwriter::{Format, Workbook};

    let mut workbook = Workbook::new();
    let worksheet = workbook.add_worksheet();
    worksheet
        .set_name("Certificates")
        .map_err(|e| anyhow::anyhow!("Failed to set worksheet name: {e}"))?;

    let header_format = Format::new().set_bold();

    // Write headers
    let headers = ["Serial Number", "Common Name", "Not Before", "Not After", "Status"];
    for (col, header) in headers.iter().enumerate() {
        worksheet
            .write_string_with_format(0, u16::try_from(col).unwrap_or(u16::MAX), *header, &header_format)
            .map_err(|e| anyhow::anyhow!("Failed to write header: {e}"))?;
    }

    // Write data rows
    for (row, entry) in entries.iter().enumerate() {
        let r = u32::try_from(row + 1).unwrap_or(u32::MAX);
        worksheet
            .write_string(r, 0, &entry.serial_number)
            .map_err(|e| anyhow::anyhow!("Failed to write cell: {e}"))?;
        worksheet
            .write_string(r, 1, entry.common_name.as_deref().unwrap_or(""))
            .map_err(|e| anyhow::anyhow!("Failed to write cell: {e}"))?;
        worksheet
            .write_string(r, 2, &entry.not_before)
            .map_err(|e| anyhow::anyhow!("Failed to write cell: {e}"))?;
        worksheet
            .write_string(r, 3, &entry.not_after)
            .map_err(|e| anyhow::anyhow!("Failed to write cell: {e}"))?;
        worksheet
            .write_string(r, 4, &entry.status)
            .map_err(|e| anyhow::anyhow!("Failed to write cell: {e}"))?;
    }

    let contents = workbook
        .save_to_buffer()
        .map_err(|e| anyhow::anyhow!("Failed to build Excel file: {e}"))?;
    convert::write_new_file(Path::new(export_path), &contents, false)
        .with_context(|| format!("Failed to write Excel file: {export_path}"))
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
// File Output
// ---------------------------------------------------------------------------

/// Write PEM certificate chain and private key to files.
///
/// Neither write follows a symlink planted at the destination: the chain goes
/// through [`convert::write_public_file`] and the key through
/// [`convert::write_private_file`] (owner only permissions).
pub fn write_pem_files(
    cert_chain_pem: &str,
    private_key_pem: Option<&str>,
    base_name: &str,
) -> Result<(String, Option<String>)> {
    let cert_path = format!("{base_name}.crt");
    convert::write_public_file(&cert_path, cert_chain_pem.as_bytes())
        .with_context(|| format!("Failed to write certificate file: {cert_path}"))?;

    let key_path = if let Some(key) = private_key_pem {
        let kp = format!("{base_name}.key");
        convert::write_private_file(&kp, key.as_bytes())
            .with_context(|| format!("Failed to write private key file: {kp}"))?;
        Some(kp)
    } else {
        None
    };

    Ok((cert_path, key_path))
}

/// Where and how an issued or signed certificate is delivered.
#[derive(Debug, Clone)]
pub struct IssuedOutput<'a> {
    /// PKI mount the certificate came from, for chain completion.
    pub mount: &'a str,
    /// Output base name; `.crt`/`.key` or `.pfx` is appended.
    pub output_base: &'a str,
    /// When set, a PKCS12 bundle is written instead of PEM files.
    pub pfx_password: Option<&'a str>,
    /// When set, the chain and key are also stored in Vault KV at this path.
    pub store_path: Option<&'a str>,
    /// KV engine version for `store_path`.
    pub kv_version: u8,
}

/// The common tail of `vault issue` and `vault sign`: complete the chain,
/// display it, write the output files and store in KV when asked.
///
/// A PFX needs the private key. `issue` returns one; `sign` never does, so a
/// PFX request on a key-less result degrades to PEM output with a warning
/// rather than failing after the certificate has already been issued.
pub fn finish_issued_cert(client: &VaultClient, data: &VaultPkiIssueData, out: &IssuedOutput<'_>) -> Result<()> {
    let full_chain = build_full_chain(client, &data.certificate, &data.ca_chain, out.mount);
    display_certificate(&full_chain);

    let key_pem = data.private_key.as_deref();
    match (out.pfx_password, key_pem) {
        (Some(pfx_pw), Some(key_pem)) => {
            let pfx_path = format!("{}.pfx", out.output_base);
            write_pfx(&full_chain, key_pem, pfx_pw, &pfx_path)?;
            println!("{}", format!("PFX written to {pfx_path}").green());
        }
        (Some(_), None) => {
            eprintln!(
                "{} PFX output requires a private key, but Vault did not return one (the sign operation never does). \
                 Writing PEM instead.",
                "WARNING:".yellow().bold()
            );
            eprintln!("Use PFX output with 'vault issue' instead, or bundle manually with 'dcert convert pem-to-pfx'.");
            write_pem_files(&full_chain, None, out.output_base)?;
        }
        (None, _) => {
            write_pem_files(&full_chain, key_pem, out.output_base)?;
        }
    }

    if let Some(kv_path) = out.store_path {
        kv_store(
            client,
            kv_path,
            &full_chain,
            key_pem.unwrap_or(""),
            "cert",
            "key",
            out.kv_version,
        )?;
    }
    Ok(())
}

/// Bundle a chain and key into a PKCS12 file by way of a private temporary
/// directory, since the converter works on paths.
fn write_pfx(full_chain: &str, key_pem: &str, pfx_password: &str, pfx_path: &str) -> Result<()> {
    let temp_dir = tempfile::TempDir::new().with_context(|| "Failed to create temporary directory")?;
    let cert_path = temp_dir.path().join("cert.pem");
    let key_path = temp_dir.path().join("key.pem");
    let as_str = |p: &Path| -> Result<String> {
        p.to_str()
            .map(ToString::to_string)
            .ok_or_else(|| anyhow::anyhow!("Temporary path contains invalid UTF-8: {}", p.display()))
    };
    let (cert_str, key_str) = (as_str(&cert_path)?, as_str(&key_path)?);
    convert::write_public_file(&cert_str, full_chain.as_bytes())
        .with_context(|| format!("Failed to write temp certificate file: {cert_str}"))?;
    convert::write_private_file(&key_str, key_pem.as_bytes())
        .with_context(|| format!("Failed to write temp key file: {key_str}"))?;
    convert::pem_to_pfx(&cert_str, &key_str, pfx_password, pfx_path, None)
        .with_context(|| format!("Failed to write PFX file: {pfx_path}"))?;
    Ok(())
}

pub use crate::csr::sanitise_cn;

// ---------------------------------------------------------------------------
// Display Certificate (reuse dcert check output)
// ---------------------------------------------------------------------------

pub fn display_certificate(pem_data: &str) {
    let opts = CertProcessOpts {
        expired_only: false,
        fingerprint: false,
        extensions: false,
    };

    match parse_cert_infos_from_pem(pem_data, &opts) {
        Ok(infos) => {
            let debug = PrettyDebugInfo {
                hostname: None,
                conn: None,
                http_protocol: &crate::cli::HttpProtocol::Http1_1,
            };
            print_pretty(&infos, &debug);
        }
        Err(e) => {
            eprintln!("{} Failed to parse certificate: {}", "Error:".red().bold(), e);
        }
    }
}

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

// ---------------------------------------------------------------------------
// Interactive Wizards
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;

    #[test]
    fn csv_escape_neutralises_formulas_and_quotes_separators() {
        assert_eq!(csv_escape("www.example.com"), "www.example.com");
        assert_eq!(csv_escape("=1+1"), "'=1+1");
        assert_eq!(csv_escape("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_escape("\t=cmd"), "'\t=cmd");
        assert_eq!(
            csv_escape("=HYPERLINK(\"http://x/?\"&A1,\"x\")"),
            "\"'=HYPERLINK(\"\"http://x/?\"\"&A1,\"\"x\"\")\""
        );
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
    }

    /// A fresh random passphrase for PFX fixtures, so no test carries a
    /// hard coded secret.
    fn test_password() -> String {
        let mut raw = [0u8; 12];
        openssl::rand::rand_bytes(&mut raw).expect("random bytes");
        raw.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Serializes tests that mutate process-global environment variables.
    /// Env access is process-wide and not thread-safe, so the `unsafe`
    /// `set_var`/`remove_var` calls below must not run concurrently. Tests hold
    /// this lock for their whole body to guarantee single-threaded env access.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    // -- Token Discovery (uses discover_vault_token_from to avoid env var races) --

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

    // -- VAULT_ADDR --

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

    // -- Response Parsing --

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

    // -- Chain Assembly --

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

    // -- File Output --

    #[test]
    fn test_write_pem_files() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let base = temp_dir.path().join("test-cert").to_str().unwrap().to_string();

        let cert = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n";
        let key = "-----BEGIN PRIVATE KEY-----\nTESTKEY\n-----END PRIVATE KEY-----\n";

        let (cert_path, key_path) = write_pem_files(cert, Some(key), &base).unwrap();
        assert!(Path::new(&cert_path).exists());
        assert!(key_path.is_some());
        assert!(Path::new(&key_path.unwrap()).exists());

        let written_cert = fs::read_to_string(&cert_path).unwrap();
        assert!(written_cert.contains("TEST"));
    }

    #[test]
    fn test_write_pem_files_no_key() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let base = temp_dir.path().join("cert-only").to_str().unwrap().to_string();

        let cert = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n";
        let (cert_path, key_path) = write_pem_files(cert, None, &base).unwrap();
        assert!(Path::new(&cert_path).exists());
        assert!(key_path.is_none());
    }

    // -- Error Handling --

    #[test]
    fn test_permission_denied_error_message() {
        let hint = PolicyHint {
            path: "vault_intermediate/issue/my-role".to_string(),
            capability: "create",
        };

        // Simulate a 403 response
        let err = anyhow::anyhow!(
            "Permission denied by Vault.\n\n\
             \x20 Endpoint: {}\n\
             \x20 Required: {} capability on \"{}\"\n\n\
             \x20 Ask your Vault administrator to add this policy to your token:\n\
             \x20   path \"{}\" {{\n\
             \x20     capabilities = [\"{}\"]\n\
             \x20   }}",
            hint.path,
            hint.capability,
            hint.path,
            hint.path,
            hint.capability,
        );

        let msg = err.to_string();
        assert!(msg.contains("Permission denied"), "msg: {msg}");
        assert!(msg.contains("vault_intermediate/issue/my-role"), "msg: {msg}");
        assert!(msg.contains("create"), "msg: {msg}");
        assert!(msg.contains("capabilities"), "msg: {msg}");
    }

    #[test]
    fn test_not_found_error_message() {
        let hint = PolicyHint {
            path: "nonexistent/issue/role".to_string(),
            capability: "create",
        };

        // Construct the error as the handler would
        let errors_str = "no handler for route";
        let err = anyhow::anyhow!(
            "Not found: {}\n\n\
             \x20 The mount point or role may not exist. Check that:\n\
             \x20   - The PKI mount is enabled (vault secrets enable pki)\n\
             \x20   - The role name is correct\n\
             \x20   - The path exists in Vault\n\n\
             \x20 Vault error: {}",
            hint.path,
            errors_str
        );

        let msg = err.to_string();
        assert!(msg.contains("Not found"), "msg: {msg}");
        assert!(msg.contains("mount point or role may not exist"), "msg: {msg}");
    }

    #[test]
    fn test_empty_response_handling() {
        let json = serde_json::json!({
            "data": {}
        });
        // Parsing an empty data object should fail for issue response
        let result: Result<VaultPkiIssueData, _> = serde_json::from_value(json["data"].clone());
        assert!(result.is_err());
    }

    // -- Sanitise CN --

    #[test]
    fn test_sanitise_cn() {
        assert_eq!(sanitise_cn("www.example.com"), "www-example-com");
        assert_eq!(sanitise_cn("*.example.com"), "wildcard-example-com");
        assert_eq!(sanitise_cn("api.prod.example.com"), "api-prod-example-com");
    }

    // -- Mask Token --

    #[test]
    fn test_mask_token() {
        assert_eq!(mask_token("hvs.CAESIJabcdefghijklmnop"), "hvs.**** (26 chars)");
        assert_eq!(mask_token("s.abcdefgh"), "s.**** (10 chars)");
        assert_eq!(mask_token("short"), "**** (5 chars)");
        assert!(!mask_token("abcdefghijklmnop").contains("mnop"));
    }

    // -- Export Cert List --

    #[test]
    fn test_export_cert_list_csv() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let csv_path = temp_dir.path().join("certs.csv").to_str().unwrap().to_string();

        let entries = vec![VaultCertListEntry {
            serial_number: "aa:bb:cc".to_string(),
            common_name: Some("test.example.com".to_string()),
            not_before: "2024-01-01T00:00:00Z".to_string(),
            not_after: "2025-01-01T00:00:00Z".to_string(),
            status: "valid".to_string(),
        }];

        export_cert_list(&entries, &csv_path).unwrap();
        let content = fs::read_to_string(&csv_path).unwrap();
        assert!(content.contains("serial_number,common_name"));
        assert!(content.contains("aa:bb:cc"));
        assert!(content.contains("test.example.com"));
    }

    #[test]
    fn test_export_cert_list_json() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let json_path = temp_dir.path().join("certs.json").to_str().unwrap().to_string();

        let entries = vec![VaultCertListEntry {
            serial_number: "11:22:33".to_string(),
            common_name: Some("api.example.com".to_string()),
            not_before: "2024-01-01T00:00:00Z".to_string(),
            not_after: "2025-01-01T00:00:00Z".to_string(),
            status: "expired".to_string(),
        }];

        export_cert_list(&entries, &json_path).unwrap();
        let content = fs::read_to_string(&json_path).unwrap();
        let parsed: Vec<VaultCertListEntry> = serde_json::from_str(&content).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].serial_number, "11:22:33");
    }

    // -- Role Discovery from Policies --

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

    // -- KV v1/v2 path construction --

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

    // -- KV v1/v2 response parsing --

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

    // -- Excel Export --

    #[cfg(not(feature = "xlsx"))]
    #[test]
    fn xlsx_export_without_the_feature_is_a_clear_error() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let path = temp_dir.path().join("certs.xlsx").to_str().unwrap().to_string();
        let err = export_cert_list(&[], &path).unwrap_err().to_string();
        assert!(err.contains("`xlsx` feature"), "{err}");
        assert!(!Path::new(&path).exists());
    }

    /// Every export format refuses a link, so a planted one cannot redirect
    /// the write to a file the user never named.
    #[cfg(unix)]
    #[test]
    fn export_refuses_to_follow_a_symlink() {
        let extensions: &[&str] = if cfg!(feature = "xlsx") {
            &["csv", "json", "xlsx"]
        } else {
            &["csv", "json"]
        };
        for extension in extensions {
            let dir = tempfile::TempDir::new().unwrap();
            let victim = dir.path().join("victim.txt");
            fs::write(&victim, "do not touch").unwrap();
            let link = dir.path().join(format!("certs.{extension}"));
            std::os::unix::fs::symlink(&victim, &link).unwrap();

            let err = format!("{:#}", export_cert_list(&[], link.to_str().unwrap()).unwrap_err());
            assert!(err.contains("not a regular file"), "{extension}: {err}");
            assert_eq!(fs::read_to_string(&victim).unwrap(), "do not touch", "{extension}");
        }
    }

    #[test]
    fn export_replaces_an_existing_report() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("certs.csv");
        fs::write(&path, "an older and much longer report".repeat(20)).unwrap();
        export_cert_list(&[], path.to_str().unwrap()).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "serial_number,common_name,not_before,not_after,status\n"
        );
    }

    #[cfg(feature = "xlsx")]
    #[test]
    fn test_export_cert_list_xlsx() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let xlsx_path = temp_dir.path().join("certs.xlsx").to_str().unwrap().to_string();

        let entries = vec![
            VaultCertListEntry {
                serial_number: "aa:bb:cc".to_string(),
                common_name: Some("test.example.com".to_string()),
                not_before: "2024-01-01T00:00:00Z".to_string(),
                not_after: "2025-01-01T00:00:00Z".to_string(),
                status: "valid".to_string(),
            },
            VaultCertListEntry {
                serial_number: "dd:ee:ff".to_string(),
                common_name: Some("api.example.com".to_string()),
                not_before: "2023-06-01T00:00:00Z".to_string(),
                not_after: "2024-06-01T00:00:00Z".to_string(),
                status: "expired".to_string(),
            },
        ];

        export_cert_list(&entries, &xlsx_path).unwrap();

        // Verify the file exists and has non-zero size
        let metadata = fs::metadata(&xlsx_path).unwrap();
        assert!(metadata.len() > 0, "XLSX file should not be empty");
    }

    #[test]
    fn test_export_cert_list_defaults_to_json() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let txt_path = temp_dir.path().join("certs.txt").to_str().unwrap().to_string();

        let entries = vec![VaultCertListEntry {
            serial_number: "aa:bb:cc".to_string(),
            common_name: Some("test.example.com".to_string()),
            not_before: "2024-01-01T00:00:00Z".to_string(),
            not_after: "2025-01-01T00:00:00Z".to_string(),
            status: "valid".to_string(),
        }];

        export_cert_list(&entries, &txt_path).unwrap();
        // Unknown extension defaults to JSON
        let content = fs::read_to_string(&txt_path).unwrap();
        let parsed: Vec<VaultCertListEntry> = serde_json::from_str(&content).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].serial_number, "aa:bb:cc");
    }

    #[test]
    fn test_encode_path_segment_passes_through_unreserved() {
        // RFC 3986 unreserved characters: A-Z a-z 0-9 - . _ ~
        // NON_ALPHANUMERIC encodes everything except A-Z a-z 0-9 — this is
        // stricter than RFC 3986 but safer for Vault's path semantics.
        assert_eq!(encode_path_segment("abcXYZ123"), "abcXYZ123");
    }

    #[test]
    fn test_encode_path_segment_escapes_path_delimiters() {
        // The whole reason this helper exists: prevent injection via /, ?, #.
        let encoded = encode_path_segment("aa/bb?cc#dd");
        assert!(!encoded.contains('/'), "/ must be encoded: got {encoded}");
        assert!(!encoded.contains('?'), "? must be encoded: got {encoded}");
        assert!(!encoded.contains('#'), "# must be encoded: got {encoded}");
        assert_eq!(encoded, "aa%2Fbb%3Fcc%23dd");
    }

    #[test]
    fn test_encode_path_segment_handles_colon_separated_serial() {
        // Vault PKI returns serials like "aa:bb:cc:dd". Colons need
        // encoding because some HTTP clients and proxies treat them
        // specially in paths.
        let encoded = encode_path_segment("aa:bb:cc:dd:ee:ff");
        assert!(!encoded.contains(':'), ": must be encoded: got {encoded}");
        assert_eq!(encoded, "aa%3Abb%3Acc%3Add%3Aee%3Aff");
    }

    // -- Behaviour against a loopback Vault stand in --

    /// A minimal HTTP/1.1 server on the loopback interface that answers each
    /// request from `handler(method, path)` with `(status, json body)`. It
    /// serves until the test process exits; connections are closed after each
    /// reply so the blocking client never waits on keep-alive.
    fn fake_vault(handler: impl Fn(&str, &str) -> (u16, String) + Send + 'static) -> String {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).is_err() {
                    continue;
                }
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut body);
                let (status, reply) = handler(&method, &path);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = stream.flush();
            }
        });
        format!("http://{addr}")
    }

    fn test_client(addr: &str) -> VaultClient {
        VaultClient::new(addr, "test-token", &VaultClientConfig::default()).unwrap()
    }

    fn server_pair() -> (String, String) {
        let pair = crate::testutil::fixture_pair();
        (
            String::from_utf8(pair.cert.to_pem().unwrap()).unwrap(),
            String::from_utf8(pair.key.private_key_to_pem_pkcs8().unwrap()).unwrap(),
        )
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

    #[test]
    fn finish_issued_cert_writes_pem_and_stores_in_kv() {
        let stored = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = stored.clone();
        let addr = fake_vault(move |method, path| match (method, path) {
            ("GET", "/v1/vault_root/cert/ca") => (404, "{}".to_string()),
            ("GET", _) => (404, "{}".to_string()),
            ("POST", p) => {
                seen.lock().unwrap().push(p.to_string());
                (200, "{}".to_string())
            }
            _ => (500, "{}".to_string()),
        });
        let client = test_client(&addr);
        let (cert, key) = server_pair();
        let data = VaultPkiIssueData {
            certificate: cert.clone(),
            private_key: Some(key.clone()),
            private_key_type: Some("rsa".to_string()),
            ca_chain: vec!["-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----".to_string()],
            serial_number: Some("01".to_string()),
            issuing_ca: None,
            expiration: None,
        };
        let dir = tempfile::TempDir::new().unwrap();
        let base = dir.path().join("app").to_str().unwrap().to_string();
        finish_issued_cert(
            &client,
            &data,
            &IssuedOutput {
                mount: "pki",
                output_base: &base,
                pfx_password: None,
                store_path: Some("secret/certs/app"),
                kv_version: 2,
            },
        )
        .unwrap();
        let written = fs::read_to_string(format!("{base}.crt")).unwrap();
        assert!(written.starts_with(cert.trim()), "leaf first");
        assert!(written.contains("FAKECA"), "CA chain appended");
        assert_eq!(fs::read_to_string(format!("{base}.key")).unwrap(), key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(format!("{base}.key")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "key must be owner only");
        }
        assert_eq!(*stored.lock().unwrap(), vec!["/v1/secret/data/certs/app".to_string()]);
    }

    #[test]
    fn finish_issued_cert_degrades_pfx_to_pem_without_a_key() {
        let pfx_password = test_password();
        let addr = fake_vault(|_, _| (404, "{}".to_string()));
        let client = test_client(&addr);
        let (cert, key) = server_pair();
        let dir = tempfile::TempDir::new().unwrap();

        // Sign result: no private key, so a PFX request yields PEM output.
        let signed = VaultPkiIssueData {
            certificate: cert.clone(),
            private_key: None,
            private_key_type: None,
            ca_chain: Vec::new(),
            serial_number: None,
            issuing_ca: None,
            expiration: None,
        };
        let base = dir.path().join("signed").to_str().unwrap().to_string();
        finish_issued_cert(
            &client,
            &signed,
            &IssuedOutput {
                mount: "pki",
                output_base: &base,
                pfx_password: Some(&pfx_password),
                store_path: None,
                kv_version: 1,
            },
        )
        .unwrap();
        assert!(Path::new(&format!("{base}.crt")).exists());
        assert!(!Path::new(&format!("{base}.key")).exists());
        assert!(!Path::new(&format!("{base}.pfx")).exists());

        // Issue result: key present, so the PFX is written and no PEM files.
        let issued = VaultPkiIssueData {
            certificate: cert,
            private_key: Some(key),
            private_key_type: Some("rsa".to_string()),
            ca_chain: Vec::new(),
            serial_number: None,
            issuing_ca: None,
            expiration: None,
        };
        let base = dir.path().join("issued").to_str().unwrap().to_string();
        finish_issued_cert(
            &client,
            &issued,
            &IssuedOutput {
                mount: "pki",
                output_base: &base,
                pfx_password: Some(&pfx_password),
                store_path: None,
                kv_version: 1,
            },
        )
        .unwrap();
        assert!(Path::new(&format!("{base}.pfx")).exists());
        assert!(!Path::new(&format!("{base}.crt")).exists());
    }

    #[test]
    fn write_pem_files_replaces_a_planted_symlink() {
        let dir = tempfile::TempDir::new().unwrap();
        let victim = dir.path().join("victim");
        fs::write(&victim, "untouched").unwrap();
        let base = dir.path().join("out").to_str().unwrap().to_string();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, format!("{base}.crt")).unwrap();
        #[cfg(not(unix))]
        return;

        write_pem_files("CHAIN", None, &base).unwrap();
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "untouched",
            "the link target must not be written"
        );
        assert_eq!(fs::read_to_string(format!("{base}.crt")).unwrap(), "CHAIN");
        assert!(
            !fs::symlink_metadata(format!("{base}.crt"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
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

    /// A server that answers every request with a redirect to `location`.
    fn redirecting_server(location: String) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = write!(
                    stream,
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn vault_requests_never_follow_a_redirect_to_another_origin() {
        let reached = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = reached.clone();
        let elsewhere = fake_vault(move |_, _| {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (200, r#"{"data":{}}"#.to_string())
        });
        let addr = redirecting_server(format!("{elsewhere}/v1/secret/data/app"));
        let client = test_client(&addr);
        assert!(
            client.get_optional("secret/data/app").is_err(),
            "a 307 must not be followed"
        );
        assert_eq!(
            reached.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the token must never reach another server"
        );
    }
}
