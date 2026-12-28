//! Vault tool parameters, authentication and the Vault subprocess runner.

use schemars::JsonSchema;
use serde::Deserialize;

use crate::cliargs::ArgBuilder;
use crate::config::McpConfig;
use crate::exec::{Invocation, RunOutcome, run_dcert};
use crate::params::{
    default_cert_key_name, default_key_key_name, default_kv_version, default_ttl, default_vault_mount,
};
use crate::validate::{check_destinations, validate_path};

// ---------------------------------------------------------------------------
// Vault MCP Parameters
// ---------------------------------------------------------------------------

/// Authentication and connection parameters shared across all Vault MCP tools.
///
/// ## Architecture: MCP client → dcert-mcp (MCP server) → Vault
///
/// The MCP server handles Vault authentication so that MCP clients (AI-powered IDEs)
/// don't need to manage Vault tokens. Three auth methods are supported:
///
/// 1. **Token** (default): Uses the `vault_token` parameter. The server's own
///    `VAULT_TOKEN` env var or `~/.vault-token` file is used only when the
///    address is the server's `VAULT_ADDR` or is listed in
///    `DCERT_MCP_VAULT_ADDR_ALLOWLIST`.
///
/// 2. **LDAP**: The MCP server authenticates with Vault via
///    `POST /v1/auth/{ldap_mount}/login/{username}` and extracts a short-lived token.
///
/// 3. **AppRole**: The MCP server authenticates with Vault via
///    `POST /v1/auth/{approle_mount}/login` with `role_id` + `secret_id`.
///
/// The resulting token is passed to the `dcert vault` subprocess via the `VAULT_TOKEN`
/// env var. The `vault_addr` parameter is passed via `VAULT_ADDR`.
///
/// This design keeps the dcert CLI stateless (token-based only) while the MCP server
/// handles the auth handshake, which is the appropriate separation of concerns.
#[derive(Debug, Deserialize, JsonSchema, Default)]
pub(crate) struct VaultParams {
    /// Vault server address (e.g., "https://vault.example.com:8200").
    /// If omitted, inherits VAULT_ADDR from the MCP server environment.
    #[serde(default)]
    pub(crate) vault_addr: Option<String>,

    /// Vault token for authentication. If omitted, the server's VAULT_TOKEN or
    /// ~/.vault-token is used, but only for the server's VAULT_ADDR or an
    /// address in DCERT_MCP_VAULT_ADDR_ALLOWLIST. Ignored when auth_method is
    /// "ldap" or "approle".
    #[serde(default)]
    pub(crate) vault_token: Option<String>,

    /// Authentication method: "token" (default), "ldap", or "approle"
    #[serde(default)]
    pub(crate) auth_method: Option<String>,

    /// LDAP username (required when auth_method is "ldap")
    #[serde(default)]
    pub(crate) ldap_username: Option<String>,

    /// LDAP password (required when auth_method is "ldap")
    #[serde(default)]
    pub(crate) ldap_password: Option<String>,

    /// LDAP auth mount point (default: "ldap")
    #[serde(default)]
    pub(crate) ldap_mount: Option<String>,

    /// AppRole role_id (required when auth_method is "approle")
    #[serde(default)]
    pub(crate) approle_role_id: Option<String>,

    /// AppRole secret_id (required when auth_method is "approle")
    #[serde(default)]
    pub(crate) approle_secret_id: Option<String>,

    /// AppRole auth mount point (default: "approle")
    #[serde(default)]
    pub(crate) approle_mount: Option<String>,

    /// Custom CA certificate PEM file for Vault TLS verification.
    /// Also reads VAULT_CACERT env var from the MCP server environment.
    #[serde(default)]
    pub(crate) vault_cacert: Option<String>,

    /// Skip TLS certificate verification for Vault (insecure).
    /// Also reads VAULT_SKIP_VERIFY env var from the MCP server environment.
    #[serde(default)]
    pub(crate) skip_verify: Option<bool>,
}

impl Drop for VaultParams {
    /// Wipe Vault secrets received in tool arguments (token, LDAP password,
    /// AppRole secret_id) from memory once the request is done.
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(s) = self.vault_token.as_mut() {
            s.zeroize();
        }
        if let Some(s) = self.ldap_password.as_mut() {
            s.zeroize();
        }
        if let Some(s) = self.approle_secret_id.as_mut() {
            s.zeroize();
        }
    }
}

impl VaultParams {
    pub(crate) fn validate(&mut self) -> Result<(), String> {
        let method = self.auth_method.as_deref().unwrap_or("token");
        match method {
            "token" => {} // token is optional (falls back to env/file)
            "ldap" => {
                if self.ldap_username.is_none() {
                    return Err("ldap_username is required when auth_method is \"ldap\"".to_string());
                }
                if self.ldap_password.is_none() {
                    return Err("ldap_password is required when auth_method is \"ldap\"".to_string());
                }
                // vault_addr is required for LDAP auth (can't auth without knowing Vault URL)
                if self.vault_addr.is_none() && std::env::var("VAULT_ADDR").is_err() {
                    return Err(
                        "vault_addr is required for LDAP auth (or set VAULT_ADDR env var on the MCP server)"
                            .to_string(),
                    );
                }
            }
            "approle" => {
                if self.approle_role_id.is_none() {
                    return Err("approle_role_id is required when auth_method is \"approle\"".to_string());
                }
                if self.approle_secret_id.is_none() {
                    return Err("approle_secret_id is required when auth_method is \"approle\"".to_string());
                }
                if self.vault_addr.is_none() && std::env::var("VAULT_ADDR").is_err() {
                    return Err(
                        "vault_addr is required for AppRole auth (or set VAULT_ADDR env var on the MCP server)"
                            .to_string(),
                    );
                }
            }
            _ => {
                return Err(format!(
                    "Invalid auth_method '{method}': must be \"token\", \"ldap\", or \"approle\""
                ));
            }
        }
        if let Some(p) = self.vault_cacert.as_mut() {
            *p = validate_path(p, "vault_cacert")?;
        }
        Ok(())
    }

    /// Resolve the Vault address from params or environment.
    pub(crate) fn resolve_addr(&self) -> Option<String> {
        self.vault_addr
            .clone()
            .or_else(|| std::env::var("VAULT_ADDR").ok())
            .map(|s| s.trim_end_matches('/').to_string())
    }
}

/// Whether a Vault address was configured by the operator or chosen by the
/// MCP caller. Only an operator configured address may receive the server's
/// own Vault credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddrTrust {
    /// The address equals the server's `VAULT_ADDR` or is listed in
    /// `DCERT_MCP_VAULT_ADDR_ALLOWLIST`.
    OperatorConfigured,
    /// Neither variable is set (or no address is known), so the address is
    /// whatever the caller asked for.
    CallerChosen,
}

/// Operator policy for which Vault servers tool calls may contact.
///
/// `DCERT_MCP_VAULT_ADDR_ALLOWLIST` is a comma separated list of origins
/// (`https://vault.example.com:8200`). When set, a per request `vault_addr`
/// must match one of them. When unset and the server has `VAULT_ADDR`, the
/// request must use that same address. Only when neither is set may a
/// request name an arbitrary address, and then only over https (or plain
/// http to loopback). This closes the request forgery path where an MCP
/// client points the server, with the caller's credentials, at an internal
/// host of its choosing. The returned [`AddrTrust`] says whether the address
/// may receive the server's own token (see [`resolve_token_source`]).
pub(crate) fn check_vault_addr_policy(addr: &str) -> Result<AddrTrust, String> {
    dcert::vault::validate_vault_addr(addr).map_err(|e| e.to_string())?;
    let normalise = |s: &str| s.trim().trim_end_matches('/').to_ascii_lowercase();
    let wanted = normalise(addr);
    if let Ok(list) = std::env::var("DCERT_MCP_VAULT_ADDR_ALLOWLIST")
        && !list.trim().is_empty()
    {
        let allowed = list
            .split(',')
            .map(normalise)
            .filter(|s| !s.is_empty())
            .any(|s| s == wanted);
        return if allowed {
            Ok(AddrTrust::OperatorConfigured)
        } else {
            Err(format!("vault_addr '{addr}' is not in DCERT_MCP_VAULT_ADDR_ALLOWLIST"))
        };
    }
    if let Ok(server_addr) = std::env::var("VAULT_ADDR")
        && !server_addr.trim().is_empty()
    {
        return if normalise(&server_addr) == wanted {
            Ok(AddrTrust::OperatorConfigured)
        } else {
            Err(format!(
                "vault_addr '{addr}' differs from the server's VAULT_ADDR; set DCERT_MCP_VAULT_ADDR_ALLOWLIST to permit other servers"
            ))
        };
    }
    Ok(AddrTrust::CallerChosen)
}

/// The `(host, port)` a Vault address dials, for the destination policy.
/// IPv6 literals lose their brackets, as the policy expects a bare address.
pub(crate) fn vault_destination(addr: &str) -> Result<(String, u16), String> {
    let url = url::Url::parse(addr).map_err(|e| format!("invalid vault_addr '{addr}': {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| format!("vault_addr '{addr}' has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    Ok((host, url.port_or_known_default().unwrap_or(8200)))
}

/// Where the Vault token handed to the child comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenSource {
    /// The caller passed `vault_token`.
    Explicit,
    /// LDAP or AppRole login performed by the server.
    Login,
    /// The child may use the server's `VAULT_TOKEN` or `~/.vault-token`.
    Inherited,
}

/// Decide which token the child may use (S2).
///
/// The server's own token (`VAULT_TOKEN` or `~/.vault-token`) is a
/// credential of the operator, so it is only ever sent to an operator
/// configured Vault. Against a caller chosen address, token auth needs an
/// explicit `vault_token`; otherwise the request is refused with a message
/// naming the two variables that configure a trusted address. An empty
/// `vault_token` counts as absent, because the CLI would fall back to the
/// token file for it.
pub(crate) fn resolve_token_source(
    method: &str,
    explicit_token: Option<&str>,
    trust: AddrTrust,
) -> Result<TokenSource, String> {
    match method {
        "ldap" | "approle" => Ok(TokenSource::Login),
        _ if explicit_token.is_some_and(|t| !t.trim().is_empty()) => Ok(TokenSource::Explicit),
        _ if trust == AddrTrust::OperatorConfigured => Ok(TokenSource::Inherited),
        _ => Err(
            "token auth needs an explicit vault_token for this Vault address: the server's own token \
             (VAULT_TOKEN or ~/.vault-token) is only used for the address in VAULT_ADDR or one listed in \
             DCERT_MCP_VAULT_ADDR_ALLOWLIST on the server"
                .to_string(),
        ),
    }
}

/// `skip_verify: true` in a tool call is honoured only when the operator has
/// set `DCERT_MCP_VAULT_ALLOW_SKIP_VERIFY=1`; otherwise the request is
/// refused rather than silently downgraded, because the MCP client is not
/// the party who should decide whether Vault's certificate is checked.
pub(crate) fn effective_skip_verify(requested: Option<bool>) -> Result<bool, String> {
    let allow = crate::config::env_flag(crate::config::VAULT_ALLOW_SKIP_VERIFY_VAR, false)?;
    match requested {
        Some(true) if !allow => Err(
            "skip_verify is not permitted by the server policy (set DCERT_MCP_VAULT_ALLOW_SKIP_VERIFY=1 on the server to allow it)"
                .to_string(),
        ),
        Some(v) => Ok(v),
        None => Ok(false),
    }
}

/// Authenticate with Vault using LDAP or AppRole and return a client token.
///
/// Delegates to the shared library implementation (the same code the CLI
/// uses) on a blocking thread, so the MCP server honours `vault_cacert`,
/// `VAULT_CACERT`, `VAULT_CAPATH` and the address policy exactly like the CLI.
pub(crate) async fn vault_authenticate(vault_params: &VaultParams) -> Result<zeroize::Zeroizing<String>, String> {
    use dcert::vault::{VaultAuthMethod, VaultLogin, VaultTlsSettings};

    let method =
        <VaultAuthMethod as clap::ValueEnum>::from_str(vault_params.auth_method.as_deref().unwrap_or("token"), false)
            .map_err(|e| format!("Invalid auth_method: {e}"))?;
    let vault_addr = vault_params
        .resolve_addr()
        .ok_or_else(|| "vault_addr is required for authentication".to_string())?;
    check_vault_addr_policy(&vault_addr)?;
    let skip_verify = effective_skip_verify(vault_params.skip_verify)?;
    let tls = VaultTlsSettings::resolve(vault_params.vault_cacert.as_deref(), skip_verify);

    let ldap_username = vault_params.ldap_username.clone();
    let ldap_password = vault_params.ldap_password.clone().map(zeroize::Zeroizing::new);
    let ldap_mount = vault_params.ldap_mount.clone().unwrap_or_else(|| "ldap".to_string());
    let approle_role_id = vault_params.approle_role_id.clone();
    let approle_secret_id = vault_params.approle_secret_id.clone().map(zeroize::Zeroizing::new);
    let approle_mount = vault_params
        .approle_mount
        .clone()
        .unwrap_or_else(|| "approle".to_string());

    tokio::task::spawn_blocking(move || {
        let login = VaultLogin {
            ldap_username: ldap_username.as_deref(),
            ldap_password: ldap_password.as_deref().map(String::as_str),
            ldap_mount: &ldap_mount,
            approle_role_id: approle_role_id.as_deref(),
            approle_secret_id: approle_secret_id.as_deref().map(String::as_str),
            approle_mount: &approle_mount,
        };
        dcert::vault::vault_authenticate(&vault_addr, method, &login, &tls).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Vault authentication task failed: {e}"))?
}

/// Run dcert vault with vault-specific environment variables.
/// Resolves vault_addr, handles auth (LDAP/AppRole → token), and passes
/// configuration to the subprocess via env vars and CLI flags.
pub(crate) async fn run_dcert_vault<S: Into<String>>(
    vault_args: impl IntoIterator<Item = S>,
    vault_params: &VaultParams,
    config: &McpConfig,
    extra_env: &[(&str, &str)],
) -> RunOutcome {
    // The address policy decides whether the server's own token may be used,
    // so it is checked before any token is resolved.
    let trust = match vault_params.resolve_addr() {
        Some(addr) => check_vault_addr_policy(&addr)?,
        None => AddrTrust::CallerChosen,
    };
    // An address the caller picked is a destination like any probe target, so
    // the destination policy applies before the child or an in process LDAP
    // or AppRole login dials it. Operator configured addresses are trusted.
    if trust == AddrTrust::CallerChosen
        && let Some(addr) = vault_params.resolve_addr()
    {
        check_destinations(&config.destinations, vec![vault_destination(&addr)?]).await?;
    }
    let method = vault_params.auth_method.as_deref().unwrap_or("token");
    // Wrapped in `Zeroizing` so the token buffer is wiped once it has been
    // handed to the subprocess environment below.
    let resolved_token: Option<zeroize::Zeroizing<String>> =
        match resolve_token_source(method, vault_params.vault_token.as_deref(), trust)? {
            TokenSource::Login => Some(vault_authenticate(vault_params).await?),
            TokenSource::Explicit => vault_params.vault_token.clone().map(zeroize::Zeroizing::new),
            TokenSource::Inherited => None,
        };
    let skip_verify = effective_skip_verify(vault_params.skip_verify)?;

    // "vault" [global flags] <subcommand> [flags]. The runner adds --debug
    // only when DCERT_MCP_DEBUG asks for it, as for every other tool.
    let mut global = ArgBuilder::new();
    global
        .positional(["vault"])
        .flag("skip-verify", skip_verify)
        .value("vault-cacert", vault_params.vault_cacert.as_deref());
    let (mut full_args, _) = global.into_parts();
    full_args.extend(vault_args.into_iter().map(Into::into));

    // Vault settings travel as environment variables: the address so the
    // subprocess needs no flag, the token so it never appears in argv.
    let mut env: Vec<(&str, &str)> = Vec::with_capacity(extra_env.len() + 2);
    let addr = vault_params.resolve_addr();
    if let Some(ref addr) = addr {
        env.push(("VAULT_ADDR", addr.as_str()));
    }
    if let Some(ref token) = resolved_token {
        env.push(("VAULT_TOKEN", token.as_str()));
    }
    env.extend_from_slice(extra_env);

    run_dcert(Invocation::new(full_args).env(&env), config).await
}

// ---------------------------------------------------------------------------
// Vault MCP Tool Parameter Types
// ---------------------------------------------------------------------------

/// Parameters for the vault_issue tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct VaultIssueParams {
    /// Common Name (CN) for the certificate (e.g., "api.example.com")
    pub(crate) common_name: String,
    /// Subject Alternative Names (e.g., ["DNS:*.example.com", "DNS:api.example.com"])
    #[serde(default)]
    pub(crate) sans: Vec<String>,
    /// IP Subject Alternative Names (e.g., ["10.0.0.1", "192.168.1.1"])
    #[serde(default)]
    pub(crate) ip_sans: Vec<String>,
    /// Certificate TTL (e.g., "8760h" for 1 year, "720h" for 30 days)
    #[serde(default = "default_ttl")]
    pub(crate) ttl: String,
    /// Vault PKI role name. If omitted, dcert infers from token policies.
    #[serde(default)]
    pub(crate) role: Option<String>,
    /// Vault PKI mount point (default: "vault_intermediate")
    #[serde(default = "default_vault_mount")]
    pub(crate) mount: String,
    /// Output file base name (without extension). Defaults to sanitised CN.
    #[serde(default)]
    pub(crate) output: Option<String>,
    /// PFX password — if provided, output is PKCS12/PFX instead of PEM
    #[serde(default)]
    pub(crate) pfx_password: Option<String>,
    /// Store cert and key in Vault KV at this path after issuance
    #[serde(default)]
    pub(crate) store_path: Option<String>,
    /// Vault KV version (1 or 2) for --store-path
    #[serde(default = "default_kv_version")]
    pub(crate) kv_version: u8,
    /// Replace output files that already exist (default: false, the call fails)
    #[serde(default)]
    pub(crate) overwrite: bool,
    /// Replace the secret that already exists at the KV path (default: false,
    /// the call fails and no certificate is issued)
    #[serde(default)]
    pub(crate) confirm_overwrite: bool,
    /// Vault connection and authentication parameters
    #[serde(flatten, default)]
    pub(crate) vault: VaultParams,
}

/// Parameters for the vault_sign tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct VaultSignParams {
    /// Path to CSR PEM file to sign
    pub(crate) csr_file: String,
    /// Common Name override (defaults to CN from CSR)
    #[serde(default)]
    pub(crate) common_name: Option<String>,
    /// Subject Alternative Names
    #[serde(default)]
    pub(crate) sans: Vec<String>,
    /// IP Subject Alternative Names
    #[serde(default)]
    pub(crate) ip_sans: Vec<String>,
    /// Certificate TTL
    #[serde(default = "default_ttl")]
    pub(crate) ttl: String,
    /// Vault PKI role name
    #[serde(default)]
    pub(crate) role: Option<String>,
    /// Vault PKI mount point
    #[serde(default = "default_vault_mount")]
    pub(crate) mount: String,
    /// Output file base name
    #[serde(default)]
    pub(crate) output: Option<String>,
    /// Store cert in Vault KV at this path after signing
    #[serde(default)]
    pub(crate) store_path: Option<String>,
    /// Vault KV version (1 or 2) for --store-path
    #[serde(default = "default_kv_version")]
    pub(crate) kv_version: u8,
    /// Replace output files that already exist (default: false, the call fails)
    #[serde(default)]
    pub(crate) overwrite: bool,
    /// Replace the secret that already exists at the KV path (default: false,
    /// the call fails and no certificate is issued)
    #[serde(default)]
    pub(crate) confirm_overwrite: bool,
    /// Vault connection and authentication parameters
    #[serde(flatten, default)]
    pub(crate) vault: VaultParams,
}

/// Parameters for the vault_revoke tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct VaultRevokeParams {
    /// Certificate serial number (colon or hyphen-separated hex)
    #[serde(default)]
    pub(crate) serial: Option<String>,
    /// PEM certificate file path to revoke (alternative to serial)
    #[serde(default)]
    pub(crate) cert_file: Option<String>,
    /// Vault PKI mount point
    #[serde(default = "default_vault_mount")]
    pub(crate) mount: String,
    /// Vault connection and authentication parameters
    #[serde(flatten, default)]
    pub(crate) vault: VaultParams,
}

/// Parameters for the vault_list tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct VaultListParams {
    /// Vault PKI mount point
    #[serde(default = "default_vault_mount")]
    pub(crate) mount: String,
    /// Fetch and display details for each certificate (slower for large lists)
    #[serde(default)]
    pub(crate) show_details: bool,
    /// Show only expired certificates
    #[serde(default)]
    pub(crate) expired_only: bool,
    /// Show only valid (non-expired) certificates
    #[serde(default)]
    pub(crate) valid_only: bool,
    /// Export results to a file (JSON, CSV, or XLSX based on extension)
    #[serde(default)]
    pub(crate) export: Option<String>,
    /// Replace an export file that already exists (default: false, the call fails)
    #[serde(default)]
    pub(crate) overwrite: bool,
    /// Vault connection and authentication parameters
    #[serde(flatten, default)]
    pub(crate) vault: VaultParams,
}

/// Parameters for the vault_store tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct VaultStoreParams {
    /// Local PEM certificate file to store
    pub(crate) cert_file: String,
    /// Local PEM private key file to store
    pub(crate) key_file: String,
    /// Vault KV path (e.g., "secret/certs/my-cert")
    pub(crate) path: String,
    /// Key name for the certificate in Vault KV
    #[serde(default = "default_cert_key_name")]
    pub(crate) cert_key: String,
    /// Key name for the private key in Vault KV
    #[serde(default = "default_key_key_name")]
    pub(crate) key_key: String,
    /// Vault KV version (1 or 2)
    #[serde(default = "default_kv_version")]
    pub(crate) kv_version: u8,
    /// Replace the secret that already exists at the KV path (default: false,
    /// the call fails)
    #[serde(default)]
    pub(crate) confirm_overwrite: bool,
    /// Vault connection and authentication parameters
    #[serde(flatten, default)]
    pub(crate) vault: VaultParams,
}

/// Parameters for the vault_validate tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct VaultValidateParams {
    /// Vault KV path to read certificate from
    pub(crate) path: String,
    /// Key name for the certificate in Vault KV
    #[serde(default = "default_cert_key_name")]
    pub(crate) cert_key: String,
    /// Key name for the private key in Vault KV
    #[serde(default = "default_key_key_name")]
    pub(crate) key_key: String,
    /// Vault KV version (1 or 2)
    #[serde(default = "default_kv_version")]
    pub(crate) kv_version: u8,
    /// Vault connection and authentication parameters
    #[serde(flatten, default)]
    pub(crate) vault: VaultParams,
}

/// Parameters for the vault_renew tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct VaultRenewParams {
    /// Vault KV path containing the existing certificate to renew
    pub(crate) path: String,
    /// Vault PKI role name for issuing the new certificate
    #[serde(default)]
    pub(crate) role: Option<String>,
    /// Vault PKI mount point
    #[serde(default = "default_vault_mount")]
    pub(crate) mount: String,
    /// TTL for the new certificate
    #[serde(default = "default_ttl")]
    pub(crate) ttl: String,
    /// Key name for the certificate in Vault KV
    #[serde(default = "default_cert_key_name")]
    pub(crate) cert_key: String,
    /// Key name for the private key in Vault KV
    #[serde(default = "default_key_key_name")]
    pub(crate) key_key: String,
    /// Vault KV version (1 or 2)
    #[serde(default = "default_kv_version")]
    pub(crate) kv_version: u8,
    /// Additional Subject Alternative Names (override existing SANs if provided)
    #[serde(default)]
    pub(crate) sans: Vec<String>,
    /// Additional IP Subject Alternative Names
    #[serde(default)]
    pub(crate) ip_sans: Vec<String>,
    /// Replace the stored certificate and key, which a renewal always does (default: false,
    /// the call fails and no certificate is issued)
    #[serde(default)]
    pub(crate) confirm_overwrite: bool,
    /// Vault connection and authentication parameters
    #[serde(flatten, default)]
    pub(crate) vault: VaultParams,
}

impl Drop for VaultIssueParams {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(v) = self.pfx_password.as_mut() {
            v.zeroize();
        }
    }
}
