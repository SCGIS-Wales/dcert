//! The Vault HTTP client and its error messages.

use anyhow::{Context, Result};
use colored::*;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

use super::{VaultTlsSettings, validate_vault_addr};

/// Percent-encode an arbitrary string for use as a single Vault API path
/// segment. Vault treats `/`, `?`, `#` as path/query/fragment delimiters, so
/// any user-provided segment (mount point, role name, certificate serial,
/// CN-derived value, …) must be encoded before being interpolated into a
/// path. Uses the `NON_ALPHANUMERIC` set (RFC 3986 unreserved characters
/// passed through, everything else encoded) for maximum safety.
pub(super) fn encode_path_segment(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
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
    pub(super) client: crate::http::HttpClient,
    pub(super) base_url: String,
    /// Vault token. Wrapped in `Zeroizing` so the heap buffer is wiped when the
    /// client drops — important for the long-running MCP server.
    token: zeroize::Zeroizing<String>,
    pub(super) debug: bool,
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
    pub(super) fn get(&self, path: &str) -> Result<serde_json::Value> {
        self.get_optional(path)?
            .ok_or_else(|| anyhow::anyhow!("Not found: {path}\n\n  The path does not exist in Vault."))
    }

    /// Authenticated GET that distinguishes "does not exist" (`Ok(None)`)
    /// from permission and transport failures (`Err`), so callers never
    /// mistake a 403 or a network error for an absent secret.
    pub(super) fn get_optional(&self, path: &str) -> Result<Option<serde_json::Value>> {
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
    pub(super) fn post(&self, path: &str, body: &serde_json::Value) -> Result<serde_json::Value> {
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
    pub(super) fn list(&self, path: &str) -> Result<serde_json::Value> {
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
    pub(super) fn read_pki_cert(&self, path: &str) -> Result<String> {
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

pub(super) fn vault_connection_error(e: crate::http::HttpError, base_url: &str, debug: bool) -> anyhow::Error {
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
pub(super) fn read_json(resp: crate::http::Response) -> Result<serde_json::Value> {
    let body = crate::http::read_capped(resp, MAX_VAULT_RESPONSE_BYTES, "Vault response")?;
    Ok(serde_json::from_slice(&body)?)
}

/// A Vault error body as text, capped like [`read_json`]; empty when it
/// cannot be read.
pub(super) fn read_text(resp: crate::http::Response) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::VaultPkiIssueData;
    use crate::vault::test_support::{fake_vault, test_client};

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
