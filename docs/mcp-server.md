# Running the MCP server

Proxies, timeouts, troubleshooting and the HTTP transport of `dcert-mcp`. Installation, the tool list and client configuration are in the [README](../README.md#mcp-server-ai-ide-integration).

## Proxy and Timeout Configuration

In corporate environments behind forward proxies, `dcert-mcp` inherits proxy settings from the environment. The subprocess (`dcert`) automatically receives all parent environment variables including proxy and SSL settings.

### Proxy environment variables

| Variable | Description |
|----------|-------------|
| `DCERT_PROXY` | Forward proxy URL; takes precedence over the variables below (equivalent to `--proxy`) |
| `DCERT_NOPROXY` | Proxy bypass list; takes precedence over `NO_PROXY` (equivalent to `--noproxy`) |
| `HTTPS_PROXY` / `https_proxy` | Forward proxy URL for HTTPS connections |
| `HTTP_PROXY` / `http_proxy` | Forward proxy URL for plain HTTP connections. Never used for HTTPS on its own; set `HTTPS_PROXY` or `ALL_PROXY` for that |
| `ALL_PROXY` / `all_proxy` | Forward proxy URL for every scheme when no scheme specific variable is set |
| `NO_PROXY` / `no_proxy` | Comma-separated list of hosts to bypass the proxy |
| `SSL_CERT_FILE` | Custom CA certificate file for proxy TLS interception |
| `SSL_CERT_DIR` | Custom CA certificate directory |

### Per-request proxy and connection overrides

The environment settles proxying for the whole server process. To override it for
a single tool call, the certificate-analysis tools (`analyze_certificate`,
`check_expiry`, `check_revocation`, `tls_connection_info`, `export_pem`) accept:

| Parameter | Description |
|-----------|-------------|
| `proxy` | Forward proxy URL for this request, overriding the inherited environment. `""` forces a direct connection. |
| `noproxy` | Comma-separated bypass list, overriding `NO_PROXY`. `"*"` bypasses the proxy entirely. |
| `connect_to` | Redirect the connection: a bare IP, or `"HOST1:PORT1:HOST2:PORT2"` to redirect to another hostname/port. A single string or a list. |
| `resolve` | Pin `"HOST:PORT:ADDRESS"` to specific IP addresses instead of using DNS. IPs only — use `connect_to` for a hostname. A single string or a list. |
| `groups` | Key exchange groups to offer as an OpenSSL group list, e.g. `"X25519MLKEM768:X25519"` (ML-KEM needs OpenSSL 3.5+ on the dcert host). |
| `tls_profile` | `"modern"` (TLS 1.3 only) or `"intermediate"` (TLS 1.2 and 1.3), the Mozilla configurator v6 client profiles. |
| `pq_probe` | `true` runs a second handshake offering only the RFC 10024 hybrid groups; the verdict is returned as `post_quantum_probe`. |

The hostname in `target` still drives SNI, the `Host` header and certificate
validation, so `connect_to`/`resolve` probe a specific backend without weakening
what gets verified. Both always bypass the proxy. `proxy` and `noproxy` reach the
`dcert` subprocess as `DCERT_PROXY`/`DCERT_NOPROXY` environment variables rather
than command-line arguments, so a proxy URL carrying credentials does not appear
in the process list.

```json
{
  "target": "https://api.example.com",
  "connect_to": "api.example.com:443:origin.internal:8443",
  "noproxy": "*"
}
```

Example configuration with a corporate proxy:

```json
{
  "mcpServers": {
    "dcert": {
      "type": "stdio",
      "command": "dcert-mcp",
      "env": {
        "HTTPS_PROXY": "http://proxy.corp.com:8080",
        "NO_PROXY": "localhost,127.0.0.1,.internal.corp.com",
        "SSL_CERT_FILE": "/etc/ssl/certs/corporate-ca.pem"
      }
    }
  }
}
```

### Timeout settings

`dcert-mcp` supports configurable timeouts via CLI flags or environment variables:

| Setting | CLI flag | Environment variable | Default | Description |
|---------|----------|---------------------|---------|-------------|
| Subprocess timeout | `--timeout` | `DCERT_MCP_TIMEOUT` | 60s | Max time for a single dcert invocation |
| Connection timeout | `--connection-timeout` | `DCERT_MCP_CONNECTION_TIMEOUT` | 10s | TCP connection timeout (passed to dcert) |
| Read timeout | `--read-timeout` | `DCERT_MCP_READ_TIMEOUT` | 5s | Response read timeout (passed to dcert) |

Example with extended timeouts for slow networks:

```json
{
  "mcpServers": {
    "dcert": {
      "type": "stdio",
      "command": "dcert-mcp",
      "env": {
        "DCERT_MCP_TIMEOUT": "120",
        "DCERT_MCP_CONNECTION_TIMEOUT": "30",
        "DCERT_MCP_READ_TIMEOUT": "15"
      }
    }
  }
}
```

## Troubleshooting

### Startup diagnostics

`dcert-mcp` logs diagnostic information to stderr at startup. In MCP mode, stderr is separate from the protocol channel (which uses stdio), so these logs are visible in your IDE's MCP server output or logs:

```
[dcert-mcp] v<version>
[dcert-mcp] dcert binary: /usr/local/bin/dcert
[dcert-mcp] subprocess timeout: 60s
[dcert-mcp] connection timeout: 10s (--timeout)
[dcert-mcp] read timeout: 5s (--read-timeout)
[dcert-mcp] HTTPS proxy: http://proxy.corp.com:8080
[dcert-mcp] HTTP proxy: (none)
[dcert-mcp] NO_PROXY: localhost,127.0.0.1
[dcert-mcp] destinations: unrestricted
```

Proxy URLs are logged with passwords masked (shown as `****`).

### Common issues

**MCP server hangs or times out silently**

This often happens behind corporate proxies. Check:

1. Verify proxy settings are passed to `dcert-mcp` via the MCP config `env` block
2. Check the startup diagnostics show the expected proxy URL
3. Increase `DCERT_MCP_TIMEOUT` if the proxy is slow
4. If the target is internal, add it to `NO_PROXY`
5. If TLS interception is used, set `SSL_CERT_FILE` to the corporate CA bundle

**dcert binary not found**

If the startup log shows a warning about the dcert binary not being found:

1. Ensure `dcert` is on your `PATH`, or
2. Set `DCERT_PATH` to the full path in the MCP config `env` block

**Timeout errors with diagnostic hints**

When a subprocess times out, `dcert-mcp` produces actionable error messages that include:
- The timeout duration
- Detected proxy configuration
- Suggestions for adjusting timeout environment variables
- Hints about DNS, connectivity, or proxy issues

## HTTP Transport Mode

For remote or multi-user deployments, `dcert-mcp` can run as an HTTP server:

```bash
# Start in HTTP mode (no auth)
dcert-mcp --mode http --addr 0.0.0.0:3000

# With OIDC/OAuth2 authentication
DCERT_MCP_OIDC_ISSUER="https://login.example.com/v2.0" \
DCERT_MCP_OIDC_AUDIENCE="api://dcert-mcp" \
dcert-mcp --mode http --addr 0.0.0.0:3000

# With static bearer token (simpler deployments)
DCERT_MCP_AUTH_TOKEN="$(openssl rand -hex 32)" \
dcert-mcp --mode http
```

The HTTP server exposes:
- `GET /health` — health check endpoint, deliberately outside authentication so probes need no token
- `/mcp` — the MCP streamable HTTP endpoint (every tool, same schemas as stdio)

> **Security:** the HTTP transport exposes cert tooling that spawns subprocesses. If no authentication is configured (neither `DCERT_MCP_OIDC_ISSUER` nor `DCERT_MCP_AUTH_TOKEN`), `dcert-mcp` **refuses to start when binding to a non-loopback address** (e.g. `0.0.0.0:3000`; the default is `127.0.0.1:3000`). Either configure authentication, bind to `127.0.0.1`, or set `DCERT_MCP_ALLOW_INSECURE=1` to explicitly opt in to an unauthenticated public bind (not recommended). Unauthenticated binds to loopback are always allowed.

The transport also validates the `Host` header against an allowlist (loopback names and the bind address by default) to defeat DNS rebinding, rejects cross-origin requests unless `DCERT_MCP_ALLOWED_ORIGINS` names the origin, and bounds every request with a timeout and a body size limit, and the `/mcp` endpoint with a concurrency limit (`/health` is exempt, so a liveness probe still answers while the tool API is saturated). Both transports shut down gracefully on `SIGINT` and `SIGTERM`.

### Per-tool authorization

A token that is admitted to the server is not automatically allowed to call every tool. Scope requirements can be set per tool, or in bulk for the tools that change state:

```bash
# Reading is open to any authenticated caller; writes need a scope; revocation needs more
DCERT_MCP_SCOPE_WRITE="pki.write" \
DCERT_MCP_SCOPE_VAULT_REVOKE="pki.admin" \
dcert-mcp --mode http
```

| Variable | Applies to |
|----------|-----------|
| `DCERT_MCP_SCOPE_<TOOL>` | One named tool, e.g. `DCERT_MCP_SCOPE_VAULT_REVOKE` |
| `DCERT_MCP_SCOPE_WRITE` | Every tool that changes state (issue, sign, revoke, store, renew, convert, keystore, truststore, CSR, export) |
| `DCERT_MCP_SCOPE_READ` | Every read-only tool |

Any listed scope or role satisfies the requirement. A tool with no applicable rule is allowed, so existing deployments keep working until a policy is set.

> **Requires OIDC.** Scopes and roles are read from a validated token, which a static bearer token does not carry. Setting any `DCERT_MCP_SCOPE_*` variable without `DCERT_MCP_OIDC_ISSUER` makes `dcert-mcp` refuse to start, rather than run with a policy it cannot enforce.

### Authentication (OIDC/OAuth2)

When running in HTTP mode, `dcert-mcp` supports OIDC/OAuth2 JWT authentication following [MCP Security Best Practices](https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices). Authentication is resolved in priority order:

1. **OIDC/OAuth2** — if `DCERT_MCP_OIDC_ISSUER` is set (recommended for production)
2. **Static bearer token** — if only `DCERT_MCP_AUTH_TOKEN` is set
3. **No auth** — if neither is configured

OIDC tokens are validated against JWKS (JSON Web Key Sets) with automatic key rotation. Validated tokens are cached in-memory with a configurable sliding window TTL.

### Authentication Environment Variables

| Variable | Description |
|----------|-------------|
| `DCERT_MCP_OIDC_ISSUER` | OIDC issuer URL (enables OIDC mode) |
| `DCERT_MCP_OIDC_AUDIENCE` | Expected audience claim (required with OIDC) |
| `DCERT_MCP_OIDC_JWKS_URL` | JWKS URL (auto-discovered from issuer if omitted) |
| `DCERT_MCP_REQUIRED_SCOPES` | Comma-separated required OAuth2 scopes |
| `DCERT_MCP_REQUIRED_ROLES` | Comma-separated required app roles |
| `DCERT_MCP_ALLOWED_CLIENTS` | Comma-separated allowed client app IDs |
| `DCERT_MCP_SESSION_TTL` | Session cache inactivity TTL in seconds (default: 300, range: 1 to 86400) |
| `DCERT_MCP_AUTH_TOKEN` | Static bearer token of at least 32 characters (lower priority than OIDC). The server refuses to start with a shorter one |
| `DCERT_MCP_ALLOWED_ORIGINS` | Comma-separated CORS allowlist for HTTP mode. Unset = no cross-origin access (default); `*` allows any origin (not recommended) |
| `DCERT_MCP_ALLOW_INSECURE` | Set to `1` to allow starting HTTP mode unauthenticated on a non-loopback address (not recommended) |
| `DCERT_MCP_ALLOWED_HOSTS` | Comma-separated `Host` header allowlist (default: loopback names and the bind address) |
| `DCERT_MCP_SCOPE_WRITE` / `_READ` / `_<TOOL>` | Scopes or roles required per tool (see above) |
| `DCERT_MCP_JWKS_TTL` | How long JWKS keys stay cached, in seconds (default: 3600, range: 60 to 86400) |
| `DCERT_MCP_JWKS_MAX_STALE` | Longest a cached key is served past its TTL while the identity provider is unreachable, in seconds (default: 86400, range: 0 to 604800) |
| `DCERT_MCP_ALLOW_NO_VERIFY` | Set to `1` to let `diagnose_endpoint` disable certificate verification (refused by default) |
| `DCERT_MCP_BEHIND_TLS` | Set to `1` to confirm TLS terminates in front of a non loopback bind (silences the plaintext bearer warning) |
| `DCERT_MCP_MAX_CONCURRENT_REQUESTS` | Concurrent in-flight HTTP requests (default: 64, range: 1 to 1024) |
| `DCERT_MCP_MAX_QUEUED_REQUESTS` | Requests that may wait for a slot before a 503 is answered (default: 128, range: 0 to 4096) |
| `DCERT_MCP_MAX_CONCURRENT_PER_CLIENT` | Requests one client may have in progress before a 429 is answered (default: 16, range: 0 to 1024; `0` disables). A client is the token subject with OIDC, else the client address (IPv6: per /64). Clients behind one reverse proxy share an address, so raise it there |
| `DCERT_MCP_REQUEST_TIMEOUT` | Per-request timeout in seconds (default: 120, range: 1 to 3600) |
| `DCERT_MCP_MAX_BODY_BYTES` | Maximum request body size (default: 1048576, range: 1024 to 16777216) |
| `DCERT_MCP_AUTH_FAILURE_LIMIT` | Failed authentications per client address (IPv6: per /64) before a 429 is answered (default: 10; `0` disables) |
| `DCERT_MCP_AUTH_FAILURE_WINDOW` | Window for that limit in seconds (default: 60) |
| `DCERT_MCP_FILE_ROOT` | Comma separated directories that tool file parameters and file targets are confined to (default: the working directory only). The first root is the working directory of every dcert child process |
| `DCERT_MCP_ALLOWED_TARGETS` | Comma separated destinations tool calls may reach: hostnames, suffixes (`.corp.example`), IPs and CIDRs. Applies to `target`, `connect_to`, `resolve`, `proxy` and AIA issuer URLs. When set, everything else is refused, and a listed entry overrides the private range denial |
| `DCERT_MCP_DENY_PRIVATE_TARGETS` | `1` refuses loopback, RFC 1918, link local (`169.254.0.0/16`, `fe80::/10`), `fc00::/7`, the documentation, Teredo and other special purpose ranges, and the metadata addresses `169.254.169.254` and `fd00:ec2::254` (default: `1` in HTTP mode, `0` in stdio mode) |
| `DCERT_MCP_VAULT_ADDR_ALLOWLIST` | Comma separated Vault addresses a tool call may target. The server's own `VAULT_TOKEN` or `~/.vault-token` is used only for these addresses or the server's `VAULT_ADDR`; any other address needs an explicit `vault_token` |
| `DCERT_MCP_VAULT_ALLOW_SKIP_VERIFY` | Set to `1` to let a tool call disable Vault TLS verification (refused by default) |
| `DCERT_MCP_MARK_UNTRUSTED` | `1` puts a note at the top of the stderr section of a tool result, which says that the text can come from the probed endpoint and is data, not instructions (default: off) |

An on/off variable accepts `1`, `true`, `yes` or `on`, and `0`, `false`, `no` or `off`, in any case. A value that is not one of these, or a number outside its range, stops the server with a message that names the variable. `DCERT_MCP_DEBUG` is the exception: an invalid value logs a warning and leaves debugging off.

The server also reads a few non-auth environment variables: `DCERT_MCP_MODE` (`stdio`/`http`, alternative to `--mode`), `DCERT_MCP_ADDR` (bind address, alternative to `--addr`), and `DCERT_MCP_DEBUG` (pass `--debug` to the `dcert` subprocess).

See [SECURITY.md](../SECURITY.md) for full security architecture documentation.
