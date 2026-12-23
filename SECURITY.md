# Security

## Reporting Vulnerabilities

If you discover a security vulnerability, please report it responsibly by opening a private security advisory on GitHub. Do **not** open a public issue.

## Authentication Architecture

dcert-mcp supports OIDC/OAuth2 authentication for HTTP transport mode, following [MCP Security Best Practices](https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices).

### Transport Modes

| Mode | Auth | Use Case |
|------|------|----------|
| `stdio` (default) | None required | IDE integration, local development |
| `http` | OIDC / Static token / None | Remote deployment, multi-user environments |

Both transports are served by the `rmcp` SDK, so the HTTP transport exposes the same tools and schemas as stdio rather than a separate, hand-written subset.

### HTTP Transport Controls

| Control | Default | Variable |
|---------|---------|----------|
| `Host` header allowlist (DNS rebinding) | loopback names and the bind address | `DCERT_MCP_ALLOWED_HOSTS` |
| `Origin` validation | every request carrying an `Origin` is rejected | `DCERT_MCP_ALLOWED_ORIGINS` |
| Concurrent request limit | 64 | `DCERT_MCP_MAX_CONCURRENT_REQUESTS` |
| Requests waiting for a slot (then `503`) | 128 | `DCERT_MCP_MAX_QUEUED_REQUESTS` |
| Requests in progress per client (then `429`) | 16 (`0` disables) | `DCERT_MCP_MAX_CONCURRENT_PER_CLIENT` |
| Per-request timeout | 120 seconds | `DCERT_MCP_REQUEST_TIMEOUT` |
| Request body limit | 1 MiB | `DCERT_MCP_MAX_BODY_BYTES` |
| Authentication failures allowed per client address | 10 (`0` disables) | `DCERT_MCP_AUTH_FAILURE_LIMIT` |
| Authentication failure window | 60 seconds | `DCERT_MCP_AUTH_FAILURE_WINDOW` |

`GET /health` sits outside the authentication layer so liveness probes need no credential; every other route is behind it. CORS runs outside authentication, so a preflight is answered rather than rejected with a 401. A request body over the limit is answered with `413`.

The failure limiter runs ahead of authentication. A client address that is answered `401` more than the limit allows within the window receives `429 Too Many Requests` with a `Retry-After` header until the window closes, whatever token it then presents, so a static token or a signing key cannot be guessed online. The limiter is keyed on the TCP peer address only; `X-Forwarded-For` is client supplied and is never consulted, so clients behind one reverse proxy share an allowance, and an operator who terminates connections at a proxy should raise the limit or rate limit at the proxy instead. The table is capped at 10 000 addresses, the oldest being evicted first, so it cannot be used to exhaust memory. Each refusal is logged as `auth_rate_limited`.

### Per-Tool Authorization

Passing the global scope check admits a token to the server; it does not entitle it to every tool. Requirements can be set for one tool, for every state-changing tool, or for every read-only tool:

| Variable | Applies to |
|----------|-----------|
| `DCERT_MCP_SCOPE_<TOOL>` | One named tool, e.g. `DCERT_MCP_SCOPE_VAULT_REVOKE` |
| `DCERT_MCP_SCOPE_WRITE` | Tools that change state (issue, sign, revoke, store, renew, convert, keystore, truststore, CSR, export) |
| `DCERT_MCP_SCOPE_READ` | Read-only tools |

Any listed scope or role satisfies the requirement. A denial is logged as `authz_denied` and answered with a bare `403`.

### Authentication Priority

When running in HTTP mode, authentication is resolved in priority order:

1. **OIDC/OAuth2** — if `DCERT_MCP_OIDC_ISSUER` is set. A set issuer with no `DCERT_MCP_OIDC_AUDIENCE`, or one that fails validation (for example a plain `http://` issuer off loopback), stops the server from starting rather than quietly falling back to a static token or no authentication
2. **Static bearer token** — if only `DCERT_MCP_AUTH_TOKEN` is set
3. **No auth** — if neither is configured (not recommended for production)

The HTTP transport binds to `127.0.0.1:3000` by default, so the default invocation is reachable only from the same host. When no authentication is configured, `dcert-mcp` refuses to start on a non-loopback bind address (e.g. `--addr 0.0.0.0:3000`) so an unauthenticated, subprocess-spawning endpoint is never exposed to the network by accident. Keep the loopback bind, configure authentication, or set `DCERT_MCP_ALLOW_INSECURE=1` to override.

The signature algorithm allow-list accepts only RSA (RS256/384/512) and ECDSA (ES256/384); `alg=none` and HMAC algorithms are rejected to prevent algorithm-confusion attacks. The token header is checked against that list before any key is fetched for it.

### OIDC/OAuth2 Token Validation

JWT tokens are validated against:
- **Signature** — verified via JWKS (JSON Web Key Sets) with automatic key rotation. A JWKS entry without a `use` member is accepted as a signing key, as RFC 7517 makes `use` optional; entries marked for any other use are skipped. While a JWKS refresh is throttled or the identity provider is not answering, a key the cache already holds is still served past its TTL (logged at warn level once per interval), so a provider outage does not fail every token; a key id the cache has never seen is rejected. Discovery documents and key sets larger than 1 MiB are refused
- **Issuer** — must match `DCERT_MCP_OIDC_ISSUER`, which must be `https://` (plain `http://` is accepted for loopback only). A discovered `issuer` must equal it, and a discovered `jwks_uri` must be https and on the issuer's origin; keys from another origin need an explicit `DCERT_MCP_OIDC_JWKS_URL` (also https)
- **Token type** — a header `typ` of `at+jwt` marks an access token; a plain `JWT` or a missing `typ` is accepted only when the token carries `scp`, `scope` or `roles`; any other type (an ID token, a logout token) is refused
- **Key binding** — the JWK must match the header algorithm: RSA keys for RS256/384/512, P-256 for ES256, P-384 for ES384
- **Audience** — must match `DCERT_MCP_OIDC_AUDIENCE` (prevents token confusion)
- **Expiry** — expired tokens are rejected
- **Not before** — tokens that are not yet valid are rejected, with a 60 second clock-skew allowance applied explicitly
- **Authorized party** — optional client ID restriction via `DCERT_MCP_ALLOWED_CLIENTS`
- **Scopes** — optional scope enforcement via `DCERT_MCP_REQUIRED_SCOPES`; scopes are read from both `scp` and `scope`
- **Roles** — optional role enforcement via `DCERT_MCP_REQUIRED_ROLES`

Supported algorithms: RS256, RS384, RS512, ES256, ES384.

### Session Cache

Validated tokens are cached in-memory with:
- Sliding window inactivity TTL (default: 5 minutes, configurable via `DCERT_MCP_SESSION_TTL`)
- Maximum 10,000 entries with LRU eviction
- Automatic background cleanup of expired entries
- Tokens are never used beyond their `exp` claim

JWKS keys are cached for `DCERT_MCP_JWKS_TTL` seconds (default 3600). While the identity provider cannot be reached a cached key is served past its TTL for at most `DCERT_MCP_JWKS_MAX_STALE` seconds more (default 86400), after which tokens fail. A token bearing an unknown key id triggers at most one JWKS refresh per minute, so unauthenticated requests cannot be amplified into a flood against the identity provider. Discovery and JWKS fetches only run on a cache miss.

### Audit Logging

All authentication events are logged as structured JSON:
- `auth_success` — successful authentication with principal, tenant, scopes
- `auth_failure` — failed attempts with reason and remote address
- `auth_rate_limited` — a request refused before authentication because its address exceeded the failure limit
- `authz_denied` — authorization denials with action context. With any `DCERT_MCP_SCOPE_*` rule configured, a request whose tool cannot be determined (a JSON-RPC batch, a non object body, a `tools/call` without a name) is denied rather than let through
- `tool_call` — one record per tool call with the tool name, the caller and a redacted target (scheme, host and port only; local paths appear as `<file>`)

### Static Token Mode

For simpler deployments, a static bearer token can be used:
- Set `DCERT_MCP_AUTH_TOKEN` to a secret value of at least 32 characters, for example from `openssl rand -hex 32`. The server refuses to start with a shorter one
- Tokens are compared in constant time over fixed-width SHA-256 digests, so neither the token's length nor its content leaks through timing
- The `Bearer` prefix is accepted in any case, matching the OIDC path
- This mode has lower priority than OIDC when both are configured

### Failure Responses

Every authentication failure returns the same bare `401 Unauthorized` with a `WWW-Authenticate: Bearer` header. The reason (missing token, bad signature, wrong issuer or audience, unknown key id) is written to the audit log and never to the response body, so an unauthenticated caller learns nothing about the identity provider configuration.

### Subprocess and File Access

- The `dcert` subprocess is run with both pipes read concurrently, so output larger than the OS pipe buffer cannot deadlock the call, and output is capped while it streams
- Secrets (certificate, keystore, truststore, CSR and Vault PFX passphrases) travel to the subprocess in its environment, never in `argv`, so they do not appear in `ps` or `/proc/<pid>/cmdline`. HTTP headers (which often carry bearer tokens or API keys) and request bodies go through private temporary files (mode 0600) passed as `--headers-file` and `--data-file`, and the server's own `DCERT_MCP_*` settings, such as `DCERT_MCP_AUTH_TOKEN`, are removed from the child's environment. `VAULT_*` variables, including `VAULT_TOKEN`, reach only the children that run `dcert vault`
- `--help` never prints the value of a secret or proxy environment variable (`hide_env_values`), and every error that quotes a proxy URL masks its credentials, even when the URL does not parse
- Every tool parameter that reaches `argv` is validated: no leading `-`, no control characters, bounded length
- Destination policy (server side request forgery): `DCERT_MCP_DENY_PRIVATE_TARGETS` (default `1` in HTTP mode, `0` in stdio mode) refuses loopback, RFC 1918, link local, carrier grade NAT, unique local IPv6 and the cloud metadata addresses `169.254.169.254` and `fd00:ec2::254`. `DCERT_MCP_ALLOWED_TARGETS` (hostnames, `.suffix` patterns, IPs and CIDRs) restricts tool calls to the listed destinations and overrides the private range denial for them. The server checks the `target`, `connect_to`, `resolve` and `proxy` of every call, resolving hostnames, before a child starts. It passes the effective policy to the child as `DCERT_ALLOWED_TARGETS` and `DCERT_DENY_PRIVATE_TARGETS`, and the CLI enforces it again on the address each socket actually dials and on AIA issuer URLs followed by `resolve_issuers` (redirects are not followed while the policy restricts anything). A second resolution that lands on a private address (DNS rebinding) is therefore refused for direct connections. Through a forward proxy the proxy resolves the target, so network egress controls remain the strongest defence there.
- File path parameters, and probe targets that name a local file, are confined to the roots in `DCERT_MCP_FILE_ROOT`, which defaults to the server's working directory only. The system temp directory is not a default root because it is world writable. Relative paths resolve inside the first root, absolute paths are accepted only within one of them, and a symlink pointing outside them is refused. The child process is given the canonical absolute path and runs with the first root as its working directory, so it cannot resolve a path differently from the check. The refusal reads the same whether or not the file exists, so it reveals nothing about files outside the roots. Sensitive locations such as `/etc` and `~/.ssh` need an explicit opt in through `DCERT_MCP_FILE_ROOT`.
- Concurrent subprocess invocations are bounded, and a timed-out child is killed rather than orphaned

### Vault Access Policy

- `DCERT_MCP_VAULT_ADDR_ALLOWLIST` names the Vault servers a tool call may target. When unset, a request must use the server's own `VAULT_ADDR`. Only when neither is set may a request name an arbitrary address, and then only over HTTPS (or HTTP to loopback) and only where the destination policy allows it (`DCERT_MCP_DENY_PRIVATE_TARGETS`, `DCERT_MCP_ALLOWED_TARGETS`), for the child and for in process LDAP and AppRole logins alike. This closes the request-forgery path where a client points the server, with the caller's credentials, at an internal host of its choosing
- The server's own Vault token (`VAULT_TOKEN` or `~/.vault-token`) is an operator credential and is only used for an operator configured address: the server's `VAULT_ADDR` or one listed in `DCERT_MCP_VAULT_ADDR_ALLOWLIST`. With token auth against any other address the request must carry an explicit `vault_token`; otherwise it is refused before a child process starts, so the server's token can never be sent to a Vault the caller chose.
- `skip_verify` in a tool call is refused unless the operator sets `DCERT_MCP_VAULT_ALLOW_SKIP_VERIFY=1`: whether Vault's certificate is checked is an operator decision, not a client one
- Vault authentication goes through the same library code as the CLI, so `vault_cacert`, `VAULT_CACERT` and `VAULT_CAPATH` are honoured on the login request, not only on the session that follows

## Security Controls

### Input Validation
- All MCP tool parameters are validated before use
- Target strings are checked for argument injection (no `-` prefix, no null bytes)
- File paths are validated to prevent path traversal
- Subprocess arguments are constructed safely (no shell interpolation)

### Error Handling
- Sensitive information (tokens, credentials, URLs with passwords) is scrubbed from error messages
- JWKS fetch errors do not expose internal URLs

### Network Security
- JWKS and token endpoints use HTTPS
- HTTP client timeouts prevent hanging connections
- CORS denies cross-origin browser access by default; set `DCERT_MCP_ALLOWED_ORIGINS`
  (comma-separated) to permit specific origins. A literal `*` allows any origin and
  is never combined with credentials — avoid it for internet-facing deployments.
- In-memory secret hygiene: Vault tokens, the issued private key, and auth secrets
  (LDAP password, AppRole secret_id) are zeroized on drop via the `zeroize` crate.
- Proxy credentials stay off the command line: the MCP `proxy`/`noproxy` tool
  parameters are passed to the `dcert` subprocess as `DCERT_PROXY`/`DCERT_NOPROXY`
  environment variables, so a proxy URL containing a password is not visible in
  the process list. Proxy URLs are masked in all diagnostic output.
- The connection-override parameters (`connect_to`, `resolve`) change only which
  address is dialled. The hostname in `target` still drives SNI and certificate
  validation, so redirecting a connection cannot silently weaken verification.

## Environment Variables

| Variable | Description |
|----------|-------------|
| `DCERT_MCP_OIDC_ISSUER` | OIDC issuer URL (enables OIDC mode) |
| `DCERT_MCP_OIDC_AUDIENCE` | Expected audience claim |
| `DCERT_MCP_OIDC_JWKS_URL` | JWKS URL (auto-discovered if omitted) |
| `DCERT_MCP_REQUIRED_SCOPES` | Comma-separated required OAuth2 scopes |
| `DCERT_MCP_REQUIRED_ROLES` | Comma-separated required app roles |
| `DCERT_MCP_ALLOWED_CLIENTS` | Comma-separated allowed client app IDs |
| `DCERT_MCP_JWKS_MAX_STALE` | Longest a cached JWKS key is served past its TTL during an identity provider outage, in seconds (default: 86400, range: 0 to 604800) |
| `DCERT_MCP_ALLOW_NO_VERIFY` | Set to `1` to let `diagnose_endpoint` disable certificate verification (refused by default) |
| `DCERT_MCP_BEHIND_TLS` | Set to `1` to confirm TLS is terminated in front of a non loopback HTTP bind; otherwise bearer authentication there logs a plaintext warning at startup |
| `DCERT_MCP_SESSION_TTL` | Session cache inactivity TTL in seconds (default: 300, range: 1 to 86400) |
| `DCERT_MCP_AUTH_TOKEN` | Static bearer token of at least 32 characters (lower priority than OIDC) |
| `DCERT_MCP_ALLOWED_ORIGINS` | Comma-separated CORS allowlist for HTTP mode (default: none; `*` = any origin) |
| `DCERT_MCP_AUTH_FAILURE_LIMIT` | Failed authentications per client address (IPv6: per /64) before 429 (default: 10; `0` disables) |
| `DCERT_MCP_AUTH_FAILURE_WINDOW` | Window for the failure limit in seconds (default: 60) |
| `DCERT_MCP_ALLOWED_HOSTS` | Comma separated `Host` header allowlist for HTTP mode (default: loopback names and the bind address) |
| `DCERT_MCP_ALLOW_INSECURE` | Set to `1` to start HTTP mode without authentication on a non loopback bind (refused by default) |
| `DCERT_MCP_SCOPE_WRITE` / `DCERT_MCP_SCOPE_READ` / `DCERT_MCP_SCOPE_<TOOL>` | Scopes or roles required per tool class or per tool (needs OIDC) |
| `DCERT_MCP_JWKS_TTL` | JWKS cache lifetime in seconds (default: 3600, range: 60 to 86400) |
| `DCERT_MCP_MAX_CONCURRENT_REQUESTS` | Concurrent in flight HTTP requests (default: 64, range: 1 to 1024) |
| `DCERT_MCP_MAX_QUEUED_REQUESTS` | Requests that may wait for a slot before a 503 is answered (default: 128, range: 0 to 4096) |
| `DCERT_MCP_MAX_CONCURRENT_PER_CLIENT` | Requests one client may have in progress before a 429 is answered (default: 16, range: 0 to 1024; `0` disables). A client is the token subject with OIDC, else the client address (IPv6: per /64). Clients behind one reverse proxy share an address, so raise it there |
| `DCERT_MCP_REQUEST_TIMEOUT` | Per request timeout in seconds (default: 120, range: 1 to 3600) |
| `DCERT_MCP_MAX_BODY_BYTES` | Largest accepted request body (default: 1048576, range: 1024 to 16777216) |
| `DCERT_MCP_FILE_ROOT` | Directories file parameters and file targets are confined to (default: the working directory); the first is the child's working directory |
| `DCERT_MCP_ALLOWED_TARGETS` | Destinations tool calls may reach: hostnames, `.suffix` patterns, IPs, CIDRs |
| `DCERT_MCP_DENY_PRIVATE_TARGETS` | `1` refuses private, loopback, link local and metadata destinations (default: `1` in HTTP mode, `0` in stdio mode) |
| `DCERT_MCP_VAULT_ADDR_ALLOWLIST` | Vault addresses a tool call may target; also the addresses that may receive the server's own Vault token |
| `DCERT_MCP_VAULT_ALLOW_SKIP_VERIFY` | Set to `1` to let a tool call disable Vault TLS verification |
| `DCERT_MCP_MARK_UNTRUSTED` | `1` puts a note at the top of the stderr section of a tool result, which says that the text can come from the probed endpoint and is data, not instructions (default: off) |
| `DCERT_MCP_MODE` / `DCERT_MCP_ADDR` | Transport (`stdio` or `http`) and HTTP bind address |
| `DCERT_MCP_TIMEOUT` / `DCERT_MCP_CONNECTION_TIMEOUT` / `DCERT_MCP_READ_TIMEOUT` | Subprocess, TCP connect and read timeouts in seconds |
| `DCERT_MCP_DEBUG` | `1` passes `--debug` to every `dcert` subprocess (debug output masks secrets) |
| `DCERT_MCP_BINARY` | Path of the `dcert-mcp` binary for the Python package |
| `DCERT_PROXY` | Forward proxy URL for the `dcert` binary; overrides `HTTPS_PROXY`/`HTTP_PROXY` (http:// only) |
| `DCERT_NOPROXY` | Proxy bypass list for the `dcert` binary; overrides `NO_PROXY` |
| `DCERT_ALLOWED_TARGETS` / `DCERT_DENY_PRIVATE_TARGETS` | The destination policy the CLI enforces; set by the MCP server for its child, usable directly |

An on/off variable accepts `1`, `true`, `yes` or `on`, and `0`, `false`, `no` or `off`, in any case. A value that is not one of these, or a number outside its range, stops the server with a message that names the variable. `DCERT_MCP_DEBUG` is the exception: an invalid value logs a warning and leaves debugging off.

The Python proxy (`dcert-mcp-proxy`) also reads the resilience and telemetry variables `DCERT_MCP_TOOL_TIMEOUT`, `DCERT_MCP_CONNECT_TIMEOUT`, `DCERT_MCP_RECONNECT_MAX`, `DCERT_MCP_NO_RETRY`, `DCERT_MCP_RETRY_MAX_ATTEMPTS`, `DCERT_MCP_RETRY_BASE_DELAY`, `DCERT_MCP_RETRY_MAX_DELAY`, `DCERT_MCP_RETRY_MULTIPLIER`, `DCERT_MCP_NO_CIRCUIT_BREAKER`, `DCERT_MCP_CB_THRESHOLD`, `DCERT_MCP_CB_RESET_TIMEOUT`, `DCERT_MCP_RATE_LIMIT_ENABLED`, `DCERT_MCP_RATE_LIMIT_RPS`, `DCERT_MCP_RATE_LIMIT_BURST`, `DCERT_MCP_BULKHEAD_MAX`, `DCERT_MCP_CACHE_ENABLED`, `DCERT_MCP_CACHE_TOOL_TTL`, `DCERT_MCP_CACHE_LIST_TTL`, `DCERT_MCP_MAX_RESPONSE_BYTES`, `DCERT_MCP_OTEL_ENABLED`, `DCERT_MCP_OTEL_EXPORTER` and `DCERT_MCP_OTEL_SERVICE_NAME` (see `python/dcert-mcp/src/dcert_mcp/resilience.py`). None of them weakens a security control. In HTTP and SSE mode it requires `DCERT_MCP_AUTH_TOKEN` (at least 32 characters) or `DCERT_MCP_OIDC_ISSUER`, `DCERT_MCP_OIDC_AUDIENCE` and `DCERT_MCP_OIDC_JWKS_URL`, and it starts its `dcert-mcp` child with `DCERT_MCP_DENY_PRIVATE_TARGETS=1` unless the operator set that variable, matching the HTTP mode default of `dcert-mcp` itself.

## Threat Model for HTTP Mode

HTTP mode exposes tools that make outbound connections, read and write files and talk to Vault on behalf of remote callers. The controls above address these threats:

| Threat | Control |
|--------|---------|
| Unauthenticated use | OIDC or a static bearer token is required on any non loopback bind; `dcert-mcp-proxy` refuses to start without one; failed attempts are rate limited per address |
| Token theft on the wire | Bearer tokens must travel over TLS; terminate TLS in front of the server and set `DCERT_MCP_BEHIND_TLS=1` (a warning is logged otherwise) |
| Token confusion (ID tokens, other audiences) | Issuer, audience, `typ` and scope or role claims are checked; JWKS keys are bound to the token algorithm |
| Privilege escalation between tools | Per tool scopes (`DCERT_MCP_SCOPE_*`), failing closed on batches and malformed requests |
| Server side request forgery | Destination policy on target, overrides, proxy and AIA URLs, enforced again by the child at dial time |
| File system access | `DCERT_MCP_FILE_ROOT` confinement with canonical paths passed to the child |
| Credential exfiltration | The server's Vault token only reaches operator configured Vault addresses; secrets travel in the environment or 0600 files, never argv; `DCERT_MCP_*` secrets are stripped from children |
| Weakened verification | `no_verify` and Vault `skip_verify` need explicit operator switches |
| Browser based DNS rebinding | `Host` header allowlist |
| Resource exhaustion | Request body, concurrency, timeout and subprocess limits |
| Repudiation | One audit record per tool call with caller and redacted target |

## Supply Chain

Every release publishes `SHA256SUMS` over all assets and two CycloneDX SBOMs, one per binary (`dcert-cli-sbom.cdx.json` for the `dcert` CLI and `dcert-mcp-sbom.cdx.json` for the MCP server). Release archives, the SBOMs and the Python wheels carry GitHub build provenance attestations (`gh attestation verify <file> --repo SCGIS-Wales/dcert`). The container image is scanned with Trivy on every build, failing on fixable critical or high findings, and each pushed digest is signed keylessly with cosign:

`Cargo.lock` lists the MCP only crates because the `dcert-mcp` binary needs them, so repository level scanners (Dependabot alerts, Trivy filesystem scans) report them against the repository. The `dcert` CLI is built without the `mcp` feature: its dependency list embedded in the binary (`cargo audit bin dcert`) and its SBOM are the authoritative evidence of what it contains.

```bash
cosign verify ghcr.io/scgis-wales/dcert@<digest> \
  --certificate-identity https://github.com/SCGIS-Wales/dcert/.github/workflows/ci.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

All GitHub Actions are pinned to commit SHAs.

### Release publishing

The jobs that tag a release, push the container image, write the GitHub release, update the Homebrew tap and push to Chocolatey run in the GitHub environment `release`. Secrets stored in that environment are not visible to any other job, and required reviewers can be added to it.

Both PyPI projects are published from `.github/workflows/ci.yml` with PyPI trusted publishing (OIDC). No PyPI API token exists in the repository or its secrets.

| PyPI project | Job | GitHub environment | Order |
| --- | --- | --- | --- |
| `dcert` | `publish-pypi-dcert` | `pypi-dcert` | first |
| `dcert-mcp` | `publish-pypi-mcp` | `pypi` | after `dcert`, because it requires `dcert` at the same version |

Each project has its own environment because PyPI matches a trusted publisher on the workflow file and the environment: with one environment for both, the token minted for the job was valid for only one of the two projects ("OIDC scoped token is not valid for project dcert"). Both jobs upload with `pypa/gh-action-pypi-publish`, which adds PEP 740 attestations, and retry with `skip-existing` so a partial upload completes on the next attempt. PyPI matches only the top level workflow file, so publishing cannot move into a reusable workflow or a second workflow file without a new trusted publisher per project.


CodeQL scans the Rust crate, the `dcert-mcp` Python package and the workflows on every pull request, on `main` and weekly, with every query of the default suite enabled (`.github/codeql/codeql-config.yml`). Test-only files are not scanned; tests inside `src/` modules are, so they generate a random password per run instead of hard-coding one.

Triage rules for an alert:

- **Fix it** when it is real. Secrets dcert handles (Vault tokens, passwords, PKCS#12 passwords, private keys, OIDC tokens) must never reach output or logs: tokens are shown only through `mask_token`, keys only as type and size.
- **Dismiss it as a false positive, with the reason in the dismissal comment,** only when the flagged value is public by design. `rust/cleartext-logging` flags any value whose name contains words such as `cert` or `key`; for a certificate tool most of those are certificate subjects, serials, validity dates, fingerprints, file paths and host names, which are the output the user asked for. A path to a key file is not the key.
- Never dismiss an alert as "used in tests" or "won't fix" to clear the list, and never switch a query off for the whole repository.

### OpenSSL

dcert links OpenSSL, and the version in each artefact is part of its security posture. `scripts/openssl_floor.yaml` records the minimum patch release per supported branch (3.5 and 4.0), and CI runs `dcert --version` on every built binary. It fails the build below the floor for binaries that carry their own OpenSSL (Windows) and reports for the rest.

- **Linux release binaries** link the system `libssl` at run time (OpenSSL 3.0 on the build host, whatever the installed distribution ships when run). Upstream fixes for 3.0 are for premium support customers only, so the distribution is the only source of fixes: keep the host patched. The Docker image uses OpenSSL 3.5 from Debian trixie.
- **Windows binaries** statically link OpenSSL 3.5 LTS (supported to 2030), built in CI from the official source tarball with its SHA256 pinned in `scripts/openssl_floor.yaml` (`scripts/ci/build_openssl_windows.ps1`). The `vendored` feature is not used there: `openssl-src` only ships the 3.6 and 4.0 branches, 3.6 is out of support, and `openssl-sys` 0.9 cannot select 4.0. The floors are the newest releases OpenSSL has published. The daily security audit compares them with the releases on github.com/openssl/openssl and fails the day a new patch release appears; `python scripts/ci/openssl_upstream.py update` then raises the floors and the pin, after checking the downloaded tarball against the published SHA256, and the floor check fails the Windows build if the pin falls behind.
- **Windows `OPENSSLDIR`.** OpenSSL compiles in the directory it reads `openssl.cnf` from. The Windows build was configured with a directory under the CI runner's temporary folder, so on a user's machine any account able to create that folder could plant a configuration that loads a provider DLL into dcert (vcpkg shipped the same flaw as CVE-2026-34054). The build now uses `-DOSSL_WINCTX=dcert` and `no-autoload-config`: OpenSSL reads `OPENSSLDIR`, `ENGINESDIR` and `MODULESDIR` from `HKLM\SOFTWARE\Wow6432Node\OpenSSL-<major>.<minor>-dcert` and refuses to load a configuration or module when that key is absent, and dcert never loads `openssl.cnf` on its own. `dcert --version` prints the effective `OPENSSLDIR`, and CI fails the Windows build if it names the runner's temporary folder, or if any string in the binaries names the OpenSSL install directory there (OpenSSL's informational `compiler:` flags text and the source file names in its error reports are not paths it opens, and are allowed).
- **The `vendored` feature** builds OpenSSL from `openssl-src`, which `openssl-sys` 0.9.118 limits to the 3.x crate line, whose newest is 3.6.3. 3.6 is out of support, so `scripts/openssl_floor.yaml` carries a dated exception for it. No release artefact uses the feature.
- **macOS binaries** link the host's OpenSSL dynamically (Homebrew `openssl@3`), like the Linux binaries, so the shipped file carries none and the version in use is whatever the user has installed: keep Homebrew current. CI prints the version the runner built against but does not fail on it (the Intel runner image carries 3.6.3).

### Before and after the dependency minimisation (2026-11-20)

| Measure | Before | After |
| --- | --- | --- |
| Rust vulnerabilities in `Cargo.lock` (no ignore list) | 3 | 0 |
| Advisories ignored in `.cargo/audit.toml` and `deny.toml` | 2 | 0 |
| Crates in the `dcert` CLI (Linux x86_64) | 257 | 131 (121 without Excel export) |
| Crates in `dcert-mcp` | 257 | 229 |
| TLS implementations in the `dcert` CLI | 2 (OpenSSL, and rustls with aws-lc-rs through `reqwest`) | 1 (OpenSSL) |
| MCP crates (`rmcp`, `axum`, `jsonwebtoken`, `chrono`) in the CLI | all | none |
| SBOMs per release | 1 | 2, one per binary |
| Python packages with known vulnerabilities (latest, locked, lowest allowed) | 0 | 0, now checked daily |
| Scheduled advisory audit | none | daily, opens one issue on failure |
| OpenSSL floor per artefact | none | hard gate on the Windows binary (the only one that carries OpenSSL); report only for the dynamically linked Linux and macOS binaries |

The CLI makes its HTTP requests (AIA issuers, public roots, Vault) with `ureq` over the same OpenSSL as the TLS probe; trust is OpenSSL's defaults plus the operating system store on macOS and Windows plus `--vault-cacert` / `VAULT_CAPATH`. The Python dependency count (62 packages) falls to zero for the `dcert` wheel with the PyPI split. Raw outputs: `docs/security/baseline/2026-11/` and `docs/security/after/`.
