<div align="center">
  <img src="assets/logo.svg" alt="dcert logo" width="400">
  <h1>dcert</h1>
  <p><strong>TLS Certificate Decoder & Validator</strong></p>
  <p>dcert is a command line tool that decodes, validates and converts X.509 certificates and diagnoses TLS endpoints.<br>dcert-mcp is a Model Context Protocol server that gives AI assistants the dcert certificate and TLS tools.</p>
  <p>
    <a href="https://github.com/SCGIS-Wales/dcert/actions/workflows/ci.yml"><img src="https://github.com/SCGIS-Wales/dcert/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI/CD Pipeline"></a>
    <a href="https://pypi.org/project/dcert/"><img src="https://img.shields.io/pypi/v/dcert?label=dcert" alt="dcert on PyPI"></a>
    <a href="https://pypi.org/project/dcert-mcp/"><img src="https://img.shields.io/pypi/v/dcert-mcp?label=dcert-mcp" alt="dcert-mcp on PyPI"></a>
    <a href="https://pypi.org/project/dcert-mcp/"><img src="https://img.shields.io/pypi/pyversions/dcert-mcp" alt="dcert-mcp Python versions"></a>
    <a href="https://pypi.org/project/dcert/"><img src="https://img.shields.io/pypi/dm/dcert" alt="dcert downloads"></a>
    <a href="https://github.com/SCGIS-Wales/dcert"><img src="https://img.shields.io/badge/Rust-stable-000000?logo=rust&logoColor=white" alt="Rust"></a>
    <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  </p>
</div>

---

## Table of Contents

- [Quick Start](#quick-start)
- [Installation](#installation)
  - [Homebrew](#homebrew-macos-and-linux)
  - [pip and uv](#pip-and-uv)
  - [Prebuilt binaries](#prebuilt-binaries)
  - [Windows](#windows)
  - [Docker](#docker)
  - [Build from source](#build-from-source)
- [Commands](#commands)
  - [Overwriting and confirming](#overwriting-and-confirming)
  - [Colour, quiet and completion](#colour-quiet-and-completion)
  - [Exit codes](#exit-codes)
- [MCP Server (AI IDE Integration)](#mcp-server-ai-ide-integration)
- [Features](docs/features.md) and [examples by task](docs/examples.md)
- [Python Proxy](#python-proxy)
- [Development](#development)
- [License](#license)

## Quick Start

```bash
# Install via Homebrew, or run without installing through uv
brew install scgis-wales/tap/dcert
uvx dcert example.com

# Analyze a live HTTPS endpoint (bare hostname or full URL)
dcert api.example.com
dcert https://www.google.com

# Read PEM from a pipe
cat certificate.pem | dcert

# Check certificate expiry (CI/CD gate)
dcert https://your-api.com --expiry-warn 30

# Convert PFX to PEM
dcert convert pfx-to-pem client.pfx --password secret --output-dir ./certs

# Verify a private key matches a certificate
dcert verify-key cert.pem --key private.key

# Auto-discover and verify all cert/key pairs in a directory
dcert verify-key

# Create a new CSR with RSA 4096 key
dcert csr create --cn api.example.com --org "My Corp" --country GB

# Validate a CSR for compliance
dcert csr validate my-cert.csr

# Issue a TLS certificate from HashiCorp Vault PKI
dcert vault issue --cn www.example.com --role my-role

# Renew a certificate stored in Vault KV
dcert vault renew secret/certs/www-example-com --role my-role --yes

# Diagnose why an endpoint, mTLS handshake, gateway or proxy is failing
dcert diagnose https://api.example.com
```

## Installation

dcert ships as two programs. Install `dcert` for the command line tool. Install `dcert-mcp` to give an AI assistant the same tools; it brings `dcert` with it.

| Package | What you get | Commands | Python dependencies | Typical user |
|---|---|---|---|---|
| `dcert` | Command line tool | `dcert` | None | Engineers and scripts |
| `dcert-mcp` | MCP server plus `dcert` | `dcert-mcp`, `dcert` | `dcert` only | AI assistant users |
| `dcert-mcp[proxy]` | Adds the FastMCP proxy and typed client | `dcert-mcp-proxy` | FastMCP and its dependencies | Python integrators |
| `dcert-mcp[proxy,otel]` | Adds OpenTelemetry export | | FastMCP and OpenTelemetry | Python integrators |

`dcert` and `dcert-mcp` always carry the same version, and `dcert-mcp` requires exactly that `dcert`.

### Homebrew (macOS and Linux)

The formula installs the prebuilt `dcert` and `dcert-mcp` binaries on macOS (Intel and Apple Silicon) and Linux (x86_64 and aarch64), with `openssl@3`, shell completion and the manual page; on Linux they need glibc 2.34 or later (RHEL 9, Ubuntu 22.04, Debian 12).

```bash
brew install scgis-wales/tap/dcert
dcert --version
```

> **Note:** If you don't have Homebrew on Linux, install it first:
> ```bash
> /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
> ```

### pip and uv

Each platform wheel carries a prebuilt executable, so installing from PyPI or a private mirror (Artifactory, Nexus) needs no access to GitHub, and neither package downloads anything at run time.

| Platform | Wheel tag |
| --- | --- |
| Linux x86_64, glibc 2.34+ (RHEL 9, Ubuntu 22.04, Debian 12 and later) | `manylinux_2_34_x86_64` |
| Linux aarch64, glibc 2.34+ | `manylinux_2_34_aarch64` |
| macOS Intel 10.15+ | `macosx_10_15_x86_64` |
| macOS Apple Silicon 11+ | `macosx_11_0_arm64` |
| Windows x86_64 | `win_amd64` |

The Linux and macOS executables use the OpenSSL 3 of the host and do not start without it:

| Host | What it needs |
| --- | --- |
| Linux | `libssl.so.3` (package `libssl3` on Debian and Ubuntu, `openssl-libs` on RHEL and Fedora). A distribution whose default is OpenSSL 4 needs its OpenSSL 3 compatibility package |
| macOS | Homebrew's `openssl@3` (`brew install openssl@3`) |
| Windows | Nothing: OpenSSL 3.5 is linked in |

With [uv](https://docs.astral.sh/uv/):

```bash
# Run dcert once without installing it
uvx dcert example.com

# Install dcert as a tool on PATH, in its own environment
uv tool install dcert

# Install the MCP server and also link dcert on PATH
uv tool install dcert-mcp --with-executables-from dcert

# Upgrade later (dcert-mcp pins its dcert, so both move together)
uv tool upgrade dcert-mcp

# Install into the active environment, or add to a uv project
uv pip install dcert-mcp
uv pip install "dcert-mcp[proxy]"
uv add dcert-mcp
```

With pip or [pipx](https://pipx.pypa.io/):

```bash
pip install dcert                  # the command line tool
pip install dcert-mcp              # the MCP server (and dcert)
pip install "dcert-mcp[proxy]"     # plus the FastMCP proxy and typed client

pipx install dcert
pipx install --include-deps dcert-mcp
```

Without `--with-executables-from dcert` (uv) or `--include-deps` (pipx), only `dcert-mcp` and `dcert-mcp-proxy` are linked on PATH; the server still finds the `dcert` installed beside it. A tool install (`uv tool`, `pipx`) keeps the dependencies of `dcert-mcp[proxy]` out of your system Python, and uninstalling it removes them again; `pip uninstall` does not remove dependencies.

**Other platforms** (musl, Windows arm64) have no wheel from 4.0 on; use Docker or build from source. Ask for `dcert>=4` there: `pip install "dcert>=4"` then fails with "No matching distribution found" and uv reports the platforms that have wheels, whereas an unpinned `pip install dcert` falls back to the old 3.0.77 package, which was platform independent. A uv project that must lock for several platforms can list the supported ones in `[tool.uv] environments`, or name required ones in `[tool.uv] required-environments` so `uv lock` fails early.

### Prebuilt binaries

Download from the [Releases](https://github.com/SCGIS-Wales/dcert/releases) page. Each release includes `dcert` (CLI) and `dcert-mcp` (MCP server). Prebuilt Linux binaries need glibc 2.34 or later and OpenSSL 3 (RHEL 9, Ubuntu 22.04, Debian 12).

```bash
# Download the archive for your platform
curl -fsSLO https://github.com/SCGIS-Wales/dcert/releases/latest/download/dcert-x86_64-unknown-linux-gnu.tar.gz
# Verify that this repository's release workflow built it (needs the GitHub CLI)
gh attestation verify dcert-x86_64-unknown-linux-gnu.tar.gz --repo SCGIS-Wales/dcert
# Extract the two binaries
tar xzf dcert-x86_64-unknown-linux-gnu.tar.gz
# Install them, then run dcert --version
sudo install -m 0755 dcert dcert-mcp /usr/local/bin/
```

### Windows

Install with [Chocolatey](https://chocolatey.org/):

```powershell
choco install dcert
```

Or install the `win_amd64` wheels with pip or uv (see [pip and uv](#pip-and-uv)), or download the `dcert-x86_64-pc-windows-msvc.zip` archive from the [Releases](https://github.com/SCGIS-Wales/dcert/releases) page and add the extracted `.exe` files to your `PATH`.

> Note: the Windows build links a static OpenSSL 3.5 (built from the official source in CI) that has no system trust store. If certificate verification fails because no CA roots are found, set `SSL_CERT_FILE` to a CA bundle (e.g. one exported from your organization or a `cacert.pem`).

### Docker

```bash
docker pull ghcr.io/scgis-wales/dcert:main

# CLI (the image's default entrypoint is dcert-mcp)
docker run --rm --entrypoint dcert ghcr.io/scgis-wales/dcert:main https://www.google.com

# Local PEM file
docker run --rm -v "$PWD:/data" --entrypoint dcert ghcr.io/scgis-wales/dcert:main /data/cert.pem

# MCP server over stdio
docker run --rm -i ghcr.io/scgis-wales/dcert:main
```

The image is signed. To verify it with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```bash
cosign verify ghcr.io/scgis-wales/dcert:main \
  --certificate-identity https://github.com/SCGIS-Wales/dcert/.github/workflows/ci.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### Build from source

Install only the CLI straight from GitHub (needs OpenSSL 3 headers and `pkg-config`):

```bash
cargo install --git https://github.com/SCGIS-Wales/dcert --locked --bin dcert dcert
```

Or build both programs from a clone:

```bash
git clone https://github.com/SCGIS-Wales/dcert.git
cd dcert
cargo build --release                                  # dcert CLI
cargo build --release --bin dcert-mcp --features mcp   # MCP server
# Binaries: target/release/dcert and target/release/dcert-mcp
```

---

## Commands

`check` is the default command and can be left out: `dcert example.com` is `dcert check example.com`. A single word needs it (`dcert check myhost`), so a mistyped command is reported and never probed.

| Command | What it does |
|---|---|
| [`dcert check`](docs/commands/check.md) | Fetch, decode and check certificates of endpoints and PEM files (default) |
| [`dcert diagnose`](docs/commands/diagnose.md) | Explain TLS, mTLS, gateway, CDN and forward proxy failures |
| [`dcert csr`](docs/commands/csr.md) | Create a CSR and private key (`create`), check a CSR (`validate`) |
| [`dcert convert`](docs/commands/convert.md) | PFX to PEM and back, PKCS12 keystores and truststores |
| [`dcert verify-key`](docs/commands/verify-key.md) | Check that a private key belongs to a certificate |
| [`dcert vault`](docs/commands/vault.md) | Vault PKI and KV: `issue`, `sign`, `revoke`, `list`, `store`, `validate`, `renew` |
| [`dcert tls-scan`](docs/commands/tls-scan.md) | List the TLS versions, cipher suites and groups a server accepts |
| [`dcert policy`](docs/commands/policy.md) | Named TLS security policies (AWS, Mozilla) and conformance tests |
| [`dcert ciphers`](docs/commands/ciphers.md) | Look up cipher suites in any notation, offline |
| [`dcert kb`](docs/commands/kb.md) | The diagnostics and reference knowledge bases |
| `dcert completions`, `dcert man` | Shell completion scripts and the manual page |

### Overwriting and confirming

Commands that write files (`csr create`, `convert`, `vault issue`, `vault sign`, `vault list --export`, `check --export-pem`) stop when an output file exists; `--force` replaces it. Files appear in one step, so an interrupted run leaves the old file whole, and private keys are readable by their owner only.

`vault renew`, `vault store` and `vault revoke` ask before they replace a secret or revoke. Without a terminal they need `--yes`; see [dcert vault](docs/commands/vault.md#replacing-revoking-and-scripts).

### Colour, quiet and completion

`--color auto|always|never` works with every command. `auto` colours a stream only when it is a terminal, and honours `NO_COLOR` and `TERM=dumb`. `-q` (`--quiet`) silences notes and warnings on stderr; errors and results are still printed.

```bash
dcert completions bash > ~/.local/share/bash-completion/completions/dcert
dcert completions zsh > ~/.zfunc/_dcert
dcert completions fish > ~/.config/fish/completions/dcert.fish
dcert man > dcert.1
dcert man vault renew > dcert-vault-renew.1
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | A certificate expires within the `--expiry-warn` threshold, or a warning with `--warnings-as-errors` |
| 2 | Error: connection failure, file not found, usage error, or a confirmation nobody could give |
| 3 | TLS verification failed |
| 4 | A certificate has expired |
| 5 | A certificate is revoked (OCSP) |
| 6 | Client certificate error, or the server requires mTLS and no `--client-cert` or `--pkcs12` was given |
| 7 | The private key does not match the certificate |
| 8 | `--check-revocation` could not determine the status |
| 9 | `dcert policy test`: a check failed |
| 10 | `dcert policy test --strict`: no check failed but some could not run |
| 130 | Interrupted with Ctrl+C |

---

## MCP Server (AI IDE Integration)

`dcert-mcp` is a Model Context Protocol server that exposes dcert's capabilities as tools for AI-powered IDEs. It supports two transport modes: **stdio** (default, for IDE integration) and **HTTP** (for remote deployment with optional OIDC/OAuth2 authentication).

It implements the current MCP specification revision (**2025-11-25**) via the `rmcp` SDK. Both transports are served by the SDK, so the HTTP transport exposes the same tools, schemas, session handling and protocol negotiation as stdio.

### Tools

| Tool | Description |
|------|-------------|
| `analyze_certificate` | Decode and analyze TLS certificates. Returns subject, issuer, SANs, validity, fingerprints, extensions, TLS connection info, and OSI-layer diagnostics. Supports mTLS. |
| `check_expiry` | Check if certificates expire within N days. Returns `ALL_VALID`, `EXPIRING_SOON`, or `ALREADY_EXPIRED`. Supports mTLS. |
| `check_revocation` | Check OCSP revocation status via the certificate's OCSP responder. Supports mTLS. |
| `compare_certificates` | Compare certificates between two targets side-by-side. |
| `tls_connection_info` | Get TLS connection details: protocol, cipher, ALPN, latency, verification, diagnostics. Supports mTLS. |
| `export_pem` | Export TLS certificate chain from an HTTPS endpoint as PEM. Saves to `output_path`, or returns the chain as `pem_data` in the JSON when no path is given. Can exclude expired certs. Supports mTLS. |
| `create_csr` | Create a PKCS#10 CSR and private key. Supports RSA/ECDSA, OU metadata, and encrypted keys. Compliant with CA/B Forum, DigiCert, and X9 standards. |
| `validate_csr` | Validate a CSR for compliance with CA/B Forum Baseline Requirements, DigiCert, and X9 standards. Returns findings with severity levels. |
| `diagnose_endpoint` | Diagnose why an endpoint fails: TLS and mTLS on any server, Apigee, Envoy/Istio and nginx errors, CloudFront edge and origin errors, API Gateway gateway responses, forward proxy failures and TLS interception. Returns findings ordered earliest layer first with confidence, evidence and remediation, the `platforms` the probe fingerprinted, and context notes explaining CloudFront and API Gateway responses. |
| `tls_scan` | Enumerate the TLS versions, cipher suites (with leaf key type) and key exchange groups a server accepts, one handshake at a time within a handshake budget. |
| `tls_policy_test` | Test an endpoint against a catalogued TLS security policy, check by check, or rank every policy by match (`identify`). Verdict `conformant`, `non_conformant` or `inconclusive`. Supports mTLS. |
| `list_tls_policies` | List the catalogued TLS security policies (AWS load balancers, CloudFront, API Gateway, Mozilla), filtered by provider. No network access. |
| `show_tls_policy` | Show one catalogued policy: protocols, suites, groups, flags, defaults and source. No network access. |
| `list_cipher_suites` | List TLS cipher suites from the IANA registry with every notation and property; filter by protocol family or by what the linked OpenSSL can offer. No network access. |
| `explain_cipher_suite` | Explain one cipher suite given as an IANA name, OpenSSL name or code point. No network access. |
| `explain_edge_term` | Look up what a CloudFront or API Gateway status code, header, error name, gateway response type or topic (viewer mTLS modes, origin mTLS, truststores, security policies, limits) means, from the built-in reference knowledge base. No network access. |
| `validate_certificate` | Run compliance checks on a certificate (PEM file or HTTPS endpoint). Checks key size, signature algorithm, validity period (SC-081v3 schedule), revocation pointers (SC-063v4), SANs, CT, EKU, and Basic Constraints against CA/B Forum standards. |
| `verify_key_match` | Verify that a private key matches a certificate (PEM file or HTTPS endpoint). |
| `verify_key_auto_discover` | Auto-discover and verify all matching cert/key pairs in a directory. |
| `convert_pfx_to_pem` | Convert PKCS12/PFX to separate PEM files (cert, key, CA chain). |
| `convert_pem_to_pfx` | Convert PEM certificate + key to PKCS12/PFX file. |
| `create_keystore` | Create a PKCS12 keystore from PEM cert + key (Java-compatible). |
| `create_truststore` | Create a PKCS12 truststore from CA certificate PEM files. Leaf certificates are refused unless `allow_non_ca` is true (same default as the CLI). |
| `vault_issue` | Issue a TLS certificate from HashiCorp Vault PKI. |
| `vault_sign` | Sign a CSR using Vault PKI. |
| `vault_revoke` | Revoke a certificate in Vault PKI (by serial or PEM file). |
| `vault_list` | List certificates issued by Vault PKI, optionally with details. |
| `vault_store` | Store a certificate + key in Vault KV (v1 or v2). |
| `vault_validate` | Read and validate a certificate + key from Vault KV. |
| `vault_renew` | Renew a certificate stored in Vault KV. Needs `confirm_overwrite: true`. |

### Configuration

#### Claude Code / Kiro / Kiro CLI

These tools use the same `mcpServers` configuration format. Create the config file at the appropriate location:

| Tool | Project config | Global config |
|------|---------------|---------------|
| Claude Code | `.mcp.json` | `~/.claude/settings/mcp.json` |
| Kiro (IDE) | `.kiro/settings/mcp.json` | `~/.kiro/settings/mcp.json` |
| Kiro CLI | `.kiro/settings/mcp.json` | `~/.kiro/settings/mcp.json` |

```json
{
  "mcpServers": {
    "dcert": {
      "type": "stdio",
      "command": "dcert-mcp"
    }
  }
}
```

Or add via Claude Code CLI:

```bash
claude mcp add dcert -- dcert-mcp
```

#### Without installing (uvx)

[uvx](https://docs.astral.sh/uv/guides/tools/) fetches `dcert-mcp` and its `dcert` from PyPI into a cached environment and runs it, so nothing has to be installed first. Use `"args": ["dcert-mcp@4.0.7"]` instead to pin a version.

For Claude Code, Kiro, Kiro CLI and JetBrains (the `mcpServers` format):

```json
{
  "mcpServers": {
    "dcert": {
      "type": "stdio",
      "command": "uvx",
      "args": ["dcert-mcp"]
    }
  }
}
```

For VS Code (`.vscode/mcp.json`):

```json
{
  "servers": {
    "dcert": {
      "type": "stdio",
      "command": "uvx",
      "args": ["dcert-mcp"]
    }
  }
}
```

With the Claude Code CLI:

```bash
claude mcp add dcert -- uvx dcert-mcp
```

#### VS Code (GitHub Copilot)

Create `.vscode/mcp.json` in your workspace:

```json
{
  "servers": {
    "dcert": {
      "type": "stdio",
      "command": "dcert-mcp"
    }
  }
}
```

#### JetBrains IDEs

For JetBrains IDEs **2025.2+**: Go to **Settings > Tools > AI Assistant > Model Context Protocol (MCP)**, click **+**, choose **"As JSON"**, and paste:

```json
{
  "mcpServers": {
    "dcert": {
      "type": "stdio",
      "command": "dcert-mcp"
    }
  }
}
```

For earlier versions, install the [MCP Server plugin](https://plugins.jetbrains.com/plugin/26071-mcp-server) first.

#### Docker-based MCP

Use the Docker image if `dcert-mcp` is not installed locally:

```json
{
  "mcpServers": {
    "dcert": {
      "type": "stdio",
      "command": "docker",
      "args": ["run", "--rm", "-i", "--entrypoint", "dcert-mcp", "ghcr.io/scgis-wales/dcert:main"]
    }
  }
}
```

#### Custom binary path

If `dcert-mcp` is not on your `PATH`, specify the full path. You can also set `DCERT_PATH` to tell the MCP server where to find the `dcert` CLI:

```json
{
  "mcpServers": {
    "dcert": {
      "type": "stdio",
      "command": "/usr/local/bin/dcert-mcp",
      "env": {
        "DCERT_PATH": "/usr/local/bin/dcert"
      }
    }
  }
}
```

### Overwriting through the tools

Tools that write files fail when a file exists unless `overwrite` is true. `vault_store`, `vault_renew`, and `vault_issue` or `vault_sign` with `store_path`, need `confirm_overwrite: true` to replace a secret; without it nothing is issued.

### Running and securing the server

[docs/mcp-server.md](docs/mcp-server.md) covers forward proxies, timeouts, troubleshooting, the HTTP transport, authentication and per tool authorisation.

## Python Proxy

Install with `pip install "dcert-mcp[proxy]"` or `uv pip install "dcert-mcp[proxy]"` (see [pip and uv](#pip-and-uv)). The proxy and typed client wrap the Rust `dcert-mcp` server in [FastMCP](https://gofastmcp.com).

### Upgrading from 3.x

Releases before 4.0 shipped one `dcert` package that bundled both binaries and always installed the FastMCP proxy. In 4.x:

- `pip install dcert` installs the CLI only. Install `dcert-mcp` for the MCP server.
- The Python import name is `dcert_mcp` (was `dcert`), and the proxy and typed client need `pip install "dcert-mcp[proxy]"`.
- The proxy command is `dcert-mcp-proxy` (was `dcert-python`). `--setup` is gone: nothing is downloaded at run time.

### Quick start

```python
from dcert_mcp import create_server

server = create_server()
server.run()  # stdio mode (default)
```

### Proxy command

```bash
# stdio mode (default, for MCP clients like Claude Code)
dcert-mcp-proxy

# HTTP and SSE mode refuse to start without authentication: a static bearer
# token (at least 32 characters) or an OIDC issuer, audience and JWKS URL
export DCERT_MCP_AUTH_TOKEN="$(openssl rand -hex 32)"
dcert-mcp-proxy --transport http --port 8080

# On all interfaces, name the Host header values clients will use
dcert-mcp-proxy --transport http --host 0.0.0.0 --port 8080 --allowed-hosts mcp.example.com

# OIDC access tokens instead of a static token
DCERT_MCP_OIDC_ISSUER=https://idp.example.com DCERT_MCP_OIDC_AUDIENCE=dcert \
DCERT_MCP_OIDC_JWKS_URL=https://idp.example.com/keys dcert-mcp-proxy --transport http
```

### Binary discovery

The proxy locates the `dcert-mcp` binary in this order:

1. `DCERT_MCP_BINARY` environment variable
2. `dcert-mcp` on `PATH` (the wheel installs it there)

See the [dcert-mcp README](python/dcert-mcp/README.md) for full documentation.

---

## Development

[CONTRIBUTING.md](CONTRIBUTING.md) has the local checks, the commit title rule and the release process.

## License

MIT. See [LICENSE](LICENSE).

## Acknowledgements

- X.509 parsing by [x509-parser]
- TLS connections and OCSP by [openssl]
- HTTP client (Vault, AIA, CRL and OCSP fetches) by [ureq]
- CLI framework, completion and manual page by [clap]
- Terminal colors by [colored]
- JSON and YAML serialization by [serde_json] and [serde_norway]
- Excel export by [rust_xlsxwriter]
- Platform trust stores by [rustls-native-certs]
- Signal handling by [ctrlc]
- MCP server by [rmcp]

[x509-parser]: https://crates.io/crates/x509-parser
[openssl]: https://crates.io/crates/openssl
[ureq]: https://crates.io/crates/ureq
[clap]: https://crates.io/crates/clap
[colored]: https://crates.io/crates/colored
[serde_json]: https://crates.io/crates/serde_json
[serde_norway]: https://crates.io/crates/serde_norway
[rust_xlsxwriter]: https://crates.io/crates/rust_xlsxwriter
[rustls-native-certs]: https://crates.io/crates/rustls-native-certs
[ctrlc]: https://crates.io/crates/ctrlc
[rmcp]: https://crates.io/crates/rmcp
