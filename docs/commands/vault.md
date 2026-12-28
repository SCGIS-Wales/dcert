# dcert vault -- HashiCorp Vault PKI

Issue, sign, revoke, list, store, validate, and renew TLS certificates using HashiCorp Vault's PKI Secrets Engine. Supports interactive wizard mode (omit required args) or fully non-interactive CLI usage.

## Prerequisites

Set these environment variables before using vault commands:

| Variable | Required | Description |
|----------|----------|-------------|
| `VAULT_ADDR` | Yes | Vault server URL (e.g., `https://vault.example.com:8200`) |
| `VAULT_TOKEN` | No* | Vault authentication token (for `--auth-method token`) |
| `VAULT_CACERT` | No | Custom CA certificate PEM file for Vault TLS |
| `VAULT_CAPATH` | No | Directory of CA PEM files for Vault TLS |
| `VAULT_SKIP_VERIFY` | No | Set to `1` to skip TLS verification (insecure) |
| `SSL_CERT_FILE` | No | Fallback CA cert file (used if `VAULT_CACERT` is not set) |
| `SSL_CERT_DIR` | No | Fallback CA cert directory (used if `VAULT_CAPATH` is not set) |
| `DCERT_LDAP_USERNAME` / `DCERT_LDAP_PASSWORD` | No | Credentials for `--auth-method ldap` |
| `DCERT_APPROLE_ROLE_ID` / `DCERT_APPROLE_SECRET_ID` | No | Credentials for `--auth-method approle` |

\* Token is discovered in order: `VAULT_TOKEN` env var, then `~/.vault-token` file.

`DCERT_VAULT_PKI_MOUNT` sets the default of `--mount` (otherwise `vault_intermediate`).

## Replacing, revoking and scripts

A command never replaces or revokes anything without an answer:

| Command | Asks before | In a script |
|---|---|---|
| `renew` | replacing the stored certificate and key | `--yes` |
| `store`, and `issue` or `sign` with `--store-path` | replacing a secret that exists | `--yes` |
| `revoke` | revoking, which cannot be undone | `--yes` |
| `issue`, `sign`, `list --export` | (never asks) an existing output file is an error | `--force` |

Without a terminal and without the flag the command stops with exit code 2. Every check comes before the request to the PKI mount, so a run that may not store never issues a certificate.

With `--format json` or `yaml` each command puts one document on stdout; progress goes to stderr. Private keys are never part of it.

## Authentication Methods

By default dcert authenticates with a Vault token. LDAP and AppRole logins are also supported via `--auth-method`:

```bash
# LDAP login (credentials via flags or DCERT_LDAP_USERNAME / DCERT_LDAP_PASSWORD)
dcert vault --auth-method ldap --ldap-username alice issue --cn www.example.com --role my-role

# AppRole login (credentials via flags or DCERT_APPROLE_ROLE_ID / DCERT_APPROLE_SECRET_ID)
dcert vault --auth-method approle \
  --approle-role-id "$ROLE_ID" --approle-secret-id "$SECRET_ID" \
  issue --cn www.example.com --role my-role
```

**TLS configuration**: By default, dcert uses your system's native CA store. For corporate Vault servers using internal CAs, set `VAULT_CACERT` or `SSL_CERT_FILE` to point to your CA bundle. Use `--debug` to diagnose TLS issues:

```bash
# Use a custom CA certificate
export VAULT_CACERT=/path/to/corporate-ca.pem
dcert vault issue --cn www.example.com --role my-role

# Or via CLI flag
dcert vault --vault-cacert /path/to/ca.pem issue --cn www.example.com --role my-role

# Debug TLS connectivity issues
dcert vault --debug issue --cn www.example.com --role my-role

# Skip TLS verification (insecure, for testing only)
dcert vault --skip-verify issue --cn www.example.com --role my-role
```

## Role Discovery

If `--role` is not provided, dcert looks up your token's policies (`vault token lookup-self`) and extracts role names from policies that follow a dotted naming convention (`prefix.rolename.permission`). The second segment is used as the role name. If multiple roles are found, you are prompted to select one.

## Issue a Certificate

Vault generates a new private key and certificate via the PKI engine.

```bash
# Interactive wizard (guided step-by-step)
dcert vault issue

# Non-interactive with all options
dcert vault issue --cn www.example.com --role my-role \
  --san "DNS:*.example.com" --ip-san 10.0.0.1 --ttl 8760h

# Output as PFX instead of PEM
dcert vault issue --cn www.example.com --role my-role --pfx-password secret

# Issue and store in Vault KV
dcert vault issue --cn www.example.com --role my-role \
  --store-path secret/company/project/certs/www-example-com

# Custom PKI mount point
dcert vault issue --cn www.example.com --role my-role --mount pki_intermediate
```

## Sign a CSR

Submit an existing CSR to Vault PKI for signing (no private key is generated).

```bash
# Interactive wizard
dcert vault sign

# Non-interactive
dcert vault sign --csr-file server.csr --role my-role --ttl 8760h

# Override CN from CSR
dcert vault sign --csr-file server.csr --role my-role --cn override.example.com

# Sign with IP SANs
dcert vault sign --csr-file server.csr --role my-role --ip-san 10.0.0.1 --ip-san 192.168.1.1
```

## Revoke a Certificate

```bash
# Revoke by serial number
dcert vault revoke --serial "1a:2b:3c:4d:5e"

# Revoke by PEM certificate file
dcert vault revoke --cert-file server.crt

# In a script, where nobody can answer the question
dcert vault revoke --serial "1a:2b:3c:4d:5e" --yes --format json
```

## List Certificates

```bash
# List all issued certificates (serial numbers only)
dcert vault list

# Fetch and display details for each certificate
dcert vault list --show-details

# Filter by status
dcert vault list --show-details --expired-only
dcert vault list --show-details --valid-only

# Export to JSON, CSV, or Excel
dcert vault list --show-details --export certs.json
dcert vault list --show-details --export certs.csv
dcert vault list --show-details --export certs.xlsx

# JSON output
dcert vault list --show-details --format json
```

## Store in Vault KV

Store a local certificate and private key in Vault KV (v1 by default, v2 with `--kv-version 2`).

```bash
dcert vault store --cert-file server.crt --key-file server.key \
  secret/company/project/certs/www-example-com

# Use KV v2
dcert vault store --cert-file server.crt --key-file server.key \
  --kv-version 2 secret/company/project/certs/www-example-com

# Custom key names in KV
dcert vault store --cert-file server.crt --key-file server.key \
  --cert-key tls_cert --key-key tls_key \
  secret/company/project/certs/www-example-com
```

## Validate from Vault KV

Read a certificate and key from Vault KV, validate them, and display certificate details (same output as `dcert check`). Also verifies the private key matches the certificate.

```bash
dcert vault validate secret/company/project/certs/www-example-com

# Custom key names
dcert vault validate secret/company/project/certs/www-example-com \
  --cert-key tls_cert --key-key tls_key

# JSON output
dcert vault validate secret/company/project/certs/www-example-com --format json
```

## Renew a Certificate

Read an existing certificate from Vault KV, extract its CN and SANs, issue a new certificate with the same parameters, and overwrite the KV entry. Optionally override SANs or IP SANs.

```bash
dcert vault renew secret/company/project/certs/www-example-com --role my-role

# In a script: replace the stored pair without asking
dcert vault renew secret/company/project/certs/www-example-com --role my-role --yes

# Custom TTL and mount
dcert vault renew secret/company/project/certs/www-example-com \
  --role my-role --ttl 2160h --mount pki_intermediate

# Override SANs on renew
dcert vault renew secret/company/project/certs/www-example-com --role my-role \
  --san app.example.com --ip-san 10.0.0.1
```

## Permission Errors

All Vault API calls produce clear, actionable error messages on permission denial:

```
Error: Permission denied by Vault.

  Endpoint: POST vault_intermediate/issue/my-role
  Required: create capability on "vault_intermediate/issue/my-role"

  Ask your Vault administrator to add this policy to your token:
    path "vault_intermediate/issue/my-role" {
      capabilities = ["create"]
    }
```

## Full Options Reference

```
dcert vault [GLOBAL OPTIONS] <SUBCOMMAND> [OPTIONS]

Global Vault Options:
      --skip-verify              Skip TLS verification (insecure). Also: VAULT_SKIP_VERIFY=1
      --vault-cacert <PATH>      Custom CA certificate PEM file. Also: VAULT_CACERT env var
      --auth-method <METHOD>     Vault auth method [token, ldap, approle] (default: token)
      --ldap-username <USER>     LDAP username (env: DCERT_LDAP_USERNAME)
      --ldap-password <PASS>     LDAP password (env: DCERT_LDAP_PASSWORD)
      --ldap-mount <MOUNT>       LDAP auth mount (default: ldap)
      --approle-role-id <ID>     AppRole role ID (env: DCERT_APPROLE_ROLE_ID)
      --approle-secret-id <ID>   AppRole secret ID (env: DCERT_APPROLE_SECRET_ID)
      --approle-mount <MOUNT>    AppRole auth mount (default: approle)
      --debug                    Show verbose TLS and API diagnostics

dcert vault issue [OPTIONS]
      --cn <NAME>           Common Name. Omit for interactive wizard.
      --san <SAN>           Subject Alternative Names (repeatable)
      --ip-san <IP>         IP SANs (repeatable)
      --ttl <TTL>           Certificate TTL (default: 8760h)
      --role <ROLE>         Vault PKI role name
      --mount <MOUNT>       Vault PKI mount point (default: vault_intermediate)
      --output <NAME>       Output file base name (default: sanitised CN)
  -f, --format <FORMAT>     Output format [pretty, json, yaml]
      --pfx-password <PW>   Output as PFX instead of PEM (env: DCERT_CERT_PASSWORD)
      --store-path <PATH>   Store cert+key in Vault KV after issuance
      --kv-version <1|2>    Vault KV version for --store-path (default: 1)
      --force               Replace output files that exist
  -y, --yes                 Replace a secret that exists without asking

dcert vault sign [OPTIONS]
      --csr-file <FILE>     CSR PEM file. Omit for interactive wizard.
      --cn <NAME>           Override CN from CSR
      --san <SAN>           Additional SANs (repeatable)
      --ip-san <IP>         IP SANs (repeatable)
      --ttl <TTL>           Certificate TTL (default: 8760h)
      --role <ROLE>         Vault PKI role name
      --mount <MOUNT>       PKI mount point (default: vault_intermediate)
      --output <NAME>       Output file base name
  -f, --format <FORMAT>     Output format [pretty, json, yaml]
      --pfx-password <PW>   Output as PFX instead of PEM (env: DCERT_CERT_PASSWORD)
      --store-path <PATH>   Store certificate in Vault KV after signing
      --kv-version <1|2>    Vault KV version for --store-path (default: 1)
      --force               Replace output files that exist
  -y, --yes                 Replace a secret that exists without asking

dcert vault revoke [OPTIONS]
      --serial <SERIAL>     Certificate serial number (hex, colon or hyphen-separated)
      --cert-file <FILE>    PEM certificate file to revoke
      --mount <MOUNT>       PKI mount point (default: vault_intermediate)
  -y, --yes                 Revoke without asking
  -f, --format <FORMAT>     Output format [pretty, json, yaml]

dcert vault list [OPTIONS]
      --mount <MOUNT>       PKI mount point (default: vault_intermediate)
  -f, --format <FORMAT>     Output format [pretty, json, yaml]
      --show-details        Fetch details for each certificate
      --expired-only        Show only expired certificates
      --valid-only          Show only valid certificates
      --export <FILE>       Export to JSON, CSV, or XLSX file
      --force               Replace output files that exist

dcert vault store [OPTIONS] <PATH>
      --cert-file <FILE>    Local PEM certificate file (required)
      --key-file <FILE>     Local PEM private key file (required)
      --cert-key <NAME>     KV key name for certificate (default: cert)
      --key-key <NAME>      KV key name for private key (default: key)
      --kv-version <1|2>    Vault KV version (default: 1)
  -y, --yes                 Replace a secret that exists without asking
  -f, --format <FORMAT>     Output format [pretty, json, yaml]

dcert vault validate [OPTIONS] <PATH>
      --cert-key <NAME>     KV key name for certificate (default: cert)
      --key-key <NAME>      KV key name for private key (default: key)
      --kv-version <1|2>    Vault KV version (default: 1)
  -f, --format <FORMAT>     Output format [pretty, json, yaml]

dcert vault renew [OPTIONS] <PATH>
      --role <ROLE>         PKI role name for issuing new certificate
      --mount <MOUNT>       PKI mount point (default: vault_intermediate)
      --ttl <TTL>           TTL for new certificate (default: 8760h)
      --cert-key <NAME>     KV key name for certificate (default: cert)
      --key-key <NAME>      KV key name for private key (default: key)
      --kv-version <1|2>    Vault KV version (default: 1)
      --san <SAN>           Override SANs from existing cert (repeatable)
      --ip-san <IP>         Override IP SANs from existing cert (repeatable)
  -y, --yes                 Replace the stored pair without asking
  -f, --format <FORMAT>     Output format [pretty, json, yaml]
```
