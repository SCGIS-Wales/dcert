# dcert csr -- CSR Creation & Validation

Create PKCS#10 Certificate Signing Requests (CSRs) and validate existing CSRs for compliance with CA/B Forum Baseline Requirements, DigiCert, and X9 standards.

## Create a CSR

```bash
# RSA 4096 (default) — guided interactive mode (omit --cn)
dcert csr create

# RSA 4096 with subject fields
dcert csr create --cn api.example.com --org "My Corp" --country GB

# ECDSA P-256 (recommended modern) with multiple SANs
dcert csr create --cn www.example.com --key-algo ecdsa-p256 \
  --san DNS:www.example.com --san DNS:example.com --san IP:10.0.0.1

# Encrypted private key
dcert csr create --cn secure.example.com --encrypt-key --key-password "$(read -sp 'Password: ' p && echo $p)"

# Custom output paths and JSON output
dcert csr create --cn api.example.com --csr-out api.csr --key-out api.key --format json

# OU metadata identifiers (for internal/private PKI)
dcert csr create --cn app.internal.corp --ou "AppId:my-service-123" --ou "Team:Platform"
```

Output files are created in one step and an existing one is never replaced unless you pass `--force`. The command checks both paths before it generates a key.

## Validate a CSR

```bash
# Pretty compliance report
dcert csr validate my-cert.csr

# JSON output (for CI/CD pipelines)
dcert csr validate my-cert.csr --format json

# Treat warnings as errors (--strict is a deprecated alias)
dcert csr validate my-cert.csr --warnings-as-errors
```

## Key Algorithm Options

| Algorithm | Flag | Description |
|-----------|------|-------------|
| RSA 4096 | `--key-algo rsa-4096` | Default. Strong, widely compatible. |
| RSA 2048 | `--key-algo rsa-2048` | Minimum accepted by CAs. |
| ECDSA P-256 | `--key-algo ecdsa-p256` | Recommended modern choice. Faster, equivalent to RSA 3072. |
| ECDSA P-384 | `--key-algo ecdsa-p384` | High-security requirements. |
| Ed25519 | `--key-algo ed25519` | Modern EdDSA. Compact signatures, high performance. Requires OpenSSL 3.x. |

## Compliance Checks

The validator checks against CA/B Forum Baseline Requirements, DigiCert, and X9 standards:

- **Key size**: Minimum RSA 2048-bit / ECDSA P-256
- **Signature algorithm**: SHA-256+ required, SHA-1 rejected
- **Subject Alternative Names**: Required for all modern certificates
- **OU deprecation**: Warning for publicly-trusted CAs (CA/B Forum Ballot SC47v2, Sep 2022)
- **Country code**: ISO 3166-1 alpha-2 validation
- **CN in SAN**: CN should be included in SANs per RFC 6125

## Full Options Reference

```
dcert csr create [OPTIONS]

Options:
      --cn <NAME>          Common Name (FQDN). Omit for interactive mode.
      --org <NAME>         Organization (O)
      --ou <NAME>          Organizational Unit (repeatable, supports metadata e.g., "AppId:xxx")
      --country <CODE>     Two-letter country code (e.g., GB, US)
      --state <NAME>       State or province (ST)
      --locality <NAME>    City or locality (L)
      --email <EMAIL>      Email address
      --san <TYPE:VALUE>   Subject Alternative Name (repeatable, e.g., DNS:www.example.com, IP:10.0.0.1)
      --key-algo <ALGO>    Key algorithm [rsa-4096, rsa-2048, ecdsa-p256, ecdsa-p384, ed25519] (default: rsa-4096)
      --encrypt-key        Encrypt the private key (AES-256-CBC, PKCS#8)
      --key-password <PW>  Password for key encryption (env: DCERT_KEY_PASSWORD)
      --csr-out <FILE>     Output CSR file path (default: <cn>.csr)
      --key-out <FILE>     Output key file path (default: <cn>.key)
      --force              Replace output files that exist
  -f, --format <FORMAT>    Output format [pretty, json, yaml] (default: pretty)

dcert csr validate [OPTIONS] <CSR_FILE>

Arguments:
  <CSR_FILE>              PEM-encoded CSR file to validate

Options:
      --warnings-as-errors  Treat warnings as errors (alias: --strict)
  -f, --format <FORMAT>   Output format [pretty, json, yaml] (default: pretty)
```
