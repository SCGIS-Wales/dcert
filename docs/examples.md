# Examples by task

## DevOps & CI/CD

```bash
# Gate deployments on certificate health
dcert https://your-api.com --expiry-warn 14

# Check multiple endpoints
dcert https://api.example.com https://www.example.com https://admin.example.com

# Continuous monitoring
dcert --watch 300 https://your-api.com
```

## Security Auditing

```bash
# Enforce TLS 1.3 only
dcert --min-tls 1.3 https://target.com

# Full audit with extensions, fingerprints, and revocation
dcert https://site.com --fingerprint --extensions --check-revocation

# Compliance audit against CA/B Forum Baseline Requirements
dcert https://site.com --compliance

# Test specific cipher suites, named in any notation
dcert https://target.com --cipher ECDHE-RSA-AES128-GCM-SHA256 --cipher 0xC030
```

## CSR Management

```bash
# Create a CSR for a new service
dcert csr create --cn api.example.com --org "My Corp" --country GB --san DNS:api.example.com

# Create with ECDSA P-256 for modern deployments
dcert csr create --cn api.example.com --key-algo ecdsa-p256

# Create with Ed25519 (modern EdDSA, compact signatures)
dcert csr create --cn api.example.com --key-algo ed25519

# Validate before submitting to CA
dcert csr validate api-example-com.csr --format json

# Internal PKI with metadata identifiers
dcert csr create --cn app.internal.corp --ou "AppId:svc-123" --ou "Env:prod"
```

## Vault PKI Automation

```bash
# Issue a certificate from Vault PKI and store in KV
dcert vault issue --cn www.example.com --role web-server \
  --san "DNS:*.example.com" --store-path secret/certs/www-example-com

# Renew a certificate stored in Vault KV
dcert vault renew secret/certs/www-example-com --role web-server

# Validate certificates stored in Vault KV
dcert vault validate secret/certs/www-example-com

# Audit all issued certificates
dcert vault list --show-details --export audit.xlsx

# Sign a CSR through Vault PKI
dcert vault sign --csr-file server.csr --role web-server --ttl 2160h
```

## Certificate Management

```bash
# Convert PFX for web server deployment
dcert convert pfx-to-pem server.pfx --password secret --output-dir /etc/ssl

# Prepare Java keystore
dcert convert create-keystore --cert server.pem --key server-key.pem --output keystore.p12 --password changeit

# Verify key matches certificate before deployment
dcert verify-key server.pem --key server-key.pem

# Verify all cert/key pairs in a directory
dcert verify-key --dir /etc/ssl/certs

# Compare staging vs production certificates
dcert --diff https://staging.example.com https://prod.example.com

# Export and backup certificate chains
for domain in google.com github.com; do
  dcert "https://$domain" --export-pem "${domain}-chain.pem"
done
```
