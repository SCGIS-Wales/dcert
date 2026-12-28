# Features by Topic

## Certificate Analysis

Decode X.509 certificates from PEM files, HTTPS endpoints, bare hostnames, or piped stdin: subject, issuer, serial number, validity window, SANs, expiry status. Reads PEM data automatically when piped (e.g. `cat cert.pem | dcert`).

## Certificate Extensions and Fingerprints

SHA-256 fingerprints (`--fingerprint`), key usage, extended key usage, basic constraints, authority info access, signature algorithm, public key info, SCT count (`--extensions`).

## TLS Debugging

Protocol version, cipher suite, key exchange group, ALPN negotiation, certificate transparency, verification result, and per-certificate chain validation detail. Network latency measurements for DNS resolution, TCP connect (Layer 4), and TLS+HTTP (Layer 7). Enable `--debug` for full OSI-layer diagnostics.

## Post Quantum Key Exchange

Every connection reports the negotiated key exchange group (`tls_key_exchange_group`, for example `X25519MLKEM768` or `X25519`) and classifies it (`key_exchange_class`: `hybrid_pq`, `pure_pq`, `obsolete_pq`, `classical` or `unknown`). Hybrid key agreement is standardised in RFC 10024 (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`); the pre standard `X25519Kyber768Draft00` is flagged as obsolete. `--pq-probe` runs a second handshake offering only the RFC 10024 hybrids and reports `supported`, `not_supported` or `not_testable`. `--groups` sets the offered group list and `--tls-profile modern|intermediate` applies the Mozilla configurator v6 client profiles with `X25519MLKEM768` first. Negotiating ML-KEM needs OpenSSL 3.5 or later on the dcert host (Ubuntu 26.04, Debian trixie, Homebrew, the Windows build and the Docker image all qualify; build with `cargo build --features vendored` elsewhere). The Linux release binary keeps the Ubuntu 22.04 glibc floor and is built against OpenSSL 3.0 headers; it looks up `SSL_get0_group_name` in the loaded libssl at run time, so on an OpenSSL 3.5 host (including the Docker image) it still names ML-KEM groups and `--pq-probe` reports correctly. `dcert --version` names the loaded OpenSSL, whether post quantum key exchange is available, and the build headers when they differ. The compliance report recognises ML-DSA and SLH-DSA certificates and notes the NIST IR 8547 timeline for RSA and ECDSA.

## Mutual TLS (mTLS)

Client certificate authentication via PEM (`--client-cert` + `--client-key`) or PKCS12/PFX (`--pkcs12` + `--cert-password`). Custom CA bundle support (`--ca-cert`) for corporate/internal PKI.

## CSR Creation & Validation

Create PKCS#10 Certificate Signing Requests with guided interactive mode or CLI flags (`dcert csr create`). Supports RSA 4096 (default), RSA 2048, ECDSA P-256 (recommended), ECDSA P-384, and Ed25519 (modern EdDSA). Optional AES-256-CBC key encryption. Validate existing CSRs for compliance with CA/B Forum, DigiCert, and X9 standards (`dcert csr validate`). OU metadata identifiers (e.g., `AppId:my-service`) supported for internal PKI.

## Certificate Compliance

Run compliance checks against the CA/B Forum Baseline Requirements, DigiCert, and X9 standards (`--compliance`). Checks key size, signature algorithm, validity period, revocation pointers, Subject Alternative Names, Certificate Transparency (SCTs), Extended Key Usage, and Basic Constraints. Returns findings with severity levels (Error, Warning, Info) and an overall COMPLIANT/NON-COMPLIANT status. Available in pretty, JSON, and YAML formats. Each finding names the ballot or policy it comes from so it can be looked up.

- **Validity period** (ballot SC-081v3). The maximum validity of a subscriber (leaf) certificate depends on its notBefore date: 398 days when issued before 2026-03-15, 200 days from 2026-03-15, 100 days from 2027-03-15 and 47 days from 2029-03-15. Exceeding the limit is an Error for leaf certificates from publicly trusted CAs. CA certificates are exempt. When the chain looks privately issued (a self signed leaf, or a chain ending in a self signed root that is not in the public root set) the finding is downgraded to a Warning, because the limit binds public CAs and dcert cannot see the root trust verdict from inside the compliance engine; when the server omits its root, the chain is treated as public.
- **Revocation** (ballot SC-063v4). Short lived certificates (at most 10 days if issued before 2026-03-15, at most 7 days from that date) are exempt from revocation checking and get an Info finding. Any other leaf must carry a CRL distribution point (mandatory since 2024-03-15), so a missing one is a Warning; a missing OCSP URL is only Info when a CRL is present, because OCSP became optional on the same date. Requires `--extensions`.
- **Signature algorithm**. SHA-1 with RSA, ECDSA or DSA, MD5 and MD2 are Errors (ballot SC-097 sunsets every remaining use of SHA-1 in certificates and CRLs in 2026). SHA-2 families, RSA-PSS, Ed25519 and Ed448 are compliant. ML-DSA-44/65/87 (FIPS 204, RFC 9881) and the SLH-DSA parameter sets (FIPS 205) are reported as post quantum signatures.
- **Public key**. RSA below 2048 bits and EC below 256 bits are Errors; RSA 2048 is a Warning. ML-DSA, ML-KEM, SLH-DSA and EdDSA keys are named (an ML-DSA key is reported as `ML-DSA-65`, not as an OID). A leaf with an RSA or ECDSA key gets one Info note that NIST IR 8547 (draft) deprecates these after 2030 and disallows them after 2035.
- **Extended Key Usage**. serverAuth is required. clientAuth alongside serverAuth on a leaf is a Warning: the Chrome Root Program policy requires serverAuth only leaf certificates from publicly trusted CAs (Google Trust Services stopped issuing clientAuth in April 2026, Let's Encrypt removed it in February 2026 and retired the tlsclient profile in July 2026); mTLS client identities should come from a private CA.

## Key-Certificate Matching

Verify private key matches a certificate (`dcert verify-key`). Supports RSA and EC keys against PEM files or live HTTPS endpoints. Auto-discovers matching `.crt`/`.pem` + `.key` pairs in a directory when run without arguments.

## PFX/PEM Conversion

Convert PKCS12/PFX to separate PEM files or bundle PEM cert + key into PFX (`dcert convert pfx-to-pem`, `dcert convert pem-to-pfx`).

## Java KeyStore and TrustStore

Create PKCS12 keystores and truststores compatible with Java JDK 9+ (`dcert convert create-keystore`, `dcert convert create-truststore`).

## OCSP Revocation Checking

Query the certificate's OCSP responder to verify revocation status (`--check-revocation`).

## Expiry Monitoring

Configurable threshold warnings (`--expiry-warn N`) with machine-readable exit codes. Continuous monitoring with `--watch`.

## Certificate Comparison

Side-by-side diff of certificates between two targets (`--diff`).

## Certificate Export

Save fetched certificate chains as PEM files (`--export-pem`), with optional filtering of expired certificates (`--exclude-expired`).

## Vault PKI Integration

Issue, sign, revoke, list, and renew TLS certificates via HashiCorp Vault's PKI Secrets Engine (`dcert vault`). Store and validate certificates in Vault KV v1 or v2 (`--kv-version`). Interactive wizard mode for guided certificate issuance. Full chain assembly from Vault root and intermediate CAs. Export certificate lists to JSON, CSV, or Excel (`.xlsx`). SAN and IP SAN support across all certificate operations. Role inference from Vault token policies. Clear, actionable permission error messages with Vault policy hints.
