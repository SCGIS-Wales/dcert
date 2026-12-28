# dcert [check] -- Certificate Analysis (default)

Analyze TLS certificates from PEM files or HTTPS endpoints. The `check` keyword is optional -- `dcert https://example.com` and `dcert check https://example.com` are equivalent.

```bash
# Fetch and analyze certificates from HTTPS
dcert https://www.google.com

# Bare hostname (auto-prepends https://)
dcert api.example.com

# Analyze a local PEM file
dcert certificate.pem

# Read PEM data from stdin (pipe)
cat certificate.pem | dcert
echo "<base64-pem>" | base64 --decode | dcert
cat certificate.pem | dcert -

# Multiple targets
dcert https://www.google.com https://github.com cert.pem

# Pipe target names from stdin (one per line)
echo -e "https://google.com\nhttps://github.com" | dcert -

# JSON or YAML output
dcert https://example.com --format json
dcert https://example.com --format yaml

# SHA-256 fingerprints and certificate extensions
dcert https://example.com --fingerprint --extensions

# Expiry warning (exit code 1 if expiring within 30 days)
dcert https://example.com --expiry-warn 30

# OCSP revocation check
dcert https://example.com --check-revocation

# Compare certificates between two targets
dcert --diff https://staging.example.com https://prod.example.com

# Monitor certificates every 60 seconds (Ctrl+C stops after the current check)
dcert --watch 60 https://example.com

# The same for a program: one JSON document per line and pass on stdout
dcert --watch 60 --format json https://example.com

# Probe up to 16 targets at the same time (default 4); results keep the order given
dcert --jobs 16 a.example.com b.example.com c.example.com

# The JSON schema of the output
dcert check --schema

# Export certificate chain to PEM file
dcert https://www.google.com --export-pem chain.pem

# Export excluding expired certificates
dcert https://www.google.com --export-pem chain.pem --exclude-expired

# Include the chain in the output instead of a file (`pem_data` in JSON and YAML)
dcert https://www.google.com --export-pem - --format json

# STARTTLS takes a bare host, optionally with a port
dcert mail.example.com:587 --starttls smtp

# Sort by expiry date
dcert certificates.pem --sort-expiry asc

# Only show expired certificates
dcert certificates.pem --expired-only

# Compliance report (CA/B Forum Baseline Requirements)
dcert https://example.com --compliance
dcert certificate.pem --compliance

# Compliance report in JSON (for CI/CD)
dcert https://example.com --compliance --format json
```

## Root CA Trust Classification

Every `check` reports whether the certificate chain anchors to a **publicly
trusted** root CA, a **private PKI**, or is **self-signed** — answering "is this
issued by a real public CA, or a private/self-signed one?" This runs by default.

```bash
# Classification appears in the "Root CA trust" block (pretty) and the
# "root_trust" object (JSON/YAML)
dcert https://www.google.com
dcert https://example.com --format json   # see .root_trust

# Skip it (byte-stable legacy output)
dcert https://example.com --no-trust-check
```

The classification is one of:

| Classification | Meaning |
|----------------|---------|
| `publicly_trusted` | Chain verifies up to a root in the embedded **Mozilla/CCADB** root set for websites |
| `publicly_trusted_email` | Chain verifies up to a root Mozilla trusts for email (S/MIME) only, such as Sectigo Public Email Protection Root R46 or a DigiCert S/MIME root; browsers do not trust it for websites |
| `industry_pki` | Chain verifies up to the root of an industry PKI browsers do not trust, currently the **X9 Financial PKI** (DigiCert) for mutual TLS between financial institutions |
| `publicly_trusted_other` | Chain verifies up to a TLS root that **Chrome, Apple or Microsoft** trust but Mozilla does not (for example DigiCert Global Root CA, GTS Root R2, Buypass, many national CAs); `root_stores` lists which |
| `cloud_service_ca` | Chain verifies up to a cloud provider's CA for its managed services, currently the **Amazon RDS** regional CAs (RDS, Aurora, DocumentDB, Neptune) |
| `private_pki` | Chain terminates in a private root CA that belongs to none of these programs |
| `self_signed` | A single self-signed certificate, not issued by any CA |
| `incomplete` | Chain neither reaches a public root nor presents a self-signed root (an issuer is missing) — try `--resolve-issuers` |

**How "publicly trusted" is defined.** The authoritative source is the
Mozilla/CCADB root set, embedded at build time via the `webpki-root-certs`
crate. CCADB is the shared database behind the Mozilla, Microsoft, Apple and
Google root programs, so DigiCert, Amazon/AWS, Google Trust Services, Microsoft
and Apple public TLS roots, GlobalSign, Sectigo, Let's Encrypt, etc. are all
included. Classification is a **local cryptographic verification** — no network
is used — so it stays fast across 50+ certificates with no per-host timeouts. A
private root that merely shares a Distinguished Name with a public one cannot
produce a false positive, because the signature must validate against an
embedded public key. Certificate expiry is ignored for this verdict (dcert
reports expiry separately).

Each certificate that is itself a recognized public root carries an
`is_public_root: true` attribute in JSON/YAML (usually absent, since servers
don't send the root).

**Trust programs beyond the website roots.** `webpki-root-certs` contains only
the roots Mozilla trusts for websites, so dcert also embeds the 52 roots Mozilla
trusts for email only (from NSS `certdata.txt`), the TLS roots of the Chrome,
Apple and Microsoft stores that Mozilla does not include (from CCADB, under
CDLA-Permissive-2.0, see `src/trust_anchors/NOTICE`), the Amazon RDS CA bundle,
and the X9 Financial PKI roots and intermediates, each checked against its
published SHA-256
(`scripts/trust_anchors.yaml`). They are matched by the same signature check,
never by name, and only for this classification: dcert does not trust them
when it verifies a TLS connection. JSON and YAML report the program:

| Field | Meaning |
|-------|---------|
| `trust_program` | `mozilla_tls`, `other_root_stores`, `mozilla_email`, `x9_financial` or `aws_rds` |
| `root_stores` | The TLS root stores that trust this anchor for this leaf: `mozilla`, `chrome`, `apple`, `microsoft` (from CCADB; a store's distrust-after date removes it for later leaves) |
| `store_notes` | A store limit that excludes this leaf, for example "chrome distrusts certificates from this root issued after 2025-10-31" |
| `service_hint` | For a private chain from a cloud provider's per-instance CA (currently Google Cloud SQL): which service it is and how to fetch its CA |
| `operator` | Who operates the program |
| `purpose` | `server_auth`, `email` or `industry_mtls` |
| `preproduction` | `true` for an X9 test (UAT) root |
| `purpose_note` | The leaf's EKU does not fit the root, for example a client authentication certificate under a website root (public TLS becomes serverAuth only: Sectigo stops issuing clientAuth on 10 February 2027, Chrome requires serverAuth only certificates from 15 March 2027) |

`publicly_trusted` stays `true` only for website roots. `--compliance` applies
the CA/Browser Forum rules (validity limit, Certificate Transparency, serverAuth)
in full only to website chains; for X9 and email-only chains they are advisory.
To verify a connection to an X9 endpoint, pass DigiCert's X9 roots with
`--ca-cert`.

**Optional network probe (`--resolve-issuers`).** For `incomplete` or
`private_pki` results you can follow the certificate's AIA "CA Issuers" URLs to
fetch missing issuer certificates — completing the chain (which can flip an
`incomplete` result to `publicly_trusted`) and confirming whether a private CA
backend is reachable (`private_backend_reachable`). It is **off by default**.

```bash
# Complete a chain whose server omitted the intermediate
dcert https://example.com --resolve-issuers

# Keep the timeout short when probing many private CAs
dcert - --resolve-issuers --issuer-timeout 2 < hosts.txt
```

`--resolve-issuers` honours the standard forward-proxy environment variables
(`http_proxy`/`https_proxy`/`no_proxy`, see [Proxy and Timeout
Configuration](../mcp-server.md#proxy-and-timeout-configuration)) and uses the short
`--issuer-timeout` (default 2s) so large batches fail fast. Unlike the OCSP
path, it intentionally **does not block private/internal IPs** — private-PKI AIA
endpoints legitimately live on internal hosts, which is exactly what this flag
exists to reach. It is gated behind this explicit opt-in.

**Refreshing the public root set.** `--refresh-public-roots` fetches the latest
Mozilla/CCADB bundle from `https://curl.se/ca/cacert.pem` (over the proxy layer)
and unions it into the embedded set for that run, so coverage can stay current
between releases.

## TLS Options

```bash
# Require TLS 1.3
dcert --min-tls 1.3 https://example.com

# Force TLS 1.2 only
dcert --min-tls 1.2 --max-tls 1.2 https://example.com

# Probe a legacy server: TLS 1.0 and 1.1 are deprecated (RFC 8996) and only
# offered with --allow-legacy-tls, which drops OpenSSL to security level 0
# for this handshake and prints a warning
dcert https://legacy.example.com --allow-legacy-tls
dcert https://legacy.example.com --allow-legacy-tls --min-tls 1.1 --max-tls 1.1

# Offer exactly these suites, in any notation (IANA name, OpenSSL name or
# code point); TLS 1.2 and TLS 1.3 suites may be mixed
dcert https://example.com --cipher 0xC02F --cipher TLS_AES_128_GCM_SHA256
dcert https://example.com --cipher ECDHE-RSA-AES256-GCM-SHA384   # TLS 1.2 only

# Raw OpenSSL cipher strings, passed as is
dcert --cipher-list "ECDHE+AESGCM:CHACHA20" --max-tls 1.2 https://example.com
dcert --cipher-suites "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256" https://example.com

# Post quantum key exchange (RFC 10024 hybrids, OpenSSL 3.5+ on the dcert host).
# Every check reports the negotiated group and classifies it; --pq-probe adds a
# second handshake that offers only the hybrids to answer "does the server
# support post quantum key agreement?" whatever the default handshake chose.
dcert https://example.com --pq-probe
dcert https://example.com --groups "X25519MLKEM768:X25519"
dcert https://example.com --tls-profile modern        # TLS 1.3 only, X25519MLKEM768 first
dcert --version                                       # names the linked OpenSSL and its PQ capability

# HTTP/2 ALPN negotiation
dcert --http-protocol http2 https://example.com

# SNI override
dcert https://10.0.0.1 --sni api.example.com

# Connection overrides — change where dcert dials without changing what it
# validates. Keep the hostname in the URL: it is still used for SNI, the Host
# header and certificate validation. Useful for probing one backend behind a
# load balancer, or a host that does not resolve from here.

# Pin a host/port to an IP address, like curl --resolve.
dcert https://api.example.com --resolve api.example.com:443:10.0.0.5

# Several addresses, tried in order; '*' matches any host on that port.
dcert https://api.example.com --resolve 'api.example.com:443:10.0.0.5,10.0.0.6'
dcert https://api.example.com --resolve '*:443:10.0.0.5'

# Redirect to a different hostname and/or port, like curl --connect-to.
dcert https://api.example.com --connect-to api.example.com:443:origin.internal:8443

# The short form dials one IP for every target.
dcert https://api.example.com --connect-to 10.0.0.5

# Both flags are repeatable and the first matching entry wins.

# Forward proxy for this run only, overriding HTTPS_PROXY/HTTP_PROXY.
dcert https://api.example.com --proxy http://proxy.corp:3128

# Bypass the proxy for specific hosts, or entirely.
dcert https://api.example.com --proxy http://proxy.corp:3128 --noproxy internal.corp
dcert https://api.example.com --noproxy '*'

# Note: --resolve/--connect-to always bypass the proxy — they exist to reach one
# specific endpoint, and going via a proxy would hand that choice back to it.
# The proxy is spoken to in plaintext HTTP CONNECT, so only http:// proxy URLs
# are accepted; an https:// proxy is refused with an explanation.

# Skip TLS verification (self-signed certs)
dcert https://localhost:8443 --no-verify

# Inspect the certificate of a STARTTLS service (SMTP/IMAP/POP3/FTP)
dcert mail.example.com:587 --starttls smtp
dcert imap.example.com:143 --starttls imap

# The negotiated cipher suite is reported in every notation by default
# (pretty: "ECDHE-RSA-AES128-GCM-SHA256 (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 0xC02F)";
# JSON/YAML: tls_cipher {openssl, iana, code_point, protocol, forward_secrecy, aead}).
# --cipher-notation iana or openssl reports that name alone, in every format.
dcert https://example.com --cipher-notation iana
```

## mTLS (Mutual TLS)

```bash
# Client certificate with PEM files
dcert https://api.internal.com --client-cert client.pem --client-key client-key.pem

# Client certificate with PKCS12/PFX
dcert https://api.internal.com --pkcs12 client.pfx --cert-password secret

# Custom CA bundle (overrides system CAs)
dcert https://internal.server --ca-cert corporate-ca.pem

# Combine mTLS with custom CA
dcert https://api.internal.com --client-cert client.pem --client-key client-key.pem --ca-cert corporate-ca.pem
```

**When the server demands a client certificate and you didn't supply one:**

```text
[mTLS REQUIRED] This server requires client certificate authentication.
  Re-run with --client-cert <pem> --client-key <pem>  or  --pkcs12 <p12> --cert-password ...
  The server's certificate chain is shown below for reference.
```

`dcert` detects the `tlsv13 alert certificate required` (and the equivalent legacy alerts), captures the server's certificate chain from inside the TLS handshake — so you can still inspect the server identity even though the handshake aborted — and exits with code `6`.

## HTTP Options

```bash
# Custom headers and method
dcert https://api.example.com --method POST --header "Authorization:Bearer token"

# POST with inline data
dcert https://api.example.com -d '{"key":"value"}' --header "Content-Type:application/json"

# POST with data from file
dcert https://api.example.com --data-file body.json

# Custom timeout
dcert https://slow-server.example.com --timeout 30 --read-timeout 15
```

## Full Options Reference

```
dcert [check] [OPTIONS] [TARGETS]...

Arguments:
  [TARGETS]...                         PEM file(s), HTTPS URL(s), bare hostnames, or '-' for stdin
                                       Omit targets to read PEM data from a pipe

Options:
  -f, --format <FORMAT>                Output format [pretty, json, yaml] (default: pretty)
      --expired-only                   Show only expired certificates
      --export-pem <PATH|->            Export fetched PEM chain to a file, or - for the output
      --force                          Replace the --export-pem file when it exists
      --exclude-expired                Exclude expired certs from export
      --sort-expiry <ORDER>            Sort by expiry [asc, desc]
      --method <METHOD>                HTTP method [get, post, head, options] (default: get)
      --header <KEY:VALUE>             Custom HTTP headers (repeatable)
      --headers-file <FILE>            Headers from a file, one Key: Value per line (keeps tokens off the process list)
  -d, --data <DATA>                    Request body (implies POST)
      --data-file <FILE>               Request body from file (implies POST)
      --http-protocol <PROTO>          HTTP protocol [http1-1, http2] (default: http1-1)
      --min-tls <VERSION>              Minimum TLS version [1.0, 1.1, 1.2, 1.3] (1.0 and 1.1 need
                                       --allow-legacy-tls)
      --max-tls <VERSION>              Maximum TLS version [1.0, 1.1, 1.2, 1.3]
      --allow-legacy-tls               Offer TLS 1.0 and 1.1 (RFC 8996 deprecated) at OpenSSL
                                       security level 0; the floor becomes 1.0 unless --min-tls is set
      --cipher <SUITE>                 Offer only this suite, in any notation (IANA, OpenSSL,
                                       0xC02F, C02F, 0xC0,0x2F); repeatable, TLS 1.2 and 1.3 mixed
      --cipher-list <STRING>           Allowed TLS 1.2 ciphers (OpenSSL format, passed as is)
      --cipher-suites <SUITES>         Allowed TLS 1.3 cipher suites (colon-separated, passed as is)
      --cipher-notation <NOTATION>     Report the negotiated suite as [all, iana, openssl]
                                       (default: all; --ciphers is accepted as an alias)
      --groups <GROUPS>                Key exchange groups to offer (OpenSSL group list, e.g.
                                       X25519MLKEM768:X25519; ML-KEM needs OpenSSL 3.5+)
      --tls-profile <PROFILE>          Mozilla client profile [modern, intermediate]
      --pq-probe                       Second handshake offering only the RFC 10024 hybrid
                                       post quantum groups; reports supported / not supported
      --starttls <PROTOCOL>            Upgrade a plaintext connection before TLS
                                       [smtp, imap, pop3, ftp]
      --no-verify                      Disable TLS verification (insecure)
      --timeout <SECONDS>              Connection timeout (default: 10)
      --read-timeout <SECONDS>         Read timeout per read (default: 5); --timeout + --read-timeout also bounds the whole probe
      --sni <HOSTNAME>                 Override SNI hostname
      --resolve <HOST:PORT:ADDRESS>    Pin HOST:PORT to an IP instead of using DNS
                                       (like curl --resolve; repeatable)
      --connect-to <IP|H1:P1:H2:P2>    Redirect the connection to another host/IP
                                       (like curl --connect-to; repeatable)
      --proxy <URL>                    Forward proxy, overrides HTTPS_PROXY/HTTP_PROXY
                                       [env: DCERT_PROXY]
      --noproxy <LIST>                 Hosts bypassing the proxy, overrides NO_PROXY;
                                       '*' bypasses all [env: DCERT_NOPROXY]
      --fingerprint                    Show SHA-256 fingerprints
      --extensions                     Show certificate extensions
      --expiry-warn <DAYS>             Warn if expiring within N days (exit code 1)
      --diff                           Compare certificates between two targets
      --watch <SECONDS>                Re-check at interval
      --jobs <N>                       Targets probed at the same time, 1 to 16 (default: 4)
      --schema                         Print the JSON schema of the output and exit
      --compliance                      Run compliance checks (CA/B Forum, DigiCert, X9)
      --check-revocation               Check OCSP revocation status
      --no-trust-check                 Skip root-CA trust classification (on by default)
      --resolve-issuers                Follow AIA "CA Issuers" URLs over the network to
                                       complete a chain / probe a private CA backend (off by default)
      --issuer-timeout <SECONDS>       Short timeout for issuer/refresh fetches (default: 2)
      --refresh-public-roots           Refresh the embedded Mozilla/CCADB root set from
                                       https://curl.se/ca/cacert.pem for this run
      --debug                          Verbose OSI-layer diagnostics on stderr
      --client-cert <PATH>             Client certificate PEM for mTLS
      --client-key <PATH>              Client private key PEM for mTLS
      --pkcs12 <PATH>                  PKCS12/PFX file for mTLS (alternative to --client-cert/--client-key)
      --cert-password <PASS>           PKCS12 password (env: DCERT_CERT_PASSWORD)
      --ca-cert <PATH>                 Custom CA bundle PEM (overrides system CAs)
      --color <WHEN>                   Colour [auto, always, never] (default: auto)
  -q, --quiet                          Silence notes and warnings on stderr
  -h, --help                           Print help
  -V, --version                        Print version
```

## Targets

`check` may be left out when the first argument can only be a target: an existing file, a URL, `-`, or a name with a dot, a port or a path separator. A single word such as `myhost` needs the command (`dcert check myhost`), so that a mistyped command is reported and never probed as a host.

A target that ends like a certificate or key file (`.pem`, `.crt`, `.cer`, `.der`, `.key`, `.csr`, `.p12`, `.pfx`) or holds a path separator, and does not exist, is reported as a missing file.

## Watch output

With `--format json` every pass is one line on stdout:

```json
{"iteration":2,"at":"2026-12-28T10:00:00Z","changed":["https://example.com"],"results":[{"target":"https://example.com","certificates":[]}],"failures":[]}
```

`changed` names the targets whose certificates differ from the previous pass. In YAML each pass is a document that starts with `---`. Banners go to stderr in every format.

## Exit codes and failure records

The codes are in the [README](../../../../README.md#exit-codes). With several targets, or several problems, the highest code wins. `--watch` ends with the code of its last pass.

A target that fails outright (exit code 2) still has a record. With `--format json` or `yaml`, dcert prints it on stdout and writes nothing to stderr; pretty output keeps the `Error:` line and its detail block on stderr. Several targets give one document keyed by target, with a failure record in place of the certificates:

```json
{
  "target": "https://api.example.com",
  "error": {
    "class": "closed_before_server_hello",
    "message": "TLS handshake failed: the server closed the TCP connection without answering the TLS ClientHello",
    "tcp": { "peer": "203.0.113.10:443", "connect_ms": 12 },
    "tls": { "bytes_sent": 1594, "bytes_received": 0, "client_hello_sent": true, "first_byte_ms": null, "ended_ms": 31, "last_read": "eof" },
    "sni": "api.example.com",
    "openssl": { "code": "SSL_ERROR_SSL", "io_error": null, "stack": [], "raw": "...", "version": "OpenSSL 3.5.10 1 Dec 2026" }
  },
  "diagnosis": []
}
```

`class` is one of `closed_before_server_hello`, `reset_before_server_hello`, `no_server_response`, `alert_received` (with `level`, `description`, `name` and `before_server_hello`), `not_tls` (with `preview` and `looks_like`), `closed_mid_handshake` or `other` (any other failure, which has only `message`). `diagnosis` holds the knowledge base findings when diagnostics are on.
