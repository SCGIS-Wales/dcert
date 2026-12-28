# dcert diagnose -- TLS, mTLS, Gateway, CDN and Proxy Diagnostics

`dcert diagnose` probes a target the way `dcert check` does, then explains **why** it failed and **what** the response means. It captures the TLS handshake, the certificate chain and its trust anchor, the HTTP status, response headers and a bounded body excerpt, plus the forward-proxy `CONNECT` reply and the local proxy environment, and scores that evidence against a knowledge base of failure signatures.

```bash
# Explain a failing endpoint
dcert diagnose https://api.example.com

# Machine-readable, for a CI gate or a ticket
dcert diagnose https://api.example.com --format json

# Probe an mTLS endpoint with a client identity
dcert diagnose https://api.example.com --client-cert client.pem --client-key client.key

# Probe a specific origin behind the distribution
dcert diagnose https://api.example.com --connect-to origin.internal:8443

# Probe five times (per address) and show how the outcomes are distributed
dcert diagnose https://api.example.com --repeat 5
```

## Handshake failures before ServerHello

When the handshake fails, dcert records what crossed the wire and names what the server did, instead of repeating OpenSSL's text:

```
Error: https://api.example.com: TLS handshake failed: the server closed the TCP connection without answering the TLS ClientHello
  TCP: connected to 203.0.113.10:443 in 12 ms
  TLS: sent 1594 bytes (ClientHello, SNI api.example.com), received 0 bytes, closed by peer after 31 ms
  OpenSSL: SSL_ERROR_SSL, unexpected eof while reading, 1 queued error(s) (OpenSSL 3.5.10 1 Dec 2026)
```

The classes are a close or a reset before any answer, silence until `--read-timeout`, a TLS alert (named, and whether it came before ServerHello), a plain text answer (an HTTP response, an SSH banner or a PROXY protocol header, shown escaped), and a close partway through the handshake. `--debug` adds the received bytes in hex. Each class has knowledge base entries naming the usual causes: load balancer targets, gateway SNI routing, Apigee host aliases and PROXY protocol for a close; target health for a reset; filtering for silence; a plain HTTP port. On an AWS Network Load Balancer name (`*.elb.<region>.amazonaws.com`), separate entries add target group health, the `proxy_protocol_v2.enabled` attribute and the reset count metrics.

When the name resolves to several addresses (a load balancer resolves to one per zone), `diagnose` probes each address after a handshake failure and prints a table of address, outcome, bytes received and time. When only some addresses fail, it says which, since the cause is then the targets or zone behind them rather than the whole service. `--repeat N` (1 to 20) probes N times per address and prints the outcome distribution. In JSON the same data is in `probes`, `outcomes` and `address_split`, and the failure is in `failure` (the `error` object above) next to the `error` string.

Findings are reported earliest layer first, so the primary attribution names the hop that actually failed:

| Layer | What it covers |
|-------|----------------|
| Local proxy environment | `HTTP_PROXY` set without `HTTPS_PROXY`, unreachable proxy, TLS spoken to a plain proxy port |
| Proxy `CONNECT` | 407 authentication, 403 policy denial, 5xx upstream failure (including `X-Squid-Error`), `CONNECT` not supported, captive portal |
| TLS handshake | No common protocol version or cipher, SNI not served, incomplete chain, retired intermediates and distrusted roots; on AWS: CloudFront's default `*.cloudfront.net` certificate, incomplete chain, a CloudFront or API Gateway security policy refusing the offered TLS version, an expired certificate still served by an edge after an ACM renewal |
| Client certificate (mTLS) | Any server: client certificate required but absent (TLS 1.2 and 1.3), requested optionally and then refused at HTTP, configured but never requested, unknown CA, expired, or rejected after validation; nginx `400 No required SSL certificate was sent` and `The SSL certificate error`; CloudFront viewer mTLS specifics (OCSP, Connection Function, chain depth) when the endpoint is on AWS |
| TLS interception | Chain re-signed by a known inspection product (Zscaler, Netskope, Umbrella, FortiGate, Palo Alto, Blue Coat, Forcepoint and others), or a public hostname anchored to a private root |
| CloudFront edge | Alternate domain not configured, AWS WAF block, geo restriction, HTTP method not allowed, URL or header size limits (414, 494), missing or invalid signed URL, origin DNS failure, origin TLS failure, origin timeout, Lambda@Edge and CloudFront Functions errors, capacity, edge 503 from an edge function or the origin mTLS pause |
| API gateway | Apigee runtime faults (target TLS handshake failure, unreachable target, target timeout, unexpected EOF, policy faults), Envoy and Istio upstream errors (upstream TLS failure, connect error, no healthy upstream), and Amazon API Gateway responses told apart by `x-amzn-ErrorType` and the message: Missing Authentication Token (no matching resource, stage or mapping), Forbidden (API key, WAF, private DNS, base path mapping, disabled default endpoint), Forbidden on a mutual TLS custom domain when a client certificate was sent, AccessDenied (IAM, resource policy, Lambda authorizer), SigV4 signature errors, Unauthorized, throttling and quota (429), request too large (413), unsupported media type (415), request validation (400), internal server error and configuration errors (500), bad gateway (502), integration timeout (504), backend unavailable (503) |
| Origin | S3 access denied or missing key, any origin status forwarded by the edge, origin mTLS not enabled on the distribution |

## mTLS detection and platform scoping

dcert registers an OpenSSL certificate callback, so it knows whenever the server sends a CertificateRequest, independently of alert wording and TLS version. That matters for TLS 1.3, where a server that requires a client certificate completes the handshake and only then sends `certificate_required`: dcert reports it as **mTLS required** (exit code 6, `[mTLS REQUIRED]` banner, captured server chain) instead of an empty HTTP response. The `connection` object in JSON (and the MCP tools) carries:

| Field | Meaning |
|-------|---------|
| `client_auth` | `not_requested`, `optional` (asked, connection accepted without one), `required` (refused without one) or `presented` (asked, and the configured certificate was sent) |
| `acceptable_client_cas` | CA names the server listed in its CertificateRequest; empty when it sent none |
| `client_auth_required` | `true` for `required`, kept for existing callers |

Vendor specific advice is scoped by **platform**. Before scoring, dcert fingerprints the products on the path from headers, body, host and chain (`aws_cloudfront`, `aws_api_gateway`, `aws_nlb`, `aws`, `apigee`, `envoy`, `nginx`, `google_cloud`) and prints them as a `Platform:` line (`platforms` in JSON). CloudFront and API Gateway entries require their platform, so an mTLS refusal from Apigee hybrid, Envoy or nginx gets vendor neutral advice and no AWS links. When Apigee relays an AWS backend's `x-amzn-*` headers, the API Gateway finding is attributed to the origin. Knowledge base entries can use the same gate with a `platform` signal:

```yaml
signals:
  - type: platform
    any_of: [apigee]
    required: true
```

Each finding carries a confidence figure, the evidence that matched, remediation steps and a link to the authoritative documentation:

```
=== Diagnosis ===
PRIMARY   CloudFront could not complete TLS with the origin [cloudfront.edge.origin-tls-failure] (CloudFront edge, 95% confidence)
    CloudFront reached the origin but the TLS negotiation failed or the origin closed the
    connection. ...
    Evidence:
      - HTTP status 502
      - body contains "attempted to establish a connection with the origin, ..."
      - header x-cache: Error from cloudfront
    Next steps:
      - Probe the origin directly with dcert, using --connect-to if its DNS name differs, ...
```

Under the diagnosis, a **Context** section explains the response itself from the reference knowledge base: what the status code means for the service that produced it (and whether the edge or the origin usually generates it), what each recognised header says (`X-Cache`, `Via`, `X-Amz-Cf-Pop`, `X-Amz-Cf-Id`, `x-amzn-ErrorType`, `x-amz-apigw-id` and others), and what the canonical error sentences in the body mean. Notes are only produced when a CloudFront or API Gateway fingerprint is present, so probes of unrelated hosts stay quiet:

```
=== Context ===
  status 502 [cloudfront]
      Bad Gateway: CloudFront could not obtain a usable response from the origin. ...
      (usually generated at the edge)
  body   wasn't able to resolve the origin domain name [cloudfront]
      NonS3OriginDnsError. The origin domain does not resolve in public DNS. ...
  header X-Cache: Error from cloudfront [cloudfront]
      ... CloudFront generated the error itself; the origin did not produce this status.
```

The same `diagnosis` and `context` arrays are added to `dcert check` output in every format, so existing checks gain the explanation without changing command. Pass `--no-diagnose` to skip both.

**Related options**

| Option | Description |
|--------|-------------|
| `--body-limit <BYTES>` | Response body bytes captured for diagnostics (default 16384, 0 disables) |
| `--show-body` | Include the captured body excerpt in output even when no finding cites it |
| `--no-diagnose` | Skip the diagnostics pass entirely |
| `--kb-file <PATH>` | Merge an extra knowledge base file over the built-in one (also `DCERT_KB_FILE`) |

> The body excerpt is treated as evidence, not output: it is emitted only when a finding cites it or `--show-body` is set.
