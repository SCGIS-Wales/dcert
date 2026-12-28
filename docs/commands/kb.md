# dcert kb -- Diagnostics and Reference Knowledge Bases

dcert ships two knowledge bases, both data rather than code, compiled from the AWS documentation and the AWS Knowledge Center (every page consulted is listed in [kb/SOURCES.md](../../kb/SOURCES.md)):

- **Diagnostics** (`kb/diagnostics.yaml`): failure signatures scored against the evidence of a probe. A versioned YAML catalogue embedded at build time and extendable at runtime, so a team can add its own signatures without waiting for a release.
- **Reference** (`kb/reference.yaml`): what CloudFront and API Gateway responses mean. Every status code each service returns with its causes and checks, every response header they add or rewrite (including the `CloudFront-Viewer-*` and mTLS headers), the canonical error sentences of their error pages, all 167 CloudFront and 33 API Gateway control plane exceptions and gateway response types, and longer topics on viewer mTLS (required, optional and passthrough modes, trust stores, OCSP and Connection Functions), origin mTLS, security policies and ciphers, error caching, limits, signed URLs, S3 origins, API Gateway mutual TLS, endpoint types and private APIs.

```bash
dcert kb list                                   # every diagnostics entry: id, layer, title
dcert kb show cloudfront.edge.waf-blocked       # one entry in full
dcert kb validate my-entries.yaml               # schema, unique ids, regex check
dcert kb schema > schema.json                   # JSON schema for diagnostics files
dcert kb schema --reference > reference.json    # JSON schema for the reference base

dcert kb explain 502                            # what a 502 means on CloudFront and on API Gateway
dcert kb explain x-cache                        # a header and the meaning of each value
dcert kb explain x-amzn-errortype               # the API Gateway error type table
dcert kb explain InvalidViewerCertificate       # a control plane exception
dcert kb explain passthrough                    # topics: viewer mTLS modes, origin mTLS, truststore, limits...
dcert kb explain 403 --service api_gateway      # restrict to one service; --format json for tooling
dcert kb topics                                 # what can be looked up, per service

# Use extra diagnostics entries for a single run, or export DCERT_KB_FILE
dcert diagnose https://api.example.com --kb-file my-entries.yaml
```

An entry declares weighted signals over the captured evidence, the root cause, remediation steps and references. An entry whose `id` matches a built-in one replaces it:

```yaml
version: 1
entries:
  - id: org.edge.custom-block-page
    title: Blocked by the corporate edge
    layer: edge_http
    category: cloudfront
    weight: 0.95
    signals:
      - type: status
        codes: [403]
        required: true
      - type: body
        pattern: '(?i)blocked by acme security'
        required: true
        weight: 3
    root_cause: >
      The corporate edge returned its block page rather than forwarding the request.
    remediation:
      - Raise a request to allow list the destination.
    references:
      - https://intranet.example.com/edge-policy
```
