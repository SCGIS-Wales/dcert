# dcert policy -- TLS Security Policy Catalogue

A catalogue of named TLS security policies, generated from the published
pages: every Application and Network Load Balancer `ELBSecurityPolicy-*`
(including the thirteen post quantum policies), the CloudFront viewer
policies, the API Gateway policies for Regional, private and edge-optimized
endpoints, and Mozilla's modern and intermediate configurations. Each entry
lists protocols, TLS 1.3 suites and TLS 1.2 ciphers (by IANA name), the key
exchange groups where the provider names them, FIPS and post quantum flags,
where the provider applies it by default, and the source page with its
retrieval date.

```bash
dcert policy list --provider aws_alb
dcert policy show ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 --provider aws_alb
dcert policy show TLSv1.2_2021 -f json
dcert policy schema > tls_policies.schema.json
```

ALB and NLB publish policies of the same names; `show` lists every match
unless `--provider` picks one. API Gateway's edge-optimized `TLS_1_0` and
`TLS_1_2` differ from the Regional ones and are catalogued as `TLS_1_0/edge`
and `TLS_1_2/edge`. Sources are listed in `kb/SOURCES.md`.

## Testing an endpoint against a policy

`dcert policy test` answers "does this endpoint behave exactly like policy
X?" with bounded handshakes, four at a time:

1. Discovery: the default handshake and two more offering only RSA or only
   ECDSA suites, to learn which certificate key types the listener holds.
2. Each protocol version alone: accepted exactly when the policy lists it.
3. Each TLS 1.2 cipher of the policy alone: accepted, with that cipher
   negotiated. Every other catalogued TLS 1.2 cipher: refused.
4. Each TLS 1.3 suite of the policy alone: accepted. Every other suite the
   linked OpenSSL implements: refused.
5. Each group of the policy alone, `X25519` alone for post quantum policies
   (the classical fallback), and the RFC 10024 hybrids alone for the others
   (refused).

Each check is `pass`, `fail`, `not_testable` (ML-KEM groups on OpenSSL older
than 3.5, TLS 1.0 and 1.1 without `--allow-legacy-tls`) or `not_applicable`
(an ECDSA cipher on a listener with only an RSA certificate). The verdict is
`conformant`, `non_conformant` (deviations listed first, suites in every
notation) or `inconclusive`.

```bash
dcert policy test alb.example.com --policy ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09
dcert policy test alb.example.com --policy ELBSecurityPolicy-TLS13-1-3-PQ-2025-09 --versions 1.3 -f json
dcert policy test alb.example.com --identify            # rank every catalogued policy
dcert policy test old.example.com --policy ELBSecurityPolicy-2016-08 --allow-legacy-tls --strict
```

Exit codes: 0 conformant (or inconclusive without `--strict`), 9 non
conformant, 10 inconclusive with `--strict`, 2 when no version is accepted.
STARTTLS, `--resolve`, `--connect-to`, proxies, timeouts and the mTLS client
certificate flags apply to every handshake.
