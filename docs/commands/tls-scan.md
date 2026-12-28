# dcert tls-scan -- Version, Cipher and Group Enumeration

Asks the server, one handshake at a time, what it accepts: each protocol
version on its own, then every cipher suite the linked OpenSSL can offer for
each accepted version, then each key exchange group (post quantum hybrids,
pure ML-KEM, classical curves and finite field groups) at the newest
accepted version. Each handshake records the suite in every notation, the
group, the leaf key type (`RSA 2048`, `EC prime256v1`) and the alert on
rejection, so a server with RSA and ECDSA certificates shows which suites
each key serves.

```bash
dcert tls-scan example.com
dcert tls-scan example.com -f json --max-handshakes 300
dcert tls-scan legacy.example.com --allow-legacy-tls        # adds TLS 1.0 and 1.1
dcert tls-scan mail.example.com:587 --starttls smtp
dcert tls-scan api.example.com --resolve api.example.com:443:10.0.0.5
```

Handshakes run four at a time and stop at `--max-handshakes` (default 120);
the report says when the budget ran out. Certificate verification is
skipped, since the question is what the server negotiates. The exit code is
0 when at least one version was accepted and 2 when none was.
