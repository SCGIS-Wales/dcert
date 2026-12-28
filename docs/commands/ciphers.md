# dcert ciphers -- Cipher Suite Lookup

One table of the IANA TLS Cipher Suites registry, offline: code point, IANA
and OpenSSL names, protocol family, key exchange, authentication, encryption,
MAC, the AEAD, forward secrecy, export, NULL, anonymous and FIPS flags, the
IANA recommended or discouraged status, and whether the linked OpenSSL can
offer the suite. Every notation names the same record:

```bash
dcert ciphers explain C02F
dcert ciphers explain TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
dcert ciphers explain ECDHE-RSA-AES128-GCM-SHA256 -f json

dcert ciphers list --protocol 1.3            # TLS 1.3 suites
dcert ciphers list --offerable -f json       # what this build can offer
```

A misspelt name is an error that suggests the nearest known names.
