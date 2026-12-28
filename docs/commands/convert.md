# dcert convert -- Format Conversion

Convert between certificate formats. Four modes are available. Output files are created in one step and an existing one is never replaced unless you pass `--force`.

## pfx-to-pem

Extract certificate, key, and CA chain from a PKCS12/PFX file into separate PEM files.

```bash
dcert convert pfx-to-pem server.pfx --password secret --output-dir ./certs
# Produces: ./certs/cert.pem, ./certs/key.pem, ./certs/ca.pem (if CA certs present)
```

In every `convert` command `-o` is short for `--output`, or for `--output-dir` in `pfx-to-pem`.

## pem-to-pfx

Bundle PEM certificate and private key into a PKCS12/PFX file.

```bash
dcert convert pem-to-pfx --cert server.pem --key server-key.pem --output server.pfx --password secret

# Include CA chain
dcert convert pem-to-pfx --cert server.pem --key server-key.pem --ca ca-chain.pem --output server.pfx --password secret
```

## create-keystore

Create a PKCS12 keystore from PEM certificate and key (Java-compatible since JDK 9, where PKCS12 is the default keystore type).

```bash
dcert convert create-keystore --cert server.pem --key server-key.pem --output keystore.p12 --password changeit --alias myserver

# Print a beginner primer about keystores before creating one (useful when
# handing instructions to external partners)
dcert convert create-keystore --explain --cert server.pem --key server-key.pem --output keystore.p12 --password changeit
```

`dcert` warns if the cert PEM contains only a leaf with no intermediates (Java clients usually need the full chain), or if the first cert is a CA rather than the leaf (wrong order).

To convert to JKS format if needed:

```bash
keytool -importkeystore -srckeystore keystore.p12 -srcstoretype PKCS12 -destkeystore keystore.jks -deststoretype JKS
```

## create-truststore

Create a PKCS12 truststore from CA certificate PEM files. **By default `dcert` rejects leaf (server) certificates** — a truststore should hold trust anchors (CAs), not the server's own cert. The error message points to `--allow-non-ca` if you really need to override.

```bash
# Standard truststore from CA chain
dcert convert create-truststore ca1.pem ca2.pem --output truststore.p12 --password changeit

# Beginner primer (six-line explanation of truststores + CA rotation)
dcert convert create-truststore --explain ca1.pem --output truststore.p12

# Override the leaf-rejection guard (advanced, rarely correct)
dcert convert create-truststore --allow-non-ca cert-with-leaf.pem --output truststore.p12

# Machine-readable JSON output (for scripts and the MCP layer)
dcert convert --format json create-truststore ca1.pem --output truststore.p12
```

The pretty default output prints a pre-flight table with each cert's role (`[ROOT]` / `[INTERMEDIATE]` / `[LEAF]`), expiry, and SHA-256 fingerprint, plus warnings for duplicates, expired CAs, and CA-rotation cases (two CAs with the same subject CN but different fingerprints).
