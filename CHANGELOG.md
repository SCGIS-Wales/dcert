# Changelog

All notable changes to dcert are recorded here, in the [Keep a
Changelog](https://keepachangelog.com/en/1.1.0/) layout. Every pull request adds
one line under `Unreleased`, in the section for its type. When a merge to
`main` cuts a release, the release job moves the `Unreleased` entries under a
heading for the new version in its version bump commit. Changes that ship
nothing (documentation, plans) do not cut a release and wait under
`Unreleased` for the next one.

## Unreleased

## 5.0.0 (2026-12-28)

### Breaking

- Commands that write files (`csr create`, `convert`, `vault issue`, `vault sign`,
  `vault list --export`, `check --export-pem`) no longer replace an existing file. Pass
  `--force` to replace it. The MCP tools have an `overwrite` parameter.
- `vault store`, and `vault issue` or `vault sign` with `--store-path`, need `--yes` to
  replace a secret when there is no terminal; `vault renew` and `vault revoke` need `--yes`
  whenever there is no terminal. The MCP tools have a `confirm_overwrite` parameter
  (`vault_revoke` needs nothing new).
- A single word is no longer taken as a host: `dcert myhost` is now `dcert check myhost`. A
  mistyped command is reported and never probed.
- `check --watch` with `--format json` prints one document on one line for each pass, and
  separates YAML passes with `---`. Banners go to stderr. The exit code is that of the last
  pass, so an interrupted watch over an expired certificate ends with 4.

### Added

- `check --jobs N` and `diagnose --jobs N` probe up to 16 targets at the same time (default 4).
  Results and messages keep the order of the targets.
- `dcert completions <shell>` and `dcert man [command]`. The Homebrew formula installs both.
- `--color auto|always|never` and `-q`, `--quiet`, for every command. Colour is decided for
  stdout and stderr on their own, and `TERM=dumb` is honoured.
- `check --schema` prints the JSON schema of the output.
- `--format` for `vault store` and `vault revoke`. Every `vault` command now prints exactly one
  JSON or YAML document on stdout.
- `DCERT_VAULT_PKI_MOUNT` sets the default PKI mount.
- Linux aarch64: a release archive, wheels, the Homebrew formula and the Docker image.

### Changed

- The Homebrew formula declares its dependency on `openssl@3`.
- `vault --auth-method` is checked when the command line is read.
- The next version follows the commit title: breaking, `feat`, or anything else.
- The command reference moved from the README to `docs/commands/`.

### Fixed

- `vault renew` without a terminal issued a certificate and only then failed to store it. It
  now settles every question before it issues.
- Output files are written to a temporary file and moved into place, so a failed or
  interrupted run leaves the old file whole. `csr create` checks both paths and the
  passphrase before it generates a key.
- A closed pipe (`dcert ... | head`) no longer ends in a panic.
- Errors show the whole chain of causes in pretty output, as in JSON.
- A missing `.pem` file is reported as missing, not looked up as a host name.
- The compliance report no longer depends on `--sort-expiry` or `--expired-only` when the
  trust check is off.
- MCP tools that can overwrite declare themselves destructive.

### Security

- Every file dcert reads has the 10 MiB limit, including PFX files, keys, CA bundles and the
  Vault token file.
- On Windows a private key file is restricted to the current user before the key is written,
  `icacls` is started by its full path, and entries for SYSTEM and Administrators that a new
  file can carry are removed.

## 4.0.23 (2026-12-23)

### Changed

- The opt-in `vendored` Cargo feature builds OpenSSL 4.0.4 in place of 3.6.3, which is out of
  support. Release binaries do not use the feature and do not change.

## 4.0.22 (2026-12-23)

### Changed

- Root stores refreshed from CCADB: Apple no longer trusts emSign Root CA - G1 and emSign
  ECC Root CA - G3, so `root_trust.root_stores` no longer lists `apple` for them.

## 4.0.21 (2026-12-23)

### Security

- `dcert-mcp` passes `VAULT_*` variables, including `VAULT_TOKEN`, only to `dcert vault`
  children. A child that probes an endpoint no longer inherits them.
- `dcert vault validate` compares the private key with the certificate in memory. Before, it
  wrote the key to a temporary file.
- `dcert vault list --export` refuses a symlink, a device or a FIFO as the output file.
- Certificate names are escaped on every human readable output path (`verify-key`,
  `csr validate`, chain diff, `convert`, expiry warnings and `vault renew`), so a hostile
  certificate cannot send escape sequences to the terminal. JSON and YAML are unchanged.

### Added

- `DCERT_MCP_MARK_UNTRUSTED=1` puts a note at the top of the stderr section of a tool result
  of `dcert-mcp`: the text can come from the probed endpoint and is data, not instructions.
  It is off by default.

### Changed

- `dcert-mcp` in HTTP mode answers `429` when one client has 16 requests in progress
  (`DCERT_MCP_MAX_CONCURRENT_PER_CLIENT`) and `503` when 128 requests wait for a slot
  (`DCERT_MCP_MAX_QUEUED_REQUESTS`), both with `Retry-After: 1`. Clients behind one reverse
  proxy share an address when no OIDC issuer is set, so raise the first limit there. The
  server warns at startup when the request timeout is below twice the subprocess timeout.

### Fixed

- A DNS resolver that does not answer can no longer grow `dcert-mcp` by one thread for each
  request: after 16 waiting lookups the next one fails at once. A connection to a host with
  many addresses now ends within `--timeout`.
- `dcert-mcp` checks the token before a request takes one of the concurrent request slots.
  Before, requests without a valid token could fill the slots and delay other clients.
- On Windows the total time limit of a probe (`--timeout` plus `--read-timeout`) now also
  ends an exchange with a server that keeps sending one byte at a time.
- A suffix in `DCERT_MCP_ALLOWED_TARGETS` or `DCERT_ALLOWED_TARGETS` that is not a valid name,
  such as `*.a b`, is refused at startup. Before, `dcert-mcp` started and then every tool
  call failed.

## 4.0.20 (2026-12-23)

### Security

- The authentication failure limit of `dcert-mcp` counts IPv6 clients per /64 and an IPv4
  mapped address with its IPv4 address, so a client cannot avoid it by changing address.
- The private destination rule also refuses `fec0::/10`, `2001:db8::/32`, Teredo
  (`2001::/32`), `100::/64` and IPv4 compatible addresses that hold a private address.

## 4.0.19 (2026-12-23)

### Changed

- `dcert-mcp` refuses to start when a `DCERT_MCP_*` number or on/off setting is invalid or
  out of range, and names the variable. Before, a typo such as `DCERT_MCP_MAX_BODY_BYTES=1mb`
  silently used the default. Every on/off setting accepts `1`, `true`, `yes`, `on` and `0`,
  `false`, `no`, `off`. `DCERT_MCP_JWKS_MAX_STALE=0` now means that no expired key is served.

## 4.0.18 (2026-12-23)

### Changed

- **Breaking for short tokens:** `dcert-mcp` in HTTP mode refuses to start when
  `DCERT_MCP_AUTH_TOKEN` is shorter than 32 characters, as the Python proxy already did.
  Generate a new token with `openssl rand -hex 32` before you upgrade.

## 4.0.17 (2026-12-23)

### Security

- `serde` 1.0.230 (1.0.229 was withdrawn), `serde_json` 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659) and a
  newer Debian base image with the glibc and shadow fixes (CVE-2026-136270 and
  CVE-2026-150246).

### Fixed

- Input files (certificates, keys, CSRs, PKCS12 client identities, `--data-file`,
  `--headers-file` and the knowledge base file) must be regular files of at most 10 MiB.
  A FIFO or a device no longer blocks the command or exhausts memory. Pipe the input to
  `dcert check -` in place of a shell process substitution.

## 4.0.16 (2026-12-06)

### Changed

- Root stores refreshed from CCADB: Chrome no longer trusts Buypass Class 2 and Class 3
  Root CA, Certigna Root CA, Certum Trusted Network CA 2 and HiPKI Root CA - G1, so
  `root_trust.root_stores` no longer lists `chrome` for them.

## 4.0.15 (2026-12-06)

### Added

- Handshake failures say what the server did: closed or reset the connection before
  answering the ClientHello, stayed silent, sent a named TLS alert (and whether before
  ServerHello), answered in plain text (shown escaped) or ended the handshake partway.
  Pretty output adds TCP, TLS byte count and OpenSSL lines (`--debug` adds the bytes in
  hex), and `--format json` or `yaml` prints a failure record with `error.class`,
  `tcp`, `tls` and `openssl` on stdout instead of a line on stderr.
- Knowledge base entries for each class, with separate AWS Network Load Balancer
  entries (platform `aws_nlb`) for target health, PROXY protocol v2 and reset metrics.
  A plain text answer through `--resolve` or `--connect-to` no longer suggests a
  captive portal.
- `dcert diagnose` probes every address of a name after a handshake failure and names
  the addresses that fail when only some do; `--repeat N` (1 to 20) probes N times and
  prints the outcome distribution. The MCP `diagnose_endpoint` tool takes `repeat`.
- `dcert --version` prints the `OPENSSLDIR` of the linked OpenSSL.

### Changed

- HTTP client handshake failures (AIA, OCSP, Vault) carry the same OpenSSL detail line.
- Pull requests that change only documentation skip the build and test jobs.

### Security

- OpenSSL floors raised to 3.5.10 and 4.0.4, and the Windows build to 3.5.10 (the
  1 December 2026 releases).
- The Windows OpenSSL is built with `OSSL_WINCTX=dcert` and `no-autoload-config`, so it
  no longer looks for `openssl.cnf` under the CI runner's temporary folder.
- `url` 2.5.9 (RUSTSEC-2026-0592) and `cookie` 0.18.3 (RUSTSEC-2026-0594).

## 4.0.14 (2026-11-21)

### CI

- The Chocolatey push waits for the moderation queue: when earlier versions of dcert are
  still waiting for moderation (Chocolatey answers 403 at about ten; 4.0.13 was refused
  with ten pending), the release skips the push with a notice, and the first release
  after the queue empties publishes the newest version.

## 4.0.13 (2026-11-21)

### Changed

- Root trust classification also knows the Chrome, Apple and Microsoft TLS root stores
  (CCADB) and the Amazon RDS CAs: a chain to a root those stores trust but Mozilla
  does not is `publicly_trusted_other` (for example DigiCert Global Root CA, GTS Root R2,
  Buypass), an RDS, Aurora, DocumentDB or Neptune endpoint is `cloud_service_ca`, and a
  Google Cloud SQL per-instance CA gets a `service_hint`. `root_trust.root_stores` lists
  the stores that trust each anchor, honouring Mozilla's and Chrome's distrust-after
  dates (`store_notes`).

## 4.0.12 (2026-11-21)

### Changed

- Compliance follows the chain's trust program: for X9 Financial PKI and email-only
  chains the CA/Browser Forum validity limit is a warning, missing SCTs are info, and a
  non-serverAuth EKU is expected; a clientAuth-only leaf under a website root cites
  Sectigo's 10 February 2027 and Chrome's 15 March 2027 serverAuth-only dates (info
  until the first, then a warning). New diagnose entries explain X9 chains and server
  certificates under email-only roots.
- Root trust classification knows trust programs beyond Mozilla's website roots. A chain
  anchored on a root Mozilla trusts for email only (for example Sectigo Public Email
  Protection Root R46) is `publicly_trusted_email`, and one anchored on the X9 Financial
  PKI (DigiCert) is `industry_pki`; both were reported as `private_pki` or `incomplete`.
  `root_trust` gains `trust_program`, `operator`, `purpose`, `preproduction` and
  `purpose_note`; `publicly_trusted` stays true only for website roots, and TLS
  verification is unchanged.

### Added

- Embedded trust anchors for root trust classification beyond Mozilla's website set
  (`src/trust_anchors/`, sources in `scripts/trust_anchors.yaml`): the 52 roots Mozilla
  trusts for email only, among them Sectigo Public Email Protection Root R46 and E46
  and the DigiCert S/MIME roots (from NSS 3.134), and the X9 Financial PKI roots and
  intermediates (DigiCert), each checked against the published SHA-256.

### Fixed

- `verify-pypi` waits until PyPI's simple index (what pip and uv read) lists every wheel,
  not only the JSON API, and retries each install; the 4.0.11 macOS check failed because
  the index lagged the API by a few minutes, although the release itself was complete.

## 4.0.11 (2026-11-21)

### Added

- Hash-pinned requirement files for the extras of dcert-mcp
  (`python/dcert-mcp/requirements/{proxy,otel,dev}.txt`, generated by
  `scripts/ci/pin_extras.py` for every platform). CI installs `dev.txt` with
  `--require-hashes`, audits the runtime files with pip-audit and fails when a file no
  longer matches `pyproject.toml`.
- Typed async wrappers for the 13 tools the Python client did not wrap (`create_csr`, `diagnose_endpoint`, `explain_edge_term`, `validate_certificate`, `validate_csr`, `vault_issue`, `vault_list`, `vault_renew`, `vault_revoke`, `vault_sign`, `vault_store`, `vault_validate`, `verify_key_auto_discover`), generated from the server's tool schemas by `scripts/gen_typed_tools.py`; CI fails when they fall behind the server. The 17 hand-written wrappers are unchanged.
- README Installation section for pip, uv, uvx and pipx, with a package table, the
  wheel platforms and what to do on platforms without a wheel (ask for `dcert>=4`;
  an unpinned install there falls back to the platform independent 3.0.77).
- MCP client configuration through `uvx dcert-mcp` for Claude Code, Kiro, JetBrains
  and VS Code, with no install step.
- The dcert PyPI page describes the tool, lists pip and uv installs, examples, the
  wheel platforms and the security properties of the wheel. Badges show both PyPI
  projects; the Python versions badge is the one of `dcert-mcp`, because `dcert`
  runs no Python and declares no Python version classifiers.
- The dcert-mcp README lists every environment variable the proxy forwards to the
  server, grouped as in `config.yaml`, and its Development section gives the
  commands CI runs (`pip install -e` never worked: the package has no build backend).
- README Development lists the full local gate and how the two binaries are built;
  Acknowledgements name the current direct dependencies (ureq replaced reqwest);
  CLAUDE.md names both PyPI projects and the `python/dcert-mcp` gate paths.
- SECURITY.md documents release publishing: which job and GitHub environment publish
  each PyPI project, why there are two environments, and that no PyPI token exists.

### Changed

- The CHANGELOG has versioned sections (Keep a Changelog): one per release range, one
  heading per type, and `Unreleased` for what has not shipped. The release job moves
  the `Unreleased` entries under the new version in its version bump commit.
- The October TLS policy plan is reconciled with 4.x: ten items carried forward as still
  open, four superseded by the post split consistency plan, each with its reason.
- `dcert --help`, `dcert --version` and the Cargo description describe the CLI only:
  "dcert is a command line tool that decodes, validates and converts X.509
  certificates and diagnoses TLS endpoints." (was "... CLI and MCP server").
- One sentence per program everywhere it is described: `dcert-mcp --help`, `--version`
  and `serverInfo.description`, both PyPI project summaries, the README header, the
  Homebrew `desc` and new OCI title and description labels on the Docker image.

### Fixed

- `dcert-mcp-proxy` advertises the dcert-mcp identity: `serverInfo.version` is the
  package version (was FastMCP's own, 4.2.4) and `websiteUrl` is the project.
- The coverage database `python/dcert-mcp/.coverage` is no longer tracked, and
  `.gitignore` covers the files the Python gate generates in the `python/<project>/`
  layout.

### CI

- The wheel install test also installs with uv (`uv pip install`, `uv tool install
  dcert-mcp --with-executables-from dcert`, `uvx --from dcert==<version>`) and holds an
  MCP session with the Rust server and with the proxy on all four platforms, which must
  report dcert-mcp at the wheel version and the README's tools.
- New job `verify-pypi` after both PyPI uploads: waits up to 15 minutes until PyPI
  serves both projects, then installs `dcert-mcp==<version>` from PyPI with pip and
  with uv on Linux, macOS and Windows and runs `dcert --version` and an MCP handshake
  that must report the version and the README's tools (`scripts/ci/release_check.py`).
- New final job `release-consistency` (runs even after a failure): one job summary table
  of the GitHub release assets (4 archives, 8 wheels, 2 SBOMs, `SHA256SUMS`), both PyPI
  projects, the GHCR tag, the Homebrew formula and the Chocolatey job, failing when a
  required channel is missing.
- The daily audit checks that the newest release (older than 90 minutes) is installable
  from both PyPI projects and that a fresh uv environment resolves `dcert-mcp`; a
  failure opens the "Security audit failing" issue like the other audit jobs.
- PyPI recovery: running `ci.yml` by hand (`workflow_dispatch`, inputs `tag` and
  `project`) downloads the wheels of an existing GitHub release, verifies them against
  its `SHA256SUMS` and publishes them with `skip-existing` through the same environments,
  so the existing trusted publishers accept them. It runs in its own concurrency group.
- The daily audit runs `cargo audit bin` on every executable of the newest release (all
  four archives, Linux, both macOS architectures and Windows) and of the newest wheels
  on PyPI, and fails if the `dcert` wheel declares a dependency. It audited the Linux
  archive only before.
- The dcert-mcp tests run on Python 3.15 too, which the package classifiers already
  claimed.
- The release filter compares with the newest release tag instead of the previous push,
  so a code change whose main run was cancelled in the queue by a newer push still
  releases with that push; `[skip release]` defers a release rather than dropping it.
- `auto-tag` no longer fails when main moves on during its run: the version bump push is
  rejected, nothing is tagged, and the run of the newer commit releases both changes.
- New job `docs-commands`: `scripts/check_docs_commands.py` walks `--help` of the
  built `dcert` and `dcert-mcp` and fails on a documented subcommand or flag that does
  not exist (the `--key` regression), on a flag no document mentions, and on an MCP
  tool table that differs from the server's `tools/list`. Covers the READMEs,
  SECURITY.md and the release notes template.
- `docs-commands` also runs `check_docs_commands.py env-table`, which fails when the
  forwarded environment table in the dcert-mcp README and `passthrough_env` in
  `config.yaml` differ in either direction.
- New job `links` checks the links and README anchors in the Markdown documents with
  lychee (pinned by SHA); `build-platform-wheels` runs `twine check --strict` on both
  wheel sets before anything is published.
- The README table of contents links to the command sections again (the anchors had
  two hyphens where GitHub generates four).

## 4.0.1 to 4.0.9 (2026-11-20 to 2026-11-21)

The PyPI package split: `dcert` is the command line tool only and `dcert-mcp`
the MCP server; the migration guide is under Breaking changes. `v4.0.0` was a
placeholder tag, so the first release of the split is 4.0.1. PyPI has no
`dcert` 4.0.0 to 4.0.4: PyPI refused those uploads ("OIDC scoped token is not
valid for project dcert") until `dcert` got its own publishing environment in
4.0.5. `dcert-mcp` 4.0.3 and 4.0.4 require those missing `dcert` versions and
cannot be installed; use 4.0.5 or later.

### Breaking changes

- Split the PyPI package in two. `pip install dcert` is now the command line tool only
  and installs no Python dependency. The MCP server is `pip install dcert-mcp`, which
  depends on `dcert` at the same version; the FastMCP proxy, typed client and
  OpenTelemetry export are extras (`dcert-mcp[proxy]`, `dcert-mcp[proxy,otel]`).
- The Python import name is `dcert_mcp` (was `dcert`), the proxy command is
  `dcert-mcp-proxy` (was `dcert-python`), and `--setup` and the run time binary
  download are removed: the wheels carry the executables as wheel scripts.
- Without the `proxy` extra, importing a helper that needs FastMCP fails with one line
  naming the extra.

### Security

- Track OpenSSL releases instead of a guessed date: the daily audit runs
  `scripts/ci/openssl_upstream.py check`, which fails when OpenSSL publishes a
  patch release newer than a floor or the Windows source pin, and
  `openssl_upstream.py update` raises both after verifying the new tarball
  against the published SHA256. The dated 3.5.10 floor (1 December 2026) is
  removed, so the Windows build no longer fails if that release slips.
- Code scanning: tests generate a random password per run instead of literal
  passwords, a checked-in CodeQL config excludes test-only files with every
  query still enabled, and `SECURITY.md` documents the triage rules.
- Audit the `dcert-mcp` requirements (newest and oldest versions the declared ranges
  allow) in CI and in the scheduled audit.
- Replace `reqwest` in the CLI with `ureq` 3 over the OpenSSL already linked for
  the probe (`src/http.rs`): one TLS implementation instead of two, and no
  `tokio`, `hyper`, `rustls` or `aws-lc-rs` in the `dcert` binary (166 to 131
  crates; the budget gate now bans them and caps the tree at 135). Proxies, the
  same-origin redirect rule for Vault, pinned addresses, timeouts and the extra
  CA file and directory behave as before; plain `http` requests still go to an
  HTTP proxy in absolute form. On macOS and Windows the operating system trust
  store is added to OpenSSL's for these requests. `dcert-mcp` keeps `reqwest`
  for its async OIDC client.

### Fixed

- Documentation: `dcert diagnose` uses `--client-key` (the README showed `--key`,
  which exits with an argument error); the Docker CLI examples pass
  `--entrypoint dcert`; Homebrew is `brew install scgis-wales/tap/dcert` and installs
  prebuilt binaries; the Linux requirement is glibc 2.34 (RHEL 9, Ubuntu 22.04,
  Debian 12) everywhere; the dcert PyPI page builds from source with
  `cargo install --git`; release notes print lower case Docker image names, which
  Docker requires, and list the pip and uv install commands.

### CI

- Documentation-only pushes no longer cut a release: `auto-tag` runs
  `scripts/ci/release_paths.py`, which skips the tag when every changed path matches
  `scripts/release_paths.yaml` (root `*.md`, `docs/**` and repository metadata) or the
  commit title contains `[skip release]`. Package READMEs, `kb/` data and anything
  else that ships still release, and an unclassifiable push releases.

## 3.0.81 to 3.0.95 (2026-11-20)

Security hardening of the CLI and the MCP server. PyPI has no `dcert` 3.0.85,
3.0.90, 3.0.94 or 3.0.95: their publish jobs did not complete. 3.0.90, 3.0.94
and 3.0.95 have GitHub releases; 3.0.85 has a tag only.

### Security

- Link OpenSSL 3.5 LTS (built from the official source, SHA256 pinned) in the
  Windows binaries instead of the out of support 3.6 from `openssl-src`, and
  remove the OpenSSL exception. The floor check is a hard gate for the Windows binary and report-only for the dynamically linked Linux and macOS binaries.
- Publish the after snapshot (`docs/security/after/`) and a before and after table
  in `SECURITY.md`.
- Add a scheduled security audit workflow (`audit.yml`, daily) covering Rust and
  Python advisories, the binaries and image of the latest release, and expired
  exceptions; it opens one "Security audit failing" issue on failure.
  `scripts/check_exceptions.py` fails CI for any advisory exception without an
  `expires` date or past it.
- Harden the workflows: a required `zizmor` job, `persist-credentials: false` on
  every checkout that does not push, dependency review on pull requests, and a
  report only Trivy scan that includes findings without a fix.
- Publish one CycloneDX SBOM per binary, `dcert-cli-sbom.cdx.json` and
  `dcert-mcp-sbom.cdx.json`, in place of `dcert-sbom.cdx.json`. Both are listed
  in `SHA256SUMS` and attested.
- Add an OpenSSL floor gate: `scripts/check_openssl_floor.py` runs `dcert --version` on
  every built binary and fails below the per branch floor in
  `scripts/openssl_floor.yaml` (3.5.9 and 4.0.3).
  The out of support OpenSSL 3.6 on Windows and macOS is a dated exception.
- Upgrade `zlib1g` in the Docker image (CVE-2026-85091) on top of the pinned
  base layer.
- Split the MCP stack behind a new `mcp` Cargo feature. The `dcert` CLI is built
  without `rmcp`, `axum`, `jsonwebtoken`, `tokio` and `chrono` (257 to 166
  crates), and `dcert-mcp` requires `--features mcp`. Excel export is behind a
  default `xlsx` feature. Release builds use `scripts/ci/build_release.sh`
  (`cargo auditable`, one build per binary) and the budget gate now enforces.
- Add `scripts/check_cli_deps.py` and `scripts/cli_deps_budget.yaml`, a
  dependency budget for the `dcert` CLI tree. It reports only until the
  `mcp` feature split lands.
- Pin the Trivy scanner binary version in the image scan, and refresh the
  `taiki-e/install-action` and CodeQL action pins.
- Raise the Python dependency floors to patched releases (`fastmcp` 4.2.3,
  `click` 8.5.1) and add security floors for the transitive packages that had
  advisories in the last six months, so no resolver can pick a vulnerable
  release.
- Move JWT verification to `jsonwebtoken` 12 with the `aws_lc_rs` backend,
  which removes `rsa` and `crypto-bigint` from the dependency tree. This clears
  RUSTSEC-2023-0071 and RUSTSEC-2026-0387, and both advisory ignore lists
  (`.cargo/audit.toml`, `deny.toml`) are now empty.
- Upgrade `rmcp` to 3.11, which fixes RUSTSEC-2026-0462 (unbounded response
  body buffering in Streamable HTTP clients), and refresh every compatible
  crate. `cargo deny` now checks unmaintained notices for direct dependencies
  only; the open `chrono` notice (RUSTSEC-2026-0543) is transitive and has no
  fixed release.

### Added

- `python/dcert-cli/` and `scripts/build_wheels.py --project`: the zero dependency
  `dcert` CLI wheel of the PyPI split. The executable is installed from
  `.data/scripts`, so no Python runs when you type `dcert`; the wheel has no
  `Requires-Dist` and no Python code. CI builds these wheels from the release
  archives (artifact `python-wheels-dcert-cli`); they are not published yet.
  Contract tests build the real wheel and `pip install` it.

## 3.0.52 to 3.0.80 (2026-10-26 to 2026-11-05)

### Security

- Dependencies patched to the latest stable releases: openssl 0.10.82,
  openssl-sys 0.9.118, zip 9.3.0, cc 1.11.0 and crc32fast 1.5.4 in Rust;
  fastmcp 4.1.6 and types-PyYAML 6.0.12.20261103 in Python; the debian
  trixie-slim base image digest; and the docker/login-action v4.8.0,
  sigstore/cosign-installer v4.1.3, taiki-e/install-action v2.90.1 and
  github/codeql-action v4.39.3 pins. `foreign-types` stays on 0.3, the
  version the `openssl` crate implements its traits against.
- Supply chain: releases publish `SHA256SUMS` and a CycloneDX SBOM; release
  archives, the SBOM and wheels carry build provenance attestations; the
  container image is scanned with Trivy on every build and each pushed
  digest is signed keylessly with cosign. `SECURITY.md` documents every
  `DCERT_MCP_*` variable and the HTTP mode threat model.
- HTTP mode authorisation and OIDC hardening: per tool scope checks fail
  closed when the tool cannot be determined (batches, non object bodies);
  issuer and JWKS URL must be https; the discovery `issuer` must match and a
  discovered `jwks_uri` must share the issuer's origin; stale JWKS keys are
  capped at `DCERT_MCP_JWKS_MAX_STALE` (24 hours); the header `typ` and the
  `scp`/`scope`/`roles` claims distinguish access tokens from ID tokens;
  scopes are read from `scp` and `scope`; the JWK type and curve must match
  the token algorithm. One audit record per tool call with a redacted
  target. `diagnose_endpoint.no_verify` needs `DCERT_MCP_ALLOW_NO_VERIFY=1`,
  and bearer auth on a non loopback bind warns unless
  `DCERT_MCP_BEHIND_TLS=1`.
- `https://` proxy URLs (from `--proxy`, `DCERT_PROXY` or `HTTPS_PROXY`) are
  refused with a clear error instead of being spoken to in plaintext, which
  exposed the CONNECT request and proxy credentials. TLS to the proxy is a
  recorded follow up.
- Vault and OIDC HTTP clients follow redirects only within the original
  origin, so a redirect can never carry a Vault token or move JWKS
  retrieval to another server.
- Secrets off argv and out of `--help`: the MCP server passes headers and
  request bodies to the CLI through private 0600 files (new
  `--headers-file`, existing `--data-file`), which also lifts the 128 KiB
  single argument limit on bodies; `DCERT_MCP_*` settings are stripped from
  the child environment; `--help` hides the values of secret and proxy
  environment variables; proxy credentials are masked in every error; and
  `x-vault-token`, `x-auth-token`, `api-key`, `ocp-apim-subscription-key`
  and `x-amz-security-token` join the masked headers.
- `dcert-python --transport http|sse` refuses to start without
  authentication: a static bearer token of at least 32 characters
  (`--auth-token`, `DCERT_MCP_AUTH_TOKEN`) or an https OIDC issuer, audience
  and JWKS URL. Requests with a `Host` header other than loopback, the bind
  address or `--allowed-hosts` are answered 400 (S4).
- The Python proxy now forwards the `DCERT_MCP_*` policy variables, the
  Vault settings (`VAULT_ADDR`, `VAULT_TOKEN`, `VAULT_CACERT`,
  `VAULT_CAPATH`, `VAULT_SKIP_VERIFY`), `DCERT_KB_FILE`, `DCERT_PROXY`,
  `DCERT_NOPROXY`, `ALL_PROXY`, `TMPDIR` and `XDG_CACHE_HOME` to
  `dcert-mcp`; previously a hardened deployment lost its policy silently.
- MCP destination policy (S3): `DCERT_MCP_DENY_PRIVATE_TARGETS` (default on
  in HTTP mode) refuses loopback, private, link local and metadata
  addresses, and `DCERT_MCP_ALLOWED_TARGETS` restricts tool calls to listed
  hosts, suffixes, IPs and CIDRs. It covers `target`, `connect_to`,
  `resolve`, `proxy` and AIA issuer URLs, and the CLI child enforces it on
  the address it actually dials (`DCERT_ALLOWED_TARGETS`,
  `DCERT_DENY_PRIVATE_TARGETS`). The OCSP address guard moved to
  `src/netpolicy.rs` and now honours the same policy.
- MCP Vault tools no longer send the server's own token (`VAULT_TOKEN` or
  `~/.vault-token`) to a caller chosen `vault_addr`. The inherited token is
  used only for the server's `VAULT_ADDR` or an address in
  `DCERT_MCP_VAULT_ADDR_ALLOWLIST`; other addresses need an explicit
  `vault_token` (S2).
- MCP file root confinement (`DCERT_MCP_FILE_ROOT`): a relative path could
  escape the root because it was validated against the root but resolved by
  the child against the server's working directory. Tools now pass the
  canonical absolute path to the child, and the child runs in the first
  root. Probe targets that name a local file are confined as well, and the
  refusal no longer reveals whether a file outside the roots exists.
- The system temp directory is no longer a default file root (it is world
  writable); the default is the working directory only. Set
  `DCERT_MCP_FILE_ROOT` to add it back.

### Added

- A cipher suite model (`src/ciphers.rs`) with one table generated from the
  IANA TLS Cipher Suites registry: code point, IANA and OpenSSL names,
  protocol, key exchange, authentication, encryption, MAC and the AEAD,
  forward secrecy, export, NULL, anonymous and FIPS flags, and the IANA
  recommended or discouraged status.
  It parses any notation (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`,
  `ECDHE-RSA-AES128-GCM-SHA256`, `0xC02F`, `C02F`, `0xC0,0x2F`), suggests
  near misses for typos, expands OpenSSL keywords such as `ECDHE+AESGCM` and
  `!aNULL`, and says whether the linked OpenSSL can offer a suite. The CLI
  flags that use it arrive with PR 4.2.
- `scripts/gen_cipher_table.py` (click) regenerates the table from the
  vendored registry in `scripts/data`; its paths and URL live in
  `scripts/cipher_table.yaml`. A new CI job fails when the table is stale
  and reports when iana.org has a newer registry.
- `--cipher <SUITE>` on `check`, `diagnose` and `verify-key`, repeatable,
  in any notation (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`,
  `ECDHE-RSA-AES128-GCM-SHA256`, `0xC02F`, `C02F`, `0xC0,0x2F`). dcert sorts
  the suites into the TLS 1.2 cipher list and the TLS 1.3 suite list, so
  `--cipher 0xC02F --cipher TLS_AES_128_GCM_SHA256` works; naming one family
  only limits the handshake to that version. `--cipher-list` and
  `--cipher-suites` stay as raw OpenSSL passthrough. The MCP probe tools take
  the same values as `cipher`.
- `dcert policy test <target> --policy <id>` and the MCP tool
  `tls_policy_test` (Python `tls_policy_test()`): conformance of an endpoint
  to a catalogued policy, check by check (versions, TLS 1.2 ciphers and
  exclusions, TLS 1.3 suites and exclusions, groups, classical fallback,
  hybrid exclusion), aware of the listener's certificate key types, with
  the verdict `conformant`, `non_conformant` or `inconclusive` and exit
  codes 0, 9 and 10 (`--strict`). `--identify` ranks every catalogued
  policy against one set of handshakes. `--versions` limits the versions.
- A catalogue of named TLS security policies, `kb/tls_policies.yaml` with
  `kb/tls_policies.schema.json`: 113 policies from the ALB, NLB, CloudFront
  and API Gateway documentation and Mozilla's guidelines 6.0, each with
  protocols, suites and ciphers by IANA name, groups where named, FIPS and
  post quantum flags, defaults, source and retrieval date.
  `dcert policy list|show|schema`, the MCP tools `list_tls_policies` and
  `show_tls_policy`, and Python wrappers of the same names.
  `scripts/fetch_aws_tls_policies.py` (click) snapshots the source pages and
  regenerates the catalogue offline; a CI job fails on a stale catalogue and
  reports when a source page changes.
- `dcert tls-scan <target>` and the MCP tool `tls_scan` (Python `tls_scan()`):
  each protocol version on its own, then every suite the linked OpenSSL can
  offer per accepted version, then each key exchange group, recording the
  suite in every notation, the group, the leaf key type and the alert on
  rejection. Four handshakes at a time, at most `--max-handshakes` (default
  120); TLS 1.0 and 1.1 with `--allow-legacy-tls`; STARTTLS, `--resolve`,
  `--connect-to` and proxies as for `check`.
- `--min-tls` and `--max-tls` accept `1.0` and `1.1`, offered only with the
  new `--allow-legacy-tls`, which sets OpenSSL security level 0 for the
  handshake, lowers the floor to TLS 1.0 unless `--min-tls` is given and
  prints a one line warning. Without it a legacy version is a clear error
  citing RFC 8996. The MCP tools take `allow_legacy_tls`.
- `dcert ciphers list [--protocol 1.2|1.3] [--offerable]` and
  `dcert ciphers explain <suite>`, and the MCP tools `list_cipher_suites` and
  `explain_cipher_suite` (offline), with Python wrappers of the same names.

### Changed

- The negotiated cipher (`tls_cipher` in JSON and YAML) is a record
  `{openssl, iana, code_point, protocol, forward_secrecy, aead}` by default,
  and pretty output names it in every notation. `--cipher-notation iana` or
  `openssl` (new value `all` is the default) reports that name alone in
  pretty, JSON and YAML output alike, so the MCP `ciphers_notation`
  parameter now takes effect. `tls_cipher_iana` is deprecated in favour of
  `tls_cipher.iana`. Consumers reading `tls_cipher` as a string should pass
  `--cipher-notation openssl`.
- One set of TLS and connection options (`src/tlsopts.rs`) is shared by
  `check` and `verify-key`, and one builder turns them into handshake
  settings. `verify-key` over HTTPS now honours `--proxy`, `--noproxy`,
  `--resolve`, `--connect-to`, `--sni`, `--ca-cert`, `--no-verify`, the TLS
  version, cipher and group flags, the timeouts and `--starttls`, instead of
  fixed defaults. `--cipher-notation` is the canonical name of `--ciphers`,
  which stays as an alias. `check --help` groups these flags under "TLS
  options" and "Connection options".
- The MCP server builds every probe's command line through one serialiser
  (`ToCliArgs` and `ArgBuilder` in `src/mcp/cliargs.rs`) that always emits
  `--flag=value`, so a value starting with `-` can never be read as a flag.
  A parity test checks that every probe tool property reaches a flag the CLI
  accepts, and that every `check` flag is sent by a tool or listed as CLI
  only with its reason.
- One subprocess runner (`run_dcert(Invocation)`) and one reply path for
  every MCP tool. `--debug` (when `DCERT_MCP_DEBUG` is set), `--timeout`
  and `--read-timeout` are injected wherever the subcommand takes them, so
  `verify_key_match` now honours the server's connection timeouts. Vault
  tools no longer force `--debug` into their output. Every tool builds its
  arguments through the same builder; no hand written flag pushes remain.
- Single sources: every default and range (timeouts, expiry warning,
  truststore password, keystore alias, Vault TTL, mounts, KV version and
  key names) lives in `src/limits.rs` and feeds clap, the MCP parameters and
  the Python `config.yaml` (written by `scripts/sync_defaults.py`, checked
  in CI). `ProxyConfig::from_env` is the only proxy environment reader; it
  honours `DCERT_PROXY` and `DCERT_NOPROXY` with the meaning of `--proxy`
  and `--noproxy`, and the MCP server and the diagnostics use it. MCP enum
  parameters are checked with the CLI's own `ValueEnum` types and list the
  accepted values when one is refused.
- One output path: every JSON and YAML result goes through
  `print_structured`. Several targets in JSON now keep each target's fields
  in the same order as single target output and YAML (they were sorted
  alphabetically); `verify-key --dir` JSON and YAML gain the same field
  order as a single pair. One `render_diagnosis` draws the diagnosis for
  `check`, `diagnose` and failed probes, and watch mode runs the same pass
  as a normal run, so `--watch` now includes the diagnosis and works with
  `dcert diagnose`.

### Fixed

- `dcert policy test` could never be `conformant` on OpenSSL 3.2 and later.
  Excluded suites are now offered at security level 0, so
  `TLS_AES_128_CCM_8_SHA256` (64 bit security to these releases) is tested
  rather than `not_testable`; excluded TLS 1.2 ciphers the linked OpenSSL
  cannot offer at all (RC4, 3DES) are left out, as the plan specifies,
  instead of making every verdict `inconclusive`.
- The MCP `check_expiry.days` limit matches `--expiry-warn` (0 to 36500)
  instead of stopping at 3650, and the MCP server's proxy report follows the
  CLI's precedence (HTTPS traffic is never shown as using `HTTP_PROXY`).
- `--method` is case insensitive, so `POST` works on the CLI and the MCP
  `method: "POST"` the tool schema documents is no longer rejected.
- IMAP STARTTLS accepts untagged `*` lines (capabilities, alerts) before
  the tagged `a001 OK`, as RFC 9051 allows, instead of failing on the first
  line. On Windows, `dcert-mcp` shuts down cleanly on Ctrl+Break, console
  close and system shutdown as well as Ctrl+C.
- Post quantum reporting on the shipped binaries: the Linux and Docker
  binary (built against OpenSSL 3.0 headers to keep the Ubuntu 22.04 glibc
  floor) resolves `SSL_get0_group_name` at run time, so on OpenSSL 3.5 it
  names `X25519MLKEM768` and `--pq-probe` reports `supported` instead of
  `key_exchange_class: unknown` and `not_supported`. `dcert --version` also
  names the build headers when they differ from the loaded library. The
  debian trixie CI job that proves this is now required.
- Python package: the downloader writes an install record (package
  version, archive digest, binary digests) and downloads again when the
  package version or embedded checksum changes or an installed binary was
  modified, instead of running an old binary after `pip install -U`. The
  install directory is created `0700`.
- Numeric options have ranges defined once in `src/limits.rs` and enforced
  by both the CLI and the MCP server: `--timeout` and `--read-timeout`
  1 to 300 seconds, `--issuer-timeout` 1 to 60, `--watch` 1 to 86400,
  `--body-limit` up to 1 MiB. `DCERT_MCP_TIMEOUT=0` and an unknown
  `--mode` are refused at startup, waiting for a subprocess slot is bounded
  by the subprocess timeout ("server busy"), and HTTP shutdown gives
  in-flight requests at most 10 seconds to drain.
- OCSP requests honour the run's proxy settings (an `http://` proxy that
  does not bypass the responder carries the request in absolute URI form)
  and use `--timeout` instead of a fixed five seconds; failing to set a
  socket timeout is an error rather than a warning. AIA fetched issuer
  certificates join the chain only when their key verifies the signature of
  the certificate below them.
- DNS: resolution is bounded by the connect timeout, and every resolved
  address is tried in the resolver's order with the timeout shared between
  them (at least one second each); a failure lists every address attempted.
  The probe, the proxy dial and the OCSP client share this, so a dual stack
  host with one unreachable address no longer fails.
- Deadlines everywhere: every probe now has one wall clock budget of
  `--timeout` plus `--read-timeout` covering the proxy CONNECT, STARTTLS,
  the TLS handshake and the HTTP exchange, enforced by a watchdog that shuts
  the socket down; a server that drips one byte at a time can no longer hold
  a probe open. Sockets get write timeouts as well as read timeouts.
  STARTTLS replies are capped at 64 lines and 64 KiB, and a silent STARTTLS
  server is reported as a timeout instead of an "unexpected banner".
- `--starttls` with a bare host (`mail.example.com:587`) dialled the
  `https://` URL the target parser had added; the scheme is now stripped and
  IPv6 literals in brackets are understood. STARTTLS probes also present the
  configured client certificate and report `client_auth: presented`.
- `--export-pem -` includes the chain in the output (`pem_data` in JSON and
  YAML, appended in pretty output). The MCP `export_pem` tool uses it, so a
  call without `output_path` now returns the PEM. The file export
  confirmation moved to stderr so JSON on stdout stays valid.
- MCP `explain_edge_term` treats the CLI's "nothing matched" exit code (2,
  with an empty list) as an answer rather than a failure.
- MCP `create_truststore` refuses leaf certificates by default
  (`allow_non_ca: false`), matching the CLI. The Python
  `create_truststore()` gains an `allow_non_ca` argument.
- MCP tools always name the subcommand (`check`, `diagnose`, `verify-key`)
  and pass the target after `--`, so a target can never be parsed as a
  subcommand or flag.
- The `--no-verify` warning prints once per run instead of once per target
  plus once globally.
- Watch mode: the dead second Ctrl+C registration is gone; the first Ctrl+C
  stops the loop cleanly after the current check (exit 0), a second exits at
  once.

### CI

- Only the platform wheels, each bundling `dcert` and `dcert-mcp`, are
  published to PyPI and attached to GitHub releases. The universal wheel and
  the sdist carried no binary and downloaded it from GitHub on first use,
  which fails in locked down networks; pip now reports "no matching
  distribution" on an unsupported host instead. The release notes list the
  wheel for each platform.
- The Linux wheel is tagged `manylinux_2_34_x86_64` (was `manylinux_2_35`):
  the binaries need glibc 2.34, so RHEL 9 and its rebuilds now get the
  binary wheel instead of falling back. `build_wheels.py` reads the newest
  `GLIBC_` symbol version from each Linux binary and refuses a tag that
  promises less.
- GitHub releases carry the Python wheels (universal and the four platform
  wheels) and the sdist, the same files published to PyPI, so dcert installs
  from the release page without PyPI access. They are covered by
  `SHA256SUMS`; the release job now waits for the wheel build.
- The Chocolatey install test picks the newest release that already carries
  the Windows zip, instead of the newest tag, so it no longer fails while a
  release is still uploading its assets.
- The main test job runs `cargo test` and `cargo clippy --all-targets` without
  `--all-features`, so the system OpenSSL code path that ships is tested; the
  vendored OpenSSL job is unchanged.
- New jobs: MSRV check on Rust 1.91, `pip-audit` for the Python package, and
  the ubuntu 22.04 built binary probing an ML-KEM loopback server inside
  `debian:trixie` (allowed to fail until plan PR 2.6).
- Every GitHub Action is pinned to a commit SHA.

### Testing

- Hermetic conformance tests for `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`
  and `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (`tests/policy_alb_pq.rs`)
  against loopback servers configured from the catalogue: conformant
  emulations, TLS 1.2 refused by the TLS 1.3 only policy, an extra TLS 1.2
  version, an extra CBC cipher named in every notation, an extra TLS 1.1
  seen only with `--allow-legacy-tls`, RSA only versus dual certificate
  listeners, and `--identify` naming the policy with its FIPS twin one
  ChaCha20 suite away. Each runs in JSON and pretty output with its exit
  code, on OpenSSL 3.0 (ML-KEM checks not testable), 3.5 and the vendored
  build.
- Hermetic TLS test harness shared by unit and integration tests
  (`src/testutil.rs`, included by `tests/support/mod.rs`). A builder pins
  protocol versions, TLS 1.2 ciphers, TLS 1.3 suites, groups, security level,
  client authentication, ALPN and the server identity. RSA and ECDSA P-256
  test identities and a test CA are generated in memory.
- Integration tests strip every proxy variable (`HTTPS_PROXY`, `HTTP_PROXY`,
  `ALL_PROXY`, `NO_PROXY` in both cases, `DCERT_PROXY`, `DCERT_NOPROXY`) from
  the dcert child, so a runner's proxy can never reach a loopback test.
