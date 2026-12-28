# PLAN: dcert production readiness review

Reviewed commit: `f9da905` on `origin/main` (dcert 4.0.23, 23 December 2026). Review date: 28 December 2026.

> **Read this first.** The local checkout in `~/dcert` is at `a0d0e45` (4.0.14), 19 commits behind `origin/main`. The assessment uses `origin/main`, because nine releases of hardening have landed since 4.0.14 and a plan against the old tree would repeat closed work. Every file and line reference below is for `f9da905`. No code was changed.

## 1. Executive summary

dcert 4.0.23 is in good health. Formatting, lints, 1,088 Rust tests and 469 Python tests pass, and the lock file has no known vulnerability. The earlier hardening plans closed the classic security gaps. What remains sits at the edge of the CLI contract: what happens to existing files, to scripts and to installs on a clean host.

Top five priorities:

1. **F01.** `vault renew` issues a certificate before it knows it may store it. Without a terminal it then fails, every time, including through the MCP tool.
2. **F02.** Commands that write files replace an existing private key without a warning or a `--force` flag.
3. **F03.** A mistyped file name or subcommand is probed over the network as an HTTPS host.
4. **F04 to F07.** Scripts lose the error cause, get a panic on a closed pipe, can hang on a named pipe, and cannot parse `--watch` output.
5. **F09 and F10.** macOS and Linux artefacts need a host OpenSSL that nothing declares, and every release is a patch release whatever it changes.

## 2. Overview of the tool

**Purpose.** dcert decodes, validates and converts X.509 certificates and diagnoses TLS endpoints. `dcert-mcp` exposes the same functions to AI assistants over the Model Context Protocol.

**Users.** Platform and API engineers at a terminal, scripts and CI jobs that read exit codes and JSON, and AI assistant users through `dcert-mcp`.

**Architecture.** One Rust crate (edition 2024). The library (`src/lib.rs`, 32 modules) holds all logic. Two binaries link it: `dcert` (`src/main.rs`) and `dcert-mcp` (`src/mcp/main.rs`, behind the `mcp` Cargo feature). The MCP server runs `dcert` as a child process for each tool call (`src/mcp/exec.rs`), so the CLI is the single implementation and every CLI defect is also an MCP defect. Two PyPI projects wrap the binaries: `dcert` (the executable only, no Python code) and `dcert-mcp` (the server executable plus a FastMCP proxy with a click entry point and YAML configuration).

**Commands.** `check` (default, may be omitted), `diagnose`, `convert` (four modes), `verify-key`, `csr` (create, validate), `vault` (issue, sign, revoke, list, store, validate, renew), `kb` (six modes), `ciphers` (list, explain), `tls-scan`, `policy` (list, show, schema, test).

**Configuration.** Flags first, then environment variables (`DCERT_*` for secrets, proxy and knowledge base file; `VAULT_*`; the standard proxy variables; `SSL_CERT_FILE` and `SSL_CERT_DIR`). There is no configuration file for the CLI. Defaults and accepted ranges live once in `src/limits.rs` and are shared with the MCP server. Knowledge bases (`kb/*.yaml`) and trust anchors are compiled in.

**Data flow of a check.** Arguments, clap parsing with the default `check` injection, resolution of TLS profile, proxy and connection overrides, load of the embedded public roots, then for each target: PEM from file or stdin, or a TCP connection (direct, through a proxy CONNECT, or to an override address), optional STARTTLS, an OpenSSL handshake under one wall clock deadline, an HTTP request, chain parsing, optional OCSP, issuer fetch and compliance checks, diagnosis from the knowledge base, output as pretty text, JSON or YAML, and an exit code from 0 to 10.

**Dependencies.** The CLI tree has 131 crates against an enforced budget of 135 (`scripts/check_cli_deps.py`). Main ones: clap 4.6.9, openssl 0.10.83, ureq 3.5.2, x509-parser 0.18.1. The `mcp` feature adds rmcp 3.11.0, tokio 1.54.1, axum 0.8.9, reqwest 0.13.5 with rustls 0.23.46 and jsonwebtoken 12 (285 crates in that tree).

**External calls.** The probed endpoints, forward proxies, OCSP responders and issuer URLs named by certificates (both opt in), the curl.se CA bundle (`--refresh-public-roots`), the Vault API, and for the MCP server an OIDC issuer and its JWKS.

**Build and release.** Every push to `main` that changes code runs the tests, tags the next patch version, pushes a version bump commit, builds Linux x86_64, macOS Intel, macOS ARM and Windows binaries, builds wheels, and publishes a GitHub release (checksums, SBOMs, provenance attestations), a signed container image, a Homebrew formula, a Chocolatey package and both PyPI projects by trusted publishing. Verification, consistency and recovery jobs follow. A daily audit workflow, CodeQL and weekly Dependabot run beside it.

### Baseline recorded for this review

| Check | Result |
|---|---|
| `cargo fmt --check` | pass |
| `cargo clippy --all-targets -- -D warnings` | pass |
| same with `--features mcp` | pass |
| `cargo test` | 812 passed, 0 failed, 18 suites |
| `cargo test --features mcp` | 1,088 passed, 0 failed, 19 suites |
| `cargo build --release --bin dcert` | pass, 10.5 MB, loads `libssl.so.3` and `libcrypto.so.3` at run time |
| `cargo audit` (325 crates in `Cargo.lock`) | 0 vulnerabilities, 1 unmaintained warning (chrono, MCP tree only) [[13]](https://rustsec.org/advisories/RUSTSEC-2026-0543) |
| `python scripts/check_cli_deps.py` | 131 crates, within the budget of 135 |
| `python -m pytest scripts` | 160 passed |
| `ruff check`, `ruff format --check` | pass |
| `mypy` (strict) | pass, 12 source files |
| `pytest` in `python/dcert-mcp` | 309 passed, 20 skipped, coverage 99.31 per cent (floor 85) |
| Start time, release build | `--version` 4 ms, `ciphers list` 7 ms, `check` of a local PEM about 55 ms |
| Rust coverage, `cargo deny` | not run here (see section 9) |

Environment: Linux x86_64, two cores, Rust 1.100.1 in place of the pinned 1.99.1 (the pinned toolchain could not be downloaded), OpenSSL 3.0.13. With OpenSSL 3.0 the post quantum paths take their "not testable" branch.

## 3. Scorecard

| Area | Score | Main reason |
|---|---|---|
| 1. Correctness | 4 | Careful parsing and validation with strong tests. Loses a point for F01, F03 and F08. |
| 2. Reliability | 3 | One deadline for the whole probe, capped reads and clean signal handling in most paths. F01, F05, F06 and F07 break non interactive use. |
| 3. Security | 4 | Secrets are zeroized and redacted, writes refuse symlinks, terminal output is escaped, supply chain is signed and attested. F02 and the gaps in F06 remain. |
| 4. Architecture | 4 | One library, two thin binaries, enforced dependency split. Vault functions print instead of returning data (F24). |
| 5. Maintainability | 4 | No `unwrap` or `panic!` outside tests, small commented `unsafe`, single source for limits. `src/main.rs` still mixes orchestration and printing in 1,783 lines. |
| 6. Testing | 4 | 1,088 Rust tests with loopback TLS servers, deadline and property tests. No test reaches `renew_certificate`; Rust coverage has no floor (F12). |
| 7. Performance | 4 | Starts in milliseconds, memory is bounded by caps. Targets are probed one at a time (F14). |
| 8. CLI experience | 3 | Rich help, examples, JSON and YAML, documented exit codes. F03, F04, F05, F07, F08, F13 and F15 hurt scripts and daily use. |
| 9. Configuration | 4 | Clear precedence, validated ranges, secrets by environment with a warning when passed as flags. One organization specific default (F26). |
| 10. Observability | 3 | `--debug` gives layered diagnostics with redaction. The error cause is dropped in pretty output (F04) and there are no verbosity levels. |
| 11. Packaging and delivery | 3 | Five channels, SBOMs, attestations, cosign, trusted publishing. Undeclared OpenSSL requirement (F09), patch only versions (F10), late gates (F11), Linux x86_64 only (F23). |
| 12. Documentation | 4 | Thorough README, SECURITY and CHANGELOG, command examples checked in CI. No contributor guide; README is one 2,080 line file (F21). |

## 4. Findings

Status is Confirmed (reproduced with the built binary, or traced in the code) or Suspected (with what would confirm it).

| ID | Severity | Area | File and line | Issue | Impact | Status |
|---|---|---|---|---|---|---|
| F01 | High | Correctness, reliability | `src/vault/kv.rs:331`, `352` to `356`; `src/mcp/exec.rs:120`; `src/mcp/tools/vault.rs:396` to `433` | `renew_certificate` calls `issue_certificate` first and only then checks whether stdin is a terminal. Without one it returns an error. There is no `--yes` flag. The MCP server always gives the child a null stdin. | Each run from CI, cron or the `vault_renew` MCP tool issues a certificate at the CA, discards it and fails. Renewal cannot be automated and unstored certificates pile up at the CA. | Confirmed. Reproduced against a mock Vault: `POST …/issue/web` was sent, no write to KV followed, exit code 2. |
| F02 | High | Data loss | `src/convert.rs:606` to `634` (removal at `612`), `589`, `640`; callers `src/csr.rs:214`, `229`; `src/convert.rs:156`, `170`, `189`, `244`, `343`, `550`; `src/vault/export.rs:128`, `133`, `215`, `217`; default directory `src/limits.rs:60` | The file writers delete whatever is at the destination and write the new file. No prompt, no warning, no `--force`. `convert pfx-to-pem` writes `cert.pem`, `key.pem` and `ca.pem` into the current directory by default. | An existing private key is lost for good, for example the key of a CSR already sent to a CA. | Confirmed. Reproduced: a second `csr create --cn www.example.com` replaced the key (different hash, exit 0); `convert pfx-to-pem` replaced an existing `key.pem`. |
| F03 | Medium | Correctness, CLI | `src/cli.rs:1378` to `1391`, `1394` to `1421`; `src/main.rs:1011` to `1020` | Any first argument that is not a known subcommand becomes a `check` target, and any missing path made of letters, digits, dots and hyphens counts as a hostname. | `dcert check server.pem` (file missing) dials `https://server.pem`. `dcert completions bash` dials two hosts. `dcert verfy-key cert.pem --key k.pem` reports a usage error for `check`. File names leak to DNS and proxies; typos in automation go unnoticed. | Confirmed. Reproduced all three. |
| F04 | Medium | Observability | `src/main.rs:1743`, `1778`; `src/watch.rs:388` (compare `src/watch.rs:202`) | The top level prints `e.to_string()`, which is only the outermost context of the error. JSON output uses `{e:#}` and keeps the chain. | `Error: Failed to read CSR file: nope.csr` with no cause. Pretty and JSON output disagree; diagnosis is slower. | Confirmed. Reproduced. |
| F05 | Medium | Reliability, CLI | `src/main.rs:1709`; `src/output.rs:877` to `884` and every `println!` path; lint `print_stdout = "allow"` in `Cargo.toml` | Nothing handles a closed stdout. The Rust runtime ignores SIGPIPE, so `println!` panics. | `dcert ciphers list \| head -1` prints a panic message and exits 101. Pipelines under `set -o pipefail` fail. | Confirmed. Reproduced. |
| F06 | Medium | Reliability, security | `src/convert.rs:137`, `214`, `216`, `235`, `272`, `274`, `377`; `src/main.rs:884`, `918`, `963`, `965`, `1613`; `src/http.rs:610`, `629`; `src/vault/auth.rs:37` | These reads of caller named files are unbounded. `read_capped` (`src/fileio.rs:18`) was adopted for the `check` paths only. | A named pipe or device hangs `convert`, `kb validate` and three `vault` commands; a huge file exhausts memory. Under the MCP server only the subprocess timeout ends it. | Confirmed. Reproduced: `convert create-truststore` and `kb validate` hang on a named pipe; `check` fails at once. |
| F07 | Medium | CLI | `src/watch.rs:89` to `92`, `106`, `121`; `src/main.rs:183` to `186` | Watch mode prints its banner, change notices and "Watch stopped." on stdout in every format and always exits 0. | `--watch -f json` is not parseable, and a monitor cannot use the exit status. | Confirmed. Reproduced. |
| F08 | Medium | CLI, correctness | `src/cli.rs:1159` to `1161`, `1211` to `1213`, `1316` to `1318`, `1359` to `1361`; `src/main.rs:802`, `850`, `981`, `986` | `vault issue`, `sign`, `validate` and `renew` accept `-f` and `--format` but never read the value. Output is prose printed inside the library. | Scripts and the MCP server get free text while the flag promises JSON. | Confirmed by trace (no code path reads the field). Not run against a real Vault. |
| F09 | Medium | Packaging | `.github/workflows/ci.yml:821` to `823`, `889` to `891`, `1375` to `1415`; `scripts/build_wheels.py:42` to `47`; `SECURITY.md:257`, `261`; `README.md:119`, `168` | macOS binaries load `libssl` from Homebrew `openssl@3`; Linux binaries load `libssl.so.3`. The wheels (`macosx_*`, `manylinux_2_34`) and the Homebrew formula declare neither. The README names OpenSSL 3 only for the Linux archive. | `pip`, `uv` or `brew` install succeeds, yet the binary may not start on a clean Mac, on Fedora 45 (which ships `libssl.so.4` [[7]](https://packages.fedoraproject.org/pkgs/openssl/openssl-libs/fedora-45.html)) or in a minimal container. CI cannot see it because the runners carry Homebrew OpenSSL. The `manylinux` tag promises more than the binary keeps [[6]](https://peps.python.org/pep-600). | Linkage Confirmed (workflow trace; `ldd` on the Linux build). Start failure Suspected: run `uvx dcert --version` on macOS without Homebrew and in a `fedora:45` container. |
| F10 | Medium | Packaging | `.github/workflows/ci.yml:602` to `616` | The next version is always the patch number plus one. | Behaviour changes ship as patches: 4.0.18 refuses short bearer tokens, 4.0.19 refuses invalid settings, 4.0.21 adds 429 and 503 answers (`CHANGELOG.md:27` to `92`). A consumer pinned to `~=4.0` receives them unannounced by the version. | Confirmed by trace. |
| F11 | Low | Packaging | `.github/workflows/ci.yml:562`, `1464`; `.github/workflows/checks.yml:117` to `126` | The tag and bump commit are pushed after six jobs. `python-lint`, `python-mcp`, `integration-test` and all of `checks.yml` (macOS and Windows tests, coverage) do not gate the tag, the GitHub release, the image or the formula. | A late failure leaves a release on some channels only. The consistency and recovery jobs limit the damage. | Confirmed by trace. Whether branch protection requires these checks before merge is unknown. |
| F12 | Low | Testing | `src/vault/kv.rs:253`; `.github/workflows/checks.yml:101` to `107` | No test calls `renew_certificate`. Rust coverage is reported but has no floor. | F01 was not caught. | Confirmed (search of `src` and `tests`). |
| F13 | Low | CLI | `src/cli.rs:269` to `310` | No shell completion command and no man page. | Ten subcommands and nearly two hundred option definitions must be typed from memory. | Confirmed. |
| F14 | Low | Performance | `src/watch.rs:318` | Targets are probed one after another. `tls-scan` already bounds concurrency at four (`src/limits.rs:46`). | A list of unreachable hosts costs up to 15 seconds each. | Confirmed by trace; not timed. |
| F15 | Low | CLI | no `--color` flag in `src/cli.rs`; colour decided by the `colored` crate | Colour follows stdout alone. | With stdout on a terminal and stderr sent to a file, the file gets escape codes. `NO_COLOR` is honoured. | Confirmed. Reproduced with a pseudo terminal. |
| F16 | Low | Correctness | `src/main.rs:1008` | `std::env::args()` panics on an argument that is not valid `UTF-8`. | Exit 101 with a panic message in place of an error. | Confirmed. Reproduced. |
| F17 | Low | Maintainability | `src/cli.rs:563` to `582`, `1575` to `1582` | `KNOWN_SUBCOMMANDS` is kept by hand; its test checks six names. | A new subcommand left out becomes a `check` target (see F03). | Confirmed by trace. |
| F18 | Low | Security (MCP) | `src/mcp/tools/vault.rs:298`, `391`; `src/mcp/tools/cert.rs:271`, `371`, `416`, `469`, `527`, `956` | Tools that can replace a file or a KV secret declare `destructive_hint = false`. MCP defines false as additive only [[12]](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/). | A client that approves additive tools without asking may overwrite keys. | Confirmed by trace. |
| F19 | Low | CLI, security | `src/vault/pki.rs:136` to `166`; `src/vault/kv.rs:119` to `131` | `vault revoke` runs with no confirmation. `vault store` cannot overwrite without a terminal. There is no common `--yes`. | A typo revokes for good; `store` cannot be scripted. | Confirmed by trace. |
| F20 | Low | Documentation, CLI | `README.md:632` to `644`; `src/cli.rs:15` to `42`; `src/main.rs:687`; `src/watch.rs:14` | The exit code table omits 9, 10 and 130. `csr validate --warnings-as-errors` reuses 1. Usage errors and run time errors share 2. | Scripts cannot tell misuse from failure. | Confirmed. |
| F21 | Low | Documentation | repository root, `.github/` | No `CONTRIBUTING.md`, `CODEOWNERS`, issue or pull request template. The README is one file of 2,080 lines. | Slower onboarding and review routing. | Confirmed. |
| F22 | Low | Security (Windows) | `src/convert.rs:589` to `594`, `696` to `720` | On Windows the key file is written under inherited permissions and restricted afterwards by an `icacls` found on `PATH`. | A short window in which the key is readable; a planted `icacls` would run. | Suspected. Confirm on Windows: read the ACL between the write and `icacls`, and check how `icacls` is resolved. |
| F23 | Low | Packaging | `.github/workflows/ci.yml:712` to `714`; `scripts/build_wheels.py:42` to `47` | No Linux aarch64 or musl artefact; the image has one architecture. | Graviton hosts and containers on Apple silicon build from source. The README says so. | Confirmed by trace. |
| F24 | Low | Architecture | `src/vault/kv.rs`, `pki.rs`, `export.rs` (35 `println!` outside tests) | Vault functions print their results and return `()`. | Blocks F08 and makes the functions hard to test. | Confirmed (counted). |
| F25 | Low | Correctness | `src/output.rs:678` to `690`; `src/compliance.rs:392`, `426` to `430` | With `--no-trust-check`, the compliance scope is guessed from the last certificate after `--sort-expiry` or `--expired-only` may have reordered or filtered the list. | A private chain may be judged by public rules in a rare flag combination. | Suspected. Confirm with a three certificate private chain and `--compliance --no-trust-check --sort-expiry asc`. |
| F26 | Low | Configuration | `src/limits.rs:69`; `src/cli.rs:1042` to `1043` | The default PKI mount is `vault_intermediate`, an organization specific name with no environment override. `--auth-method` is a free string checked at run time. | Surprising default elsewhere; a typo is found late. | Confirmed. |
| F27 | Low | Reliability | `src/convert.rs:610` to `632`; `src/csr.rs:214`, `218` to `222` | Replacing a file is delete then create, not write then rename, and the `sync_all` result is dropped. `csr create` writes the CSR before it validates the key passphrase. | A failure midway leaves no file, or a CSR without its key. | Confirmed by trace. |
| F28 | Info | Delivery | `rust-toolchain.toml:5`; `.github/dependabot.yml` | The toolchain is pinned to 1.99.1; stable is 1.101.0 [[1]](https://blog.rust-lang.org/2026/12/24/Rust-1.101.0/). Dependabot watches cargo, actions, pip and docker, not this file. | The pin ages without a prompt. | Confirmed. Everything passed here on 1.100.1. |

## 5. What already works well and should be kept

1. **One implementation.** The MCP server calls the CLI, a parity test keeps the two in step, and `src/limits.rs` gives both the same defaults and ranges.
2. **Lean CLI.** The dependency budget script and the banned crate list keep the CLI at 131 crates with one TLS stack and no async runtime.
3. **Probe discipline.** One wall clock budget covers proxy CONNECT, STARTTLS, handshake and HTTP (`src/tls.rs:1096` to `1163`), so a slow peer cannot hold a probe open.
4. **Secret handling.** The `Secret` type is zeroized and redacted in `Debug`, flags warn when a secret is on the command line, debug output masks sensitive headers and URL credentials, and key material is removed from error text.
5. **Careful writes.** `create_new` with mode 0600 from the first byte, refusal of symlinks, formula escaping in CSV export.
6. **Hostile input.** Certificate text is escaped before it reaches a terminal, with a CI guard script. Property tests cover the hand written parsers.
7. **Lint floor.** `unwrap_used`, `expect_used` and `panic` are denied outside tests by `-D warnings`; each `unsafe` block is small and explained.
8. **Supply chain.** Actions pinned by digest, least privilege permissions, trusted publishing, SBOMs, provenance attestations, cosign, hash pinned Python requirements, a daily audit and an OpenSSL floor check.
9. **Exit codes for scripts** (0 to 10), documented in the README and in `--help` for `policy test`.
10. **Documentation checked by machines.** README commands, defaults and the changelog are verified in CI.

## 6. Research conclusions

Sources were read on 28 December 2026. Version claims not listed here are unverified.

1. **Rust toolchain.** Stable is 1.101.0, released 24 December 2026 [[1]](https://blog.rust-lang.org/2026/12/24/Rust-1.101.0/). The project pins 1.99.1 and keeps 1.91 as its floor. It is two releases behind with no known defect. The suite passed here on 1.100.1, so raising the pin is low risk (F28).
2. **OpenSSL branches.** 3.0 left support on 7 September 2026. 3.5 is the long term branch until 8 April 2030. 4.0 is supported until 14 May 2027, and the next long term branch is planned for April 2027 [[2]](https://openssl-library.org/policies/releasestrat/) [[3]](https://openssl-library.org/roadmap). The Linux release binary is built against 3.0 headers and uses the host library, which `SECURITY.md` already states.
3. **OpenSSL 4 in distributions.** Fedora 45 packages OpenSSL 4 and provides `libssl.so.4` [[7]](https://packages.fedoraproject.org/pkgs/openssl/openssl-libs/fedora-45.html); the Fedora change page announces the soname bump [[8]](https://fedoraproject.org/wiki/Changes/OpenSSL40). A binary that needs `libssl.so.3` needs a compatibility package there (F09).
4. **Portable Linux wheels.** PEP 600 limits `manylinux` wheels to a small set of core host libraries and expects other shared libraries to be bundled [[6]](https://peps.python.org/pep-600). OpenSSL is not in that set (F09).
5. **Known vulnerabilities.** `cargo audit` on the lock file found none. One warning: chrono is unmaintained [[13]](https://rustsec.org/advisories/RUSTSEC-2026-0543); it reaches only the MCP tree and `deny.toml` already records it. Python advisories were not audited here; the daily audit workflow covers them.
6. **CLI design guidance.** The Command Line Interface Guidelines ask for data on stdout and messages on stderr, a nonzero exit on failure, colour decided for each stream and switched off by `NO_COLOR` or a flag, no required prompt, and a confirmation before anything dangerous [[4]](https://clig.dev/). This supports F02, F07, F15 and F19.
7. **Closed pipes in Rust.** The standard library ignores SIGPIPE before `main`, so a write to a closed pipe returns an error and `println!` panics. The compiler flag that changes this is still unstable [[5]](https://doc.rust-lang.org/unstable-book/compiler-flags/on-broken-pipe.html). A CLI must handle it itself (F05).
8. **Shell completion.** `clap_complete` generates scripts ahead of time with `generate`; its dynamic engine is behind an unstable feature [[11]](https://docs.rs/clap_complete). Use the ahead of time path (F13).
9. **MCP tool hints.** `destructiveHint` defaults to true and false means additive only; clients treat hints as advice from a trusted server [[12]](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/) (F18).
10. **Comparable tools.**
    - **step (Smallstep).** Every command that writes files has `-f, --force`; without it the tool asks before it overwrites, and `step ca renew --out` renews without touching the old file [[9]](https://smallstep.com/docs/cli/certificate/create/) [[10]](https://smallstep.com/docs/cli/ca/renew/). Worth adopting: the `--force` contract (F02) and a renew that never surprises (F01).
    - **SSLyze.** Scans several servers at once with at most five connections to each, and publishes a schema for its JSON output [[14]](https://nabla-c0d3.github.io/blog/2020/04/05/sslyze-3-0-0-released) [[15]](https://nabla-c0d3.github.io/sslyze/documentation/json-output.html). Worth adopting: bounded concurrency across targets (F14) and, later, a published schema for `check` output.
    - **testssl.sh.** Serial by default with an opt in parallel mode for mass testing, and a batch mode that never waits for a key press [[16]](https://manpages.debian.org/bookworm/testssl.sh/testssl.1.en.html). Worth adopting: concurrency as an explicit option and a clear non interactive mode (F01, F19).

### References

1. [[1]](https://blog.rust-lang.org/2026/12/24/Rust-1.101.0/) Rust Release Team, "Announcing Rust 1.101.0", 24 December 2026.
2. [[2]](https://openssl-library.org/policies/releasestrat/) OpenSSL, "Release Strategy", last modified 7 May 2026.
3. [[3]](https://openssl-library.org/roadmap) OpenSSL, "Roadmap", release life cycle table.
4. [[4]](https://clig.dev/) Prasad, Firshman, Tashian and Parish, "Command Line Interface Guidelines".
5. [[5]](https://doc.rust-lang.org/unstable-book/compiler-flags/on-broken-pipe.html) The Rust Unstable Book, "on-broken-pipe".
6. [[6]](https://peps.python.org/pep-600) PEP 600, "Future manylinux Platform Tags for Portable Linux Built Distributions".
7. [[7]](https://packages.fedoraproject.org/pkgs/openssl/openssl-libs/fedora-45.html) Fedora Packages, `openssl-libs` 4.0.3 in Fedora 45.
8. [[8]](https://fedoraproject.org/wiki/Changes/OpenSSL40) Fedora Project, "Changes/OpenSSL40".
9. [[9]](https://smallstep.com/docs/cli/certificate/create/) Smallstep, "step certificate create".
10. [[10]](https://smallstep.com/docs/cli/ca/renew/) Smallstep, "step ca renew".
11. [[11]](https://docs.rs/clap_complete) docs.rs, `clap_complete`.
12. [[12]](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/) Model Context Protocol blog, "Tool annotations", 16 March 2026.
13. [[13]](https://rustsec.org/advisories/RUSTSEC-2026-0543) RustSec, RUSTSEC-2026-0543, "chrono is unmaintained", 14 September 2026.
14. [[14]](https://nabla-c0d3.github.io/blog/2020/04/05/sslyze-3-0-0-released) A. Diquet, "SSLyze 3.0.0 Released", 5 April 2020.
15. [[15]](https://nabla-c0d3.github.io/sslyze/documentation/json-output.html) SSLyze documentation, "Exporting and processing scan results in JSON".
16. [[16]](https://manpages.debian.org/bookworm/testssl.sh/testssl.1.en.html) Debian manual pages, `testssl(1)`.

## 7. Phased plan

Ranking is by impact first, then risk, then effort. Effort: S is under half a day, M is up to two days, L is longer. Each item is one pull request. Every merge to `main` releases, so each item must leave `main` shippable. The rules of `CLAUDE.md` apply to every commit.

Before starting, bring the local checkout up to the reviewed commit:

```bash
# Fast forward the local checkout to origin/main (next: confirm the commit)
git -C ~/dcert pull --ff-only origin main
# Confirm that HEAD is f9da905 or newer (next: start with P1.1)
git -C ~/dcert log -1 --oneline
```

### Phase 1: urgent fixes (data loss and correctness)

**P1.1 Renew decides before it issues (F01, F12, F19)**
- Problem: `vault renew` issues first and may then refuse to store; `vault store` cannot overwrite without a terminal.
- Change: add `--yes` to `vault renew` and `vault store`. In `renew_certificate`, settle the confirmation before `issue_certificate`: with `--yes` proceed; on a terminal ask first; otherwise fail before any request to the PKI mount. Give the MCP tools `vault_renew` and `vault_store` a boolean `confirm_overwrite` (default false) that maps to `--yes`.
- Files: `src/vault/kv.rs`, `src/cli.rs`, `src/main.rs`, `src/mcp/tools/vault.rs`, `src/mcp/params_vault.rs`, `README.md`, `CHANGELOG.md`.
- Effort: M. Dependencies: none. Risk: low; the path fails today. Breaking change: no.
- Acceptance: with a wiremock Vault and no terminal, `vault renew` without `--yes` sends zero requests to `/issue/` and exits 2; with `--yes` it sends one issue request and one KV write and exits 0. An MCP test shows `--yes` in the child arguments only when `confirm_overwrite` is true.

**P1.2 No silent overwrite, atomic replace (F02, F27)**
- Problem: file writers delete and replace existing files, including private keys, and a failure midway loses the output.
- Change: one writer in `src/convert.rs` that writes a temporary file in the destination directory (mode 0600 for private data) and then either links it into place without clobbering (default) or renames it over the destination (`--force`). Add `--force` to `csr create`, the four `convert` modes, `vault issue`, `vault sign`, `vault list --export` and `check --export-pem`. Without it an existing destination is an error that names the file and the flag. `csr create` checks both destinations and the passphrase before it generates anything. The trust cache in `src/trust.rs` keeps replace semantics. MCP tools gain `overwrite` (default false).
- Files: `src/convert.rs`, `src/csr.rs`, `src/vault/export.rs`, `src/output.rs`, `src/trust.rs`, `src/cli.rs`, `src/main.rs`, `src/mcp/tools/cert.rs`, `src/mcp/params.rs`, `README.md`, `CHANGELOG.md`.
- Effort: M. Dependencies: none (`tempfile` is already a dependency). Risk: medium; scripts that rerun a command must add `--force`. Breaking change: yes.
- Acceptance: a second `csr create --cn x` exits 2 and both files are byte identical to before; with `--force` both are replaced and the key has mode 0600. A write that fails midway leaves the old file intact. The existing symlink tests still pass.

**P1.3 A typo is not a network target (F03, F17)**
- Problem: missing files and mistyped subcommands are dialled as HTTPS hosts.
- Change: in `validate_target`, a value that contains a path separator or ends in `.pem`, `.crt`, `.cer`, `.der`, `.key`, `.csr`, `.p12` or `.pfx` and does not exist is "file not found", never a hostname. In `run`, inject `check` only when the first argument is a flag, `-`, an existing path, an `https://` URL, or a host with a dot or a port; otherwise let clap report the unknown subcommand with its suggestion. Derive the subcommand list from `Cli::command()` and delete `KNOWN_SUBCOMMANDS`.
- Files: `src/cli.rs`, `src/main.rs`, `tests/cli_tests.rs`, `README.md`, `CHANGELOG.md`.
- Effort: S. Dependencies: none. Risk: low. Breaking change: yes, small: a single label host such as `myhost` now needs `dcert check myhost`.
- Acceptance: `dcert check server.pem` (missing) exits 2 with "file not found", its error text holds no `https://`, and a test with a counting loopback listener behind `--connect-to` records no connection. `dcert verfy-key x` names `verify-key` in the error. `dcert example.com` and `dcert check localhost` behave as before. A test fails when a subcommand exists in clap and not in the routing list.

**P1.4 Bounded reads everywhere (F06)**
- Problem: fifteen reads of caller named files have no cap and accept devices and pipes.
- Change: route them through `read_capped` or `read_capped_string`, keeping `Zeroizing` for key material. Add a guard script, like `scripts/check_display_safe.py`, that fails when `fs::read` or `fs::read_to_string` appears in `src/` outside `src/fileio.rs` and test modules.
- Files: `src/convert.rs`, `src/main.rs`, `src/http.rs`, `src/vault/auth.rs`, `scripts/check_capped_reads.py`, its test, `.github/workflows/ci.yml`.
- Effort: S. Dependencies: none. Risk: low. Breaking change: no.
- Acceptance: each `convert` mode, `kb validate`, `vault sign --csr-file`, `vault revoke --cert-file` and `vault store` given a named pipe fail within one second with "not a regular file". The guard script passes on the tree and fails on a planted `fs::read`.

**P1.5 Honest MCP hints (F18)**
- Problem: tools that can replace data claim to be additive.
- Change: set `destructive_hint = true` on `vault_store`, `vault_renew` and every tool that takes the new `overwrite` or `confirm_overwrite` parameter.
- Files: `src/mcp/tools/vault.rs`, `src/mcp/tools/cert.rs`, `python/dcert-mcp/src/dcert_mcp/generated_tools.py` (regenerated), `README.md`.
- Effort: S. Dependencies: P1.1, P1.2. Risk: low; clients may ask for approval more often. Breaking change: no.
- Acceptance: a test lists the tools and asserts the hint for each tool that has an overwrite parameter; the parity tests pass.

### Phase 2: foundations (errors, tests, CI, configuration)

**P2.1 Print the whole error chain (F04)**
- Problem: pretty output drops the cause.
- Change: format with `{e:#}` at the three sites, still through `display_safe`.
- Files: `src/main.rs`, `src/watch.rs`, `tests/cli_tests.rs`.
- Effort: S. Dependencies: none. Risk: low; stderr text changes. Breaking change: no.
- Acceptance: `dcert csr validate nope.csr` prints the operating system reason ("No such file or directory") and exits 2; one test for each site.

**P2.2 Quiet exit on a closed pipe (F05)**
- Problem: a closed stdout causes a panic and exit 101.
- Change: on Unix, restore the default SIGPIPE action at the start of `main` (one commented `unsafe` call through `libc`, which is already in the tree). If the guard test below shows a probe dying on a socket write, switch to the fallback: a `outln!` macro that exits quietly on `BrokenPipe`, with `print_stdout` raised to deny.
- Files: `src/main.rs`, `Cargo.toml`, `scripts/cli_deps_budget.yaml` if the count moves, `tests/cli_tests.rs`.
- Effort: S (fallback M). Dependencies: none. Risk: medium; signal behaviour changes for the whole process. Breaking change: no.
- Acceptance: `dcert ciphers list | head -1` writes nothing to stderr and the pipeline succeeds under `set -o pipefail`. A probe against the handshake simulator that resets the connection during a write still exits 2 with a classified error.

**P2.3 Arguments that are not `UTF-8` (F16)**
- Problem: such an argument panics.
- Change: read `args_os`, route on `to_str`, and hand the `OsString` values to clap.
- Files: `src/main.rs`, `tests/cli_tests.rs`.
- Effort: S. Dependencies: P1.3 (same function). Risk: low. Breaking change: no.
- Acceptance: on Unix, `dcert check` with the bytes `0xff 0xfe` as its argument exits 2 with a usage or target error and no panic text.

**P2.4 Declare the OpenSSL requirement (F09, first step)**
- Problem: installs succeed on hosts where the binary cannot start.
- Change: add `depends_on "openssl@3"` to the generated Homebrew formula. State the host requirement for each platform in the "pip and uv" section of the README and in `python/dcert-cli/README.md`. Add a job that installs the Linux wheel in a `fedora:45` container and records whether `dcert --version` starts, to turn the suspected failure into a fact.
- Files: `.github/workflows/ci.yml`, `README.md`, `python/dcert-cli/README.md`.
- Effort: S. Dependencies: none. Risk: low. Breaking change: no.
- Acceptance: the generated formula contains the dependency and `brew test dcert` passes on a runner; the README check script passes; the new job reports the Fedora 45 result in its summary.

**P2.5 Version numbers that mean something (F10)**
- Problem: every release is a patch release.
- Change: let `scripts/ci/release_paths.py` choose the bump from the commit titles since the last tag: a `!` after the type or a `BREAKING CHANGE` footer gives major, `feat` gives minor, anything else patch. The workflow reads the result in place of its shell arithmetic.
- Files: `scripts/ci/release_paths.py`, `scripts/test_release_paths.py`, `.github/workflows/ci.yml`, `CLAUDE.md` (commit title rule), `README.md`.
- Effort: S. Dependencies: none. Risk: low; a wrong title gives a wrong bump, so the pull request template (P3.7) must name the rule. Breaking change: no.
- Acceptance: unit tests give 4.1.0 for a `feat`, 5.0.0 for `feat!` and 4.0.24 for `fix` from 4.0.23; a dry run of the workflow prints the same.

**P2.6 Gate the tag on every test job (F11, F12)**
- Problem: a tag can be cut before all tests have passed, and coverage has no floor.
- Change: add `python-lint`, `python-mcp` and `integration-test` to the `needs` of `auto-tag`. Add a floor to the coverage job at five points under its current total. List the `checks.yml` jobs that branch protection should require (a manual step for Dejan).
- Files: `.github/workflows/ci.yml`, `.github/workflows/checks.yml`.
- Effort: S. Dependencies: none. Risk: low; a release starts a few minutes later. Breaking change: no.
- Acceptance: the workflow graph shows `auto-tag` after the three jobs; zizmor passes; the coverage job fails on a branch that deletes a tested module's tests.

**P2.7 Exit codes in one table (F20)**
- Problem: the documented table is incomplete.
- Change: document 9, 10 and 130 in the README table and in the top level `--help`. Add a script check that the table matches `cli::exit_code`. Do not renumber.
- Files: `README.md`, `src/cli.rs`, `scripts/check_docs_commands.py` or a sibling, its test.
- Effort: S. Dependencies: none. Risk: none. Breaking change: no.
- Acceptance: the check fails when a constant is added to `exit_code` without a README row.

**P2.8 Vault options checked at parse time (F26)**
- Problem: `--auth-method` is a free string and the PKI mount default cannot be set by environment.
- Change: make `--auth-method` a value enum (`token`, `ldap`, `approle`). Add `env = "DCERT_VAULT_PKI_MOUNT"` to the `--mount` options. Keep the default.
- Files: `src/cli.rs`, `src/main.rs`, `src/vault/auth.rs`, `README.md`.
- Effort: S. Dependencies: none. Risk: low. Breaking change: no.
- Acceptance: `dcert vault --auth-method ldpa list` fails in clap with the three allowed values; `DCERT_VAULT_PKI_MOUNT=pki dcert vault list` calls `/v1/pki/...` on the wiremock Vault.

### Phase 3: improvements (architecture, performance, CLI experience)

**P3.1 Vault commands return data (F08, F24)**
- Problem: `--format` is ignored on four commands because the library prints.
- Change: one pull request per command (`validate`, then `issue` and `sign`, then `renew`, then `revoke` and `store`). Each function returns a serializable result; `src/main.rs` prints it through `print_structured`. Progress text moves to stderr.
- Files: `src/vault/kv.rs`, `src/vault/pki.rs`, `src/vault/export.rs`, `src/main.rs`, tests beside each.
- Effort: M for each of the four. Dependencies: P1.1. Risk: medium; pretty output must stay the same. Breaking change: no (stdout text in pretty mode is kept; progress lines move to stderr).
- Acceptance: for each command, `-f json` puts exactly one JSON document on stdout; a snapshot test shows unchanged pretty output.

**P3.2 Watch mode for machines (F07)**
- Problem: watch output cannot be parsed and the exit status says nothing.
- Change: in JSON mode print one compact document per pass on one line (`iteration`, `at`, `changed`, `results`, `failures`); in YAML mode separate passes with `---`. Banners and "Watch stopped." go to stderr. The exit code is the worst code of the last pass.
- Files: `src/watch.rs`, `src/main.rs`, `README.md`, `CHANGELOG.md`.
- Effort: M. Dependencies: none. Risk: low. Breaking change: yes (stdout shape and exit status of `--watch`).
- Acceptance: every stdout line of `--watch 1 -f json` parses as JSON; a watch over an expired test certificate that is interrupted exits 4.

**P3.3 Shell completion (F13)**
- Problem: no completion.
- Change: add `dcert completions <shell>` with `clap_complete` ahead of time generation. Install completions from the Homebrew formula.
- Files: `Cargo.toml`, `src/cli.rs`, `src/main.rs`, `scripts/cli_deps_budget.yaml`, `.github/workflows/ci.yml`, `README.md`.
- Effort: S. Dependencies: P1.3. Risk: low; one more crate in the CLI tree. Breaking change: no.
- Acceptance: `dcert completions bash | bash -n` succeeds; zsh, fish and PowerShell scripts are generated; the dependency budget check passes.

**P3.4 Probe targets in parallel (F14)**
- Problem: many targets are probed in series.
- Change: add `--jobs N` to `check` and `diagnose` (default 4, range 1 to 16 in `src/limits.rs`). Use scoped threads; buffer the stderr lines of each target and print results in input order.
- Files: `src/watch.rs`, `src/cli.rs`, `src/limits.rs`, `src/mcp/params.rs` (parity), `README.md`.
- Effort: M. Dependencies: P3.2. Risk: medium; shared state in the DNS limiter and debug output. Breaking change: no.
- Acceptance: eight unreachable loopback targets with `--timeout 2` finish in under 6 seconds; JSON output for four test servers is identical with `--jobs 1` and `--jobs 4`.

**P3.5 Colour control (F15)**
- Problem: no flag, and colour follows stdout only.
- Change: add a global `--color auto|always|never` and honour `TERM=dumb`.
- Files: `src/cli.rs`, `src/main.rs`, `README.md`.
- Effort: S. Dependencies: none. Risk: low. Breaking change: no.
- Acceptance: under a pseudo terminal `--color never` emits no escape byte on either stream; `--color always | cat -v` shows them.

**P3.6 Confirm a revoke (F19)**
- Problem: revocation runs at once.
- Change: `vault revoke` asks on a terminal and requires `--yes` without one. The MCP tool passes `--yes`; it already declares itself destructive.
- Files: `src/vault/pki.rs`, `src/cli.rs`, `src/main.rs`, `src/mcp/tools/vault.rs`, `README.md`, `CHANGELOG.md`.
- Effort: S. Dependencies: P1.1. Risk: low. Breaking change: yes (scripts must add `--yes`).
- Acceptance: without a terminal and without `--yes`, no request reaches `/revoke` on the wiremock Vault.

**P3.7 Contributor documents (F21)**
- Problem: no contributor guide or templates; one very long README.
- Change: first pull request: `CONTRIBUTING.md` (the local gate, the commit title rule from P2.5, the attribution rule), `CODEOWNERS`, a pull request template. Second pull request: move the command reference from the README into `docs/commands/` with the README as an index, and point `scripts/check_docs_commands.py` at the new files.
- Files: new files under the root, `.github/` and `docs/`; `README.md`; `scripts/check_docs_commands.py`; `scripts/docs_commands.yaml`.
- Effort: S, then M. Dependencies: P2.5. Risk: low; links from PyPI and release notes must keep working. Breaking change: no.
- Acceptance: the link check and the docs command check pass; the README is under 600 lines.

**P3.8 Compliance scope before sorting (F25)**
- Problem: the scope guess reads the list after it may have been reordered.
- Change: confirm first with the test below. Then compute the scope from the certificate with the highest chain index.
- Files: `src/compliance.rs`, `src/output.rs`.
- Effort: S. Dependencies: none. Risk: low. Breaking change: no.
- Acceptance: a private three certificate chain gives the same compliance report with and without `--sort-expiry asc` under `--no-trust-check`.

**P3.9 Windows key files (F22)**
- Problem: suspected exposure window and `PATH` lookup.
- Change: confirm on Windows first. Then create the file empty, restrict it, and only then write the contents; call `icacls` by its full path under `%SystemRoot%\System32`.
- Files: `src/convert.rs`.
- Effort: S. Dependencies: P1.2 (same writer). Risk: low. Breaking change: no.
- Acceptance: a Windows test reads the ACL after creation and before the write and finds only the current user.

### Phase 4: optional enhancements

**P4.1 Self contained binaries (F09, second step).** Link OpenSSL 3.5 statically on macOS and Linux as the Windows build does, reusing the floor and upstream checks. Files: `.github/workflows/ci.yml`, `scripts/openssl_floor.yaml`, `SECURITY.md`. Effort: L. Dependencies: P2.4 and the answer to question 4. Risk: medium; dcert then owns every OpenSSL patch on all platforms. Breaking change: no. Acceptance: `ldd` and `otool -L` show no OpenSSL library; the wheel starts in `fedora:45` and on macOS without Homebrew.

**P4.2 Linux aarch64 (F23).** Add an `aarch64-unknown-linux-gnu` build on a hosted ARM runner, a `manylinux_2_34_aarch64` wheel and a two architecture image. Files: `.github/workflows/ci.yml`, `scripts/build_wheels.py`, `Dockerfile`, `README.md`. Effort: M. Dependencies: none. Risk: low. Breaking change: no. Acceptance: `docker run --platform linux/arm64 ghcr.io/scgis-wales/dcert --version` prints the version.

**P4.3 Toolchain pin kept current (F28).** Raise the pin to the current stable and add a weekly job that fails when `rust-toolchain.toml` is more than one stable release behind. Files: `rust-toolchain.toml`, `.github/workflows/audit.yml`, a small script with its test. Effort: S. Risk: low. Breaking change: no. Acceptance: the job fails on a pin of 1.99.1 and passes on the current stable.

**P4.4 Man page and quiet mode (F13).** Generate `dcert.1` with `clap_mangen` at release time and add `-q, --quiet` to silence notes and warnings on stderr. Files: `Cargo.toml`, `src/cli.rs`, `.github/workflows/ci.yml`. Effort: S. Risk: low. Breaking change: no. Acceptance: `man ./dcert.1` renders; `--quiet` leaves stderr empty on a successful check.

**P4.5 Published schema for `check` output.** Add `dcert check --schema` beside the existing `kb schema` and `policy schema`, following SSLyze [[15]](https://nabla-c0d3.github.io/sslyze/documentation/json-output.html). Files: `src/output.rs`, `src/cli.rs`, `src/main.rs`. Effort: M. Dependencies: P3.1. Risk: low. Breaking change: no. Acceptance: every JSON document in the CLI tests validates against the schema.

## 8. Items considered and rejected

| Item | Reason for rejecting |
|---|---|
| A rewrite, or an async runtime in the CLI | No evidence supports it. The blocking design is simple, fast and well tested; scoped threads cover P3.4. |
| Replacing OpenSSL with rustls in the CLI | The probe needs OpenSSL's control over cipher strings, groups, legacy protocols and post quantum hybrids. |
| Splitting the crate into a workspace | The feature split and the dependency budget already separate CLI and server. A workspace would touch every release script for little gain. |
| A configuration file for the CLI | Flags and environment variables cover today's needs and the defaults have one home in `src/limits.rs`. A file adds a third precedence layer with no finding behind it. See question 7. |
| Structured logging in the CLI | `--debug` on stderr suits a short lived command. The server already uses `tracing`. |
| Renumbering exit codes | A breaking change for every script. Document them instead (P2.7). |
| Removing the default `check` command | `dcert example.com` is documented and convenient. P1.3 narrows it instead. |
| A prompt in place of `--force` | A prompt blocks scripts and the MCP child, and the guidelines advise against requiring one [[4]](https://clig.dev/). |
| A panic hook that hides the closed pipe message | It matches message text and would hide real panics that mention pipes. |
| Retries inside `check` | A diagnostic should report the first failure. `diagnose --repeat` already exists for sampling. |
| Changing the truststore default password `changeit` | It is the Java convention and protects no secret. |
| Release build cache as a finding | zizmor already runs on the workflows; I found no evidence of a poisoning path and did not want to pad the list. |

## 9. Assumptions, gaps and open questions

### What was and was not read

Rule 1 asks for all code to be read first. The repository holds about 49,000 lines of Rust and 14,000 lines of Python, YAML and workflow. I did not read all of it, so the scores are provisional where they rest on code read by search only.

- **Read in full or almost in full:** `src/main.rs`, `src/cli.rs`, `src/watch.rs`, `src/lib.rs`, `src/limits.rs`, `src/fileio.rs`, `src/secret.rs`, `src/tlsopts.rs` (all non test code), `Cargo.toml`, `build.rs`, `deny.toml`, `clippy.toml`, `rust-toolchain.toml`, `Dockerfile`, `CLAUDE.md`, both `pyproject.toml` files, `python/dcert-mcp/src/dcert_mcp/binary.py`, `scripts/ci/build_release.sh`, `docs/plans/2026-12-security-reliability-hardening.md`.
- **Read in part (the sections cited in the findings):** `src/convert.rs`, `src/csr.rs`, `src/output.rs`, `src/tls.rs`, `src/http.rs`, `src/debug.rs`, `src/compliance.rs`, `src/vault/kv.rs`, `src/vault/pki.rs`, `src/vault/export.rs`, `src/vault/auth.rs`, `src/mcp/exec.rs`, `src/mcp/tools/vault.rs`, `src/mcp/tools/cert.rs`, `.github/workflows/ci.yml`, `.github/workflows/checks.yml`, `README.md`, `SECURITY.md`, `CHANGELOG.md`, `scripts/build_wheels.py`, `python/dcert-mcp/src/dcert_mcp/cli.py`.
- **Not read, or reached by search only:** `src/cert.rs`, `ciphers.rs`, `ciphers_table.rs`, `connect.rs`, `deadline.rs`, `diagnose.rs`, `dns.rs`, `handshake.rs`, `kbref.rs`, `keyex.rs`, `mtls.rs`, `netpolicy.rs`, `ocsp.rs`, `proxy.rs`, `root_stores.rs`, `trust.rs`, `trust_programs.rs`, `tlsscan.rs`, `testutil.rs`, `src/tlspolicy/`, `src/vault/client.rs`, `src/vault/mod.rs`; the rest of `src/mcp/` (main, config, http, params, validate, cliargs, security, tests); everything under `tests/`; `kb/`; `src/trust_anchors/`; `packaging/`; `docs/security/`; the other plans in `docs/plans/`; `audit.yml` and `codeql.yml`; most of `scripts/`; the rest of the Python package and its tests; both Python READMEs.

### Assumptions and limits

1. The target is `origin/main` at `f9da905`, not the local tree at 4.0.14.
2. Tests ran on Linux only, with Rust 1.100.1 and OpenSSL 3.0.13. macOS and Windows behaviour (F09, F22) is traced, not run.
3. Rust coverage and `cargo deny` were not run: the tools could not be installed in the review environment.
4. Vault behaviour was reproduced against a small mock, not a real Vault.
5. The repository settings (branch protection, required checks, environments) are not visible from the code.
6. Secrets: none were printed. The mock used a placeholder token. A search of the tracked files at `f9da905` found no private key file; the two fixture keys present at 4.0.14 are gone.

### Open questions for Dejan

1. **F02.** Refuse to overwrite by default in one step (breaking, as planned in P1.2), or ship one release that only warns first?
2. **F01.** Is an explicit `confirm_overwrite` parameter right for the MCP renew and store tools, or should the client's approval of a destructive tool be enough?
3. **F03.** Is it acceptable that a single label host needs `dcert check myhost`?
4. **F09.** Keep host OpenSSL on macOS and Linux and declare it (P2.4), or move to static OpenSSL 3.5 (P4.1) and own the patching?
5. **F10.** Adopt minor and major bumps from commit titles? P1.2, P1.3, P3.2 and P3.6 would then make the next release 5.0.0. Would you rather batch them?
6. **F11.** Which checks does branch protection require today?
7. Your coding standard keeps configuration in files. Do you want a CLI configuration file (for example default timeouts, proxy and Vault mount) although no finding calls for one?
8. Do you want a second reading pass over the modules listed as not read before implementation starts?
9. **F26.** Should the default PKI mount stay `vault_intermediate`?


## 10. Outcome

Implemented in one pull request, released as 5.0.0. The owner approved the plan without answering the questions above, so the plan's own recommendations were used:

| Question | Decision |
|---|---|
| 1 | Refuse to overwrite by default, in one step |
| 2 | An explicit `confirm_overwrite` parameter |
| 3 | A single label host needs `dcert check myhost` |
| 4 | Keep the OpenSSL of the host and declare it. **P4.1 (static OpenSSL) was not done** |
| 5 | Versions follow commit titles |
| 6 | Branch protection is not enabled on `main`; see below |
| 7 | No configuration file |
| 8 | No second reading pass |
| 9 | The default PKI mount stays `vault_intermediate` |

Differences from the text above: P3.1 landed in one change; the compliance scope (P3.8) comes from the chain as presented; the toolchain check (P4.3) runs with the daily audit.

If branch protection is enabled, require every job of `ci.yml` that runs on pull requests, and from `checks.yml`: Test (macos-latest), Test (windows-latest), Rust coverage, Shipped binary on OpenSSL 3.5, Workflow lint, Dependency review, Wheel builder test and Documentation links.
