# Execution plan: security, reliability and resilience hardening

Baseline: `main` at a0d0e45 ("chore: bump version to 4.0.14 [skip ci]"). Author: Dejan Gregor.

**Goal:** close the residual security, reliability and code quality gaps found by a static review of dcert 4.0.14.

**Approach:** thirteen small tasks, one pull request each, ordered by risk. Each task starts by confirming the finding against the code, then test first, then the fix.

**Tech stack:** Rust 1.99.1 (MSRV 1.91), OpenSSL, tokio, axum and rmcp behind the `mcp` feature, Python 3.12 or later for `dcert-mcp`, GitHub Actions.

## How to run this plan

Open Claude Code in the dcert repository and give it this prompt:

```text
Read CLAUDE.md, then execute docs/plans/2026-12-security-reliability-hardening.md.
Work task by task in the order given. One branch and one pull request per task.
Follow the rules in the "Rules" section exactly. Stop and ask me at every "Decision" item.
```

## Scope and limits of the review

- **Reviewed by reading:** `src/mcp/` (exec, validate, http, security), `src/netpolicy.rs`, `src/dns.rs`, `src/deadline.rs`, `src/mtls.rs`, the unsafe blocks in `src/tls.rs` and `src/ciphers.rs`, file and secret handling in `src/vault.rs`, `src/cert.rs`, `src/convert.rs` and `src/main.rs`, the Python `binary.py` and `config.yaml`, `Cargo.toml`, `deny.toml`, `Dockerfile`, `dependabot.yml` and the structure of the three workflows.
- **Reviewed by search only:** `src/compliance.rs`, `src/diagnose.rs`, `src/output.rs`, `src/csr.rs`, `src/tlspolicy/`, `src/kbref.rs`, `src/trust.rs`, the rest of the Python package and the scripts.
- **Not run:** no Rust toolchain was available in the review environment, so `cargo clippy`, `cargo test`, `cargo audit` and `cargo deny` were not executed. The daily `audit.yml` workflow is the current evidence for dependency advisories.
- **Line numbers** refer to the baseline commit. Every task begins with a "Confirm" step because a finding from search alone can be wrong.

## What is already in good shape

No change is planned here. This list exists so the executor does not redo it.

- Zero `unwrap`, `expect` or `panic!` outside test code; clippy lints enforce this.
- Every `unsafe` block is small, commented and limited to OpenSSL FFI; the client certificate callback catches panics before they reach C.
- MCP tool arguments cannot become flags (`--` separator, `reject_flag_like`), paths are confined to roots with symlink chain resolution, and secrets travel by environment or private temp file, never argv.
- Destination policy is enforced twice (server, then child at socket level) with DNS pinning for HTTP fetches.
- OIDC validation pins algorithms, issuer, audience, `nbf`, token type and JWKS origin, with a throttled and size capped JWKS refresh.
- HTTP mode refuses to start unauthenticated on a non loopback address; error detail never reaches an unauthenticated caller.
- Workflows are pinned by commit digest, default to `contents: read`, publish with OIDC trusted publishing, and produce SBOMs, provenance attestations and cosign signatures.
- The Docker image is digest pinned and runs as an unprivileged user.

## Findings

Severity reflects impact on a production deployment of `dcert-mcp` in HTTP mode, or on a CLI user probing a hostile endpoint.

### Security

| ID | Severity | Finding | Evidence |
|---|---|---|---|
| S1 | Medium | Certificate fields reach the terminal without `display_safe` on several output paths, so a hostile certificate can inject ANSI or OSC escape sequences. The main pretty printer already escapes; these do not. | `src/main.rs:552,738,740,808`; `src/vault.rs:1656,1659,1661`; `src/output.rs:312,799,802,1106,1120` |
| S2 | Medium | The Rust HTTP server accepts a static bearer token of any length. The Python proxy refuses anything under 32 characters (`min_token_length` in `config.yaml`). | `src/mcp/http.rs:267`; no length check anywhere in `src/mcp` |
| S3 | Low | The authentication failure limiter keys on the full client address. An IPv6 client can rotate inside its own /64 and never reach the limit, while filling the 10,000 entry map. | `src/mcp/security/middleware.rs:220,278` |
| S4 | Low | Every child process inherits the server environment except `DCERT_MCP_*`. A `check` or `tls-scan` child therefore holds `VAULT_TOKEN` and any other secret in the server environment that it never needs. | `src/mcp/exec.rs:115-121` |
| S5 | Low | `vault validate` writes the private key read from Vault KV to a temp directory to reuse the file based key match. The bytes are not zeroized and the key touches disk without need. | `src/vault.rs:1528-1535` |
| S6 | Low | `vault list --export` writes with `fs::write`, which follows a symlink at the destination and overwrites silently. `convert.rs` already has a `create_new` writer for this reason. | `src/vault.rs:1102,1106` and the xlsx branch |
| S7 | Low | `is_internal_v6` omits deprecated site local `fec0::/10`, documentation `2001:db8::/32`, IPv4 compatible `::/96`, Teredo `2001::/32` and discard `100::/64`. | `src/netpolicy.rs:58-85` |
| S8 | Low | MCP server settings are read in about 25 places with three boolean dialects. A typo in a numeric limit (`DCERT_MCP_MAX_BODY_BYTES`, `DCERT_MCP_REQUEST_TIMEOUT`, `DCERT_MCP_SESSION_TTL`, `DCERT_MCP_MAX_CONCURRENT_REQUESTS`, `DCERT_MCP_JWKS_TTL`, `DCERT_MCP_JWKS_MAX_STALE`) silently falls back to the default, while the failure limiter and destination policy refuse to start. `DCERT_MCP_ALLOW_INSECURE` and `DCERT_MCP_BEHIND_TLS` accept `1` and `true` only; `DCERT_MCP_DEBUG` and the deny flag also accept `yes` and `on`. | `src/mcp/http.rs:27-33,297-299,318-322,419-423,571`; `src/mcp/security/oidc.rs:60-67,116-123`; `src/mcp/exec.rs:77-81`; `src/netpolicy.rs:203-209` |
| S9 | Low | Publish jobs do not use GitHub Environments, so there is no approval gate between a merge to `main` and five public channels. `TAP_GITHUB_TOKEN` is a stored token with persisted credentials in two jobs. The November plan notes push protection as still disabled. | `.github/workflows/ci.yml:659-670,1471-1479,2014,2090`; no `environment:` key in any workflow |
| S10 | Low | Release notes tell users to pipe `curl` into `tar` and move the binaries with `sudo`, with no checksum or attestation check, although attestations exist. | `.github/workflows/ci.yml:1647-1671` |
| S11 | Info | Tool results carry text controlled by the probed endpoint (certificate fields, HTTP headers, body evidence) to the model client with no marking as untrusted. This is a prompt injection surface inherent to the tool. | `src/mcp/exec.rs:344` (`format_tool_output`) |

### Reliability and resilience

| ID | Severity | Finding | Evidence |
|---|---|---|---|
| R1 | Medium | Local input files are read whole with no size cap and no file type check. A FIFO or device blocks the CLI for ever; a very large file exhausts memory. Stdin already has a cap (`MAX_STDIN_SIZE`). | `src/cert.rs:586,601`; `src/main.rs:114,123,752`; `src/tls.rs:544`; `src/diagnose.rs:291` |
| R2 | Medium | `cargo test` runs on Linux only. Windows and macOS code paths (platform trust store, Windows signals, path handling) are compiled for release but not tested. | `.github/workflows/ci.yml:44-94,216`; the OS matrices at lines 1205 and 2167 test wheels, not the crate |
| R3 | Low | Each DNS lookup spawns a thread that is abandoned on timeout. Under `--watch` with a hung resolver the process gains one blocked thread per target per iteration. The one second floor per address also lets the connect phase exceed `--timeout` for hosts with many addresses. | `src/dns.rs:37,57-59` |
| R4 | Low | HTTP mode has no load shedding: tower's concurrency queue is unbounded (the code comment says so) and a queued request waits until the 120 second timeout. There is no limit per authenticated principal, so one client can hold all 64 request slots and all 10 subprocess slots. | `src/mcp/http.rs:436-455`; `src/mcp/exec.rs:14` |
| R5 | Low | Nothing checks that `DCERT_MCP_REQUEST_TIMEOUT` exceeds the subprocess timeout plus the permit wait. A misordered pair turns every slow probe into a 504. | `src/mcp/http.rs:418-424`; `src/mcp/exec.rs:23-25` |

### Code quality and testing

| ID | Severity | Finding | Evidence |
|---|---|---|---|
| Q1 | Medium | No property or fuzz tests cover the hand written parsers that read hostile input. | `read_http_response` in `src/tls.rs`; the CONNECT reply in `src/proxy.rs`; `parse_connect_to` and `parse_resolve` in `src/connect.rs`; `Rule::parse` in `src/netpolicy.rs`; `inject_flags` in `src/mcp/exec.rs` |
| Q2 | Low | Rust coverage is not measured. The Python package gates at 85 per cent. | no coverage tool in any workflow |
| Q3 | Low | Five source files exceed 1,800 lines and `ci.yml` is 2,373 lines. | `src/vault.rs` 3,178; `src/main.rs` 2,083; `src/diagnose.rs` 1,990; `src/tls.rs` 1,885; `src/compliance.rs` 1,882 |
| Q4 | Low | Two private keys are committed as test data. They are test only, but they trip secret scanners and normalize keys in git. | `tests/data/verify-key-discovery/app.key`, `server.key` |

## Rules

1. **Attribution.** `CLAUDE.md` governs every commit, pull request and merge. Author and committer are `api-py` only. No `Co-Authored-By` trailers and no "Generated with" footers.
2. **One task, one pull request.** Every merge to `main` releases. Branch name `plan/srh-<task id>`, for example `plan/srh-t01`. Do not merge; leave the pull request for review.
3. **Confirm, then test first.** Run the task's "Confirm" step. If the code differs from the finding, stop and report. Otherwise write the failing test, see it fail, then implement.
4. **Local checks before every push** (from `CLAUDE.md`):

   ```bash
   # Format and lint the Rust code (next: tests)
   cargo fmt --check && cargo clippy --all-targets -- -D warnings
   # Run the Rust tests for the CLI (next: the MCP feature)
   cargo test
   # Lint and test with the MCP server feature (next: script checks)
   cargo clippy --all-targets --features mcp -- -D warnings && cargo test --features mcp
   # Check CLI dependencies and run the script tests (next: Python package checks)
   python scripts/check_cli_deps.py && python -m pytest scripts -q
   # Lint, type check and test the dcert-mcp Python package (next: push)
   cd python/dcert-mcp && ruff check src tests ../../scripts && ruff format --check src tests ../../scripts && mypy && pytest; cd -
   ```

5. **Scope.** Change only what the task names. Record anything else under "Found, not changed" in the pull request.
6. **Dependencies.** No new runtime dependency for the `dcert` CLI. `scripts/check_cli_deps.py` must stay green. Dev dependencies are allowed where a task names them.
7. **Prose style** in user facing strings and docs: Oxford English, short sentences, no em dashes.
8. **Stop conditions.** Stop and report when a check fails twice for the same reason, when a task reaches a "Decision", or when the code differs from this plan.

## Decisions

| ID | Question | Recommendation |
|---|---|---|
| D1 | S2: refuse a static token under 32 characters, or warn only? Refusing breaks existing deployments with short tokens on upgrade. | Refuse, with the message naming the minimum. It matches the Python proxy. |
| D2 | S8: should an invalid numeric or boolean setting stop the server from starting? | Yes for all `DCERT_MCP_*` settings; note it in the CHANGELOG as a behaviour change. |
| D3 | S9: add a `release` Environment with a required reviewer to the publish jobs? This ends fully automatic release on merge. | Add the Environment with no reviewer first (gains scoped secrets and deployment history), then decide on the reviewer. |
| D4 | S11: wrap endpoint controlled text in tool results with a fixed untrusted content banner? It changes tool output that clients may parse. | Add the banner to the stderr style sections only, behind `DCERT_MCP_MARK_UNTRUSTED=1`, default off for one release. |
| D5 | Q3: split `ci.yml` into reusable workflows? PyPI trusted publishing is bound to the workflow file name. | Do not split the publish jobs. Split only the pull request checks. |

## Review focus

Conditions no task below would otherwise test, most likely first. Each has its test in the task named.

1. A certificate subject containing `ESC ] 0 ; x BEL` printed by `verify-key`, `csr validate`, `vault validate` and chain diff must appear escaped (T01).
2. `dcert check /dev/zero` and a FIFO path must fail within a second with a clear message, not hang or exhaust memory (T02).
3. `DCERT_MCP_MAX_BODY_BYTES=1mb` must stop the server with a message naming the variable (T04).
4. An IPv4 mapped IPv6 client address must share a limiter bucket with its IPv4 form (T05).
5. A `check` child must not see `VAULT_TOKEN`, while a `vault` child still does when the address policy allows it (T06).

---

## Tasks

### T01: escape certificate text on every output path (S1)

**Files:** modify `src/main.rs`, `src/vault.rs`, `src/output.rs`; test in `tests/regressions.rs` and the unit tests of `src/output.rs`.

- [ ] **Confirm.** `rg -n "display_safe" src` and compare with the lines in S1. List every `println!` that prints a subject, issuer, SAN, common name or acceptable CA name without it.
- [ ] **Test.** `hostile_subject_is_escaped_by_verify_key`, `..._by_csr_validate`, `..._by_chain_diff`: build a certificate with `testutil` whose CN is `evil\x1b]0;pwned\x07.example`, run the path, assert stdout contains `evil\u{1b}]0;pwned\u{7}.example` and contains no raw `\x1b]`.
- [ ] **Implement.** Wrap each listed value in `crate::debug::display_safe`. For joined SAN lists, escape each entry before joining. JSON and YAML output are unchanged (serde already escapes).
- [ ] **Guard.** Add a script check `scripts/check_display_safe.py` (with `scripts/test_check_display_safe.py`) that fails when a `println!` in `src/` formats a field named `subject`, `issuer`, `sans`, `san`, `common_name` or `cert_subject` without `display_safe` on the same statement. Wire it into the existing script test job.
- [ ] **Verify.** Local checks pass; the three new tests pass.

### T02: bounded, regular file only input reads (R1)

**Files:** create `src/fileio.rs`; modify `src/lib.rs`, `src/limits.rs`, `src/cert.rs`, `src/main.rs`, `src/tls.rs`, `src/diagnose.rs`; test in `src/fileio.rs` and `tests/regressions.rs`.

**Interface produced:**

```rust
// src/limits.rs
pub const MAX_INPUT_FILE_BYTES: usize = /* the current value of MAX_STDIN_SIZE in src/main.rs */;

// src/fileio.rs
/// Read a regular file of at most `cap` bytes. Refuses FIFOs, devices,
/// sockets and directories before opening for read.
pub fn read_capped(path: &std::path::Path, cap: usize, what: &str) -> anyhow::Result<Vec<u8>>;
pub fn read_capped_string(path: &std::path::Path, cap: usize, what: &str) -> anyhow::Result<String>;
```

- [ ] **Confirm.** Open each line listed in R1 and check it is an uncapped `fs::read` or `fs::read_to_string` of a caller supplied path.
- [ ] **Test.** `refuses_a_fifo_without_blocking` (unix; create with `mkfifo`, assert error within one second and message contains "not a regular file"), `refuses_a_file_over_the_cap` (cap 16, file 17 bytes, message names `what` and the cap), `reads_a_file_at_the_cap`, `refuses_a_directory`.
- [ ] **Implement.** `metadata` first (follows symlinks, so a link to a regular file still works), reject unless `is_file()`, then `File::open(..).take(cap + 1)` and reject at `cap + 1` bytes. Move `MAX_STDIN_SIZE` to `limits.rs` under the new name and use it for stdin too. Replace the seven call sites. Private key reads keep their `Zeroizing` wrapper.
- [ ] **Verify.** `dcert check /dev/zero` exits non zero at once. Local checks pass.

### T03: minimum length for the static bearer token (S2, Decision D1)

**Files:** modify `src/mcp/http.rs`, `src/mcp/config.rs`, `README.md`, `python/dcert-mcp/README.md`, `CHANGELOG.md`; test in `src/mcp/tests.rs`.

**Interface produced:** `pub(crate) const MIN_STATIC_TOKEN_LEN: usize = 32;` in `src/mcp/config.rs` and `pub(crate) fn check_static_token(token: &str) -> Result<(), String>`.

- [ ] **Confirm.** `rg -n "DCERT_MCP_AUTH_TOKEN" src/mcp` shows no length check.
- [ ] **Test.** `static_token_under_32_chars_refuses_to_start` (message contains `DCERT_MCP_AUTH_TOKEN` and `32`), `static_token_of_32_chars_is_accepted`, `whitespace_only_token_is_refused`.
- [ ] **Implement.** Call `check_static_token` in `run_http_mode` straight after the token is read; map the error to `refusing to start: ...`. Add the constant to `scripts/sync_defaults.yaml` so CI keeps it equal to `min_token_length` in the Python `config.yaml`.
- [ ] **Verify.** Local checks pass, including `scripts/sync_defaults.py`.

### T04: one typed loader for MCP server settings, failing closed (S8, Decision D2)

**Files:** modify `src/mcp/config.rs`, `src/mcp/http.rs`, `src/mcp/security/oidc.rs`, `src/mcp/exec.rs`; test in `src/mcp/tests.rs`.

**Interface produced (all in `src/mcp/config.rs`):**

```rust
/// `1|true|yes|on` and `0|false|no|off`, any case. Anything else is an error naming `name`.
pub(crate) fn env_flag(name: &str, default: bool) -> Result<bool, String>;
/// Unset or empty gives `default`. A value that does not parse or lies outside `range` is an error naming `name`.
pub(crate) fn env_number<T>(name: &str, default: T, range: std::ops::RangeInclusive<T>) -> Result<T, String>
where T: std::str::FromStr + PartialOrd + std::fmt::Display + Copy;

#[derive(Debug, Clone)]
pub(crate) struct HttpSettings {
    pub max_body_bytes: usize,        // DCERT_MCP_MAX_BODY_BYTES, 1024..=16 MiB, default 1 MiB
    pub max_concurrent: usize,        // DCERT_MCP_MAX_CONCURRENT_REQUESTS, 1..=1024, default 64
    pub request_timeout: Duration,    // DCERT_MCP_REQUEST_TIMEOUT, 1..=3600 s, default 120
    pub session_ttl: Duration,        // DCERT_MCP_SESSION_TTL, 1..=86400 s, default 300
    pub jwks_ttl: Duration,           // DCERT_MCP_JWKS_TTL, 60..=86400 s, default 3600
    pub jwks_max_stale: Duration,     // DCERT_MCP_JWKS_MAX_STALE, 0..=604800 s, default 86400
    pub allow_insecure: bool,         // DCERT_MCP_ALLOW_INSECURE
    pub behind_tls: bool,             // DCERT_MCP_BEHIND_TLS
}
impl HttpSettings { pub(crate) fn from_env() -> Result<Self, String>; }
```

- [ ] **Confirm.** The call sites in S8 still parse inline.
- [ ] **Test.** `invalid_body_limit_refuses_to_start` (`1mb`), `zero_request_timeout_is_refused`, `flag_accepts_all_eight_spellings`, `flag_rejects_maybe`, `unset_values_take_documented_defaults`.
- [ ] **Implement.** Build `HttpSettings` once at the top of `run_http_mode`; delete `env_usize`, the inline parses and the two private `jwks_*` readers (pass the durations into `OidcValidator::new`). `debug_enabled` uses `env_flag` and logs a warning on an invalid value instead of failing, because stdio mode must still start. Reuse `netpolicy::parse_bool` or move it; keep one implementation.
- [ ] **Docs.** Update the settings table in `README.md` with ranges; add a CHANGELOG entry under "Changed" stating that invalid values now stop the server.
- [ ] **Verify.** `scripts/check_docs_commands.py` and local checks pass.

### T05: limiter buckets by network, wider IPv6 internal ranges (S3, S7)

**Files:** modify `src/mcp/security/middleware.rs`, `src/netpolicy.rs`; tests beside each.

**Interface produced:** `fn limiter_key(ip: IpAddr) -> IpAddr` in `middleware.rs`: IPv4 mapped IPv6 becomes IPv4; any other IPv6 address is masked to its /64; IPv4 is unchanged.

- [ ] **Test (limiter).** `ipv6_addresses_in_one_slash_64_share_a_bucket`, `ipv6_addresses_in_different_slash_64s_do_not`, `ipv4_mapped_address_shares_the_ipv4_bucket`.
- [ ] **Test (netpolicy).** Extend the existing internal range table test with `fec0::1`, `2001:db8::1`, `::127.0.0.1`, `::10.0.0.1`, `2001:0::1`, `100::1` as internal, and `2606:4700::1` as public.
- [ ] **Implement.** Apply `limiter_key` in `check` and `record_failure`. In `is_internal_v6` add `(first & 0xffc0) == 0xfec0`, `first == 0x2001 && seg[1] == 0x0db8`, `first == 0x2001 && seg[1] == 0`, `seg[..4] == [0x100, 0, 0, 0]`, and for `seg[..6] == [0; 6]` apply `is_internal_v4` to the embedded address (after the existing loopback and unspecified checks).
- [ ] **Verify.** Local checks pass.

### T06: least privilege environment for child processes (S4)

**Files:** modify `src/mcp/exec.rs`; test in `src/mcp/tests.rs`.

**Interface produced:** `pub(crate) fn child_env_denied(name: &str, subcommand: &str) -> bool`: true for any `DCERT_MCP_*` name, and true for any `VAULT_*` name unless `subcommand == "vault"`.

- [ ] **Confirm.** `spawn_dcert` removes only `DCERT_MCP_*`.
- [ ] **Test.** `check_child_does_not_inherit_vault_token` and `vault_child_still_inherits_vault_addr`: spawn a stub script as `dcert_binary` that prints its environment (the test module already has an env guard), assert on the output. Unit test `child_env_denied` for `VAULT_TOKEN`, `VAULT_ADDR`, `DCERT_MCP_AUTH_TOKEN`, `HTTPS_PROXY`, `SSL_CERT_FILE`.
- [ ] **Implement.** Pass the subcommand (first argument) into `spawn_dcert` and use `child_env_denied` in the removal loop. Explicit `env_vars` are still applied afterwards, so a per call Vault token is unaffected.
- [ ] **Verify.** Local checks pass.

### T07: Vault key match in memory, safe export writes (S5, S6)

**Files:** modify `src/cert.rs`, `src/vault.rs`, `src/convert.rs`; tests beside each.

**Interface produced:**

```rust
// src/cert.rs
/// Whether `key_pem` is the private key of the first certificate in `cert_pem`.
pub fn key_matches_cert_pem(key_pem: &[u8], cert_pem: &[u8]) -> anyhow::Result<KeyMatchResult>;
// src/convert.rs: make the existing create_new writer reusable
pub(crate) fn write_new_file(path: &std::path::Path, contents: &[u8], private: bool) -> anyhow::Result<()>;
```

- [ ] **Confirm.** `validate_from_kv` writes `key.pem` to a `TempDir`; `export_cert_list` uses `fs::write`. Read the writer near `src/convert.rs:599-669` and reuse its exact overwrite rule (the same flag or prompt the convert commands use).
- [ ] **Test.** `key_matches_cert_pem_agrees_with_the_file_based_check` (matching and mismatching pairs), `validate_from_kv_creates_no_temp_files` (set `TMPDIR` to an empty temp directory, run against the wiremock Vault, assert the directory is still empty), `export_refuses_to_follow_a_symlink` (destination is a link to a victim file; victim unchanged, error returned) for csv, json and xlsx.
- [ ] **Implement.** Extract the comparison from the file based function into `key_matches_cert_pem`; the file based function calls it. `validate_from_kv` holds the key in `Zeroizing` and calls it directly. All three export branches write through `write_new_file(.., private = false)`.
- [ ] **Verify.** Local checks pass.

### T08: load shedding, fairness and timeout sanity in HTTP mode (R4, R5)

**Files:** modify `src/mcp/http.rs`, `src/mcp/config.rs`, `src/mcp/security/middleware.rs`, `README.md`; test in `src/mcp/tests.rs`.

**Interface produced:** `HttpSettings` gains `max_queue: usize` (`DCERT_MCP_MAX_QUEUED_REQUESTS`, 0..=4096, default 128) and `per_principal_concurrent: usize` (`DCERT_MCP_MAX_CONCURRENT_PER_CLIENT`, 0..=1024, default 16; 0 disables). `pub(crate) struct PrincipalLimiter` with `fn try_acquire(&self, key: &str) -> Option<PrincipalPermit>`; the key is the token subject in OIDC mode and the limiter key of the client address otherwise.

- [ ] **Test.** `queue_overflow_answers_503_with_retry_after`, `one_principal_cannot_exceed_its_share` (the 17th concurrent call answers 429 while another principal still succeeds), `health_answers_while_mcp_is_saturated`, `startup_warns_when_request_timeout_is_below_subprocess_budget`.
- [ ] **Implement.** Track queued requests with an `AtomicUsize` in a small middleware placed outside `GlobalConcurrencyLimitLayer`; over `max_queue`, answer 503 with `Retry-After: 1`. Insert `PrincipalLimiter` after authentication. At startup, log a warning when `request_timeout < 2 * subprocess_timeout` (permit wait plus run), naming both variables.
- [ ] **Verify.** Local checks pass; the README settings table lists the two new variables.

### T09: bounded resolver threads and an honest connect budget (R3)

**Files:** modify `src/dns.rs`; test in `src/dns.rs` and `tests/deadlines.rs`.

**Interface produced:** `pub const MAX_PENDING_LOOKUPS: usize = 16;` and an internal `static PENDING: AtomicUsize`.

- [ ] **Test.** `lookups_fail_fast_once_sixteen_are_still_pending` (use `resolve_with` and a resolver that blocks on a channel; the 17th call returns "DNS resolver is not answering" at once and spawns no thread; releasing the channel restores service), `connect_first_never_exceeds_the_total_timeout` (five unroutable addresses, total 2 seconds, elapsed under 3 seconds).
- [ ] **Implement.** Increment `PENDING` before the spawn and decrement inside the thread when the resolver returns. In `connect_first`, track a deadline of `Instant::now() + timeout.max(MIN_PER_ADDRESS)`; give each attempt `min(each, remaining)` and stop with the collected failures when nothing remains.
- [ ] **Verify.** Local checks pass.

### T10: run the Rust tests on macOS and Windows (R2)

**Files:** modify `.github/workflows/ci.yml`.

- [ ] **Implement.** Add job `test-cross` with `matrix.os: [macos-latest, windows-latest]`, `timeout-minutes: 45`, the same pinned actions as `test`. Steps: checkout (`persist-credentials: false`), toolchain, cache, on Windows the existing OpenSSL build and cache steps from the Windows release job, then `cargo test --locked` and `cargo test --locked --features mcp`. Not a required check for the first week.
- [ ] **Triage.** For each failing test decide: real defect (fix in this pull request if under 30 lines, otherwise open an issue and mark `#[cfg_attr(windows, ignore = "issue link")]`) or a Unix only test (gate with `#[cfg(unix)]`). List every gated test in the pull request description.
- [ ] **Verify.** zizmor passes on the workflow; both matrix legs are green.
- [ ] **Follow up (manual, Dejan).** Make `test-cross` a required check after one green week.

### T11: property tests for hostile input parsers, Rust coverage (Q1, Q2)

**Files:** modify `Cargo.toml` (dev dependency `proptest = "1"`), `deny.toml` if a licence needs allowing; create `tests/prop_parsers.rs`; modify `.github/workflows/ci.yml`.

- [ ] **Test.** One property per parser, 256 cases each, all asserting "returns `Ok` or `Err`, never panics, finishes":
  - `read_http_response` over arbitrary bytes up to 64 KiB served by a loopback listener, and over structured cases (status line, random headers, chunked bodies with wrong lengths). Also assert the returned body never exceeds the cap passed in.
  - the proxy CONNECT reply parser over arbitrary bytes.
  - `parse_connect_to`, `parse_resolve`, `starttls_host_port` and `cli::parse_headers_file` over arbitrary strings.
  - `DestinationPolicy::parse` over arbitrary strings, and for every accepted policy `parse(policy.allow_list_env())` equals the policy (round trip).
  - `mcp::exec::inject_flags` (behind `--features mcp`): every element after the first `--` in the input is preserved in order at the end of the output.
- [ ] **Implement.** Fix any panic or hang the properties find, each with a named regression test. Commit the `proptest-regressions` files.
- [ ] **Coverage.** Add a `coverage` job using `taiki-e/install-action` (already pinned) for `cargo-llvm-cov`: `cargo llvm-cov --features mcp --lcov --output-path lcov.info`, upload as an artifact and print the summary. Report only; record the baseline percentage in the pull request so a later pull request can set a floor five points below it.
- [ ] **Verify.** `python scripts/check_cli_deps.py` still passes (proptest is dev only). Local checks pass.

### T12: release channel hardening (S9, S10, Decision D3)

**Files:** modify `.github/workflows/ci.yml`, `README.md`, `SECURITY.md`.

- [ ] **Implement (workflow).** Add `environment: release` to every job that publishes (PyPI, GHCR, GitHub release, Homebrew tap, Chocolatey, and the recovery jobs). Keep job level `permissions` as they are.
- [ ] **Implement (release notes and README).** Before each `curl` install snippet add the verification step:

  ```bash
  # Download the archive for your platform (next: verify it)
  curl -fsSLO https://github.com/SCGIS-Wales/dcert/releases/download/${TAG}/dcert-x86_64-unknown-linux-gnu.tar.gz
  # Verify the build provenance attestation against this repository (next: extract)
  gh attestation verify dcert-x86_64-unknown-linux-gnu.tar.gz --repo SCGIS-Wales/dcert
  # Extract the two binaries (next: install them)
  tar xzf dcert-x86_64-unknown-linux-gnu.tar.gz
  # Install into /usr/local/bin (next: run dcert --version)
  sudo install -m 0755 dcert dcert-mcp /usr/local/bin/
  ```

  Add the matching `cosign verify` line for the container image, using the identity the signing job already uses.
- [ ] **Manual steps for Dejan (list in the pull request, do not attempt):** create the `release` Environment and move `TAP_GITHUB_TOKEN` and `CHOCO_API_KEY` into it; add the Environment name to both PyPI trusted publisher entries; replace `TAP_GITHUB_TOKEN` with a fine grained token limited to `contents: write` on the tap repository only, with an expiry; turn on secret scanning push protection; confirm branch protection on `main` requires the status checks and blocks force pushes.
- [ ] **Verify.** zizmor passes. A dry run on a pull request shows publish jobs skipped as before.

### T13: housekeeping (Q3, Q4, S11, Decisions D4 and D5)

Lower value; do after T01 to T12 are merged. One pull request per bullet.

- [ ] **Test keys.** Generate the `verify-key-discovery` fixtures in a temp directory with `testutil` at test time; delete the two committed `.key` files and their certificates; keep `tests/data/test.pem` and `valid.pem` (public data).
- [ ] **Module split, no behaviour change.** `src/vault.rs` into `src/vault/{mod,auth,client,pki,kv,export}.rs`; the watch loop and `run_once` out of `src/main.rs` into `src/watch.rs`. Move code and tests only; the diff must contain no logic change, and `cargo test` output must list the same test count before and after.
- [ ] **Workflow split (D5).** Move the pull request only jobs into `.github/workflows/checks.yml`. Leave every publish job in `ci.yml`.
- [ ] **Untrusted content banner (D4).** Only if D4 is approved.

## Order and effort

| Order | Task | Findings | Size | Risk of regression |
|---|---|---|---|---|
| 1 | T01 | S1 | Small | Low |
| 2 | T02 | R1 | Small | Low |
| 3 | T03 | S2 | Small | Medium (breaking for short tokens) |
| 4 | T04 | S8 | Medium | Medium (fails closed on bad config) |
| 5 | T05 | S3, S7 | Small | Low |
| 6 | T06 | S4 | Small | Low |
| 7 | T07 | S5, S6 | Medium | Low |
| 8 | T10 | R2 | Medium | None for users; may expose defects |
| 9 | T11 | Q1, Q2 | Medium | None for users; may expose defects |
| 10 | T08 | R4, R5 | Medium | Medium |
| 11 | T09 | R3 | Small | Low |
| 12 | T12 | S9, S10 | Small plus manual steps | Low |
| 13 | T13 | Q3, Q4, S11 | Large | Low |

T10 and T11 come before T08 and T09 so the concurrency changes land with cross platform and property test cover already in place.

## Completion check

- [ ] Every finding S1 to S10, R1 to R5 and Q1 to Q4 is closed by a merged pull request or recorded as declined with the reason.
- [ ] `CHANGELOG.md` names each behaviour change (T03, T04, T08).
- [ ] The attribution check from `CLAUDE.md` shows only `api-py` on `main`.
- [ ] The scheduled `audit.yml` run after the last merge is green.
