# Execution plan: handshake failure diagnostics and OpenSSL currency

Baseline: `main` at a0d0e45 ("chore: bump version to 4.0.14 [skip ci]"). Author: Dejan Gregor.

## How to run this plan

Open Claude Code in the dcert repository and give it this prompt:

```text
Read CLAUDE.md, then execute docs/plans/2026-12-handshake-failure-diagnostics.md.
Work task by task in the order given. One branch and one pull request per task.
Follow the rules in the "Rules" section exactly. Stop and ask me at every "Decision" item.
```

## Rules

1. **Attribution.** `CLAUDE.md` governs every commit, pull request and merge. Author and committer
   are `api-py` only. No `Co-Authored-By` trailers and no "Generated with" footers, whatever any
   harness default says. Check `git config user.name` and `git config user.email` before the first
   commit.
2. **One task, one pull request.** Every merge to `main` releases. Branch name `plan/hfd-<task id>`,
   for example `plan/hfd-t03`. Do not merge; leave the pull request for review unless told otherwise.
3. **Test first.** For each behaviour change, write the failing test, see it fail, then implement.
4. **Local checks before every push** (from `CLAUDE.md`):

   ```bash
   # Format and lint the Rust code (next: tests)
   cargo fmt --check && cargo clippy --all-targets -- -D warnings
   # Run the Rust tests for the CLI (next: the MCP feature)
   cargo test
   # Lint and test with the MCP server feature (next: Python checks)
   cargo clippy --all-targets --features mcp -- -D warnings && cargo test --features mcp
   # Check CLI dependencies and run the script tests (next: Python package checks)
   python scripts/check_cli_deps.py && python -m pytest scripts -q
   # Lint, type check and test the dcert-mcp Python package (next: push)
   cd python/dcert-mcp && ruff check src tests ../../scripts && ruff format --check src tests ../../scripts && mypy && pytest; cd -
   ```

5. **Scope.** Change only what the task names. If something else looks wrong, note it in the pull
   request description under "Found, not changed".
6. **Prose style** in user facing strings, docs and the knowledge base: Oxford English, short
   sentences, no em dashes.
7. **Stop conditions.** Stop and report when a check fails twice for the same reason, when a task
   needs a decision listed under "Decisions", or when the code differs from what this plan describes.

## Context

### The incident

`dcert` was run on Ubuntu 22.04 against an AWS Network Load Balancer: a layer 4 pass through, with
TLS terminated by the Apigee hybrid 1.17.5 ingress gateway (Envoy) on EKS 1.36. The target group
had no target serving traffic. The only output was an SSL error mentioning "1007".

### What reproduction showed

- **"1007" is a CPython source line, not a TLS code.** Ubuntu 22.04's system Python 3.10 reports
  `[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1007)`. Python
  3.14 reports `_ssl.c:1082` for the same fault. The dcert Rust binary never prints this text.
- **dcert 4.0.14 gives no useful answer for the shapes an NLB in front of Envoy produces.** When
  every target is unhealthy or the group is empty, the NLB fails open and forwards to all registered
  targets, and it sends TCP RST on connections tied to a target that turned unhealthy [1]. Envoy
  closes the connection when no listener filter chain matches the SNI [3].

| Shape | Server behaviour | dcert 4.0.14 output | `diagnose` |
|---|---|---|---|
| Refused | No listener | `--resolve could not reach any target (... Connection refused)` | Adequate |
| Close on accept | FIN at once | `TLS handshake failed: the handshake failed: unexpected EOF` | No match |
| Close after ClientHello | FIN after reading (Envoy filter chain miss) | `... unexpected EOF` | No match |
| Reset after ClientHello | RST after reading (NLB unhealthy target) | `... Connection reset by peer (os error 104)` | No match |
| Silence | Never answers | `... a nonblocking read call would have blocked` | No match, misleading |
| Alert 112 | `unrecognized_name` | OpenSSL string | Correct |
| Alert 40 | `handshake_failure` | OpenSSL string | Cipher mismatch only |
| Plain HTTP | `HTTP/1.1 400` in clear | `wrong version number` | Blames a forward proxy although `--resolve` bypassed it |

`openssl s_client` reports `SSL handshake has read 0 bytes and written 325 bytes`. dcert reports
nothing equivalent. `--format json` prints plain text on handshake failure.

### Code map

| Concern | Location |
|---|---|
| Dial (DNS, TCP, override, proxy) | `src/tls.rs`, `fn dial` (around line 1017), `struct DialInfo` |
| HTTPS handshake | `src/tls.rs`, `fetch_tls_chain_openssl`, `connector.connect` at line 1260 |
| STARTTLS handshake | `src/tls.rs`, `fetch_tls_chain_starttls`, line 1611 |
| Scan and post quantum handshake | `src/tls.rs`, `scan_handshake`, line 1758 |
| Handshake error text | `src/tls.rs`, `VerifyCapture::handshake_error`, line 483 |
| HTTP client handshake (AIA, Vault) | `src/http.rs`, line 886 |
| Error print and diagnosis on failure | `src/main.rs`, around lines 1768 to 1800 |
| Probe context | `src/main.rs` line 224, `src/diagnose.rs` `ProbeContext` line 400 |
| Evidence and signals | `src/diagnose.rs`, `Evidence` line 409, `SignalKind` line 166, `evaluate` |
| Knowledge base | `kb/diagnostics.yaml`, schema `kb/diagnostics.schema.json` (test `schema_file_is_current`) |
| Diagnosis rendering | `src/output.rs`, `render_diagnosis` line 937 |
| Version text | `src/cli.rs`, `dcert_long_version` line 226 |
| Test helpers | `tests/support/mod.rs`, `src/testutil.rs` |
| OpenSSL pins | `scripts/openssl_floor.yaml`, `scripts/ci/openssl_upstream.py` |
| Windows OpenSSL build | `scripts/ci/build_openssl_windows.ps1`, called from `.github/workflows/ci.yml` line 1065 |

## Tasks

### T01. Failure simulator test harness

**Goal.** Deterministic loopback servers for every shape in the table, usable from Rust tests.

**Files.** `tests/support/mod.rs` (new submodule `handshake_sim`).

**Steps.**
1. Add `pub enum SimShape { CloseOnAccept, CloseAfterHello, ResetAfterHello, Silence, Alert(u8), PlainHttp }`.
2. Add `pub fn spawn(shape: SimShape) -> SocketAddr` that binds `127.0.0.1:0` and serves on a thread.
   Reset uses `SO_LINGER` zero (`socket2` or `libc`; check `deny.toml` and `Cargo.lock` before adding
   a direct dependency, and prefer a dev dependency). Alerts are the five bytes `15 03 03 00 02`
   followed by level 2 and the description.
3. Behaviour must match Appendix A.

**Done when.** A smoke test connects to each shape and observes the expected bytes or socket outcome.

### T02. Baseline regression tests

**Goal.** Record today's output for each shape so later tasks show their effect.

**Files.** `tests/regressions.rs`.

**Steps.** For each shape run the built binary with `--resolve api.example.test:<port>:127.0.0.1`
and assert on the current error text. Mark each assertion with a comment naming the task that will
change it.

**Done when.** Tests pass on `main`.

### T03. Handshake transcript and classifier

**Goal.** Know what happened on the wire.

**Files.** New `src/handshake.rs`; register in `src/lib.rs`.

**Steps.**
1. `TapStream<S: Read + Write>` records: bytes written, bytes read, the first 64 bytes read, the
   elapsed time to the first read, and the last read outcome as
   `ReadEnd::{Eof, Reset, TimedOut, Other(io::ErrorKind)}`. `ConnectionReset` and `ConnectionAborted`
   map to `Reset`; `WouldBlock` and `TimedOut` map to `TimedOut`.
2. Expose the transcript through a shared handle (`Arc<Mutex<Transcript>>`, poison tolerant like
   `VerifyCapture`), since `connector.connect` consumes the stream.
3. Record parser over the captured prefix: TLS record type, version, first handshake message type
   (ServerHello 2, Certificate 11, CertificateRequest 13, HelloRetryRequest by its fixed random) and
   alerts (level, description, RFC 8446 name [10]).
4. Plain text sniffer: `HTTP/`, `SSH-`, `220 ` banners, PROXY protocol v1 `PROXY ` and the v2 signature.
5. `pub fn classify(t: &Transcript) -> HandshakeFailure`:

   ```rust
   pub enum HandshakeFailure {
       ClosedBeforeServerHello { client_hello_sent: bool, bytes_sent: usize, after_ms: u128 },
       ResetBeforeServerHello { bytes_sent: usize, after_ms: u128 },
       NoServerResponse { waited_secs: u64 },
       AlertReceived { level: u8, description: u8, name: &'static str, before_server_hello: bool },
       NotTls { preview: String, looks_like: Option<&'static str> },
       ClosedMidHandshake { server_bytes: usize, last_message: Option<&'static str> },
       Other,
   }
   ```

6. `HandshakeFailureError { class: HandshakeFailure, transcript: TranscriptSummary, openssl: OpensslDetail, message: String }`
   implements `std::error::Error`, `Display` and `serde::Serialize`.
7. `OpensslDetail` holds the `ssl::ErrorCode` name (`SYSCALL`, `SSL`, `ZERO_RETURN`), the io error
   kind, each `ErrorStack` entry (library, reason, numeric code, file, line) and the runtime OpenSSL
   version string.

**Tests.** Unit tests with byte fixtures for each variant, including a TLS 1.2 alert record, an
HTTP status line, a PROXY v2 header and an empty read.

**Done when.** `classify` is fully covered by unit tests; no caller changed yet.

### T04. Wire the classifier into the handshakes

**Goal.** Every failed handshake carries a `HandshakeFailureError`.

**Files.** `src/tls.rs`.

**Steps.**
1. In `fetch_tls_chain_openssl`, wrap the dialled stream in `TapStream` before `connector.connect`.
2. On `Err`, build `HandshakeFailureError` and use it as the source of the error that
   `VerifyCapture::handshake_error` returns. Keep the existing verify and mTLS paths unchanged.
3. Replace the timeout case: when the read ended `TimedOut`, return `NoServerResponse` with the read
   timeout in seconds, before the deadline check, so the "nonblocking read call would have blocked"
   text never reaches the user.
4. Repeat for `fetch_tls_chain_starttls` and `scan_handshake`.
5. Leave `src/http.rs` for T11.

**Tests.** Update T02 assertions for close, reset and silence.

**Done when.** `err.downcast_ref::<HandshakeFailureError>()` succeeds for every simulator shape.

### T05. Human output

**Goal.** A message that says what happened.

**Files.** `src/handshake.rs` (`Display`), `src/main.rs` error print, `--debug` logging in `src/tls.rs`.

**Steps.**
1. Headline per class, for example "the server closed the TCP connection without answering the TLS
   ClientHello".
2. A fixed detail block:

   ```text
   Error: https://api.example.com/: the server closed the TCP connection without answering the TLS ClientHello
     TCP: connected to 10.1.2.3:443 in 4 ms
     TLS: sent 325 bytes (ClientHello, SNI api.example.com), received 0 bytes, closed by peer after 2 ms
     OpenSSL: SSL_ERROR_SYSCALL, unexpected EOF, error queue empty (OpenSSL 3.0.2)
   ```

3. `--debug` adds a hex preview of up to 64 received bytes, through `dcert::debug::display_safe`.
4. Plain text previews are printable ASCII only, truncated to 64 characters.

**Tests.** Golden tests per shape in `tests/regressions.rs`.

### T06. Evidence and signals

**Goal.** The diagnosis engine can see the classification.

**Files.** `src/diagnose.rs`, `src/main.rs` line 224, `kb/diagnostics.schema.json`.

**Steps.**
1. Add `Evidence::handshake: Option<HandshakeEvidence>` filled in `Evidence::from_error` by downcasting.
2. New `SignalKind` variants: `HandshakeOutcome { any_of: Vec<String> }`, `ServerBytes { max: usize }`,
   `ConnectOverride { value: bool }`. Implement in `evaluate`.
3. Fix the false proxy lead: add `connect_override: bool` to `ProbeContext`, set it when the target
   matches `--resolve` or `--connect-to`, and make `proxy_configured` false in that case.
4. Regenerate `kb/diagnostics.schema.json` the way `schema_file_is_current` expects (run that test
   with the `mcp` feature to see the expected output).

**Tests.** Unit tests for each signal; a test that plain HTTP behind `--resolve` no longer reports a
forward proxy.

### T07. Knowledge base entries

**Goal.** `diagnose` names the likely causes and next steps.

**Files.** `kb/diagnostics.yaml`, `kb/SOURCES.md`, platform hint code in `src/diagnose.rs`.

**Steps.** Add these entries, each with `references` from the list at the end of this file:

| Id | Required signals | Root cause | Next steps |
|---|---|---|---|
| `tls.handshake.closed-before-server-hello` | outcome closed, server bytes 0 | An L4 pass through load balancer with no serving target forwards anyway [1]; an Envoy or Istio gateway has no filter chain for the SNI [3]; an Apigee hybrid environment group has no host alias for the name; PROXY protocol v2 on at the load balancer but not expected by the gateway | Check target health and registrations; retry with `--sni` set to a name the gateway serves; inspect gateway listeners; check the Apigee host aliases; check the target group `proxy_protocol_v2.enabled` attribute |
| `tls.handshake.reset-before-server-hello` | outcome reset | The load balancer resets connections to an unhealthy target [1]; a pod is restarting; a policy drops the flow | Check `TCP_ELB_Reset_Count` and `TCP_Target_Reset_Count` in CloudWatch [2]; check target health |
| `tls.handshake.no-response` | outcome no response | Traffic blackholed by a security group, NACL or an overloaded target | Retry with a longer `--timeout`; compare addresses (T10) |
| `tls.handshake.plaintext-backend` | outcome not TLS, `connect_override` true or no proxy | The port speaks plain HTTP or TLS is terminated earlier | Use `http://` or the TLS port |
| `tls.handshake.no-certificate-for-sni` | alert 40 or 80 before ServerHello, no client certificate request | The gateway has no certificate or route for this name | Same as `tls.handshake.sni-required` |

Add platform hint `aws-nlb` when the host matches `(?i)\.elb\.[a-z0-9-]+\.amazonaws\.com$`. Vendor
specific remediation lines (NLB, Apigee) only show when that platform is hinted, following the
existing pattern.

**Tests.** One test per entry against the T01 simulator; `dcert kb validate` passes.

### T08. Structured errors for JSON and YAML

**Goal.** Automation and the MCP server get the same detail.

**Files.** `src/main.rs` failure branch, `src/output.rs`.

**Steps.**
1. With `--format json` or `yaml`, print on stdout:
   `{"target", "error": {"class", "message", "tcp", "tls", "openssl"}, "diagnosis": [...]}`.
2. Keep the stderr line for pretty output only. Exit codes unchanged.
3. Document the object in `README.md` under Exit Codes.

**Tests.** Each simulator shape yields valid JSON with the expected `class`.

### T09. MCP and Python client parity

**Files.** `src/mcp/params.rs`, `src/mcp/parity_tests.rs`, `python/dcert-mcp/src/dcert_mcp/generated_tools.py`
(regenerate, do not hand edit), `python/dcert-mcp/src/dcert_mcp/client.py`.

**Done when.** Parity tests cover the new fields; Python checks pass.

### T10. Per address and repeated probing in `diagnose`

**Goal.** Separate "one zone has no targets" from "the service is down". An NLB name resolves to one
address per enabled zone.

**Files.** `src/main.rs` (diagnose path), `src/cli.rs`, `src/limits.rs`, `src/output.rs`.

**Steps.**
1. When `diagnose` sees a handshake failure and the host resolves to more than one address, probe
   each address with an internal `--resolve` and print a table: address, outcome class, bytes
   received, time.
2. **Decision D3:** add `--repeat <N>` (bounded in `limits.rs`) to probe N times and show the outcome
   distribution.

**Tests.** Unit test the aggregation; integration test with two loopback addresses (`127.0.0.1`,
`127.0.0.2`) serving different shapes.

### T11. HTTP client handshake errors

**Files.** `src/http.rs` around line 886.

**Steps.** Use the same `OpensslDetail` rendering for AIA and Vault handshake failures so a pasted
error is always interpretable. No transcript needed here.

### T12. OpenSSL pins

**Goal.** Floors and the Windows pin match the 1 December 2026 releases: 4.1.1, 4.0.4, 3.5.10 [4].

**Steps.**

```bash
# Show what the upstream check reports today (next: update)
python scripts/ci/openssl_upstream.py check
# Raise the floors and the Windows source pin together, verifying the published SHA256 (next: review the diff)
python scripts/ci/openssl_upstream.py update
# Confirm scripts/openssl_floor.yaml now has 3.5.10, 4.0.4 and a 4.1 entry (next: local checks)
git diff scripts/openssl_floor.yaml
```

In the pull request, list the December CVEs that touch a TLS client: TLS 1.3 key share Suite B read
(CVE-2026-35190), `PEM_X509_INFO_read_bio_ex()` use after free (CVE-2026-107493), relative CRL
distribution points (CVE-2026-121482), non SMTP DANE clients (CVE-2026-84786) [4][5].

### T13. Windows `OPENSSLDIR` hardening

**Problem.** `build_openssl_windows.ps1` configures `--openssldir=$Prefix\ssl` with
`$Prefix = $env:RUNNER_TEMP\openssl`, so `dcert.exe` looks for `openssl.cnf` under the CI runner's
temporary path (typically `D:\a\_temp`). On a user's machine, any account that can create that folder
can plant a config that loads a provider or engine DLL into dcert. vcpkg shipped the same flaw as
CVE-2026-34054 [9]. OpenSSL's fix is opt in: built with `-DOSSL_WINCTX=<ctx>`, it reads
`OPENSSLDIR`, `ENGINESDIR` and `MODULESDIR` from
`HKLM\SOFTWARE\Wow6432Node\OpenSSL-<major>.<minor>-<ctx>` and returns errors when the key is absent;
without it, the build path is still used, in 4.x as in 3.x [7][8].

**Steps.**
1. In `build_openssl_windows.ps1`, add `-DOSSL_WINCTX=dcert` and `no-autoload-config` to the
   `perl Configure` line. Keep everything else.
2. The cache key in `ci.yml` already hashes the script, so the cached build refreshes.
3. Expose the compiled `OPENSSLDIR` in `dcert --version` long output (`openssl::version::dir()`).
4. Add a Windows CI step after the build that fails when that value, or `strings dcert.exe`, contains
   the value of `RUNNER_TEMP`.
5. Add a `SECURITY.md` note and a `CHANGELOG.md` entry.

**Decision D2:** the context name (`dcert` proposed).

### T14. Vendored and distro OpenSSL

1. **Decision D1.** `Cargo.lock` has `openssl-src 300.6.1+3.6.3`. 3.6.4 and 3.6.5 carried fixes [6]
   and 3.6 is absent from the December releases [4]. Confirm 3.6's support status on the OpenSSL
   release strategy page, then either bump `openssl-src` or record a dated exception in
   `openssl_floor.yaml`.
2. For the `distro_managed` 3.0 branch (Ubuntu 22.04 `libssl3`), make the floor check print the
   installed package version, since upstream 3.0 fixes are premium only [4] and users depend on
   Ubuntu security updates.

## Decisions

| Id | Question | Proposed |
|---|---|---|
| D1 | Vendored OpenSSL branch after 3.6 | Move to the newest supported branch `openssl-src` ships |
| D2 | `OSSL_WINCTX` context name | `dcert` |
| D3 | Add `--repeat` to `diagnose` | Yes, capped at 20 |

## Acceptance

1. Every simulator shape produces a headline naming what the server did, byte counts each way and a
   `diagnose` finding with at least one next step.
2. Close after ClientHello is diagnosed as `tls.handshake.closed-before-server-hello`, naming load
   balancer targets, gateway SNI routing and PROXY protocol.
3. `--format json` on any handshake failure prints schema valid JSON.
4. The Windows release binary reports an `OPENSSLDIR` that is not a runner path.
5. All local checks pass; release notes for each version describe the change.

## Appendix A: simulator reference

The Python reference used for the reproduction. T01 ports it to Rust.

```python
"""Loopback simulators for an L4 pass through load balancer in front of a TLS terminator."""

import socket
import struct
import threading
import time

MODES = {
    "fin_on_accept": 9101,
    "fin_after_hello": 9102,
    "rst_after_hello": 9103,
    "blackhole": 9104,
    "alert_unrecognized_name": 9105,
    "alert_handshake_failure": 9106,
    "plaintext_http": 9107,
}


def alert(level: int, desc: int) -> bytes:
    """A TLS 1.2 record carrying one alert."""
    return struct.pack("!BHH", 21, 0x0303, 2) + bytes([level, desc])


def handle(mode: str, conn: socket.socket) -> None:
    try:
        if mode == "fin_on_accept":
            conn.shutdown(socket.SHUT_RDWR)
            return
        conn.recv(4096)
        if mode == "fin_after_hello":
            conn.shutdown(socket.SHUT_RDWR)
        elif mode == "rst_after_hello":
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        elif mode == "blackhole":
            time.sleep(60)
        elif mode == "alert_unrecognized_name":
            conn.sendall(alert(2, 112))
        elif mode == "alert_handshake_failure":
            conn.sendall(alert(2, 40))
        elif mode == "plaintext_http":
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
    except OSError:
        pass
    finally:
        conn.close()


def serve(port: int, mode: str) -> None:
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(mode, conn), daemon=True).start()


if __name__ == "__main__":
    for name, port in MODES.items():
        threading.Thread(target=serve, args=(port, name), daemon=True).start()
    while True:
        time.sleep(3600)
```

```bash
# Start the simulator in the background (next: probe with dcert)
python3 -I nlb_sim.py &
# Probe the Envoy filter chain miss shape (next: compare with Python's message)
dcert https://api.example.test:9102 --resolve api.example.test:9102:127.0.0.1 --debug
# Show the Python 3.10 message containing "_ssl.c:1007" (next: stop the simulator with kill %1)
python3 -c "import ssl,socket; ssl.create_default_context().wrap_socket(socket.create_connection(('127.0.0.1',9102)),server_hostname='api.example.test')"
```

## References

1. [Health checks for Network Load Balancer target groups, AWS](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/target-group-health-checks.html)
2. [Troubleshoot your Network Load Balancer, AWS](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-troubleshooting.html)
3. [Matching filter chains in listeners, Envoy](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/advanced/matching/matching_listener)
4. [OpenSSL release announcement for 4.1.1, 4.0.4, 3.5.10, 3.0.24, 1 December 2026](https://groups.google.com/a/openssl.org/g/openssl-announce/c/sMop1tjEs90)
5. [OpenSSL Security Advisory, 24 November 2026](https://groups.google.com/a/openssl.org/g/openssl-announce/c/i-17Af4Wo5w)
6. [OpenSSL release announcement and security advisory, 29 September 2026](https://groups.google.com/a/openssl.org/g/openssl-announce/c/Yl8YVPbo77s)
7. [Notes for Windows platforms, OpenSSL source tree (mirror)](https://flutter.googlesource.com/third_party/openssl/+/refs/heads/upstream/master/NOTES-WINDOWS.md)
8. [OpenSSL commit: defaults API with registry lookups for OPENSSLDIR on Windows](https://mta.openssl.org/pipermail/openssl-commits/2024-July/042360.html)
9. [CVE-2026-34054, vcpkg Windows OpenSSL builds set openssldir to a build machine path](https://vulners.com/search/tags/openssl%20openssldir)
10. [RFC 8446, section 6: alert protocol](https://www.rfc-editor.org/rfc/rfc8446#section-6)
