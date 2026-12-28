# Contributing to dcert

## Set up

You need the Rust toolchain in `rust-toolchain.toml` (rustup installs it on first use), OpenSSL 3 headers with `pkg-config`, and Python 3.12 or later for the scripts and the `dcert-mcp` package.

`cargo build` builds only the `dcert` CLI. The MCP server needs its own feature:

```bash
cargo build --release
cargo build --release --bin dcert-mcp --features mcp
```

Release builds use `scripts/ci/build_release.sh`, which builds each binary on its own, so the CLI never links the server's dependencies.

## Checks to run before you push

CI runs the same ones.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --features mcp -- -D warnings
cargo test
cargo test --features mcp
python scripts/check_cli_deps.py
python scripts/check_capped_reads.py
python scripts/check_display_safe.py
python scripts/check_docs_commands.py exit-codes
python -m pytest scripts -q
```

The Python package has its own; see [its README](python/dcert-mcp/README.md#development).

Rules the checks enforce:

- Print with `outln!`, `warnln!` and `errln!` from `src/term.rs`. `println!` panics on a closed pipe.
- Read files through `fileio::read_capped`.
- Escape text that comes from a certificate with `debug::display_safe`.
- Document every flag, and every exit code in the README table.
- A new field in the `check` output goes into `kb/check.schema.json`.
- A new MCP tool parameter needs `python scripts/gen_typed_tools.py --binary target/release/dcert-mcp`.

## Titles choose the version

Pull requests are squash merged, and the title becomes the commit title. It decides the next version:

| Title | Release |
|---|---|
| `feat!: ...`, `fix!: ...`, or a `BREAKING CHANGE:` footer | major |
| `feat: ...` | minor |
| `fix: ...`, `chore: ...`, anything else | patch |

A change is breaking when a script that worked before can fail or gives another result. Documentation alone does not cut a release.

Add a line to `CHANGELOG.md` under `Unreleased`.

## Attribution

Commits on this repository are authored by `api-py`. Do not add `Co-Authored-By` lines for AI tools or bots, or "generated with" lines. `CLAUDE.md` has the details.

## Security problems

Report them as [SECURITY.md](SECURITY.md) says, not in a public issue.
