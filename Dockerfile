# Lightweight Docker image that copies pre-built binaries from CI.
# No Rust compilation — the build-linux job already produces the binaries.
# Uses debian-slim (glibc) since binaries are built with x86_64-unknown-linux-gnu.
# trixie ships OpenSSL 3.5 LTS, so the image negotiates the RFC 10024 hybrid
# post quantum groups (X25519MLKEM768) out of the box; bookworm (OpenSSL 3.0)
# left public support on 2026-09-07.

# Pinned by digest so rebuilding a given commit yields the same base layer.
# Dependabot's docker ecosystem opens a pull request when the tag moves on.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

# zlib1g and libzstd1 are upgraded explicitly: the pinned base layer carries
# versions with CVE-2026-85091 (zlib heap buffer overflow in gz_vacate, fixed in
# 1.3.1-1+deb13u1) and CVE-2026-124851 (zstd information disclosure, fixed in
# 1.5.7+dfsg-1+deb13u1). Remove each --only-upgrade once the pinned digest
# already includes its fix.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && apt-get install -y --no-install-recommends --only-upgrade zlib1g libzstd1 \
    && rm -rf /var/lib/apt/lists/*

# dcert-mcp spawns the dcert binary as a subprocess and binds an unprivileged
# port, so it has no reason to run as uid 0. Create a system account for it.
RUN groupadd --system --gid 10001 dcert \
    && useradd --system --uid 10001 --gid dcert --create-home \
       --home-dir /home/dcert --shell /usr/sbin/nologin dcert

COPY docker-bin/dcert /usr/local/bin/dcert
COPY docker-bin/dcert-mcp /usr/local/bin/dcert-mcp
RUN chmod 0755 /usr/local/bin/dcert /usr/local/bin/dcert-mcp

USER dcert:dcert
WORKDIR /home/dcert

# Default to running the MCP server (stdio transport)
ENTRYPOINT ["/usr/local/bin/dcert-mcp"]
