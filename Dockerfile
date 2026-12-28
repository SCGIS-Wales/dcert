# Lightweight Docker image that copies pre-built binaries from CI.
# No Rust compilation — the build-linux job already produces the binaries.
# Uses debian-slim (glibc) since binaries are built with *-unknown-linux-gnu.
# docker-bin/amd64 and docker-bin/arm64 hold the binaries of each architecture;
# buildx sets TARGETARCH.
# trixie ships OpenSSL 3.5 LTS, so the image negotiates the RFC 10024 hybrid
# post quantum groups (X25519MLKEM768) out of the box; bookworm (OpenSSL 3.0)
# left public support on 2026-09-07.

# Pinned by digest so rebuilding a given commit yields the same base layer.
# Dependabot's docker ecosystem opens a pull request when the tag moves on.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# dcert-mcp spawns the dcert binary as a subprocess and binds an unprivileged
# port, so it has no reason to run as uid 0. Create a system account for it.
RUN groupadd --system --gid 10001 dcert \
    && useradd --system --uid 10001 --gid dcert --create-home \
       --home-dir /home/dcert --shell /usr/sbin/nologin dcert

ARG TARGETARCH
COPY docker-bin/${TARGETARCH}/dcert docker-bin/${TARGETARCH}/dcert-mcp /usr/local/bin/
RUN chmod 0755 /usr/local/bin/dcert /usr/local/bin/dcert-mcp

USER dcert:dcert
WORKDIR /home/dcert

# Default to running the MCP server (stdio transport)
ENTRYPOINT ["/usr/local/bin/dcert-mcp"]
