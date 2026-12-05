# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# The relay image: one static (musl) binary on an empty base, running as uid 10001. /licenses/
# holds LICENSE and THIRD-PARTY-LICENSES.
#
#   docker build -t soulshale-relay .
#   docker run -d --name relay -p 25565:25565 -p 25580:25580 \
#     -v "$PWD/relay:/data" soulshale-relay
#
# /data holds relay.toml (the documented example is written on the first start), bans.toml,
# state/ (keys, names, the self-signed certificate) and the admin socket:
#   docker exec relay /soulshale-relay ctl status
#
# The build stage runs on the build machine and cross-compiles for each target platform with
# cargo-zigbuild, so multi-arch builds (linux/amd64, linux/arm64) need no emulation.

# Base image by digest (Dependabot updates it, .github/dependabot.yml).
FROM --platform=$BUILDPLATFORM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS build
# The downloaded tools are checked against these SHA-256 sums (per build machine architecture);
# a new version needs its new sums.
ARG ZIG_VERSION=0.14.1
ARG ZIG_SHA256_X86_64=24aeeec8af16c381934a6cd7d95c807a8cb2cf7df9fa40d359aa884195c4716c
ARG ZIG_SHA256_AARCH64=f7a654acc967864f7a050ddacfaa778c7504a0eca8d2b678839c21eea47c992b
ARG ZIGBUILD_VERSION=0.24.1
ARG ZIGBUILD_SHA256_X86_64=32581c8e13f27a807bb244aaaac870522f5b51263c766cf77b1a99771ce9fa5c
ARG ZIGBUILD_SHA256_AARCH64=70bb4c9cc71a6d16211b9079996e3cd588671053312adeff4d043499ed887601
ARG CARGO_ABOUT_VERSION=0.9.3
ARG CARGO_ABOUT_SHA256_X86_64=3ad1e94ea1e63d69d1961f4fb15ccbbe9575d906111f96d2cb4dce6df48f71b4
ARG CARGO_ABOUT_SHA256_AARCH64=eb4d9ff6ebd2518152a8308729431a04b3836e71d2bd5ead7aea69f91a71162e
RUN apt-get update && apt-get install -y --no-install-recommends curl xz-utils ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && arch="$(uname -m)" \
    && case "${arch}" in \
      x86_64) about_sha="${CARGO_ABOUT_SHA256_X86_64}" zig_sha="${ZIG_SHA256_X86_64}" zigbuild_sha="${ZIGBUILD_SHA256_X86_64}" ;; \
      aarch64) about_sha="${CARGO_ABOUT_SHA256_AARCH64}" zig_sha="${ZIG_SHA256_AARCH64}" zigbuild_sha="${ZIGBUILD_SHA256_AARCH64}" ;; \
      *) echo "unsupported build architecture ${arch}" >&2; exit 1 ;; \
    esac \
    && about="cargo-about-${CARGO_ABOUT_VERSION}-${arch}-unknown-linux-musl" \
    && curl -fsSL -o /tmp/about.tar.gz "https://github.com/EmbarkStudios/cargo-about/releases/download/${CARGO_ABOUT_VERSION}/${about}.tar.gz" \
    && echo "${about_sha}  /tmp/about.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/about.tar.gz --strip-components=1 -C /usr/local/cargo/bin "${about}/cargo-about" \
    && curl -fsSL -o /tmp/zig.tar.xz "https://ziglang.org/download/${ZIG_VERSION}/zig-${arch}-linux-${ZIG_VERSION}.tar.xz" \
    && echo "${zig_sha}  /tmp/zig.tar.xz" | sha256sum -c - \
    && tar -xJf /tmp/zig.tar.xz -C /opt && ln -s /opt/zig-*/zig /usr/local/bin/zig \
    && zigbuild="cargo-zigbuild-${arch}-unknown-linux-gnu" \
    && curl -fsSL -o /tmp/zigbuild.tar.xz "https://github.com/rust-cross/cargo-zigbuild/releases/download/v${ZIGBUILD_VERSION}/${zigbuild}.tar.xz" \
    && echo "${zigbuild_sha}  /tmp/zigbuild.tar.xz" | sha256sum -c - \
    && tar -xJf /tmp/zigbuild.tar.xz --strip-components=1 -C /usr/local/cargo/bin "${zigbuild}/cargo-zigbuild" \
    && rm /tmp/about.tar.gz /tmp/zig.tar.xz /tmp/zigbuild.tar.xz \
    && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
WORKDIR /src
COPY Cargo.toml Cargo.lock about.toml about.hbs relay.example.toml LICENSE ./
COPY contrib/licenses contrib/licenses
COPY src src
ARG TARGETARCH
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=relay-target-${TARGETARCH} \
    case "${TARGETARCH}" in \
      amd64) triple=x86_64-unknown-linux-musl ;; \
      arm64) triple=aarch64-unknown-linux-musl ;; \
      *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && mkdir -p /out/licenses /out/data \
    && cargo zigbuild --release --locked --bin soulshale-relay --target "${triple}" \
    && cp "target/${triple}/release/soulshale-relay" /out/soulshale-relay \
    # The licences of every crate in the binary (a crate under a licence about.toml does not
    # accept fails the build) and of the musl C library linked into it.
    && cargo about generate --fail --locked about.hbs -o /out/licenses/THIRD-PARTY-LICENSES \
    && { printf '\n%s\nmusl (MIT)\n\n' "$(printf '=%.0s' $(seq 80))"; cat contrib/licenses/musl.txt; } \
       >> /out/licenses/THIRD-PARTY-LICENSES \
    && cp LICENSE /out/licenses/ \
    # The data folder, owned by the relay user (an empty base has no mkdir).
    && chown 10001:10001 /out/data

FROM scratch
COPY --from=build /out/ /
USER 10001:10001
WORKDIR /data
VOLUME /data
# 25565: players (Minecraft), 25580: servers (tunnels over TLS).
EXPOSE 25565/tcp 25580/tcp
ENV SOULSHALE_RELAY_CONFIG=/data/relay.toml
# Asks the running relay over its admin socket.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/soulshale-relay", "ctl", "status"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/soulshale-relay"]
CMD ["run", "--init-config"]
