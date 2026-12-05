# Build: docker build -t soulshale-relay .
# Run:   docker run -d --name relay -p 25565:25565 -p 25580:25580 \
#          -v "$PWD/relay:/data" soulshale-relay
# /data holds relay.toml (written with the example on first start), bans.toml and state/.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY relay.example.toml ./
RUN cargo build --release --locked --bin soulshale-relay

FROM debian:bookworm-slim
RUN useradd --system --home /data --uid 10001 relay && mkdir /data && chown relay /data
COPY --from=build /src/target/release/soulshale-relay /usr/local/bin/soulshale-relay
USER relay
WORKDIR /data
VOLUME /data
EXPOSE 25565 25580
ENV SOULSHALE_RELAY_CONFIG=/data/relay.toml
STOPSIGNAL SIGTERM
ENTRYPOINT ["/bin/sh", "-c", "[ -f \"$SOULSHALE_RELAY_CONFIG\" ] || soulshale-relay example-config > \"$SOULSHALE_RELAY_CONFIG\"; exec soulshale-relay \"$@\"", "--"]
CMD ["run"]
