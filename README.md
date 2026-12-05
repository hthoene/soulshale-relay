# soulshale-relay

Relay server for Soulshale tunnels: players join a home server (a Raspberry Pi behind a router,
a PC at home) without port forwarding. The server connects outward to the relay; players join
`<name>.<relay domain>`, and the relay forwards their connection to the server.

- **Only Minecraft.** Every player connection must start with a valid Minecraft Java handshake
  whose host name is a connected tunnel; everything else is closed at once. The relay forwards
  only to connected tunnels and never connects anywhere itself: it is not an open proxy.
- **Authenticated servers.** Servers connect over TLS 1.3 and prove an Ed25519 key; the tunnel
  name is bound to that key.
- **Abuse limits.** Per tunnel (players, bandwidth both ways, new connections per second), per
  address (connections per second and at once, tunnels, new keys per hour), in total; timeouts
  against slow senders; floods are refused before anything is allocated; bans of keys, names
  and address ranges, reloaded without a restart. Logs and metrics hold counts, never traffic.
- **Real player addresses.** Each stream starts with a PROXY protocol v2 header, so bans, rate
  limits and logs on the server see the player, not the relay.
- **Capacity.** `auto` (default) derives the most tunnels, players and bandwidth from the
  machine and refuses new ones while CPU, memory or uplink are near their limit; `manual` takes
  fixed values. Both can be changed while running.
- **Fast and small.** Tokio, forwarding with `splice` on Linux (bytes never enter user space),
  no allocation per packet. Measured on loopback (release build): about 4.5 KiB of memory per
  idle player (1000 players: 4.4 MB → 8.9 MB resident), about 11 Gbit/s through the relay with
  four streams.

The wire protocol is described in [PROTOCOL.md](PROTOCOL.md).

## Run your own relay

You need a machine with a public IPv4 (and optionally IPv6) address and a domain.

1. **DNS:** an `A` (and `AAAA`) record for the relay domain, e.g. `tunnel.example.org`, and a
   wildcard record `*.tunnel.example.org` pointing to the same machine.
2. **Ports:** open TCP 25565 (players) and TCP 25580 (servers) in the firewall.
3. **Certificate:** a certificate for `tunnel.example.org`, e.g. from Let's Encrypt
   (`certbot certonly --standalone -d tunnel.example.org`). Without one the relay creates a
   self-signed certificate and logs its fingerprint; servers then have to pin it.
4. **Build and configure:**

   ```sh
   cargo build --release            # target/release/soulshale-relay
   soulshale-relay example-config > relay.toml
   # set domain, tls.cert and tls.key; every key is documented in the file
   soulshale-relay check-config -c relay.toml
   soulshale-relay run -c relay.toml
   ```

   A systemd unit is in [contrib/soulshale-relay.service](contrib/soulshale-relay.service); for
   Docker see [below](#docker).

   Raise the open file limit for many players (every player uses two sockets and two pipes);
   the unit sets `LimitNOFILE`.

5. **Point a server at it** (Soulshale, `soulshale.toml`):

   ```toml
   [tunnel]
   relay = "tunnel.example.org:25580"
   # only for a self-signed certificate:
   relay-fingerprint = "<sha256 from the relay's log or `ctl status`>"
   ```

   then `/soulshale tunnel on` in game or in the console.


## Docker

The image [`thoenehannes/soulshale-relay`](https://hub.docker.com/r/thoenehannes/soulshale-relay) (linux/amd64, linux/arm64) holds one static binary and runs as uid 10001. `/data`
holds `relay.toml` (the documented example is written on the first start: set `domain` and
`tls` there, then restart), `bans.toml`, `state/` (keys, names, the self-signed certificate) and
the admin socket. Port 25565 takes players, 25580 servers.

```sh
mkdir relay && sudo chown 10001:10001 relay
docker run -d --name relay --restart unless-stopped \
  -p 25565:25565 -p 25580:25580 --ulimit nofile=1048576 \
  -v "$PWD/relay:/data" thoenehannes/soulshale-relay
docker exec relay /soulshale-relay ctl status
```

Compose:

```yaml
services:
  relay:
    image: thoenehannes/soulshale-relay
    restart: unless-stopped
    ports:
      - "25565:25565"
      - "25580:25580"
    ulimits:
      nofile: 1048576
    volumes:
      - ./relay:/data
```

A certificate from the host goes into the volume (e.g. `relay/tls/`) and is named in
`relay.toml` by its path in `/data`. Release images are signed with cosign (keyless) and carry an
SBOM and build provenance. `docker build -t soulshale-relay .` builds the image from source.

## Admin commands

```sh
soulshale-relay ctl status                      # counts, limits, load, certificate fingerprint
soulshale-relay ctl tunnels                     # tunnels online
soulshale-relay ctl kick <name>
soulshale-relay ctl ban ip 203.0.113.0/24       # also: ban key <hex>, ban name <name>
soulshale-relay ctl unban ip 203.0.113.0/24
soulshale-relay ctl release <name>              # free an own name
soulshale-relay ctl set capacity.mode manual    # any key but listen, tls, domain; until restart
soulshale-relay ctl set limits.tunnel.max-players 20
soulshale-relay ctl reload                      # relay.toml, bans.toml, certificate (also SIGHUP)
```

The commands go through a Unix socket that only the relay's user can open
(`listen.admin-socket`).

## Metrics

`http://127.0.0.1:9580/metrics` (Prometheus text format; `listen.metrics`): tunnels, players,
limits, load, bytes, joins, pings and dropped connections by reason. Only counts.

## Load test

```sh
soulshale-relay run -c relay.toml &        # limits raised, bandwidth unlimited
cargo run --release --example loadtest -- --tunnels 127.0.0.1:25580 --players 127.0.0.1:25565 \
    --domain tunnel.example.org --fingerprint <sha256> --pid $! --idle 1000 --streams 4 --mib 256
```

## Licence

Apache License 2.0, see [LICENSE](LICENSE).
