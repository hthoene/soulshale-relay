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
- **Names.** Every server gets a readable generated name (`brave-otter-2741`) from curated
  harmless words; own names can be allowed or turned off, and are checked against word lists
  (built in and your own, leetspeak-aware) and optionally an external service such as Jev.
- **Several relays.** Relays form a cluster with one name registry: names are unique and stay
  the same on every relay, servers pick the fastest relay with room by themselves and fail over
  to the next, and the relay's own DNS responder sends players to wherever the server is.
- **Dashboard.** An optional web page with live statistics and admin actions, off by default.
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
soulshale-relay ctl release <name>              # free a name (or lift a revocation)
soulshale-relay ctl revoke <name>               # withdraw a name: nobody gets it again
soulshale-relay ctl rename <name> <new>         # give a server another name (the old one is withdrawn)
soulshale-relay ctl relays                      # the relays of a cluster and their load
soulshale-relay ctl set capacity.mode manual    # any key but listen, tls, domain; until restart
soulshale-relay ctl set limits.tunnel.max-players 20
soulshale-relay ctl reload                      # relay.toml, bans.toml, certificate (also SIGHUP)
```

The commands go through a Unix socket that only the relay's user can open
(`listen.admin-socket`).

## Names

A server that asks for no name gets a generated one: an adjective, a noun and a number from
curated lists of harmless words (`brave-otter-2741`), so no generated name is offensive. It stays
bound to the server's key. With `names.custom = true` (default) a server may ask for its own
name (`/soulshale tunnel name <name>`); with `false` it is told that this relay gives generated
names only, and names given before stay.

Own names go through, in this order: length and characters, `names.reserved` and
`names.blocked-words`, the word lists, and the optional check service. The word lists
(`names.lists`: `en`, `de`, `impersonation`, plus every `*.txt` in `names.lists-dir`) are compared
after dashes are removed, leetspeak digits are read as letters (`sh1t`, `4dmin`) and repeated
letters are collapsed (`fuuuck`). A plain entry blocks every name that contains it; `=word`
blocks it only as the whole name or one dash-separated part (for short words like `ass`, which
hide in `classic`).

### Check service

`[names.check]` asks an external service about every new own name (only the name is sent; the
answer is cached):

- **Jev** (TypeSafe AI): `service = "jev"`, `url = "https://api.typesafe.ai/v1/systemone"`, the
  API key in the environment variable named by `api-key-env` (default
  `SOULSHALE_RELAY_CHECK_KEY`). The relay asks one true/false question (offensive, hateful,
  sexual, harassing or impersonating?) and refuses the name at a probability of `threshold`
  (default 0.7) or more.
- **Any HTTP service**: `service = "http"`, the relay POSTs `{"name": "..."}` and expects
  `{"allow": true}` or `{"allow": false}`.
- **A program**: `service = "command"`, `command = ["/usr/local/bin/check-name"]`; the name is
  the last argument, exit code 0 allows, 1 refuses.

When the service fails or takes longer than `timeout-ms`, `on-error = "allow"` (default) lets
the word lists decide alone; `"deny"` tells the server to try again later.

`ctl revoke <name>` withdraws a name (its server falls back to its generated name, or is refused
when it asks for the withdrawn one again); `ctl rename <name> <new>` gives the server another
name, which it keeps even while its configuration still asks for the old one.

## Dashboard

```toml
[dashboard]
enabled = true
listen = "127.0.0.1:9581"
```

Then `ssh -L 9581:127.0.0.1:9581 relay-host` and open `http://127.0.0.1:9581/`. The password is
`dashboard.password`, else `SOULSHALE_RELAY_DASHBOARD_PASSWORD`, else generated into
`<state-dir>/dashboard-password`. The page shows tunnels, players, bandwidth both ways,
connections and refusals per second (last five minutes), refusals by reason, load and capacity,
every tunnel (players, traffic, time online, software) and the relays of the cluster, with
kick, rename, withdraw name and ban. It loads nothing from elsewhere and tracks nothing; off,
nothing listens and no history is kept.

## Several relays

Servers are shipped with one relay host name; the relays behind it are found in DNS, so adding a
relay (say one in America) needs only the relay and DNS records. Each server probes every
address of the relay host (latency and the load each relay reports), connects to the best relay
that takes new tunnels, fails over to the next when one is down or full, and can be pinned to one
relay (Soulshale: `tunnel.relay-pin = "<id>"`).

**Names are the same everywhere.** One relay is the name registry (`cluster.registry = ""`),
the others connect to it (`cluster.registry = "<registry host>:25580"`) with a shared secret.
The registry decides every name and sends all relays a copy, together with where each tunnel is
online. A server keeps its name and its players' address `<name>.<domain>` on whichever relay it
uses. If the registry is down, servers the relays know keep their names; new servers and new
names wait until it is back.

**Players find the server's relay.** The players' address does not name a relay; DNS does:

- *Recommended:* delegate the domain to the relays, which answer DNS themselves (`[dns]`):
  `<name>.<domain>` is answered with the address of the relay the tunnel is online on (30 s
  TTL), `<domain>` with all relays (what servers probe). When a server moves to another relay,
  the answer follows at once; players who still have the old answer reach the old relay, which
  passes them on.
- *Without delegation:* `<domain>` with one A/AAAA record per relay, and `*.<domain>` pointing to
  the registry relay (or a geo DNS service). Players reaching a relay that does not have the
  tunnel are passed on to the right one (one more hop).

### DNS for several relays

All relays use the same `domain` and `public-port`. With the relays answering DNS, at the DNS
provider of the parent zone (here `example.org`, relay `eu1` and `us1`):

```
tunnel.example.org.         NS  eu1.ns.tunnel.example.org.
tunnel.example.org.         NS  us1.ns.tunnel.example.org.
eu1.ns.tunnel.example.org.  A   203.0.113.10      ; glue: the relay eu1
us1.ns.tunnel.example.org.  A   198.51.100.20     ; glue: the relay us1
eu1.relays.example.org.     A   203.0.113.10      ; certificate name of eu1
us1.relays.example.org.     A   198.51.100.20     ; certificate name of us1
```

and on each relay:

```toml
domain = "tunnel.example.org"
[tls]                       # certificate for <id>.relays.example.org (e.g. certbot --standalone)
cert = "/etc/letsencrypt/live/eu1.relays.example.org/fullchain.pem"
key = "/etc/letsencrypt/live/eu1.relays.example.org/privkey.pem"
[cluster]
enabled = true
id = "eu1"
registry = ""               # on the others: "eu1.relays.example.org:25580"
public-ipv4 = "203.0.113.10"
tls-name = "eu1.relays.example.org"
# secret from SOULSHALE_RELAY_CLUSTER_SECRET (same on all relays)
[dns]
listen = "0.0.0.0:53"
```

Open UDP 53 besides TCP 25565 and 25580. A new relay: start it with these settings (its own
id, address and certificate) and add its two records and one NS record. A single relay needs
none of this: an A/AAAA record for the domain and a wildcard record, as above.

## Metrics

`http://127.0.0.1:9580/metrics` (Prometheus text format; `listen.metrics`): tunnels, players,
limits, load, bytes, joins, pings, probes, forwarded connections and dropped connections by
reason. Only counts.

## Load test

```sh
soulshale-relay run -c relay.toml &        # limits raised, bandwidth unlimited
cargo run --release --example loadtest -- --tunnels 127.0.0.1:25580 --players 127.0.0.1:25565 \
    --domain tunnel.example.org --fingerprint <sha256> --pid $! --idle 1000 --streams 4 --mib 256
```

## Licence

Apache License 2.0, see [LICENSE](LICENSE).
