# Tunnel protocol (version 1)

A server behind a router connects **outward** to the relay's tunnel port. Players connect to the
relay's public Minecraft port with the address `<name>.<domain>`; the relay asks the server to
open a stream for each of them and forwards the bytes unchanged. The relay never connects
anywhere itself.

```
player ──TCP──▶ relay :25565 ◀──TCP (one per player)── server
                relay :25580 ◀──TLS control connection─ server
```

## Control connection

TLS 1.3 to the tunnel port, ALPN `soulshale-relay/1`. The server checks the relay's certificate
against the web PKI, or against a pinned SHA-256 fingerprint of the certificate (self-signed
relays).

Frames: `u16` big-endian length (1 to 1024) of what follows, then a `u8` type and the payload.
Strings are a `u8` length and UTF-8 bytes.

| Type | Direction | Payload |
|------|-----------|---------|
| `0x01` Hello | server → relay | `u16` version (1), 32-byte Ed25519 public key, string requested name (empty: the bound or default name), string software |
| `0x81` Challenge | relay → server | 32-byte random nonce |
| `0x02` Auth | server → relay | 64-byte Ed25519 signature of `"soulshale-relay auth v1\0" ‖ nonce ‖ exporter` |
| `0x82` Ready | relay → server | string name, string players' address, `u32` players at once |
| `0x83` Refused | relay → server | `u8` code, string message; the relay closes |
| `0x84` Open | relay → server | 16-byte stream token |
| `0x03`/`0x85` Ping | both | `u64` |
| `0x04`/`0x86` Pong | both | `u64` (the ping's value) |

`exporter` is 32 bytes of TLS keying material (RFC 8446 exporter, label
`EXPORTER-soulshale-relay-auth`, no context): a signature is valid for this one connection only.

Refusal codes: 1 version, 2 authentication, 3 banned, 4 name taken, 5 name not allowed, 6 relay
full, 7 rate limited, 8 closed by the operator, 9 relay shuts down, 10 the same key connected
again, 11 own names are off on this relay, 12 the relay cannot take the tunnel right now (name
registry or name check unreachable). 6, 7, 8, 9 and 12 are worth a retry later (another relay of
a cluster may take it at once); the others need the operator.

The relay pings every `timeouts.keepalive` seconds and closes a connection that sent nothing for
three intervals. Servers should ping as well.

## Names

A key gets a generated name the first time it comes online: `<adjective>-<noun>-<number>` from
curated lists of harmless words (candidate `n` is taken from the SHA-256 of
`"soulshale-relay name\0" ‖ key ‖ n`; the first one that is free and passes the word lists wins),
for example `brave-otter-2741`. It stays bound to the key. A server may ask for its own name
(`a-z`, `0-9`, `-`, not of the generated shape) if the relay allows own names; the relay checks
it against its word lists and optionally an external service, and binds it to the key, so
nobody else can take it while the server comes online at least every `names.expire-days` days.
Asking for the generated name (any name of that shape) gives up an own name. The operator can
withdraw a name (nobody gets it) or rename a server.

## Probes

Before connecting, a server may ask each address of the relay host which relay to use: it
connects to the tunnel port (plain TCP) and sends `"SSRPROB1"`. The relay answers with one frame
and closes: `u8` version (1), `u16` load in per mille (the highest of tunnels, players, CPU and
memory against their limits), `u8` flags (bit 0: takes new tunnels), string relay id, string
the host name its certificate is checked against. The server measures the time to the answer and
picks the relay with the lowest `rtt × (1 + load / 1000)` that takes new tunnels, and the next one
when that fails.

## Relay links (cluster)

Relays of a cluster connect to the registry relay's tunnel port with TLS 1.3, ALPN
`soulshale-relay-peer/1`. Both sides send `Auth`: the HMAC-SHA256 with the shared secret over
`"soulshale-relay peer v1\0" ‖ role ‖ exporter` (role `c` for the connecting relay, `r` for the
registry; exporter: 32 bytes, label `EXPORTER-soulshale-relay-peer`), so a proof is good for this
connection and direction only and the certificate need not be trusted. Frames as on the control
connection:

| Type | Direction | Payload |
|------|-----------|---------|
| `0x20` Auth | both | 32-byte HMAC |
| `0x21` Hello | relay → registry | relay info |
| `0x22` Claim | relay → registry | `u32` request, 32-byte key, string requested name |
| `0x23` Online | relay → registry | string name, 32-byte key |
| `0x24` Offline | relay → registry | string name |
| `0x25` Load | relay → registry | `u16` load, `u8` takes new tunnels |
| `0x26` Admin | relay → registry | `u32` request, `u8` release/revoke/rename, string name, string new name |
| `0x30` Bind | registry → relay | string name, 32-byte key, `u64` last seen, `u8` `g`/`c`/`r` |
| `0x31` Unbind | registry → relay | string name |
| `0x32` Located | registry → relay | string name, string relay id (empty: offline) |
| `0x33` Peer | registry → relay | relay info |
| `0x34` PeerGone | registry → relay | string relay id |
| `0x35` ClaimResult | registry → relay | `u32` request, `u8` 0 or error, string name |
| `0x36` AdminResult | registry → relay | `u32` request, string text |
| `0x37` Synced | registry → relay | (the copy after the hello is complete) |
| `0x3e`/`0x3f` Ping/Pong | both | `u64` |

Relay info: string id, string IPv4, string IPv6, `u16` players' port, `u16` tunnel port, string
certificate host name, `u8` flags (bit 0 answers DNS, bit 1 takes new tunnels), `u16` load.

A relay that gets a player for a tunnel online on another relay connects to that relay's players'
port from its public address and sends a PROXY protocol v2 header with the player's address,
then the bytes so far. A relay takes PROXY headers on its players' port only from the public
addresses of the cluster's relays, and never passes such a connection on again.

## Player streams

For every player the relay sends `Open(token)`. The server connects to the tunnel port (plain
TCP) and sends `"SSRSTRM1"` and the token (24 bytes). The relay then sends:

1. a [PROXY protocol v2](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt) header
   (command PROXY, TCP over IPv4, or IPv6 with IPv4 mapped when either address is IPv6) with the
   player's address as the source and the relay's public address as the destination,
2. the bytes the player sent so far (the handshake and whatever followed),

and forwards both ways from there. The server trusts the PROXY header because it opened this
connection itself to the relay it is configured for.

Streams are not encrypted by the relay: they carry Minecraft's own protocol (encrypted end to end
by Minecraft in online mode), and the relay forwards them without copying through user space.
A token is 128 random bits, valid once and for `timeouts.open` seconds.

## Server list pings

The relay answers pings itself: it opens a stream, sends the handshake and the status request,
reads the server's answer (at most `status.max-kib`), sends it to the player and answers the
player's ping. The answer is reused for `status.cache-seconds` per protocol version.
