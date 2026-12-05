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
again. 6, 7, 8 and 9 are worth a retry later; the others need the operator.

The relay pings every `timeouts.keepalive` seconds and closes a connection that sent nothing for
three intervals. Servers should ping as well.

## Names

A key's default name is ten base32 characters (`a-z`, `2-7`) of the SHA-256 of the public key, at
least one of them a digit; it never changes. A server may ask for its own name (`a-z`, `0-9`,
`-`); the relay binds it to the key, so nobody else can take it while the server comes online at
least every `names.expire-days` days. Asking for the default name releases an own name.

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
