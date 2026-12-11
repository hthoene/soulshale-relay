//! The tunnel protocol between a server and the relay (see `PROTOCOL.md`): control frames on
//! the TLS connection, the greeting of a player stream and the PROXY protocol v2 header that
//! carries the player's address.

use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

/// ALPN of the control connection.
pub const ALPN: &[u8] = b"soulshale-relay/1";
/// Version of the control protocol.
pub const VERSION: u16 = 1;
/// First bytes of a player stream the server opens; the token follows.
pub const STREAM_MAGIC: [u8; 8] = *b"SSRSTRM1";
/// Largest control frame (type and payload).
pub const MAX_FRAME: usize = 1024;
/// Label of the TLS exporter the authentication signs.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-soulshale-relay-auth";
/// Prefix of the signed message.
pub const AUTH_CONTEXT: &[u8] = b"soulshale-relay auth v1\0";
/// First bytes of a probe: the relay answers with its load and closes.
pub const PROBE_MAGIC: [u8; 8] = *b"SSRPROB1";

/// A relay's answer to a probe: how loaded it is, whether it takes new tunnels, its id and
/// the host name its certificate is checked against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// Load in per mille (the highest of tunnels, players, CPU and memory against their limits).
    pub load: u16,
    /// New tunnels are accepted.
    pub accepting: bool,
    /// The relay's id (empty outside a cluster).
    pub id: String,
    /// The certificate's host name.
    pub tls_name: String,
}

impl Probe {
    /// The answer with its length prefix: version 1, load, flags, id, TLS name.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![1];
        b.extend_from_slice(&self.load.to_be_bytes());
        b.push(u8::from(self.accepting));
        put_str(&mut b, &self.id);
        put_str(&mut b, &self.tls_name);
        framed(&b)
    }

    /// Decodes an answer body (without the length prefix).
    pub fn decode(body: &[u8]) -> Option<Self> {
        let mut r = Reader(body);
        if r.u8()? != 1 {
            return None;
        }
        Some(Self {
            load: u16::from_be_bytes(r.array()?),
            accepting: r.u8()? & 1 == 1,
            id: r.str()?,
            tls_name: r.str()?,
        })
    }
}

/// The message a server signs: context, the relay's nonce and the TLS exporter value, so a
/// signature is good for this one connection only.
pub fn auth_message(nonce: &[u8; 32], exporter: &[u8; 32]) -> Vec<u8> {
    [AUTH_CONTEXT, nonce, exporter].concat()
}

/// Why the relay refuses a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Refusal {
    /// Unknown protocol version.
    Version = 1,
    /// Bad signature.
    Auth = 2,
    /// The key, name or address is banned.
    Banned = 3,
    /// The name belongs to another server.
    NameTaken = 4,
    /// The name is not allowed.
    NameInvalid = 5,
    /// The relay has no room.
    Full = 6,
    /// Too many registrations or connections from the address.
    RateLimited = 7,
    /// Closed by the relay's operator.
    Kicked = 8,
    /// The relay shuts down.
    Shutdown = 9,
    /// The same key connected again.
    Replaced = 10,
    /// The relay gives no own names.
    NamesOff = 11,
    /// The relay cannot take the tunnel right now (name registry unreachable).
    Unavailable = 12,
}

impl Refusal {
    /// From the wire.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Version,
            2 => Self::Auth,
            3 => Self::Banned,
            4 => Self::NameTaken,
            5 => Self::NameInvalid,
            6 => Self::Full,
            7 => Self::RateLimited,
            8 => Self::Kicked,
            9 => Self::Shutdown,
            10 => Self::Replaced,
            11 => Self::NamesOff,
            12 => Self::Unavailable,
            _ => return None,
        })
    }

    /// Whether a retry may succeed later.
    pub fn retry(self) -> bool {
        matches!(
            self,
            Self::Full
                | Self::RateLimited
                | Self::Shutdown
                | Self::Kicked
                | Self::Replaced
                | Self::Unavailable
        )
    }
}

/// Server to relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMsg {
    /// First message: version, public key, requested name (empty = the default one) and
    /// software.
    Hello {
        /// Protocol version.
        version: u16,
        /// Ed25519 public key.
        key: [u8; 32],
        /// Requested name.
        name: String,
        /// Server software and version.
        software: String,
    },
    /// Signature of [`auth_message`].
    Auth([u8; 64]),
    /// Keep-alive.
    Ping(u64),
    /// Answer to a keep-alive.
    Pong(u64),
}

/// Relay to server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayMsg {
    /// Nonce to sign.
    Challenge([u8; 32]),
    /// The tunnel is up.
    Ready {
        /// Tunnel name.
        name: String,
        /// Address for players.
        address: String,
        /// Players at once.
        max_players: u32,
    },
    /// Refused; the relay closes the connection.
    Refused(Refusal, String),
    /// Open a player stream with this token.
    Open([u8; 16]),
    /// Keep-alive.
    Ping(u64),
    /// Answer to a keep-alive.
    Pong(u64),
}

pub(crate) fn put_str(out: &mut Vec<u8>, s: &str) {
    let s = s.get(..s.len().min(255)).unwrap_or_default();
    out.push(u8::try_from(s.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(s.as_bytes());
}

/// Reads fields of a frame.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }
    pub(crate) fn str(&mut self) -> Option<String> {
        let n = usize::from(self.u8()?);
        String::from_utf8(self.bytes(n)?.to_vec()).ok()
    }
    pub(crate) fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// A frame: the body behind its length (u16). Bodies are built from short fields, far below
/// 64 KiB; a longer one would get a capped length.
pub(crate) fn framed(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 2);
    out.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(body);
    out
}

impl ServerMsg {
    /// The frame with its length prefix.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        match self {
            Self::Hello {
                version,
                key,
                name,
                software,
            } => {
                b.push(1);
                b.extend_from_slice(&version.to_be_bytes());
                b.extend_from_slice(key);
                put_str(&mut b, name);
                put_str(&mut b, software);
            }
            Self::Auth(sig) => {
                b.push(2);
                b.extend_from_slice(sig);
            }
            Self::Ping(v) => {
                b.push(3);
                b.extend_from_slice(&v.to_be_bytes());
            }
            Self::Pong(v) => {
                b.push(4);
                b.extend_from_slice(&v.to_be_bytes());
            }
        }
        framed(&b)
    }

    /// Decodes a frame body (without the length prefix).
    pub fn decode(body: &[u8]) -> Option<Self> {
        let mut r = Reader(body);
        let msg = match r.u8()? {
            1 => Self::Hello {
                version: u16::from_be_bytes(r.array()?),
                key: r.array()?,
                name: r.str()?,
                software: r.str()?,
            },
            2 => Self::Auth(r.array()?),
            3 => Self::Ping(u64::from_be_bytes(r.array()?)),
            4 => Self::Pong(u64::from_be_bytes(r.array()?)),
            _ => return None,
        };
        r.end()?;
        Some(msg)
    }
}

impl RelayMsg {
    /// The frame with its length prefix.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        match self {
            Self::Challenge(nonce) => {
                b.push(0x81);
                b.extend_from_slice(nonce);
            }
            Self::Ready {
                name,
                address,
                max_players,
            } => {
                b.push(0x82);
                put_str(&mut b, name);
                put_str(&mut b, address);
                b.extend_from_slice(&max_players.to_be_bytes());
            }
            Self::Refused(code, message) => {
                b.push(0x83);
                b.push(*code as u8);
                put_str(&mut b, message);
            }
            Self::Open(token) => {
                b.push(0x84);
                b.extend_from_slice(token);
            }
            Self::Ping(v) => {
                b.push(0x85);
                b.extend_from_slice(&v.to_be_bytes());
            }
            Self::Pong(v) => {
                b.push(0x86);
                b.extend_from_slice(&v.to_be_bytes());
            }
        }
        framed(&b)
    }

    /// Decodes a frame body (without the length prefix).
    pub fn decode(body: &[u8]) -> Option<Self> {
        let mut r = Reader(body);
        let msg = match r.u8()? {
            0x81 => Self::Challenge(r.array()?),
            0x82 => Self::Ready {
                name: r.str()?,
                address: r.str()?,
                max_players: u32::from_be_bytes(r.array()?),
            },
            0x83 => Self::Refused(Refusal::from_u8(r.u8()?)?, r.str()?),
            0x84 => Self::Open(r.array()?),
            0x85 => Self::Ping(u64::from_be_bytes(r.array()?)),
            0x86 => Self::Pong(u64::from_be_bytes(r.array()?)),
            _ => return None,
        };
        r.end()?;
        Some(msg)
    }
}

/// Reads one frame body into `buf` (at most [`MAX_FRAME`] bytes).
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> std::io::Result<()> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await?;
    let len = usize::from(u16::from_be_bytes(len));
    if len == 0 || len > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad frame length",
        ));
    }
    buf.resize(len, 0);
    r.read_exact(buf).await?;
    Ok(())
}

/// Signature of the PROXY protocol v2.
pub const PROXY_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// A PROXY protocol v2 header (command PROXY, TCP) naming the player's and the relay's
/// address. IPv4 when both are IPv4, else both as IPv6.
pub fn proxy_v2(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut h = Vec::with_capacity(52);
    h.extend_from_slice(&PROXY_SIGNATURE);
    h.push(0x21);
    let v4 = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    if let (Some(s), Some(d)) = (v4(src.ip()), v4(dst.ip())) {
        h.push(0x11);
        h.extend_from_slice(&12u16.to_be_bytes());
        h.extend_from_slice(&s.octets());
        h.extend_from_slice(&d.octets());
    } else {
        let v6 = |ip: IpAddr| match ip {
            IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            IpAddr::V6(v6) => v6,
        };
        h.push(0x21);
        h.extend_from_slice(&36u16.to_be_bytes());
        h.extend_from_slice(&v6(src.ip()).octets());
        h.extend_from_slice(&v6(dst.ip()).octets());
    }
    h.extend_from_slice(&src.port().to_be_bytes());
    h.extend_from_slice(&dst.port().to_be_bytes());
    h
}

/// Parses a PROXY protocol v2 header: the source address and the header length. `None` when
/// it is not one or is incomplete.
pub fn parse_proxy_v2(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    let head = buf.get(..16)?;
    if head.get(..12)? != PROXY_SIGNATURE || head[12] != 0x21 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([head[14], head[15]]));
    let body = buf.get(16..16 + len)?;
    let src = match head[13] {
        0x11 => {
            let a: [u8; 4] = body.get(..4)?.try_into().ok()?;
            let port = u16::from_be_bytes(body.get(8..10)?.try_into().ok()?);
            SocketAddr::from((a, port))
        }
        0x21 => {
            let a: [u8; 16] = body.get(..16)?.try_into().ok()?;
            let port = u16::from_be_bytes(body.get(32..34)?.try_into().ok()?);
            SocketAddr::from((a, port))
        }
        _ => return None,
    };
    Some((src, 16 + len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip() {
        let server = [
            ServerMsg::Hello {
                version: VERSION,
                key: [7; 32],
                name: "castle".into(),
                software: "Soulshale 1".into(),
            },
            ServerMsg::Auth([9; 64]),
            ServerMsg::Ping(5),
            ServerMsg::Pong(6),
        ];
        for m in server {
            assert_eq!(ServerMsg::decode(&m.encode()[2..]), Some(m));
        }
        let relay = [
            RelayMsg::Challenge([1; 32]),
            RelayMsg::Ready {
                name: "castle".into(),
                address: "castle.relay.test".into(),
                max_players: 50,
            },
            RelayMsg::Refused(Refusal::NameTaken, "taken".into()),
            RelayMsg::Open([3; 16]),
            RelayMsg::Ping(1),
            RelayMsg::Pong(2),
        ];
        for m in relay {
            assert_eq!(RelayMsg::decode(&m.encode()[2..]), Some(m));
        }
        let probe = Probe {
            load: 420,
            accepting: true,
            id: "eu1".into(),
            tls_name: "eu1.relays.example.org".into(),
        };
        assert_eq!(Probe::decode(&probe.encode()[2..]), Some(probe));
        assert_eq!(ServerMsg::decode(&[3, 0, 0]), None);
        assert_eq!(RelayMsg::decode(&[0x84, 1]), None);
    }

    #[test]
    fn proxy_headers_round_trip() {
        let dst: SocketAddr = "198.51.100.1:25565".parse().unwrap();
        for src in ["203.0.113.7:51000", "[2001:db8::7]:51000"] {
            let src: SocketAddr = src.parse().unwrap();
            let h = proxy_v2(src, dst);
            let (parsed, n) = parse_proxy_v2(&h).unwrap();
            assert_eq!(n, h.len());
            match src {
                SocketAddr::V4(_) => assert_eq!(parsed, src),
                SocketAddr::V6(_) => assert_eq!(parsed.ip(), src.ip()),
            }
        }
        assert!(parse_proxy_v2(b"GET / HTTP/1.1\r\n\r\n").is_none());
    }
}
