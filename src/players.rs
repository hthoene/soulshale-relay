//! The public port: players' connections. Each must start with a Minecraft handshake that
//! names a connected tunnel; the relay then answers server list pings (from the server's
//! answer, cached briefly) or opens a stream to the server for a join.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use ring::rand::SecureRandom;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::handshake::{self, Intent, MAX_HANDSHAKE, Parse};
use crate::limits::{IpGuard, IpKey, admit_ip, lock};
use crate::metrics::Drop as Why;
use crate::proto::{self, RelayMsg};
use crate::relay::{PlayerSlot, Relay, Tunnel};

/// Status answers kept per tunnel (one per protocol version).
const STATUS_ENTRIES: usize = 4;

/// Accepts players.
pub async fn serve(listener: TcpListener, relay: Arc<Relay>) {
    loop {
        let (socket, addr) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                log::warn!("player port: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        relay.metrics.accepted.fetch_add(1, Ordering::Relaxed);
        // Another relay of the cluster forwards a player: the PROXY header names it, and the
        // limits apply to that address.
        let from_peer = relay.cluster.is_peer(addr.ip());
        let guard = if from_peer {
            None
        } else {
            let Some(guard) = admit(&relay, addr) else {
                continue;
            };
            Some(guard)
        };
        let Ok(permit) = Arc::clone(&relay.pending_players).try_acquire_owned() else {
            relay.metrics.drop(Why::Pending);
            continue;
        };
        let relay = Arc::clone(&relay);
        tokio::spawn(async move {
            let _ = socket.set_nodelay(true);
            player(socket, addr, relay, guard, permit).await;
        });
    }
}

/// Bans and limits of a player's address; `None` drops the connection.
fn admit(relay: &Relay, addr: SocketAddr) -> Option<IpGuard> {
    if relay.bans().ip(addr.ip()) {
        relay.metrics.drop(Why::Banned);
        return None;
    }
    let config = relay.config();
    let ip = &config.limits.ip;
    let key = IpKey::new(addr.ip(), ip.ipv6_prefix);
    let guard = admit_ip(
        &relay.ip_players,
        key,
        ip.connections_per_second,
        f64::from(ip.connections_burst),
        ip.max_connections,
    );
    if guard.is_none() {
        relay.metrics.drop(Why::IpLimit);
    }
    guard
}

/// Reads the PROXY v2 header another relay sends first: the player's address.
async fn read_proxy(socket: &mut TcpStream, relay: &Relay) -> Option<SocketAddr> {
    let wait = Duration::from_secs(relay.config().timeouts.handshake);
    tokio::time::timeout(wait, async {
        let mut head = [0u8; 16];
        socket.read_exact(&mut head).await.ok()?;
        let len = usize::from(u16::from_be_bytes([head[14], head[15]]));
        if len > 216 {
            return None;
        }
        let mut full = head.to_vec();
        full.resize(16 + len, 0);
        socket.read_exact(&mut full[16..]).await.ok()?;
        proto::parse_proxy_v2(&full).map(|(src, _)| src)
    })
    .await
    .ok()
    .flatten()
}

/// The bytes read so far: the handshake and what came with it.
struct Head {
    buf: [u8; MAX_HANDSHAKE],
    len: usize,
    handshake: usize,
}

impl Head {
    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Reads until the handshake is complete; `None` drops the connection.
async fn read_handshake(
    socket: &mut TcpStream,
    relay: &Relay,
) -> Option<(Head, i32, Intent, String)> {
    let config = relay.config();
    let deadline = Duration::from_secs(config.timeouts.handshake);
    let mut head = Head {
        buf: [0; MAX_HANDSHAKE],
        len: 0,
        handshake: 0,
    };
    let read = tokio::time::timeout(deadline, async {
        loop {
            let n = socket.read(&mut head.buf[head.len..]).await.ok()?;
            if n == 0 {
                return None;
            }
            head.len += n;
            match handshake::parse(head.bytes()) {
                Parse::Incomplete if head.len < MAX_HANDSHAKE => {}
                Parse::Incomplete | Parse::Invalid(_) => {
                    relay.metrics.drop(Why::BadHandshake);
                    return None;
                }
                Parse::Done(h, used) => {
                    let Some(name) = handshake::route(h.host, &config.domain) else {
                        relay.metrics.drop(Why::UnknownTunnel);
                        return None;
                    };
                    return Some((used, h.protocol, h.intent, name));
                }
            }
        }
    })
    .await;
    match read {
        Ok(Some((used, protocol, intent, name))) => {
            head.handshake = used;
            Some((head, protocol, intent, name))
        }
        Ok(None) => None,
        Err(_) => {
            relay.metrics.drop(Why::HandshakeTimeout);
            None
        }
    }
}

async fn player(
    mut socket: TcpStream,
    mut addr: SocketAddr,
    relay: Arc<Relay>,
    guard: Option<IpGuard>,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    let forwarded = guard.is_none();
    let _ip = match guard {
        Some(g) => g,
        None => {
            let Some(player) = read_proxy(&mut socket, &relay).await else {
                relay.metrics.drop(Why::BadHandshake);
                return;
            };
            addr = player;
            relay.metrics.forwarded_in.fetch_add(1, Ordering::Relaxed);
            let Some(g) = admit(&relay, addr) else { return };
            g
        }
    };
    let Some((head, protocol, intent, name)) = read_handshake(&mut socket, &relay).await else {
        return;
    };
    drop(permit);
    // A relay in front of a hosting panel serves the panel's names only.
    if relay.config().routes.enabled {
        let request = crate::routes::Request {
            head: head.bytes().to_vec(),
            handshake: head.handshake,
            protocol,
            login: intent != Intent::Status,
            name,
        };
        crate::routes::player(socket, addr, &relay, request).await;
        return;
    }
    let Some(tunnel) = relay.registry.get(&name) else {
        // Online on another relay of the cluster: pass the player on (once).
        if !forwarded && let Some(peer) = relay.cluster.locate(&name) {
            forward(socket, addr, &relay, &peer, &head).await;
            return;
        }
        relay.metrics.drop(Why::UnknownTunnel);
        return;
    };
    if !lock(&tunnel.conns).try_take(1.0, Instant::now()) {
        relay.metrics.drop(Why::TunnelLimit);
        if intent != Intent::Status {
            disconnect(
                &mut socket,
                "Too many players are joining this server right now; try again in a moment.",
            )
            .await;
        }
        return;
    }
    let local = socket.local_addr().unwrap_or(addr);
    match intent {
        Intent::Status => status(socket, addr, local, &relay, &tunnel, &head, protocol).await,
        Intent::Login | Intent::Transfer => join(socket, addr, local, &relay, &tunnel, &head).await,
    }
}

/// Passes a player to the relay the tunnel is online on: its PROXY header with the player's
/// address, the bytes read so far, then both ways until either side closes.
async fn forward(
    mut socket: TcpStream,
    addr: SocketAddr,
    relay: &Relay,
    peer: &crate::cluster::PeerInfo,
    head: &Head,
) {
    let config = relay.config();
    let Some(target) = peer.players_addr() else {
        relay.metrics.drop(Why::Forward);
        return;
    };
    let forwarding = &relay.cluster.forwarding;
    if !crate::relay::increment_below(forwarding, config.cluster.max_forwarded) {
        relay.metrics.drop(Why::Forward);
        return;
    }
    let wait = Duration::from_secs(config.timeouts.handshake);
    let me = relay.cluster.me();
    let source = match target {
        SocketAddr::V4(_) => me.ipv4.map(std::net::IpAddr::V4),
        SocketAddr::V6(_) => me.ipv6.map(std::net::IpAddr::V6),
    };
    let connected = tokio::time::timeout(wait, async {
        let mut s = connect_from(source, target).await?;
        let _ = s.set_nodelay(true);
        let mut first = proto::proxy_v2(addr, target);
        first.extend_from_slice(head.bytes());
        s.write_all(&first).await?;
        Ok::<_, std::io::Error>(s)
    })
    .await;
    if let Ok(Ok(mut server)) = connected {
        relay.metrics.forwarded.fetch_add(1, Ordering::Relaxed);
        let _ = tokio::io::copy_bidirectional(&mut socket, &mut server).await;
    } else {
        relay.metrics.drop(Why::Forward);
    }
    forwarding.fetch_sub(1, Ordering::AcqRel);
}

/// Connects from this relay's public address when it is on this machine (the other relay
/// trusts PROXY headers from that address only), else from wherever the system chooses.
async fn connect_from(
    source: Option<std::net::IpAddr>,
    target: SocketAddr,
) -> std::io::Result<TcpStream> {
    if let Some(ip) = source {
        let socket = match target {
            SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
            SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
        };
        if socket.bind(SocketAddr::new(ip, 0)).is_ok() {
            return socket.connect(target).await;
        }
    }
    TcpStream::connect(target).await
}

async fn disconnect(socket: &mut TcpStream, message: &str) {
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = socket
            .write_all(&handshake::login_disconnect(message))
            .await;
        let _ = socket.shutdown().await;
    })
    .await;
}

/// Asks the server for a stream and waits for it.
async fn open(relay: &Relay, tunnel: &Tunnel) -> Option<TcpStream> {
    let config = relay.config();
    let max = config.limits.tunnel.max_pending;
    if !crate::relay::increment_below(&tunnel.pending, max) {
        relay.metrics.drop(Why::TunnelLimit);
        return None;
    }
    let mut token = [0u8; 16];
    let stream = if ring::rand::SystemRandom::new().fill(&mut token).is_ok() {
        let rx = relay.opens.insert(token, tunnel.id);
        if tunnel.tx.try_send(RelayMsg::Open(token)).is_ok() {
            let wait = Duration::from_secs(config.timeouts.open);
            tokio::time::timeout(wait, rx)
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            None
        }
    } else {
        None
    };
    relay.opens.remove(&token);
    tunnel.pending.fetch_sub(1, Ordering::AcqRel);
    if stream.is_none() {
        relay.metrics.drop(Why::OpenTimeout);
    }
    let stream = stream?;
    let _ = stream.set_nodelay(true);
    Some(stream)
}

async fn join(
    mut socket: TcpStream,
    addr: SocketAddr,
    local: SocketAddr,
    relay: &Arc<Relay>,
    tunnel: &Arc<Tunnel>,
    head: &Head,
) {
    let slot = match PlayerSlot::take(relay, tunnel) {
        Ok(slot) => slot,
        Err(which) => {
            if which == "relay" {
                relay.metrics.drop(Why::Capacity);
                disconnect(
                    &mut socket,
                    "This relay is full right now; try again in a few minutes.",
                )
                .await;
            } else {
                relay.metrics.drop(Why::TunnelLimit);
                disconnect(&mut socket, "This server is full.").await;
            }
            return;
        }
    };
    let Some(mut server) = open(relay, tunnel).await else {
        disconnect(
            &mut socket,
            "The server did not answer through the tunnel; try again.",
        )
        .await;
        return;
    };
    let mut first = proto::proxy_v2(addr, local);
    first.extend_from_slice(head.bytes());
    let wait = Duration::from_secs(relay.config().timeouts.write);
    if !matches!(
        tokio::time::timeout(wait, server.write_all(&first)).await,
        Ok(Ok(()))
    ) {
        return;
    }
    drop(first);
    relay.metrics.joins.fetch_add(1, Ordering::Relaxed);
    crate::pump::pump(socket, server, tunnel, relay).await;
    drop(slot);
}

/// Reads until `buf[from..]` holds `want` bytes.
async fn fill(socket: &mut TcpStream, buf: &mut Vec<u8>, want: usize) -> Option<()> {
    let mut chunk = [0u8; 64];
    while buf.len() < want {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 64 {
            return None;
        }
    }
    Some(())
}

/// A server list ping: the relay answers it from the server's answer.
async fn status(
    mut socket: TcpStream,
    addr: SocketAddr,
    local: SocketAddr,
    relay: &Relay,
    tunnel: &Tunnel,
    head: &Head,
    protocol: i32,
) {
    let config = relay.config();
    let deadline = Duration::from_secs(config.timeouts.handshake);
    let mut rest = head.bytes()[head.handshake..].to_vec();
    // Status request: length 1, id 0.
    if !matches!(
        tokio::time::timeout(deadline, fill(&mut socket, &mut rest, 2)).await,
        Ok(Some(()))
    ) || rest[..2] != [1, 0]
    {
        relay.metrics.drop(Why::BadHandshake);
        return;
    }
    rest.drain(..2);
    let Some(answer) = status_answer(relay, tunnel, addr, local, head, protocol).await else {
        return;
    };
    relay.metrics.pings.fetch_add(1, Ordering::Relaxed);
    if !matches!(
        tokio::time::timeout(deadline, socket.write_all(&answer)).await,
        Ok(Ok(()))
    ) {
        return;
    }
    // Ping: length 9, id 1, eight bytes; the pong is the same frame.
    if matches!(
        tokio::time::timeout(deadline, fill(&mut socket, &mut rest, 10)).await,
        Ok(Some(()))
    ) && rest[..2] == [9, 1]
    {
        let _ = tokio::time::timeout(deadline, socket.write_all(&rest[..10])).await;
    }
    let _ = socket.shutdown().await;
}

/// The server's status answer for `protocol`: cached or asked for.
async fn status_answer(
    relay: &Relay,
    tunnel: &Tunnel,
    addr: SocketAddr,
    local: SocketAddr,
    head: &Head,
    protocol: i32,
) -> Option<Arc<[u8]>> {
    let config = relay.config();
    let ttl = Duration::from_secs(config.status.cache_seconds);
    if !ttl.is_zero() {
        let cache = lock(&tunnel.status);
        if let Some((_, _, frame)) = cache
            .iter()
            .find(|(p, at, _)| *p == protocol && at.elapsed() < ttl)
        {
            relay.metrics.pings_cached.fetch_add(1, Ordering::Relaxed);
            return Some(Arc::clone(frame));
        }
    }
    let mut server = open(relay, tunnel).await?;
    let mut ask = proto::proxy_v2(addr, local);
    ask.extend_from_slice(&head.bytes()[..head.handshake]);
    ask.extend_from_slice(&[1, 0]);
    let max = config.status.max_kib * 1024;
    let wait = Duration::from_secs(config.timeouts.handshake);
    let frame = tokio::time::timeout(wait, async {
        server.write_all(&ask).await.ok()?;
        read_status_frame(&mut server, max).await
    })
    .await
    .ok()??;
    let frame: Arc<[u8]> = frame.into();
    if !ttl.is_zero() {
        let mut cache = lock(&tunnel.status);
        cache.retain(|(p, at, _)| *p != protocol && at.elapsed() < ttl);
        if cache.len() >= STATUS_ENTRIES {
            cache.remove(0);
        }
        cache.push((protocol, Instant::now(), Arc::clone(&frame)));
    }
    Some(frame)
}

/// Reads one frame (VarInt length, id 0) of at most `max` bytes.
async fn read_status_frame(server: &mut TcpStream, max: usize) -> Option<Vec<u8>> {
    let mut frame = Vec::with_capacity(8);
    let mut len: usize = 0;
    for i in 0..3 {
        let b = server.read_u8().await.ok()?;
        frame.push(b);
        len |= usize::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            break;
        }
        if i == 2 {
            return None;
        }
    }
    if len == 0 || len > max {
        return None;
    }
    let start = frame.len();
    frame.resize(start + len, 0);
    server.read_exact(&mut frame[start..]).await.ok()?;
    (frame[start] == 0).then_some(frame)
}
