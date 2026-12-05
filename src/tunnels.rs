//! The tunnel port: servers connect here with TLS (control connection) or with a stream token
//! (one plain connection per player stream).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use ring::rand::SecureRandom;
use ring::signature::{ED25519, UnparsedPublicKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};

use crate::limits::{IpKey, TokenBucket, admit_ip};
use crate::metrics::Drop as Why;
use crate::names::{self, NameError};
use crate::proto::{self, Refusal, RelayMsg, ServerMsg};
use crate::relay::{Registrations, Relay, Tunnel};

/// Accepts connections on the tunnel port.
pub async fn serve(listener: TcpListener, relay: Arc<Relay>) {
    loop {
        let (socket, addr) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                log::warn!("tunnel port: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if relay.bans().ip(addr.ip()) {
            relay.metrics.drop(Why::Banned);
            continue;
        }
        let config = relay.config();
        let ip = &config.limits.ip;
        let key = IpKey::new(addr.ip(), ip.ipv6_prefix);
        let rate = ip.tunnel_connections_per_second;
        let Some(guard) = admit_ip(
            &relay.ip_tunnel_port,
            key,
            rate,
            f64::from(ip.tunnel_connections_burst),
            0,
        ) else {
            relay.metrics.drop(Why::IpLimit);
            continue;
        };
        drop(guard);
        let Ok(permit) = Arc::clone(&relay.pending_tunnels).try_acquire_owned() else {
            relay.metrics.drop(Why::Pending);
            continue;
        };
        let relay = Arc::clone(&relay);
        tokio::spawn(async move {
            let _ = socket.set_nodelay(true);
            let timeout = Duration::from_secs(relay.config().timeouts.tunnel_handshake);
            let mut first = [0u8; 1];
            match tokio::time::timeout(timeout, socket.peek(&mut first)).await {
                Ok(Ok(1)) if first[0] == 0x16 => control(socket, addr, relay, permit).await,
                Ok(Ok(1)) if first[0] == proto::STREAM_MAGIC[0] => {
                    drop(permit);
                    stream(socket, &relay, timeout).await;
                }
                _ => relay.metrics.drop(Why::TunnelAuth),
            }
        });
    }
}

/// A player stream (magic and token, then it is handed to the waiting player) or a probe
/// (answered with the relay's load).
async fn stream(mut socket: TcpStream, relay: &Relay, timeout: Duration) {
    let mut magic = [0u8; 8];
    let read = tokio::time::timeout(timeout, socket.read_exact(&mut magic)).await;
    if !matches!(read, Ok(Ok(_))) {
        relay.metrics.drop(Why::TunnelAuth);
        return;
    }
    if magic == proto::PROBE_MAGIC {
        relay.metrics.probes.fetch_add(1, Ordering::Relaxed);
        let answer = relay.probe().encode();
        let _ = tokio::time::timeout(timeout, async {
            let _ = socket.write_all(&answer).await;
            let _ = socket.shutdown().await;
        })
        .await;
        return;
    }
    let mut token = [0u8; 16];
    let read = tokio::time::timeout(timeout, socket.read_exact(&mut token)).await;
    if !matches!(read, Ok(Ok(_))) || magic != proto::STREAM_MAGIC {
        relay.metrics.drop(Why::TunnelAuth);
        return;
    }
    if !relay.opens.complete(&token, socket) {
        relay.metrics.drop(Why::BadToken);
    }
}

fn refused(code: Refusal, message: &str) -> RelayMsg {
    RelayMsg::Refused(code, message.to_owned())
}

/// The outcome of the authentication.
struct Accepted {
    key: [u8; 32],
    name: String,
    software: String,
}

/// TLS handshake, hello, challenge and signature, then the checks; `Err` holds the refusal.
async fn authenticate<S>(
    tls: &mut S,
    exporter: [u8; 32],
    relay: &Relay,
    addr: SocketAddr,
) -> Result<Accepted, Option<RelayMsg>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(128);
    proto::read_frame(tls, &mut buf).await.map_err(|_| None)?;
    let Some(ServerMsg::Hello {
        version,
        key,
        name,
        software,
    }) = ServerMsg::decode(&buf)
    else {
        return Err(None);
    };
    if version != proto::VERSION {
        return Err(Some(refused(
            Refusal::Version,
            "This relay speaks another tunnel protocol version; update the server.",
        )));
    }
    let mut nonce = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| None)?;
    tls.write_all(&RelayMsg::Challenge(nonce).encode())
        .await
        .map_err(|_| None)?;
    proto::read_frame(tls, &mut buf).await.map_err(|_| None)?;
    let Some(ServerMsg::Auth(sig)) = ServerMsg::decode(&buf) else {
        return Err(None);
    };
    UnparsedPublicKey::new(&ED25519, &key)
        .verify(&proto::auth_message(&nonce, &exporter), &sig)
        .map_err(|_| Some(refused(Refusal::Auth, "Authentication failed.")))?;
    let banned = || {
        Some(refused(
            Refusal::Banned,
            "This server may not use this relay.",
        ))
    };
    if relay.bans().key(&key) || relay.bans().ip(addr.ip()) {
        return Err(banned());
    }
    if !may_register(relay, addr, &key) {
        relay.metrics.drop(Why::IpLimit);
        return Err(Some(refused(
            Refusal::RateLimited,
            "Too many new servers from this address; try again in an hour.",
        )));
    }
    let name = name_for(relay, &key, &name.trim().to_ascii_lowercase()).await?;
    if relay.bans().name(&name) {
        return Err(banned());
    }
    Ok(Accepted {
        key,
        name,
        software,
    })
}

/// The name a server gets: the one it goes by, or a newly requested own name after the rules,
/// the word lists and the check service; decided by the name registry.
async fn name_for(
    relay: &Relay,
    key: &[u8; 32],
    requested: &str,
) -> Result<String, Option<RelayMsg>> {
    let config = relay.config();
    let invalid = |why: &str| Some(refused(Refusal::NameInvalid, why));
    let known = crate::limits::lock(&relay.names)
        .name_of(key)
        .map(str::to_owned);
    let fresh = !requested.is_empty()
        && known.as_deref() != Some(requested)
        && !crate::words::looks_generated(requested);
    if fresh {
        let rules = names::NameRules {
            custom: config.names.custom,
            min_len: config.names.min_length,
            max_len: config.names.max_length,
            reserved: config.names.reserved.clone(),
            blocked_words: config.names.blocked_words.clone(),
        };
        match rules.check(requested) {
            Ok(()) => {}
            Err(NameError::Off) => {
                return Err(Some(refused(
                    Refusal::NamesOff,
                    "This relay gives every server a generated name; own names are off. Clear the name to use the generated one.",
                )));
            }
            Err(NameError::Reserved) => {
                return Err(invalid("This name is reserved; choose another one."));
            }
            Err(_) => {
                return Err(invalid(&format!(
                    "Names have {} to {} characters: a-z, 0-9 and - (not at the start or end).",
                    config.names.min_length, config.names.max_length
                )));
            }
        }
        if relay.filter().hit(requested).is_some() {
            return Err(invalid(
                "This name is not allowed on this relay; choose another one.",
            ));
        }
        match relay.checker.allows(&config.names.check, requested).await {
            Ok(true) => {}
            Ok(false) => {
                return Err(invalid(
                    "This name is not allowed on this relay; choose another one.",
                ));
            }
            Err(_) => {
                return Err(Some(refused(
                    Refusal::Unavailable,
                    "The relay cannot check new names right now; the server tries again later.",
                )));
            }
        }
    }
    crate::cluster::assign(relay, key, requested)
        .await
        .map_err(|e| match e {
            NameError::Taken => Some(refused(
                Refusal::NameTaken,
                "This name belongs to another server; choose another one.",
            )),
            NameError::Revoked => {
                invalid("The relay's operator withdrew this name; choose another one.")
            }
            NameError::Unavailable => Some(refused(
                Refusal::Unavailable,
                "The relay cannot reach its name registry; the server tries again later.",
            )),
            _ => invalid("This name is not allowed on this relay; choose another one."),
        })
}

/// Whether the address may register this key now (new keys per address and hour).
fn may_register(relay: &Relay, addr: SocketAddr, key: &[u8; 32]) -> bool {
    let config = relay.config();
    let limit = config.limits.ip.registrations_per_hour as usize;
    if limit == 0 || crate::limits::lock(&relay.names).name_of(key).is_some() {
        return true;
    }
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&key[..8]);
    let ip = IpKey::new(addr.ip(), config.limits.ip.ipv6_prefix);
    relay
        .registrations
        .with(
            ip,
            || Registrations {
                since: Instant::now(),
                keys: Vec::new(),
            },
            |r| {
                if r.since.elapsed() >= Duration::from_secs(3600) {
                    r.since = Instant::now();
                    r.keys.clear();
                }
                if r.keys.contains(&prefix) {
                    return true;
                }
                if r.keys.len() >= limit {
                    return false;
                }
                r.keys.push(prefix);
                true
            },
        )
        .unwrap_or(false)
}

/// A control connection from TLS handshake to close.
async fn control(
    socket: TcpStream,
    addr: SocketAddr,
    relay: Arc<Relay>,
    permit: OwnedSemaphorePermit,
) {
    let config = relay.config();
    let timeout = Duration::from_secs(config.timeouts.tunnel_handshake);
    let acceptor = crate::relay::read(&relay.tls).0;
    let mut tls = match tokio::time::timeout(timeout, acceptor.accept(socket)).await {
        Ok(Ok(tls)) => tls,
        _ => {
            relay.metrics.drop(Why::TunnelAuth);
            return;
        }
    };
    if tls.get_ref().1.alpn_protocol() == Some(crate::cluster::PEER_ALPN) {
        drop(permit);
        crate::cluster::accept_peer(tls, addr, relay).await;
        return;
    }
    let mut exporter = [0u8; 32];
    let alpn_ok = tls.get_ref().1.alpn_protocol() == Some(proto::ALPN);
    if !alpn_ok
        || tls
            .get_ref()
            .1
            .export_keying_material(&mut exporter, proto::EXPORTER_LABEL, None)
            .is_err()
    {
        relay.metrics.drop(Why::TunnelAuth);
        return;
    }
    let accepted =
        match tokio::time::timeout(timeout, authenticate(&mut tls, exporter, &relay, addr)).await {
            Ok(Ok(a)) => a,
            Ok(Err(msg)) => {
                relay.metrics.drop(Why::TunnelAuth);
                if let Some(msg) = msg {
                    let _ = tls.write_all(&msg.encode()).await;
                    let _ = tls.shutdown().await;
                }
                return;
            }
            Err(_) => {
                relay.metrics.drop(Why::TunnelAuth);
                return;
            }
        };
    let refuse = |code, text: &str| refused(code, text).encode();
    let replacing = relay
        .registry
        .get(&accepted.name)
        .filter(|t| t.key == accepted.key);
    let totals = relay.totals();
    if replacing.is_none()
        && (relay.load.busy() || relay.registry.len() as u64 >= totals.max_tunnels)
    {
        relay.metrics.drop(Why::Capacity);
        let _ = tls
            .write_all(&refuse(
                Refusal::Full,
                "This relay is full right now; the server tries again later.",
            ))
            .await;
        return;
    }
    let ip_key = IpKey::new(addr.ip(), config.limits.ip.ipv6_prefix);
    let max_per_ip = config.limits.ip.max_tunnels + u32::from(replacing.is_some());
    let Some(ip_guard) = admit_ip(&relay.ip_tunnels, ip_key, 0.0, 0.0, max_per_ip) else {
        relay.metrics.drop(Why::IpLimit);
        let _ = tls
            .write_all(&refuse(
                Refusal::RateLimited,
                "Too many tunnels from this address.",
            ))
            .await;
        return;
    };
    let (tx, rx) = mpsc::channel(64);
    let tl = &config.limits.tunnel;
    let tunnel = Arc::new(Tunnel {
        id: relay.next_id(),
        name: accepted.name.clone(),
        key: accepted.key,
        addr,
        software: accepted.software,
        since: Instant::now(),
        players: Default::default(),
        pending: Default::default(),
        tx,
        closed: watch::channel(None).0,
        conns: std::sync::Mutex::new(TokenBucket::new(
            tl.connections_per_second,
            f64::from(tl.connections_burst),
        )),
        down: crate::limits::Bandwidth::new(tl.bandwidth_down_kbit.saturating_mul(125)),
        up: crate::limits::Bandwidth::new(tl.bandwidth_up_kbit.saturating_mul(125)),
        bytes_down: Default::default(),
        bytes_up: Default::default(),
        last_bytes: Default::default(),
        status: Default::default(),
        _ip: ip_guard,
    });
    if let Some(old) = relay.registry.insert(Arc::clone(&tunnel)) {
        old.close(Refusal::Replaced);
    }
    relay.metrics.registrations.fetch_add(1, Ordering::Relaxed);
    let ready = RelayMsg::Ready {
        name: tunnel.name.clone(),
        address: config.address(&tunnel.name),
        max_players: tl.max_players,
    };
    if tls.write_all(&ready.encode()).await.is_err() {
        relay.registry.remove(&tunnel.name, tunnel.id);
        return;
    }
    crate::cluster::online(&relay, &tunnel.name, &tunnel.key);
    drop(permit);
    log::info!(
        "Tunnel {} online ({} players max)",
        tunnel.name,
        tl.max_players
    );
    let why = session(tls, &tunnel, rx, &relay).await;
    if relay.registry.remove(&tunnel.name, tunnel.id) {
        crate::cluster::offline(&relay, &tunnel.name);
    }
    tunnel.close(why.unwrap_or(Refusal::Shutdown));
    log::info!("Tunnel {} offline", tunnel.name);
}

/// The control connection of an online tunnel: keep-alives and `Open` messages. Returns the
/// refusal it was closed with.
async fn session<S>(
    tls: S,
    tunnel: &Tunnel,
    mut rx: mpsc::Receiver<RelayMsg>,
    relay: &Relay,
) -> Option<Refusal>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let keepalive = Duration::from_secs(relay.config().timeouts.keepalive);
    let (mut read, mut write) = tokio::io::split(tls);
    let pong = tunnel.tx.clone();
    let reader = async move {
        let mut buf = Vec::with_capacity(64);
        loop {
            match tokio::time::timeout(keepalive * 3, proto::read_frame(&mut read, &mut buf)).await
            {
                Ok(Ok(())) => {}
                _ => return,
            }
            match ServerMsg::decode(&buf) {
                Some(ServerMsg::Ping(v)) => {
                    if pong.try_send(RelayMsg::Pong(v)).is_err() {
                        return;
                    }
                }
                Some(ServerMsg::Pong(_)) => {}
                _ => return,
            }
        }
    };
    let mut closed = tunnel.closed.subscribe();
    let mut shutdown = relay.shutdown.subscribe();
    let writer = async {
        let mut tick = tokio::time::interval(keepalive);
        let mut n = 0u64;
        loop {
            let msg = tokio::select! {
                m = rx.recv() => match m { Some(m) => m, None => return None },
                _ = tick.tick() => { n += 1; RelayMsg::Ping(n) }
                _ = closed.changed() => {
                    let why = *closed.borrow();
                    if let Some(why) = why {
                        let _ = write.write_all(&RelayMsg::Refused(why, close_text(why).into()).encode()).await;
                        let _ = write.shutdown().await;
                    }
                    return why;
                }
                _ = shutdown.changed() => {
                    let _ = write.write_all(&RelayMsg::Refused(Refusal::Shutdown, close_text(Refusal::Shutdown).into()).encode()).await;
                    let _ = write.shutdown().await;
                    return Some(Refusal::Shutdown);
                }
            };
            let sent = tokio::time::timeout(keepalive * 2, write.write_all(&msg.encode())).await;
            if !matches!(sent, Ok(Ok(()))) {
                return None;
            }
        }
    };
    tokio::select! {
        () = reader => None,
        why = writer => why,
    }
}

fn close_text(why: Refusal) -> &'static str {
    match why {
        Refusal::Kicked => "The relay's operator closed this tunnel.",
        Refusal::Banned => "This server may not use this relay.",
        Refusal::Replaced => "The same server connected again (here or to another relay).",
        _ => "The relay shuts down.",
    }
}
