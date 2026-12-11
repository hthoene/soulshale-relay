//! The voice chat port of a hosting panel's servers (`routes.voice`): one public UDP port for
//! the voice chats of every server, demultiplexed by player.
//!
//! Every client datagram of the voice chat starts with a marker byte and the player's UUID in
//! clear, the rest is encrypted with a secret only the player and its server know. A login
//! through the relay to a server with voice chat registers the UUID of its login start with the
//! player's address while the connection lasts. A datagram is forwarded only when its source
//! address and UUID belong to such a login; everything else is dropped without an answer. Each
//! client address gets its own socket towards the server, so the server's answers find their
//! way back; one session per player (a new client address replaces the old one), each address
//! rate-limited. The relay itself never answers: it only passes on what the server sends, and
//! the server answers only clients that proved the secret.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinHandle;

use crate::limits::{TokenBucket, lock};
use crate::relay::Relay;
use crate::routes::State;

/// First byte of every voice datagram.
const MAGIC: u8 = 0xff;
/// Marker and UUID.
const HEADER: usize = 17;
/// Largest datagram passed on (the voice chat's packets stay far below).
const MAX_DATAGRAM: usize = 4096;
/// A session without a datagram from its client this long is closed.
const IDLE: Duration = Duration::from_secs(30);
/// A player's session moves to a new client address only after the old one was silent this
/// long (a packet from another port of the same address cannot take a live session over).
const TAKEOVER: Duration = Duration::from_secs(5);
/// How often idle sessions and rate limits are cleaned up.
const SWEEP: Duration = Duration::from_secs(10);
/// Datagrams per second and address (a speaking player sends about 50).
const RATE: f64 = 1000.0;
/// Burst of datagrams per address.
const BURST: f64 = 2000.0;
/// What opening a session costs of the address's budget.
const SESSION_COST: f64 = 50.0;
/// Largest login start read (length prefix included).
const MAX_LOGIN_START: usize = 128;

/// A player's address and UUID.
type Player = (IpAddr, u128);

#[derive(Debug)]
struct Entry {
    /// The server's name.
    name: String,
    /// Logins of this player and address.
    count: u32,
    /// Changes with every login: a session of an earlier one starts over.
    login: u64,
}

/// The players that may use the voice chat port: logins through the relay to servers with
/// voice chat.
#[derive(Debug, Default)]
pub struct Voice {
    players: std::sync::Mutex<HashMap<Player, Entry>>,
    logins: AtomicU64,
    /// Datagrams passed on to servers.
    pub forwarded: AtomicU64,
    /// Datagrams dropped (unknown player, rate limit, malformed).
    pub dropped: AtomicU64,
}

/// A registered login; unregisters when dropped (the connection ended).
#[derive(Debug)]
pub struct Registration<'a> {
    voice: &'a Voice,
    player: Player,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let mut players = lock(&self.voice.players);
        if let Some(e) = players.get_mut(&self.player) {
            e.count = e.count.saturating_sub(1);
            if e.count == 0 {
                players.remove(&self.player);
            }
        }
    }
}

impl Voice {
    /// Registers a login of `uuid` from `ip` to the server `name`.
    pub fn register(&self, ip: IpAddr, uuid: u128, name: &str) -> Registration<'_> {
        let player = (ip.to_canonical(), uuid);
        let login = self.logins.fetch_add(1, Ordering::Relaxed);
        let mut players = lock(&self.players);
        let e = players.entry(player).or_insert_with(|| Entry {
            name: String::new(),
            count: 0,
            login,
        });
        e.count += 1;
        e.login = login;
        name.clone_into(&mut e.name);
        Registration {
            voice: self,
            player,
        }
    }

    /// The server and login of a player, if it is connected.
    fn login_of(&self, player: Player) -> Option<(String, u64)> {
        lock(&self.players)
            .get(&player)
            .map(|e| (e.name.clone(), e.login))
    }

    /// Whether a player is connected.
    fn knows(&self, player: Player) -> Option<u64> {
        lock(&self.players).get(&player).map(|e| e.login)
    }
}

/// Reads the login start that follows the handshake in `head` (at `from`) and returns its UUID.
/// What it reads is appended to `head`, so it is forwarded as usual. `None` when the client
/// sends something else or nothing in time; the login goes on without voice chat then.
pub async fn read_login(
    socket: &mut TcpStream,
    head: &mut Vec<u8>,
    from: usize,
    wait: Duration,
) -> Option<u128> {
    tokio::time::timeout(wait, async {
        let mut chunk = [0u8; MAX_LOGIN_START];
        loop {
            match login_uuid(head.get(from..)?) {
                Ok(Some(uuid)) => return Some(uuid),
                Ok(None) if head.len() - from < MAX_LOGIN_START => {}
                _ => return None,
            }
            let room = MAX_LOGIN_START - (head.len() - from);
            let n = socket.read(chunk.get_mut(..room)?).await.ok()?;
            if n == 0 {
                return None;
            }
            head.extend_from_slice(chunk.get(..n)?);
        }
    })
    .await
    .ok()
    .flatten()
}

/// Reads a VarInt of at most `max` bytes: `Ok(None)` = incomplete.
fn varint(buf: &[u8], max: usize) -> Result<Option<(usize, usize)>, ()> {
    let mut value: usize = 0;
    for (i, &byte) in buf.iter().enumerate().take(max) {
        value |= usize::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(Some((value, i + 1)));
        }
    }
    if buf.len() >= max { Err(()) } else { Ok(None) }
}

/// The UUID of a login start frame (length, id 0, name, UUID): `Ok(None)` = incomplete.
fn login_uuid(buf: &[u8]) -> Result<Option<u128>, ()> {
    let Some((len, prefix)) = varint(buf, 2)? else {
        return Ok(None);
    };
    if len == 0 || prefix + len > MAX_LOGIN_START {
        return Err(());
    }
    let Some(body) = buf.get(prefix..prefix + len) else {
        return Ok(None);
    };
    if body.first() != Some(&0) {
        return Err(());
    }
    let (name_len, n) = varint(body.get(1..).ok_or(())?, 2)?.ok_or(())?;
    if name_len > 64 {
        return Err(());
    }
    let at = 1 + n + name_len;
    let uuid: [u8; 16] = body
        .get(at..at + 16)
        .and_then(|b| b.try_into().ok())
        .ok_or(())?;
    if at + 16 != body.len() {
        return Err(());
    }
    Ok(Some(u128::from_be_bytes(uuid)))
}

/// Binds the voice chat port (`routes.voice`), if set.
pub async fn bind(relay: &Relay) -> Result<Option<UdpSocket>, String> {
    let config = relay.config();
    if !config.routes.enabled || config.routes.voice.is_empty() {
        return Ok(None);
    }
    let addr: SocketAddr = config
        .routes
        .voice
        .parse()
        .map_err(|e| format!("routes.voice: {e}"))?;
    UdpSocket::bind(addr)
        .await
        .map(Some)
        .map_err(|e| format!("routes.voice {addr}: {e}"))
}

/// One client address and its socket towards the server.
#[derive(Debug)]
struct Session {
    player: Player,
    login: u64,
    upstream: Arc<UdpSocket>,
    last: Instant,
    replies: JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.replies.abort();
    }
}

/// The sessions, by client address and by player (one per player).
#[derive(Debug, Default)]
struct Sessions {
    by_addr: HashMap<SocketAddr, Session>,
    by_player: HashMap<Player, SocketAddr>,
}

impl Sessions {
    /// Whether `player` has a session of the same `login` at another address that sent within
    /// [`TAKEOVER`]: a new address of the player waits until that one is silent.
    fn held_elsewhere(&self, player: Player, login: u64, from: SocketAddr, now: Instant) -> bool {
        self.by_player
            .get(&player)
            .filter(|addr| **addr != from)
            .and_then(|addr| self.by_addr.get(addr))
            .is_some_and(|s| s.login == login && now.saturating_duration_since(s.last) < TAKEOVER)
    }

    /// Adds a session; it replaces the one at the same address and the player's earlier one.
    fn insert(&mut self, addr: SocketAddr, session: Session) {
        self.remove(addr);
        if let Some(old) = self.by_player.get(&session.player).copied() {
            self.remove(old);
        }
        self.by_player.insert(session.player, addr);
        self.by_addr.insert(addr, session);
    }

    fn remove(&mut self, addr: SocketAddr) {
        if let Some(s) = self.by_addr.remove(&addr)
            && self.by_player.get(&s.player) == Some(&addr)
        {
            self.by_player.remove(&s.player);
        }
    }
}

/// The voice chat port's loop.
#[derive(Debug)]
struct Port {
    relay: Arc<Relay>,
    socket: Arc<UdpSocket>,
    sessions: Sessions,
    budgets: HashMap<IpAddr, TokenBucket>,
}

/// Serves the voice chat port until shutdown.
pub async fn serve(socket: UdpSocket, relay: Arc<Relay>) {
    let mut shutdown = relay.shutdown.subscribe();
    let mut port = Port {
        relay,
        socket: Arc::new(socket),
        sessions: Sessions::default(),
        budgets: HashMap::new(),
    };
    let mut buf = vec![0u8; MAX_DATAGRAM + 1];
    let mut sweep = tokio::time::interval(SWEEP);
    loop {
        tokio::select! {
            got = port.socket.recv_from(&mut buf) => {
                if let Ok((len, from)) = got {
                    let forwarded = buf.get(..len).is_some_and(|d| port.datagram(d, from));
                    let counter = if forwarded { &port.relay.routes.voice.forwarded } else { &port.relay.routes.voice.dropped };
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            }
            _ = sweep.tick() => port.sweep(),
            _ = shutdown.changed() => return,
        }
    }
}

impl Port {
    /// Passes a client datagram on; `false` = dropped.
    fn datagram(&mut self, data: &[u8], from: SocketAddr) -> bool {
        if data.len() < HEADER || data.len() > MAX_DATAGRAM || data.first() != Some(&MAGIC) {
            return false;
        }
        let Some(uuid) = data
            .get(1..HEADER)
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
            .map(u128::from_be_bytes)
        else {
            return false;
        };
        let ip = from.ip().to_canonical();
        let player = (ip, uuid);
        let voice = &self.relay.routes.voice;
        let Some(login) = voice.knows(player) else {
            return false;
        };
        let now = Instant::now();
        let current = self
            .sessions
            .by_addr
            .get(&from)
            .is_some_and(|s| s.player == player && s.login == login);
        let cost = if current { 1.0 } else { SESSION_COST };
        if !self
            .budgets
            .entry(ip)
            .or_insert_with(|| TokenBucket::new(RATE, BURST))
            .try_take(cost, now)
        {
            return false;
        }
        if !current {
            if self.sessions.held_elsewhere(player, login, from, now) {
                return false;
            }
            let Some(session) = self.open(player, from) else {
                return false;
            };
            self.sessions.insert(from, session);
        }
        let Some(s) = self.sessions.by_addr.get_mut(&from) else {
            return false;
        };
        s.last = now;
        s.upstream.try_send(data).is_ok()
    }

    /// A session of `player` at `from` towards its server, if the server has voice chat.
    fn open(&self, player: Player, from: SocketAddr) -> Option<Session> {
        let (name, login) = self.relay.routes.voice.login_of(player)?;
        let route = self.relay.routes.get(&name)?;
        if !route.voice || !matches!(route.state, State::Up | State::Asleep) {
            return None;
        }
        let target: SocketAddr = route.address.parse().ok()?;
        let local: IpAddr = if target.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let std_socket = std::net::UdpSocket::bind((local, 0)).ok()?;
        std_socket.connect(target).ok()?;
        std_socket.set_nonblocking(true).ok()?;
        let upstream = Arc::new(UdpSocket::from_std(std_socket).ok()?);
        let replies = tokio::spawn(replies(
            Arc::clone(&upstream),
            Arc::clone(&self.socket),
            from,
        ));
        log::debug!("voice session for {name} opened");
        Some(Session {
            player,
            login,
            upstream,
            last: Instant::now(),
            replies,
        })
    }

    /// Closes idle sessions and sessions of players gone; forgets budgets of addresses
    /// without sessions.
    fn sweep(&mut self) {
        let now = Instant::now();
        let voice = &self.relay.routes.voice;
        let gone: Vec<SocketAddr> = self
            .sessions
            .by_addr
            .iter()
            .filter(|(_, s)| {
                now.saturating_duration_since(s.last) > IDLE
                    || voice.knows(s.player) != Some(s.login)
            })
            .map(|(a, _)| *a)
            .collect();
        for addr in gone {
            self.sessions.remove(addr);
        }
        let active: std::collections::HashSet<IpAddr> =
            self.sessions.by_player.keys().map(|(ip, _)| *ip).collect();
        self.budgets.retain(|ip, _| active.contains(ip));
    }
}

/// Passes the server's datagrams of a session back to its client.
async fn replies(upstream: Arc<UdpSocket>, public: Arc<UdpSocket>, client: SocketAddr) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let n = match upstream.recv(&mut buf).await {
            Ok(n) => n,
            // The server's port was closed for a moment (ICMP): one error per datagram sent.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => continue,
            Err(_) => return,
        };
        if let Some(data) = buf.get(..n) {
            let _ = public.send_to(data, client).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login_start(name: &str, uuid: u128) -> Vec<u8> {
        let mut body = vec![0, u8::try_from(name.len()).unwrap()];
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(&uuid.to_be_bytes());
        let mut frame = vec![u8::try_from(body.len()).unwrap()];
        frame.extend_from_slice(&body);
        frame
    }

    #[test]
    fn reads_the_login_uuid() {
        let frame = login_start("Steve", 0x1234);
        assert_eq!(login_uuid(&frame), Ok(Some(0x1234)));
        assert_eq!(login_uuid(&frame[..10]), Ok(None));
        assert_eq!(login_uuid(&[]), Ok(None));
        let mut other = frame.clone();
        other[1] = 3;
        assert_eq!(login_uuid(&other), Err(()));
        let mut long = frame;
        long[0] += 1;
        long.push(0);
        assert_eq!(login_uuid(&long), Err(()));
    }

    #[test]
    fn registrations_count_logins() {
        let voice = Voice::default();
        let ip: IpAddr = "::ffff:10.0.0.9".parse().unwrap();
        let a = voice.register(ip, 7, "farm");
        let first = voice.knows(("10.0.0.9".parse().unwrap(), 7));
        assert!(first.is_some());
        let b = voice.register(ip, 7, "farm");
        assert_ne!(voice.knows((ip.to_canonical(), 7)), first);
        drop(a);
        assert!(voice.knows((ip.to_canonical(), 7)).is_some());
        drop(b);
        assert!(voice.knows((ip.to_canonical(), 7)).is_none());
        assert!(voice.knows((ip.to_canonical(), 8)).is_none());
    }
}
