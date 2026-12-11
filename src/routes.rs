//! Servers of a hosting panel (`[routes]`): the relay keeps the panel's route table (long
//! polling) and forwards players of its names straight to the server's address. A login to a
//! server that is starting or moving waits until it is up (at most `hold-seconds`); stopped,
//! suspended and full servers answer with a message. Every 30 seconds the relay reports its
//! numbers to the panel.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::handshake;
use crate::httpc::{self, Url};
use crate::limits::lock;
use crate::relay::Relay;

/// Largest route table read.
const MAX_TABLE: usize = 16 << 20;

/// What the relay does with a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Running: forward.
    Up,
    /// Asleep: forward (the server wakes up on a login).
    Asleep,
    /// Being started: logins wait.
    Starting,
    /// Being moved: logins wait.
    Moving,
    /// Turned off by its owner.
    Stopped,
    /// Suspended.
    Suspended,
    /// Out of disk space: no new players until its owner frees some.
    Full,
    /// A state of a newer panel.
    #[serde(other)]
    Unknown,
}

/// One name of the table.
#[derive(Clone, Debug, Deserialize)]
pub struct Route {
    /// The name.
    pub name: String,
    /// `ip:port` of the server.
    pub address: String,
    /// What to do.
    pub state: State,
    /// The server runs the voice chat on UDP at the same address.
    #[serde(default)]
    pub voice: bool,
}

#[derive(Deserialize)]
struct Table {
    version: u64,
    routes: Vec<Route>,
}

/// What the relay reports to the panel.
#[derive(Debug, Default, Serialize)]
struct Stats {
    connections: u64,
    joins: u64,
    refused: u64,
    held: u64,
    players: BTreeMap<String, u64>,
}

/// The route table and the numbers of routed players.
#[derive(Debug)]
pub struct Routes {
    table: RwLock<Arc<HashMap<String, Route>>>,
    version: watch::Sender<u64>,
    joins: AtomicU64,
    refused: AtomicU64,
    held: AtomicU64,
    connections: AtomicU64,
    players: Mutex<HashMap<String, u64>>,
    /// Players of servers with voice chat (`routes.voice`).
    pub voice: crate::voice::Voice,
}

impl Default for Routes {
    fn default() -> Self {
        Self {
            table: RwLock::default(),
            version: watch::channel(0).0,
            joins: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            held: AtomicU64::new(0),
            connections: AtomicU64::new(0),
            players: Mutex::default(),
            voice: crate::voice::Voice::default(),
        }
    }
}

impl Routes {
    /// The route of a name.
    pub fn get(&self, name: &str) -> Option<Route> {
        crate::relay::read(&self.table).get(name).cloned()
    }

    /// Replaces the table.
    pub fn set(&self, version: u64, routes: Vec<Route>) {
        let map = routes.into_iter().map(|r| (r.name.clone(), r)).collect();
        crate::relay::write(&self.table, Arc::new(map));
        self.version.send_replace(version);
    }

    fn take_stats(&self) -> Stats {
        Stats {
            connections: self.connections.load(Ordering::Relaxed),
            joins: self.joins.swap(0, Ordering::Relaxed),
            refused: self.refused.swap(0, Ordering::Relaxed),
            held: self.held.load(Ordering::Relaxed),
            players: lock(&self.players)
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
        }
    }
}

fn token(relay: &Relay) -> String {
    std::env::var(&relay.config().routes.token_env).unwrap_or_default()
}

fn panel_url(relay: &Relay, path: &str) -> Option<Url> {
    Url::parse(&format!(
        "{}{path}",
        relay.config().routes.panel.trim_end_matches('/')
    ))
}

/// Keeps the route table current (the panel answers when it changes, at the latest after
/// 25 seconds) and reports the numbers every 30 seconds.
pub async fn run(relay: Arc<Relay>) {
    tokio::spawn(report(Arc::clone(&relay)));
    let mut since = 0u64;
    let mut wait = 1u64;
    loop {
        let Some(url) = panel_url(&relay, &format!("/api/gateway/routes?since={since}")) else {
            return;
        };
        let token = token(&relay);
        let answer = tokio::time::timeout(
            Duration::from_secs(45),
            httpc::get(&url, Some(&token), MAX_TABLE),
        )
        .await;
        let failure = match answer {
            Ok(Ok((200, body))) => match serde_json::from_slice::<Table>(&body) {
                Ok(table) => {
                    since = table.version;
                    relay.routes.set(table.version, table.routes);
                    wait = 1;
                    continue;
                }
                Err(e) => format!("route table: {e}"),
            },
            Ok(Ok((code, _))) => format!("route table: HTTP {code}"),
            Ok(Err(e)) => format!("route table: {e}"),
            Err(_) => "route table: no answer".to_owned(),
        };
        log::warn!("{failure}; trying again in {wait} s (the last table stays in use)");
        tokio::time::sleep(Duration::from_secs(wait)).await;
        wait = (wait * 2).min(30);
    }
}

async fn report(relay: Arc<Relay>) {
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    loop {
        tick.tick().await;
        let Some(url) = panel_url(&relay, "/api/gateway/stats") else {
            return;
        };
        let body = serde_json::to_string(&relay.routes.take_stats()).unwrap_or_default();
        let token = token(&relay);
        let sent = tokio::time::timeout(
            Duration::from_secs(10),
            httpc::post_json(&url, Some(&token), &body),
        )
        .await;
        if !matches!(sent, Ok(Ok((200..=299, _)))) {
            log::debug!("route stats: not delivered");
        }
    }
}

/// A player's connection after its handshake.
#[derive(Debug)]
pub struct Request {
    /// The bytes read so far.
    pub head: Vec<u8>,
    /// Length of the handshake in them.
    pub handshake: usize,
    /// Protocol version of the client.
    pub protocol: i32,
    /// A login (or transfer), not a server list ping.
    pub login: bool,
    /// The server's name.
    pub name: String,
}

/// Serves a connection for a name of the table.
pub async fn player(mut socket: TcpStream, addr: SocketAddr, relay: &Arc<Relay>, request: Request) {
    let Request {
        head,
        handshake: handshake_len,
        protocol,
        login,
        name,
    } = request;
    let name = name.as_str();
    let mut route = relay.routes.get(name).unwrap_or_else(|| Route {
        name: name.to_owned(),
        address: String::new(),
        state: State::Unknown,
        voice: false,
    });
    let config = relay.config();
    if matches!(route.state, State::Starting | State::Moving) && login {
        relay.routes.held.fetch_add(1, Ordering::Relaxed);
        route = hold(relay, name, Duration::from_secs(config.routes.hold_seconds)).await;
        relay.routes.held.fetch_sub(1, Ordering::Relaxed);
    }
    let message = match route.state {
        State::Up | State::Asleep => None,
        State::Starting | State::Moving => Some("The server is starting; try again in a moment."),
        State::Stopped => Some("This server is stopped. Its owner can start it in the panel."),
        State::Full => Some(
            "This server has used up its storage, so nobody new can join. Its owner can free space in the panel.",
        ),
        State::Suspended | State::Unknown => Some("There is no server with this name."),
    };
    if let Some(text) = message {
        relay.routes.refused.fetch_add(1, Ordering::Relaxed);
        if login {
            disconnect(&mut socket, text).await;
        } else {
            status(&mut socket, &head[handshake_len..], protocol, text, relay).await;
        }
        return;
    }
    let mut head = head;
    // The voice chat port takes this player's datagrams while the connection lasts.
    let uuid = if login && route.voice && !config.routes.voice.is_empty() {
        let wait = Duration::from_secs(config.timeouts.handshake);
        crate::voice::read_login(&mut socket, &mut head, handshake_len, wait).await
    } else {
        None
    };
    let _voice = uuid.map(|uuid| relay.routes.voice.register(addr.ip(), uuid, &route.name));
    forward(socket, addr, relay, &route, &head, login).await;
}

/// Waits until a starting or moving server is up (or the time is over); the route then.
async fn hold(relay: &Relay, name: &str, max: Duration) -> Route {
    let mut changes = relay.routes.version.subscribe();
    let until = Instant::now() + max;
    loop {
        let route = relay.routes.get(name);
        match route {
            Some(r) if !matches!(r.state, State::Starting | State::Moving) => return r,
            None => {
                return Route {
                    name: name.to_owned(),
                    address: String::new(),
                    state: State::Unknown,
                    voice: false,
                };
            }
            Some(r) => {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero()
                    || !matches!(
                        tokio::time::timeout(left, changes.changed()).await,
                        Ok(Ok(()))
                    )
                {
                    return r;
                }
            }
        }
    }
}

async fn forward(
    mut socket: TcpStream,
    addr: SocketAddr,
    relay: &Relay,
    route: &Route,
    head: &[u8],
    login: bool,
) {
    let config = relay.config();
    let wait = Duration::from_secs(config.timeouts.handshake);
    let Ok(target) = route.address.parse::<SocketAddr>() else {
        relay.routes.refused.fetch_add(1, Ordering::Relaxed);
        if login {
            disconnect(&mut socket, "This server is not available.").await;
        }
        return;
    };
    let connected = tokio::time::timeout(wait, async {
        let mut server = TcpStream::connect(target).await?;
        let _ = server.set_nodelay(true);
        let mut first = if config.routes.proxy_protocol {
            crate::proto::proxy_v2(addr, target)
        } else {
            Vec::new()
        };
        first.extend_from_slice(head);
        server.write_all(&first).await?;
        Ok::<_, std::io::Error>(server)
    })
    .await;
    let Ok(Ok(mut server)) = connected else {
        relay.routes.refused.fetch_add(1, Ordering::Relaxed);
        if login {
            disconnect(
                &mut socket,
                "The server is not reachable right now; try again in a moment.",
            )
            .await;
        }
        return;
    };
    if login {
        relay.routes.joins.fetch_add(1, Ordering::Relaxed);
        *lock(&relay.routes.players)
            .entry(route.name.clone())
            .or_default() += 1;
    }
    relay.routes.connections.fetch_add(1, Ordering::Relaxed);
    let mut shutdown = relay.shutdown.subscribe();
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut socket, &mut server) => {}
        _ = shutdown.changed() => {}
    }
    relay.routes.connections.fetch_sub(1, Ordering::Relaxed);
    if login {
        let mut players = lock(&relay.routes.players);
        if let Some(n) = players.get_mut(&route.name) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                players.remove(&route.name);
            }
        }
    }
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

/// The status answer of a server that cannot answer itself: `text` as its description.
pub fn status_frame(protocol: i32, text: &str) -> Vec<u8> {
    let json = serde_json::json!({
        "version": {"name": "Soulshale", "protocol": protocol},
        "players": {"max": 0, "online": 0},
        "description": {"text": text},
    });
    handshake::string_packet(&json.to_string())
}

/// Answers a server list ping with `text`, then the ping.
async fn status(socket: &mut TcpStream, rest: &[u8], protocol: i32, text: &str, relay: &Relay) {
    let wait = Duration::from_secs(relay.config().timeouts.handshake);
    let _ = tokio::time::timeout(wait, async {
        let mut buf = rest.to_vec();
        let mut chunk = [0u8; 64];
        // Status request: length 1, id 0.
        while buf.len() < 2 {
            let n = socket.read(&mut chunk).await.ok()?;
            if n == 0 || buf.len() + n > 64 {
                return None;
            }
            buf.extend_from_slice(chunk.get(..n)?);
        }
        if buf.get(..2)? != [1, 0] {
            return None;
        }
        socket.write_all(&status_frame(protocol, text)).await.ok()?;
        buf.drain(..2);
        // Ping: length 9, id 1, eight bytes; the pong is the same frame.
        while buf.len() < 10 {
            let n = socket.read(&mut chunk).await.ok()?;
            if n == 0 || buf.len() + n > 64 {
                return None;
            }
            buf.extend_from_slice(chunk.get(..n)?);
        }
        if buf.get(..2)? == [9, 1] {
            socket.write_all(buf.get(..10)?).await.ok()?;
        }
        socket.shutdown().await.ok()
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_and_status() {
        let table: Table = serde_json::from_str(
            r#"{"version":7,"routes":[{"name":"a","address":"10.0.0.2:30001","state":"asleep","epoch":3},{"name":"b","address":"","state":"future","epoch":1}]}"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let routes = Routes::default();
        routes.set(table.version, table.routes);
        assert_eq!(routes.get("a").map(|r| r.state), Some(State::Asleep));
        assert_eq!(routes.get("b").map(|r| r.state), Some(State::Unknown));
        assert!(routes.get("c").is_none());
        assert_eq!(*routes.version.borrow(), 7);
        let frame = status_frame(770, "stopped");
        assert!(String::from_utf8_lossy(&frame).contains("\"text\":\"stopped\""));
    }
}
