//! Counters (never payloads or addresses) and the Prometheus text endpoint.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::relay::Relay;

/// Why a connection was dropped or refused.
#[derive(Debug, Clone, Copy)]
#[repr(usize)]
pub enum Drop {
    /// Address banned.
    Banned,
    /// Address over its rate or connection limit.
    IpLimit,
    /// Too many handshakes in flight.
    Pending,
    /// Not a Minecraft handshake.
    BadHandshake,
    /// Handshake too slow.
    HandshakeTimeout,
    /// Host names no tunnel.
    UnknownTunnel,
    /// Tunnel over its limits.
    TunnelLimit,
    /// Relay full or busy.
    Capacity,
    /// The server did not open the stream.
    OpenTimeout,
    /// Tunnel port: bad TLS, greeting or authentication.
    TunnelAuth,
    /// Tunnel port: a stream token nobody waits for.
    BadToken,
    /// Forwarding to another relay failed or was over its limit.
    Forward,
}

const DROPS: [&str; 12] = [
    "banned",
    "ip_limit",
    "pending",
    "bad_handshake",
    "handshake_timeout",
    "unknown_tunnel",
    "tunnel_limit",
    "capacity",
    "open_timeout",
    "tunnel_auth",
    "bad_token",
    "forward",
];

/// The counters.
#[derive(Debug, Default)]
pub struct Metrics {
    /// Player connections accepted on the public port.
    pub accepted: AtomicU64,
    /// Player streams forwarded (joins).
    pub joins: AtomicU64,
    /// Server list pings answered.
    pub pings: AtomicU64,
    /// Pings answered from the cache.
    pub pings_cached: AtomicU64,
    /// Tunnels that came online.
    pub registrations: AtomicU64,
    /// Bytes servers to players.
    pub bytes_down: AtomicU64,
    /// Bytes players to servers.
    pub bytes_up: AtomicU64,
    /// Probes answered (servers choosing a relay).
    pub probes: AtomicU64,
    /// Player connections forwarded to another relay of the cluster.
    pub forwarded: AtomicU64,
    /// Player connections forwarded here by another relay.
    pub forwarded_in: AtomicU64,
    drops: [AtomicU64; 12],
}

/// One second of the relay.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct Sample {
    /// Unix seconds.
    pub t: u64,
    /// Tunnels online.
    pub tunnels: u64,
    /// Players connected.
    pub players: u64,
    /// Bytes per second, servers to players.
    pub down: u64,
    /// Bytes per second, players to servers.
    pub up: u64,
    /// New player connections per second.
    pub conns: u64,
    /// Refused or dropped connections per second.
    pub refused: u64,
}

/// Seconds of history the dashboard shows.
pub const HISTORY: usize = 300;

/// The last second and, with the dashboard on, the last five minutes.
#[derive(Debug, Default)]
pub struct Rates {
    last: std::sync::Mutex<(u64, u64, u64, u64)>,
    /// Recent seconds, oldest first.
    pub history: std::sync::Mutex<std::collections::VecDeque<Sample>>,
}

impl Rates {
    /// Takes the sample of the last second (kept only when `keep`).
    pub fn sample(&self, relay: &Relay, keep: bool) {
        let m = &relay.metrics;
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let now = (
            get(&m.bytes_down),
            get(&m.bytes_up),
            get(&m.accepted),
            m.drops().map(|(_, v)| v).sum::<u64>(),
        );
        let last = std::mem::replace(&mut *crate::limits::lock(&self.last), now);
        if !keep {
            return;
        }
        let sample = Sample {
            t: crate::names::unix_now(),
            tunnels: relay.registry.len() as u64,
            players: relay.players(),
            down: now.0.saturating_sub(last.0),
            up: now.1.saturating_sub(last.1),
            conns: now.2.saturating_sub(last.2),
            refused: now.3.saturating_sub(last.3),
        };
        let mut h = crate::limits::lock(&self.history);
        if h.len() >= HISTORY {
            h.pop_front();
        }
        h.push_back(sample);
    }
}

impl Metrics {
    /// Counts a dropped connection.
    pub fn drop(&self, why: Drop) {
        if let Some(c) = self.drops.get(why as usize) {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Dropped connections by reason.
    pub fn drops(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
        DROPS
            .iter()
            .zip(&self.drops)
            .map(|(n, c)| (*n, c.load(Ordering::Relaxed)))
    }
}

/// The text exposition.
pub fn render(relay: &Relay) -> String {
    let m = &relay.metrics;
    let mut out = String::with_capacity(2048);
    let mut line = |name: &str, kind: &str, help: &str, value: u64| {
        let _ = write!(
            out,
            "# HELP soulshale_relay_{name} {help}\n# TYPE soulshale_relay_{name} {kind}\nsoulshale_relay_{name} {value}\n"
        );
    };
    let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
    let totals = relay.totals();
    line(
        "tunnels",
        "gauge",
        "Tunnels online.",
        relay.registry.len() as u64,
    );
    line(
        "players",
        "gauge",
        "Players connected through tunnels.",
        relay.players(),
    );
    line(
        "max_tunnels",
        "gauge",
        "Tunnels allowed at once.",
        totals.max_tunnels,
    );
    line(
        "max_players",
        "gauge",
        "Players allowed at once.",
        totals.max_players,
    );
    line(
        "busy",
        "gauge",
        "1 while the load gate refuses new tunnels and players.",
        u64::from(relay.load.busy()),
    );
    line(
        "cpu_permille",
        "gauge",
        "CPU use in per mille.",
        get(&relay.load.cpu),
    );
    line(
        "memory_permille",
        "gauge",
        "Memory use in per mille.",
        get(&relay.load.memory),
    );
    line(
        "throughput_bytes",
        "gauge",
        "Bytes per second, larger direction.",
        get(&relay.load.throughput),
    );
    line(
        "accepted_total",
        "counter",
        "Player connections accepted.",
        get(&m.accepted),
    );
    line(
        "joins_total",
        "counter",
        "Player streams forwarded.",
        get(&m.joins),
    );
    line(
        "pings_total",
        "counter",
        "Server list pings answered.",
        get(&m.pings),
    );
    line(
        "pings_cached_total",
        "counter",
        "Pings answered from the cache.",
        get(&m.pings_cached),
    );
    line(
        "registrations_total",
        "counter",
        "Tunnels that came online.",
        get(&m.registrations),
    );
    line(
        "bytes_down_total",
        "counter",
        "Bytes servers to players.",
        get(&m.bytes_down),
    );
    line(
        "probes_total",
        "counter",
        "Probes answered (servers choosing a relay).",
        get(&m.probes),
    );
    line(
        "forwarded_total",
        "counter",
        "Player connections forwarded to another relay of the cluster.",
        get(&m.forwarded),
    );
    line(
        "forwarded_in_total",
        "counter",
        "Player connections forwarded here by another relay.",
        get(&m.forwarded_in),
    );
    line(
        "load_permille",
        "gauge",
        "Load in per mille, as reported to servers choosing a relay.",
        u64::from(relay.load_permille()),
    );
    line(
        "bytes_up_total",
        "counter",
        "Bytes players to servers.",
        get(&m.bytes_up),
    );
    out.push_str("# HELP soulshale_relay_dropped_total Connections dropped or refused, by reason.\n# TYPE soulshale_relay_dropped_total counter\n");
    for (reason, v) in m.drops() {
        let _ = writeln!(
            out,
            "soulshale_relay_dropped_total{{reason=\"{reason}\"}} {v}"
        );
    }
    out
}

/// Serves `GET /metrics` (anything else: 404).
pub async fn serve(listener: tokio::net::TcpListener, relay: Arc<Relay>) {
    let permits = Arc::new(tokio::sync::Semaphore::new(8));
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            continue;
        };
        let relay = Arc::clone(&relay);
        tokio::spawn(async move {
            let _permit = permit;
            let mut buf = [0u8; 1024];
            let mut n = 0;
            let read = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while n < buf.len() {
                    let Some(rest) = buf.get_mut(n..) else { break };
                    match socket.read(rest).await {
                        Ok(0) | Err(_) => break,
                        Ok(k) => n += k,
                    }
                    if buf
                        .get(..n)
                        .is_some_and(|b| b.windows(4).any(|w| w == b"\r\n\r\n"))
                    {
                        break;
                    }
                }
            })
            .await;
            if read.is_err() {
                return;
            }
            let ok = buf.starts_with(b"GET /metrics ") || buf.starts_with(b"GET /metrics?");
            let response = if ok {
                let body = render(&relay);
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
            };
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        });
    }
}
