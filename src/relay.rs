//! The relay's shared state: configuration, tunnels, pending streams, limits and the
//! maintenance loop.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio_rustls::TlsAcceptor;

use crate::bans::Bans;
use crate::capacity::{self, Load, Machine, Totals};
use crate::config::Config;
use crate::filter::NameFilter;
use crate::limits::{Bandwidth, IpEntry, IpGuard, IpTable, TokenBucket, lock};
use crate::metrics::Metrics;
use crate::names::NameStore;
use crate::proto::{Refusal, RelayMsg};

/// Reads an `RwLock`, ignoring poisoning.
pub fn read<T: Clone>(l: &RwLock<T>) -> T {
    l.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Replaces the value of an `RwLock`.
pub fn write<T>(l: &RwLock<T>, v: T) {
    *l.write().unwrap_or_else(std::sync::PoisonError::into_inner) = v;
}

/// A cached status answer: protocol version, when it was fetched and the frame.
pub type StatusEntry = (i32, Instant, Arc<[u8]>);

/// A connected server.
#[derive(Debug)]
pub struct Tunnel {
    /// Unique per connection.
    pub id: u64,
    /// Tunnel name.
    pub name: String,
    /// The server's public key.
    pub key: [u8; 32],
    /// The server's address.
    pub addr: SocketAddr,
    /// Software the server named.
    pub software: String,
    /// When it came online.
    pub since: Instant,
    /// Players connected.
    pub players: AtomicU32,
    /// Streams asked for and not opened yet.
    pub pending: AtomicU32,
    /// Messages to the server (`Open`, `Pong`).
    pub tx: mpsc::Sender<RelayMsg>,
    /// Set to close the tunnel (with the reason the server is told).
    pub closed: watch::Sender<Option<Refusal>>,
    /// New player connections.
    pub conns: Mutex<TokenBucket>,
    /// Bandwidth server to players.
    pub down: Bandwidth,
    /// Bandwidth players to server.
    pub up: Bandwidth,
    /// Bytes server to players.
    pub bytes_down: AtomicU64,
    /// Bytes players to server.
    pub bytes_up: AtomicU64,
    /// Byte total at the last fair-share round.
    pub last_bytes: AtomicU64,
    /// Status answers by protocol version: when fetched and the frame.
    pub status: Mutex<Vec<StatusEntry>>,
    /// Counts the tunnel for its address.
    pub(crate) _ip: IpGuard,
}

impl Tunnel {
    /// Closes the tunnel and its player streams.
    pub fn close(&self, why: Refusal) {
        self.closed.send_if_modified(|v| {
            let was = v.is_none();
            if was {
                *v = Some(why);
            }
            was
        });
    }
}

/// Connected tunnels by name.
#[derive(Debug, Default)]
pub struct Registry {
    by_name: RwLock<HashMap<String, Arc<Tunnel>>>,
}

impl Registry {
    /// The tunnel of a name.
    pub fn get(&self, name: &str) -> Option<Arc<Tunnel>> {
        self.by_name
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    /// Adds a tunnel; returns the one it replaces.
    pub fn insert(&self, t: Arc<Tunnel>) -> Option<Arc<Tunnel>> {
        self.by_name
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(t.name.clone(), t)
    }

    /// Removes the tunnel of `name` if it is the connection `id`; true when it was.
    pub fn remove(&self, name: &str, id: u64) -> bool {
        let mut map = self
            .by_name
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.get(name).is_some_and(|t| t.id == id) {
            map.remove(name);
            return true;
        }
        false
    }

    /// All tunnels.
    pub fn all(&self) -> Vec<Arc<Tunnel>> {
        self.by_name
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// Number of tunnels.
    pub fn len(&self) -> usize {
        self.by_name
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// No tunnels.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

type Waiter = (u64, oneshot::Sender<TcpStream>);

/// Player streams asked for and not opened yet, by token.
#[derive(Debug)]
pub struct Opens {
    shards: Vec<Mutex<HashMap<[u8; 16], Waiter>>>,
}

impl Default for Opens {
    fn default() -> Self {
        Self {
            shards: (0..16).map(|_| Mutex::new(HashMap::new())).collect(),
        }
    }
}

impl Opens {
    fn shard(&self, token: &[u8; 16]) -> &Mutex<HashMap<[u8; 16], Waiter>> {
        &self.shards[usize::from(token[0] & 15)]
    }

    /// Waits for a stream with `token`.
    pub fn insert(&self, token: [u8; 16], tunnel: u64) -> oneshot::Receiver<TcpStream> {
        let (tx, rx) = oneshot::channel();
        lock(self.shard(&token)).insert(token, (tunnel, tx));
        rx
    }

    /// Hands a stream to whoever waits for `token`; false when nobody does.
    pub fn complete(&self, token: &[u8; 16], stream: TcpStream) -> bool {
        let waiter = lock(self.shard(token)).remove(token);
        waiter.is_some_and(|(_, tx)| tx.send(stream).is_ok())
    }

    /// Forgets a token.
    pub fn remove(&self, token: &[u8; 16]) {
        lock(self.shard(token)).remove(token);
    }
}

/// Keys that registered from one address in the current hour.
#[derive(Debug)]
pub struct Registrations {
    /// Start of the hour.
    pub since: Instant,
    /// Key prefixes.
    pub keys: Vec<[u8; 8]>,
}

/// The TLS acceptor of the tunnel port and its certificate's fingerprint.
#[derive(Clone)]
pub struct Tls(pub TlsAcceptor, pub String);

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Tls({})", self.1)
    }
}

/// Adds one to `n` if it stays at most `max`; false when it would not.
pub fn increment_below(n: &std::sync::atomic::AtomicU32, max: u32) -> bool {
    let mut current = n.load(Ordering::Acquire);
    loop {
        if current >= max {
            return false;
        }
        match n.compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(now) => current = now,
        }
    }
}

/// The relay.
#[derive(Debug)]
pub struct Relay {
    /// Current settings (`ctl set` and `ctl reload` replace them).
    pub config: RwLock<Arc<Config>>,
    /// The file the settings came from.
    pub config_path: Option<PathBuf>,
    /// Cores and memory.
    pub machine: Machine,
    /// Live load and its gate.
    pub load: Load,
    /// Counters.
    pub metrics: Metrics,
    /// Tunnels.
    pub registry: Registry,
    /// Pending player streams.
    pub opens: Opens,
    /// Bans.
    pub bans: RwLock<Arc<Bans>>,
    /// Bound names.
    pub names: Mutex<NameStore>,
    /// Player connections per address.
    pub ip_players: Arc<IpTable<IpEntry>>,
    /// Tunnel port connections per address.
    pub ip_tunnel_port: Arc<IpTable<IpEntry>>,
    /// Tunnels per address.
    pub ip_tunnels: Arc<IpTable<IpEntry>>,
    /// New keys per address.
    pub registrations: IpTable<Registrations>,
    /// Player handshakes in flight.
    pub pending_players: Arc<Semaphore>,
    /// Tunnel handshakes in flight.
    pub pending_tunnels: Arc<Semaphore>,
    /// TLS of the tunnel port and its certificate's fingerprint.
    pub tls: RwLock<Tls>,
    /// All tunnels, server to players.
    pub global_down: Bandwidth,
    /// All tunnels, players to server.
    pub global_up: Bandwidth,
    /// Players connected.
    pub player_count: AtomicU64,
    /// Set on shutdown.
    pub shutdown: watch::Sender<bool>,
    /// The cluster (or this relay alone).
    pub cluster: crate::cluster::Cluster,
    /// Word lists for own names.
    pub filter: RwLock<Arc<NameFilter>>,
    /// The external name check.
    pub checker: crate::checker::Checker,
    /// Rates of the last second and their recent history (dashboard).
    pub rates: crate::metrics::Rates,
    /// The hosting panel's route table (`[routes]`).
    pub routes: crate::routes::Routes,
    next_id: AtomicU64,
    bans_mtime: Mutex<Option<std::time::SystemTime>>,
}

impl Relay {
    /// Sets up the state (no sockets yet).
    pub fn new(config: Config, config_path: Option<PathBuf>) -> Result<Arc<Self>, String> {
        let bans = Bans::load(&config.bans_file)?;
        std::fs::create_dir_all(&config.state_dir)
            .map_err(|e| format!("{}: {e}", config.state_dir.display()))?;
        let names = NameStore::load(
            &config.state_dir.join("names.tsv"),
            config.names.expire_days,
        )
        .map_err(|e| format!("names.tsv: {e}"))?;
        let filter = NameFilter::load(&config.names.lists, &config.names.lists_dir)?;
        let (acceptor, fp) = crate::tls::acceptor(&config)?;
        let tls = Tls(acceptor, fp);
        let cluster = crate::cluster::Cluster::new(&config);
        let table = config.limits.ip.table_size;
        let machine = capacity::detect();
        let relay = Arc::new(Self {
            pending_players: Arc::new(Semaphore::new(config.limits.global.max_pending as usize)),
            pending_tunnels: Arc::new(Semaphore::new(
                config.limits.global.max_pending_tunnels as usize,
            )),
            config: RwLock::new(Arc::new(config)),
            config_path,
            machine,
            load: Load::default(),
            metrics: Metrics::default(),
            registry: Registry::default(),
            opens: Opens::default(),
            bans: RwLock::new(Arc::new(bans)),
            names: Mutex::new(names),
            ip_players: Arc::new(IpTable::new(table)),
            ip_tunnel_port: Arc::new(IpTable::new(table)),
            ip_tunnels: Arc::new(IpTable::new(table)),
            registrations: IpTable::new(table),
            tls: RwLock::new(tls),
            global_down: Bandwidth::new(0),
            global_up: Bandwidth::new(0),
            player_count: AtomicU64::new(0),
            shutdown: watch::channel(false).0,
            cluster,
            filter: RwLock::new(Arc::new(filter)),
            checker: crate::checker::Checker::default(),
            rates: crate::metrics::Rates::default(),
            routes: crate::routes::Routes::default(),
            next_id: AtomicU64::new(1),
            bans_mtime: Mutex::new(None),
        });
        relay.apply_bandwidth();
        *lock(&relay.bans_mtime) = mtime(&relay.config().bans_file);
        Ok(relay)
    }

    /// The current settings.
    pub fn config(&self) -> Arc<Config> {
        read(&self.config)
    }

    /// The current bans.
    pub fn bans(&self) -> Arc<Bans> {
        read(&self.bans)
    }

    /// The word lists in effect.
    pub fn filter(&self) -> Arc<NameFilter> {
        read(&self.filter)
    }

    /// Load in per mille: the highest of tunnels, players, CPU and memory against their
    /// limits.
    pub fn load_permille(&self) -> u16 {
        let c = self.config();
        let t = self.totals();
        let share = |v: u64, max: u64| (v.saturating_mul(1000)).checked_div(max).unwrap_or(1000);
        let mut load = share(self.registry.len() as u64, t.max_tunnels)
            .max(share(self.players(), t.max_players));
        if c.capacity.mode == crate::config::Mode::Auto {
            let rel = |v: u64, percent: u8| v.saturating_mul(100) / u64::from(percent.max(1));
            load = load
                .max(rel(
                    self.load.cpu.load(Ordering::Relaxed),
                    c.capacity.cpu_percent,
                ))
                .max(rel(
                    self.load.memory.load(Ordering::Relaxed),
                    c.capacity.memory_percent,
                ));
        }
        u16::try_from(load.min(1000)).unwrap_or(1000)
    }

    /// Whether new tunnels are taken now.
    pub fn accepting(&self) -> bool {
        !self.load.busy() && (self.registry.len() as u64) < self.totals().max_tunnels
    }

    /// The answer to a probe.
    pub fn probe(&self) -> crate::proto::Probe {
        let config = self.config();
        crate::proto::Probe {
            load: self.load_permille(),
            accepting: self.accepting() && self.cluster.connected(),
            id: config.cluster.id.clone(),
            tls_name: config.tls_name().to_owned(),
        }
    }

    /// The totals of the current settings.
    pub fn totals(&self) -> Totals {
        capacity::totals(&self.config().capacity, self.machine)
    }

    /// Players connected.
    pub fn players(&self) -> u64 {
        self.player_count.load(Ordering::Relaxed)
    }

    /// A new connection id.
    pub fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Replaces the settings and applies what changes live.
    pub fn set_config(&self, config: Config) {
        write(&self.config, Arc::new(config));
        self.apply_bandwidth();
    }

    fn apply_bandwidth(&self) {
        let total = self.totals().bandwidth;
        self.global_down.set(total);
        self.global_up.set(total);
    }

    /// Re-reads the ban file; closes tunnels it now bans.
    pub fn reload_bans(&self) -> Result<(), String> {
        let path = self.config().bans_file.clone();
        let bans = Arc::new(Bans::load(&path)?);
        *lock(&self.bans_mtime) = mtime(&path);
        let (k, n, i) = bans.counts();
        log::info!("Bans: {k} keys, {n} names, {i} address ranges");
        write(&self.bans, Arc::clone(&bans));
        for t in self.registry.all() {
            if bans.key(&t.key) || bans.name(&t.name) || bans.ip(t.addr.ip()) {
                log::info!("Closing tunnel {}: banned", t.name);
                t.close(Refusal::Banned);
            }
        }
        Ok(())
    }

    /// Re-reads the configuration file (all but the listen addresses), the bans and the
    /// certificate.
    pub fn reload(&self) -> Result<String, String> {
        let mut notes = String::new();
        if let Some(path) = &self.config_path {
            let new = Config::load(path)?;
            let old = self.config();
            if format!("{:?}", new.listen) != format!("{:?}", old.listen)
                || new.domain != old.domain
                || new.state_dir != old.state_dir
                || format!("{:?}", new.cluster) != format!("{:?}", old.cluster)
                || format!("{:?}", new.dns) != format!("{:?}", old.dns)
                || format!("{:?}", new.dashboard) != format!("{:?}", old.dashboard)
            {
                notes.push_str(
                    "listen, domain, state-dir, cluster, dns and dashboard take effect after a restart\n",
                );
            }
            self.set_config(new);
        }
        let (acceptor, fp) = crate::tls::acceptor(&self.config())?;
        write(&self.tls, Tls(acceptor, fp));
        let config = self.config();
        let filter = NameFilter::load(&config.names.lists, &config.names.lists_dir)?;
        let _ = writeln!(notes, "name lists: {} entries", filter.len());
        write(&self.filter, Arc::new(filter));
        self.checker.clear();
        self.reload_bans()?;
        notes.push_str("reloaded");
        Ok(notes)
    }

    /// One maintenance round (every second): fair bandwidth shares, the load gate, the ban
    /// file and forgetting idle addresses.
    pub fn maintain(&self, round: u64, last_total: &mut (u64, u64)) {
        let config = self.config();
        let totals = self.totals();
        let tunnels = self.registry.all();
        let active: Vec<&Arc<Tunnel>> = tunnels
            .iter()
            .filter(|t| {
                let now = t.bytes_down.load(Ordering::Relaxed) + t.bytes_up.load(Ordering::Relaxed);
                t.last_bytes.swap(now, Ordering::Relaxed) != now
            })
            .collect();
        let share = totals.bandwidth / (active.len().max(1) as u64);
        let rate = |kbit: u64| match (kbit.saturating_mul(125), share) {
            (0, s) => s,
            (c, 0) => c,
            (c, s) => c.min(s),
        };
        for t in &tunnels {
            t.down.set(rate(config.limits.tunnel.bandwidth_down_kbit));
            t.up.set(rate(config.limits.tunnel.bandwidth_up_kbit));
        }
        self.apply_bandwidth();
        let down = self.metrics.bytes_down.load(Ordering::Relaxed);
        let up = self.metrics.bytes_up.load(Ordering::Relaxed);
        let throughput = down
            .saturating_sub(last_total.0)
            .max(up.saturating_sub(last_total.1));
        *last_total = (down, up);
        if round.is_multiple_of(2) {
            self.load.sample(&config.capacity, throughput);
        }
        self.rates.sample(self, config.dashboard.enabled);
        if round.is_multiple_of(5) {
            self.cluster
                .set_load(self.load_permille(), self.accepting());
        }
        if round.is_multiple_of(5) {
            let now = mtime(&config.bans_file);
            if now != *lock(&self.bans_mtime)
                && let Err(e) = self.reload_bans()
            {
                log::error!("{e}");
            }
        }
        if round.is_multiple_of(30) {
            let now = Instant::now();
            self.ip_players
                .retain(|e| e.open > 0 || !e.bucket.is_full(now));
            self.ip_tunnel_port
                .retain(|e| e.open > 0 || !e.bucket.is_full(now));
            self.ip_tunnels.retain(|e| e.open > 0);
            self.registrations
                .retain(|r| now.duration_since(r.since) < Duration::from_secs(3600));
        }
    }
}

fn mtime(path: &std::path::Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Runs [`Relay::maintain`] every second until shutdown.
pub async fn maintenance(relay: Arc<Relay>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut round = 0u64;
    let mut last = (0, 0);
    loop {
        tick.tick().await;
        round += 1;
        relay.maintain(round, &mut last);
    }
}

/// Counts a player until dropped.
#[derive(Debug)]
pub struct PlayerSlot {
    relay: Arc<Relay>,
    tunnel: Arc<Tunnel>,
}

impl PlayerSlot {
    /// Takes a slot if the relay and the tunnel have room.
    pub fn take(relay: &Arc<Relay>, tunnel: &Arc<Tunnel>) -> Result<Self, &'static str> {
        let config = relay.config();
        if relay.load.busy() || relay.players() >= relay.totals().max_players {
            return Err("relay");
        }
        let max = config.limits.tunnel.max_players;
        if !increment_below(&tunnel.players, max) {
            return Err("tunnel");
        }
        relay.player_count.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            relay: Arc::clone(relay),
            tunnel: Arc::clone(tunnel),
        })
    }
}

impl Drop for PlayerSlot {
    fn drop(&mut self) {
        self.tunnel.players.fetch_sub(1, Ordering::AcqRel);
        self.relay.player_count.fetch_sub(1, Ordering::Relaxed);
    }
}
