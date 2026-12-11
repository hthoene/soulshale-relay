//! Several relays as one: a shared name registry, where every tunnel is online, and the
//! relays' addresses and load.
//!
//! One relay is the **registry** (`cluster.registry = ""`); the others connect to its tunnel
//! port over TLS (ALPN `soulshale-relay-peer/1`) and both sides prove the shared secret with an
//! HMAC over the TLS exporter, so the link cannot be relayed or replayed. The registry decides
//! every name (so names are unique on all relays) and sends each relay a copy of all bindings,
//! the relays and where each tunnel is online. A relay that loses the registry keeps its copy:
//! known servers keep their names, new names wait until the registry is back.
//!
//! Without `cluster.enabled` the relay is its own registry and nothing of this runs.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ring::hmac;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::rustls;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};

use crate::config::Config;
use crate::limits::lock;
use crate::names::{Claim, Kind, NameError, NameStore};
use crate::proto::{self, Reader, Refusal, framed, put_str};
use crate::relay::Relay;

/// ALPN of a link between relays.
pub const PEER_ALPN: &[u8] = b"soulshale-relay-peer/1";
const PEER_EXPORTER: &[u8] = b"EXPORTER-soulshale-relay-peer";
const PEER_CONTEXT: &[u8] = b"soulshale-relay peer v1\0";
/// How long a relay waits for the registry's answer.
const ASK_TIMEOUT: Duration = Duration::from_secs(5);
/// Keep-alive of a link; closed after three silent intervals.
const LINK_KEEPALIVE: Duration = Duration::from_secs(10);

/// A relay as the others see it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerInfo {
    /// Its id.
    pub id: String,
    /// Public IPv4 address.
    pub ipv4: Option<Ipv4Addr>,
    /// Public IPv6 address.
    pub ipv6: Option<Ipv6Addr>,
    /// Players' port.
    pub players_port: u16,
    /// Tunnel port.
    pub tunnels_port: u16,
    /// Host name of its certificate.
    pub tls_name: String,
    /// It answers DNS for the domain.
    pub dns: bool,
    /// Load in per mille.
    pub load: u16,
    /// It takes new tunnels.
    pub accepting: bool,
}

impl PeerInfo {
    /// This relay, from its configuration.
    pub fn local(config: &Config) -> Self {
        Self {
            id: config.cluster.id.clone(),
            ipv4: config.cluster.public_ipv4.parse().ok(),
            ipv6: config.cluster.public_ipv6.parse().ok(),
            players_port: config.public_port,
            tunnels_port: config.listen.tunnels.port(),
            tls_name: config.tls_name().to_owned(),
            dns: !config.dns.listen.is_empty(),
            load: 0,
            accepting: true,
        }
    }

    /// Where players reach it (IPv4 preferred).
    pub fn players_addr(&self) -> Option<SocketAddr> {
        self.ipv4
            .map(IpAddr::V4)
            .or(self.ipv6.map(IpAddr::V6))
            .map(|ip| SocketAddr::new(ip, self.players_port))
    }

    fn encode(&self, out: &mut Vec<u8>) {
        put_str(out, &self.id);
        put_str(out, &self.ipv4.map(|i| i.to_string()).unwrap_or_default());
        put_str(out, &self.ipv6.map(|i| i.to_string()).unwrap_or_default());
        out.extend_from_slice(&self.players_port.to_be_bytes());
        out.extend_from_slice(&self.tunnels_port.to_be_bytes());
        put_str(out, &self.tls_name);
        out.push(u8::from(self.dns) | u8::from(self.accepting) << 1);
        out.extend_from_slice(&self.load.to_be_bytes());
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        let id = r.str()?;
        let ipv4 = r.str()?.parse().ok();
        let ipv6 = r.str()?.parse().ok();
        let players_port = u16::from_be_bytes(r.array()?);
        let tunnels_port = u16::from_be_bytes(r.array()?);
        let tls_name = r.str()?;
        let flags = r.u8()?;
        let load = u16::from_be_bytes(r.array()?);
        Some(Self {
            id,
            ipv4,
            ipv6,
            players_port,
            tunnels_port,
            tls_name,
            dns: flags & 1 == 1,
            accepting: flags & 2 == 2,
            load,
        })
    }
}

/// An admin operation on names, run by the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameOp {
    /// Free a name (or lift a revocation).
    Release = 1,
    /// Withdraw a name.
    Revoke = 2,
    /// Give the server of a name another one.
    Rename = 3,
}

/// A message on a link between relays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerMsg {
    /// HMAC of the shared secret over the TLS exporter.
    Auth([u8; 32]),
    /// The connecting relay.
    Hello(PeerInfo),
    /// A name for a key (`name` empty = the one it goes by).
    Claim {
        /// Request id.
        req: u32,
        /// The key.
        key: [u8; 32],
        /// Requested name.
        name: String,
    },
    /// A tunnel came online on the sending relay.
    Online {
        /// Name.
        name: String,
        /// Key.
        key: [u8; 32],
    },
    /// A tunnel went offline on the sending relay.
    Offline(String),
    /// The sending relay's load.
    Load(u16, bool),
    /// An admin operation on names.
    Admin {
        /// Request id.
        req: u32,
        /// Operation.
        op: NameOp,
        /// Name.
        name: String,
        /// New name (rename).
        new: String,
    },
    /// A name is bound.
    Bind(String, Claim),
    /// A name is free.
    Unbind(String),
    /// Where a tunnel is online (`""` = offline).
    Located(String, String),
    /// A relay joined or changed.
    Peer(PeerInfo),
    /// A relay left.
    PeerGone(String),
    /// The answer to a claim: 0 or the error, and the name.
    ClaimResult(u32, u8, String),
    /// The answer to an admin operation.
    AdminResult(u32, String),
    /// The copy of the registry is complete.
    Synced,
    /// Keep-alive.
    Ping(u64),
    /// Answer to a keep-alive.
    Pong(u64),
}

fn error_code(e: NameError) -> u8 {
    match e {
        NameError::Invalid => 1,
        NameError::Reserved => 2,
        NameError::Taken => 3,
        NameError::Blocked => 4,
        NameError::Revoked => 5,
        NameError::Off => 6,
        NameError::Unavailable => 7,
    }
}

fn error_from(code: u8) -> NameError {
    match code {
        1 => NameError::Invalid,
        2 => NameError::Reserved,
        3 => NameError::Taken,
        4 => NameError::Blocked,
        5 => NameError::Revoked,
        6 => NameError::Off,
        _ => NameError::Unavailable,
    }
}

impl PeerMsg {
    /// The frame with its length prefix.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(64);
        match self {
            Self::Auth(mac) => {
                b.push(0x20);
                b.extend_from_slice(mac);
            }
            Self::Hello(info) => {
                b.push(0x21);
                info.encode(&mut b);
            }
            Self::Claim { req, key, name } => {
                b.push(0x22);
                b.extend_from_slice(&req.to_be_bytes());
                b.extend_from_slice(key);
                put_str(&mut b, name);
            }
            Self::Online { name, key } => {
                b.push(0x23);
                put_str(&mut b, name);
                b.extend_from_slice(key);
            }
            Self::Offline(name) => {
                b.push(0x24);
                put_str(&mut b, name);
            }
            Self::Load(load, accepting) => {
                b.push(0x25);
                b.extend_from_slice(&load.to_be_bytes());
                b.push(u8::from(*accepting));
            }
            Self::Admin { req, op, name, new } => {
                b.push(0x26);
                b.extend_from_slice(&req.to_be_bytes());
                b.push(*op as u8);
                put_str(&mut b, name);
                put_str(&mut b, new);
            }
            Self::Bind(name, c) => {
                b.push(0x30);
                put_str(&mut b, name);
                b.extend_from_slice(&c.key);
                b.extend_from_slice(&c.last_seen.to_be_bytes());
                b.push(c.kind.letter());
            }
            Self::Unbind(name) => {
                b.push(0x31);
                put_str(&mut b, name);
            }
            Self::Located(name, relay) => {
                b.push(0x32);
                put_str(&mut b, name);
                put_str(&mut b, relay);
            }
            Self::Peer(info) => {
                b.push(0x33);
                info.encode(&mut b);
            }
            Self::PeerGone(id) => {
                b.push(0x34);
                put_str(&mut b, id);
            }
            Self::ClaimResult(req, code, name) => {
                b.push(0x35);
                b.extend_from_slice(&req.to_be_bytes());
                b.push(*code);
                put_str(&mut b, name);
            }
            Self::AdminResult(req, text) => {
                b.push(0x36);
                b.extend_from_slice(&req.to_be_bytes());
                put_str(&mut b, text);
            }
            Self::Synced => b.push(0x37),
            Self::Ping(v) => {
                b.push(0x3e);
                b.extend_from_slice(&v.to_be_bytes());
            }
            Self::Pong(v) => {
                b.push(0x3f);
                b.extend_from_slice(&v.to_be_bytes());
            }
        }
        framed(&b)
    }

    /// Decodes a frame body.
    pub fn decode(body: &[u8]) -> Option<Self> {
        let mut r = Reader(body);
        let u32_of = |r: &mut Reader<'_>| r.array().map(u32::from_be_bytes);
        let msg = match r.u8()? {
            0x20 => Self::Auth(r.array()?),
            0x21 => Self::Hello(PeerInfo::decode(&mut r)?),
            0x22 => Self::Claim {
                req: u32_of(&mut r)?,
                key: r.array()?,
                name: r.str()?,
            },
            0x23 => Self::Online {
                name: r.str()?,
                key: r.array()?,
            },
            0x24 => Self::Offline(r.str()?),
            0x25 => Self::Load(u16::from_be_bytes(r.array()?), r.u8()? == 1),
            0x26 => Self::Admin {
                req: u32_of(&mut r)?,
                op: match r.u8()? {
                    1 => NameOp::Release,
                    2 => NameOp::Revoke,
                    3 => NameOp::Rename,
                    _ => return None,
                },
                name: r.str()?,
                new: r.str()?,
            },
            0x30 => Self::Bind(
                r.str()?,
                Claim {
                    key: r.array()?,
                    last_seen: u64::from_be_bytes(r.array()?),
                    kind: Kind::from_letter(r.u8()?)?,
                },
            ),
            0x31 => Self::Unbind(r.str()?),
            0x32 => Self::Located(r.str()?, r.str()?),
            0x33 => Self::Peer(PeerInfo::decode(&mut r)?),
            0x34 => Self::PeerGone(r.str()?),
            0x35 => Self::ClaimResult(u32_of(&mut r)?, r.u8()?, r.str()?),
            0x36 => Self::AdminResult(u32_of(&mut r)?, r.str()?),
            0x37 => Self::Synced,
            0x3e => Self::Ping(u64::from_be_bytes(r.array()?)),
            0x3f => Self::Pong(u64::from_be_bytes(r.array()?)),
            _ => return None,
        };
        r.end()?;
        Some(msg)
    }
}

/// The proof of the shared secret: `role` is `c` for the connecting relay, `r` for the
/// registry, so one side's proof never passes as the other's.
fn proof(secret: &str, role: u8, exporter: &[u8; 32]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, &[PEER_CONTEXT, &[role], exporter].concat());
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn proof_ok(secret: &str, role: u8, exporter: &[u8; 32], got: &[u8; 32]) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, &[PEER_CONTEXT, &[role], exporter].concat(), got).is_ok()
}

type Link = (u64, mpsc::UnboundedSender<Vec<u8>>);

/// Relays, locations and links, under one lock so a new relay's copy and the changes after it
/// arrive in order.
#[derive(Debug, Default)]
struct State {
    /// The other relays.
    peers: HashMap<String, PeerInfo>,
    /// Addresses forwarded connections may come from.
    peer_ips: HashSet<IpAddr>,
    /// Where each tunnel is online: name → relay id.
    locations: HashMap<String, String>,
    /// Registry: the links to the other relays.
    links: HashMap<String, Link>,
}

impl State {
    fn broadcast(&mut self, frame: &[u8], except: Option<&str>) {
        self.links
            .retain(|id, (_, tx)| Some(id.as_str()) == except || tx.send(frame.to_vec()).is_ok());
    }

    fn rebuild_ips(&mut self) {
        self.peer_ips = self
            .peers
            .values()
            .flat_map(|p| [p.ipv4.map(IpAddr::V4), p.ipv6.map(IpAddr::V6)])
            .flatten()
            .collect();
    }
}

/// This relay's part of the cluster.
#[derive(Debug)]
pub struct Cluster {
    /// Cluster on.
    pub enabled: bool,
    /// This relay decides names.
    pub registry: bool,
    /// This relay.
    me: Mutex<PeerInfo>,
    state: Mutex<State>,
    upstream: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    waiting: Mutex<HashMap<u32, oneshot::Sender<PeerMsg>>>,
    next_req: AtomicU32,
    next_link: AtomicU64,
    /// Synced with the registry (members) or always (registry).
    pub synced: std::sync::atomic::AtomicBool,
    /// Player connections forwarded to other relays now.
    pub forwarding: AtomicU32,
}

impl Cluster {
    /// From the configuration.
    pub fn new(config: &Config) -> Self {
        let enabled = config.cluster.enabled;
        let registry = !enabled || config.cluster.registry.is_empty();
        Self {
            enabled,
            registry,
            me: Mutex::new(PeerInfo::local(config)),
            state: Mutex::new(State::default()),
            upstream: Mutex::new(None),
            waiting: Mutex::new(HashMap::new()),
            next_req: AtomicU32::new(1),
            next_link: AtomicU64::new(1),
            synced: std::sync::atomic::AtomicBool::new(registry),
            forwarding: AtomicU32::new(0),
        }
    }

    /// This relay.
    pub fn me(&self) -> PeerInfo {
        lock(&self.me).clone()
    }

    /// All relays, this one first.
    pub fn relays(&self) -> Vec<PeerInfo> {
        let mut all = vec![self.me()];
        let mut others: Vec<PeerInfo> = lock(&self.state).peers.values().cloned().collect();
        others.sort_by(|a, b| a.id.cmp(&b.id));
        all.extend(others);
        all
    }

    /// The other relay a tunnel is online on.
    pub fn locate(&self, name: &str) -> Option<PeerInfo> {
        if !self.enabled {
            return None;
        }
        let me = lock(&self.me).id.clone();
        let state = lock(&self.state);
        let id = state.locations.get(name).filter(|id| **id != me)?;
        state.peers.get(id).cloned()
    }

    /// The relay a tunnel is online on (this one included).
    pub fn location(&self, name: &str) -> Option<String> {
        lock(&self.state).locations.get(name).cloned()
    }

    /// Whether a connection from `ip` comes from another relay of the cluster.
    pub fn is_peer(&self, ip: IpAddr) -> bool {
        self.enabled && lock(&self.state).peer_ips.contains(&ip)
    }

    /// The registry is reachable (always true for the registry itself).
    pub fn connected(&self) -> bool {
        self.registry || lock(&self.upstream).is_some()
    }

    fn send_up(&self, msg: &PeerMsg) -> bool {
        lock(&self.upstream)
            .as_ref()
            .is_some_and(|tx| tx.send(msg.encode()).is_ok())
    }

    async fn ask(&self, make: impl FnOnce(u32) -> PeerMsg) -> Option<PeerMsg> {
        let req = self.next_req.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.waiting).insert(req, tx);
        if !self.send_up(&make(req)) {
            lock(&self.waiting).remove(&req);
            return None;
        }
        let answer = tokio::time::timeout(ASK_TIMEOUT, rx).await.ok()?.ok();
        lock(&self.waiting).remove(&req);
        answer
    }

    /// Sets this relay's load; the registry tells the others.
    pub fn set_load(&self, load: u16, accepting: bool) {
        let changed = {
            let mut me = lock(&self.me);
            let changed = me.load.abs_diff(load) >= 20 || me.accepting != accepting;
            me.load = load;
            me.accepting = accepting;
            changed.then(|| me.clone())
        };
        let Some(me) = changed.filter(|_| self.enabled) else {
            return;
        };
        if self.registry {
            lock(&self.state).broadcast(&PeerMsg::Peer(me).encode(), None);
        } else {
            self.send_up(&PeerMsg::Load(load, accepting));
        }
    }
}

/// Runs the registry's decision for a key and requested name, then tells the other relays
/// what changed.
fn assign_here(relay: &Relay, key: &[u8; 32], requested: &str) -> Result<String, NameError> {
    let filter = relay.filter();
    let bans = relay.bans();
    let mut store = lock(&relay.names);
    let result = store.assign(key, requested, |n| filter.allows(n) && !bans.name(n));
    publish(relay, &mut store);
    result.map(|(name, _)| name)
}

/// Sends the store's changes to the other relays (registry) and closes local tunnels whose
/// name is no longer theirs.
pub(crate) fn publish(relay: &Relay, store: &mut NameStore) {
    let changes = store.take_changes();
    if changes.is_empty() {
        return;
    }
    let cluster = &relay.cluster;
    if cluster.enabled && cluster.registry {
        let mut state = lock(&cluster.state);
        for (name, claim) in &changes {
            let msg = match claim {
                Some(c) => PeerMsg::Bind(name.clone(), *c),
                None => PeerMsg::Unbind(name.clone()),
            };
            state.broadcast(&msg.encode(), None);
        }
    }
    close_moved(relay, &changes);
}

/// Closes local tunnels whose name was freed, withdrawn or given to another key.
fn close_moved(relay: &Relay, changes: &[(String, Option<Claim>)]) {
    for (name, claim) in changes {
        if let Some(t) = relay.registry.get(name)
            && claim.is_none_or(|c| c.kind == Kind::Revoked || c.key != t.key)
        {
            log::info!("Closing tunnel {name}: its name changed");
            t.close(Refusal::Kicked);
        }
    }
}

/// The name a server gets: decided here (registry) or by the registry. When the registry
/// cannot be reached, a server keeps the name the copy knows for it.
pub async fn assign(relay: &Relay, key: &[u8; 32], requested: &str) -> Result<String, NameError> {
    let cluster = &relay.cluster;
    if cluster.registry {
        return assign_here(relay, key, requested);
    }
    let answer = cluster
        .ask(|req| PeerMsg::Claim {
            req,
            key: *key,
            name: requested.to_owned(),
        })
        .await;
    match answer {
        Some(PeerMsg::ClaimResult(_, 0, name)) => Ok(name),
        Some(PeerMsg::ClaimResult(_, code, _)) => Err(error_from(code)),
        _ => {
            let store = lock(&relay.names);
            let known = store.name_of(key).map(str::to_owned);
            match known {
                Some(n) if requested.is_empty() || n == requested => Ok(n),
                _ => Err(NameError::Unavailable),
            }
        }
    }
}

/// An admin operation on names: run here (registry) or by the registry.
pub async fn name_op(relay: &Relay, op: NameOp, name: &str, new: &str) -> String {
    let cluster = &relay.cluster;
    if cluster.registry {
        return name_op_here(relay, op, name, new);
    }
    match cluster
        .ask(|req| PeerMsg::Admin {
            req,
            op,
            name: name.to_owned(),
            new: new.to_owned(),
        })
        .await
    {
        Some(PeerMsg::AdminResult(_, text)) => text,
        _ => "the name registry cannot be reached; try again".into(),
    }
}

fn name_op_here(relay: &Relay, op: NameOp, name: &str, new: &str) -> String {
    let mut store = lock(&relay.names);
    let text = match op {
        NameOp::Release => {
            if store.unbind(name) {
                format!("released {name}")
            } else {
                format!("{name} is not bound")
            }
        }
        NameOp::Revoke => {
            store.revoke(name);
            format!("revoked {name}: nobody gets it until `release {name}`")
        }
        NameOp::Rename => {
            if crate::names::valid_chars(new) {
                match store.rename(name, new) {
                    Ok(_) => format!("renamed {name} to {new} ({name} is revoked)"),
                    Err(NameError::Invalid) => format!("{name} is not bound to a server"),
                    Err(_) => format!("{new} is taken"),
                }
            } else {
                format!("{new} is not a valid name")
            }
        }
    };
    publish(relay, &mut store);
    text
}

/// A tunnel came online here.
pub fn online(relay: &Relay, name: &str, key: &[u8; 32]) {
    let cluster = &relay.cluster;
    if cluster.registry {
        let mut store = lock(&relay.names);
        store.touch(key);
        publish(relay, &mut store);
    }
    if !cluster.enabled {
        return;
    }
    let me = lock(&cluster.me).id.clone();
    let mut state = lock(&cluster.state);
    state.locations.insert(name.to_owned(), me.clone());
    if cluster.registry {
        state.broadcast(&PeerMsg::Located(name.to_owned(), me).encode(), None);
    } else {
        drop(state);
        cluster.send_up(&PeerMsg::Online {
            name: name.to_owned(),
            key: *key,
        });
    }
}

/// A tunnel went offline here.
pub fn offline(relay: &Relay, name: &str) {
    let cluster = &relay.cluster;
    if !cluster.enabled {
        return;
    }
    let me = lock(&cluster.me).id.clone();
    let mut state = lock(&cluster.state);
    if state.locations.get(name) == Some(&me) {
        state.locations.remove(name);
        if cluster.registry {
            state.broadcast(
                &PeerMsg::Located(name.to_owned(), String::new()).encode(),
                None,
            );
        }
    }
    drop(state);
    if !cluster.registry {
        cluster.send_up(&PeerMsg::Offline(name.to_owned()));
    }
}

/// Exporter value of a TLS connection for the peer proof.
fn exporter<T>(conn: &rustls::ConnectionCommon<T>) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, PEER_EXPORTER, None)
        .ok()?;
    Some(out)
}

async fn read_msg<R: AsyncRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> Option<PeerMsg> {
    proto::read_frame(r, buf).await.ok()?;
    PeerMsg::decode(buf)
}

/// Registry: a relay connected (TLS done, ALPN `soulshale-relay-peer/1`).
pub async fn accept_peer<S>(
    mut tls: tokio_rustls::server::TlsStream<S>,
    addr: SocketAddr,
    relay: Arc<Relay>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let config = relay.config();
    let cluster = &relay.cluster;
    if !cluster.enabled || !cluster.registry {
        return;
    }
    let Some(exp) = exporter(tls.get_ref().1) else {
        return;
    };
    let secret = config.cluster_secret();
    let timeout = Duration::from_secs(config.timeouts.tunnel_handshake);
    let hello = tokio::time::timeout(timeout, async {
        let mut buf = Vec::new();
        let Some(PeerMsg::Auth(mac)) = read_msg(&mut tls, &mut buf).await else {
            return None;
        };
        if !proof_ok(&secret, b'c', &exp, &mac) {
            return None;
        }
        tls.write_all(&PeerMsg::Auth(proof(&secret, b'r', &exp)).encode())
            .await
            .ok()?;
        match read_msg(&mut tls, &mut buf).await {
            Some(PeerMsg::Hello(info)) if crate::names::valid_chars(&info.id) => Some(info),
            _ => None,
        }
    })
    .await;
    let Ok(Some(info)) = hello else {
        relay.metrics.drop(crate::metrics::Drop::TunnelAuth);
        log::warn!("Cluster: a relay from {} failed to authenticate", addr.ip());
        return;
    };
    let me = cluster.me();
    if info.id == me.id {
        log::warn!(
            "Cluster: a relay from {} uses this relay's id {}",
            addr.ip(),
            me.id
        );
        return;
    }
    let id = info.id.clone();
    let link = cluster.next_link.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
    log::info!("Cluster: relay {id} joined from {}", addr.ip());
    {
        // Copy and registration under the locks, so later changes follow the copy.
        let store = lock(&relay.names);
        let mut state = lock(&cluster.state);
        if let Some((_, old)) = state.links.insert(id.clone(), (link, tx.clone())) {
            drop(old);
        }
        state.peers.insert(id.clone(), info.clone());
        state.rebuild_ips();
        state.broadcast(&PeerMsg::Peer(info.clone()).encode(), Some(&id));
        let send = |m: PeerMsg| {
            let _ = tx.send(m.encode());
        };
        send(PeerMsg::Peer(me));
        for p in state.peers.values().filter(|p| p.id != id) {
            send(PeerMsg::Peer(p.clone()));
        }
        for (name, claim) in store.all() {
            send(PeerMsg::Bind(name.to_owned(), claim));
        }
        for (name, at) in &state.locations {
            send(PeerMsg::Located(name.clone(), at.clone()));
        }
        send(PeerMsg::Synced);
    }
    let (mut read, write) = tokio::io::split(tls);
    let writer = tokio::spawn(write_link(write, rx));
    let mut buf = Vec::with_capacity(128);
    loop {
        let got = tokio::time::timeout(LINK_KEEPALIVE * 3, read_msg(&mut read, &mut buf)).await;
        let Ok(Some(msg)) = got else { break };
        if !from_member(&relay, &id, &tx, msg) {
            break;
        }
    }
    writer.abort();
    // The relay left: forget it and where its tunnels were.
    let mut state = lock(&cluster.state);
    if state.links.get(&id).is_some_and(|(l, _)| *l == link) {
        state.links.remove(&id);
        state.peers.remove(&id);
        state.rebuild_ips();
        let gone: Vec<String> = state
            .locations
            .iter()
            .filter(|(_, at)| **at == id)
            .map(|(n, _)| n.clone())
            .collect();
        for name in gone {
            state.locations.remove(&name);
            state.broadcast(&PeerMsg::Located(name, String::new()).encode(), None);
        }
        state.broadcast(&PeerMsg::PeerGone(id.clone()).encode(), None);
        log::info!("Cluster: relay {id} left");
    }
}

/// Registry: one message from a member relay; false ends the link.
fn from_member(
    relay: &Arc<Relay>,
    id: &str,
    tx: &mpsc::UnboundedSender<Vec<u8>>,
    msg: PeerMsg,
) -> bool {
    let cluster = &relay.cluster;
    let reply = |m: PeerMsg| tx.send(m.encode()).is_ok();
    match msg {
        PeerMsg::Claim { req, key, name } => {
            let answer = match assign_here(relay, &key, &name) {
                Ok(name) => PeerMsg::ClaimResult(req, 0, name),
                Err(e) => PeerMsg::ClaimResult(req, error_code(e), String::new()),
            };
            reply(answer)
        }
        PeerMsg::Online { name, key } => {
            {
                let mut store = lock(&relay.names);
                store.touch(&key);
                publish(relay, &mut store);
            }
            let mut state = lock(&cluster.state);
            state.locations.insert(name.clone(), id.to_owned());
            state.broadcast(
                &PeerMsg::Located(name.clone(), id.to_owned()).encode(),
                None,
            );
            drop(state);
            // The same server moved here from this relay.
            if let Some(t) = relay.registry.get(&name)
                && t.key == key
            {
                t.close(Refusal::Replaced);
            }
            true
        }
        PeerMsg::Offline(name) => {
            let mut state = lock(&cluster.state);
            if state.locations.get(&name).is_some_and(|at| at == id) {
                state.locations.remove(&name);
                state.broadcast(&PeerMsg::Located(name, String::new()).encode(), None);
            }
            true
        }
        PeerMsg::Load(load, accepting) => {
            let mut state = lock(&cluster.state);
            if let Some(p) = state.peers.get_mut(id) {
                p.load = load;
                p.accepting = accepting;
                let msg = PeerMsg::Peer(p.clone()).encode();
                state.broadcast(&msg, Some(id));
            }
            true
        }
        PeerMsg::Admin { req, op, name, new } => {
            let text = name_op_here(relay, op, &name, &new);
            reply(PeerMsg::AdminResult(req, text))
        }
        PeerMsg::Ping(v) => reply(PeerMsg::Pong(v)),
        PeerMsg::Pong(_) => true,
        _ => false,
    }
}

async fn write_link<W: AsyncWrite + Unpin>(mut w: W, mut rx: mpsc::UnboundedReceiver<Vec<u8>>) {
    let mut tick = tokio::time::interval(LINK_KEEPALIVE);
    let mut n = 0u64;
    loop {
        let frame = tokio::select! {
            f = rx.recv() => match f { Some(f) => f, None => break },
            _ = tick.tick() => { n += 1; PeerMsg::Ping(n).encode() }
        };
        let sent = tokio::time::timeout(LINK_KEEPALIVE * 3, w.write_all(&frame)).await;
        if !matches!(sent, Ok(Ok(()))) {
            break;
        }
    }
    let _ = w.shutdown().await;
}

/// Member: keeps the link to the registry, with a growing pause between attempts.
pub async fn uplink(relay: Arc<Relay>) {
    let mut attempt = 0u32;
    let mut shutdown = relay.shutdown.subscribe();
    loop {
        let started = std::time::Instant::now();
        let ended = tokio::select! {
            e = link_once(&relay) => e,
            _ = shutdown.changed() => return,
        };
        *lock(&relay.cluster.upstream) = None;
        lock(&relay.cluster.waiting).clear();
        if started.elapsed() > Duration::from_secs(60) {
            attempt = 0;
        }
        let wait = Duration::from_secs(1u64 << attempt.min(5));
        attempt = attempt.saturating_add(1);
        log::warn!(
            "Cluster: registry {}: {ended}; trying again in {} s",
            relay.config().cluster.registry,
            wait.as_secs()
        );
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            _ = shutdown.changed() => return,
        }
    }
}

/// One link to the registry, from connecting to its end.
async fn link_once(relay: &Arc<Relay>) -> String {
    let config = relay.config();
    let cluster = &relay.cluster;
    let target = config.cluster.registry.clone();
    let host = target
        .rsplit_once(':')
        .map_or(target.as_str(), |(h, _)| h)
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let secret = config.cluster_secret();
    let step = Duration::from_secs(config.timeouts.tunnel_handshake);
    let connected = tokio::time::timeout(step, async {
        let socket = tokio::net::TcpStream::connect(target.as_str()).await?;
        let _ = socket.set_nodelay(true);
        let name = ServerName::try_from(host).map_err(std::io::Error::other)?;
        tokio_rustls::TlsConnector::from(peer_client_config())
            .connect(name, socket)
            .await
    })
    .await;
    let mut tls = match connected {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return e.to_string(),
        Err(_) => return "timed out".into(),
    };
    let Some(exp) = exporter(tls.get_ref().1) else {
        return "no TLS exporter".into();
    };
    let mut buf = Vec::new();
    let authed = tokio::time::timeout(step, async {
        tls.write_all(&PeerMsg::Auth(proof(&secret, b'c', &exp)).encode())
            .await
            .ok()?;
        match read_msg(&mut tls, &mut buf).await {
            Some(PeerMsg::Auth(mac)) if proof_ok(&secret, b'r', &exp, &mac) => {}
            _ => return None,
        }
        tls.write_all(&PeerMsg::Hello(cluster.me()).encode())
            .await
            .ok()
    })
    .await;
    if !matches!(authed, Ok(Some(()))) {
        return "authentication failed (is cluster.secret the same?)".into();
    }
    let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
    for t in relay.registry.all() {
        let _ = tx.send(
            PeerMsg::Online {
                name: t.name.clone(),
                key: t.key,
            }
            .encode(),
        );
    }
    *lock(&cluster.upstream) = Some(tx.clone());
    log::info!(
        "Cluster: linked to the registry {}",
        config.cluster.registry
    );
    let (mut read, write) = tokio::io::split(tls);
    let writer = tokio::spawn(write_link(write, rx));
    let mut copy = Some((NameStore::memory(), State::default()));
    let reason = loop {
        let got = tokio::time::timeout(LINK_KEEPALIVE * 3, read_msg(&mut read, &mut buf)).await;
        let msg = match got {
            Ok(Some(m)) => m,
            Ok(None) => break "link closed".to_owned(),
            Err(_) => break "registry stopped answering".to_owned(),
        };
        if !from_registry(relay, &tx, &mut copy, msg) {
            break "bad message from the registry".to_owned();
        }
    };
    writer.abort();
    reason
}

/// Member: one message from the registry; false ends the link.
fn from_registry(
    relay: &Relay,
    tx: &mpsc::UnboundedSender<Vec<u8>>,
    copy: &mut Option<(NameStore, State)>,
    msg: PeerMsg,
) -> bool {
    let cluster = &relay.cluster;
    let me = cluster.me().id;
    if let Some((store, state)) = copy.as_mut() {
        match msg {
            PeerMsg::Bind(name, c) => store.bind(&name, c.key, c.kind, c.last_seen),
            PeerMsg::Located(name, at) if !at.is_empty() => {
                state.locations.insert(name, at);
            }
            PeerMsg::Peer(p) if p.id != me => {
                state.peers.insert(p.id.clone(), p);
            }
            PeerMsg::Synced => {
                let Some((store, mut fresh)) = copy.take() else {
                    return false;
                };
                // This relay's own tunnels are where they are, whatever the registry knew.
                for t in relay.registry.all() {
                    fresh.locations.insert(t.name.clone(), me.clone());
                }
                fresh.rebuild_ips();
                *lock(&cluster.state) = fresh;
                let mut names = lock(&relay.names);
                names.replace(store);
                cluster.synced.store(true, Ordering::Relaxed);
                log::info!(
                    "Cluster: synced ({} names, {} relays)",
                    names.len(),
                    cluster.relays().len()
                );
                close_mismatched(relay, &names);
            }
            PeerMsg::Ping(v) => return tx.send(PeerMsg::Pong(v).encode()).is_ok(),
            _ => {}
        }
        return true;
    }
    match msg {
        PeerMsg::Bind(name, c) => {
            let mut store = lock(&relay.names);
            store.bind(&name, c.key, c.kind, c.last_seen);
            let changes = store.take_changes();
            close_moved(relay, &changes);
        }
        PeerMsg::Unbind(name) => {
            let mut store = lock(&relay.names);
            store.unbind(&name);
            let changes = store.take_changes();
            close_moved(relay, &changes);
        }
        PeerMsg::Located(name, at) => {
            let mut state = lock(&cluster.state);
            if at.is_empty() {
                if state.locations.get(&name).is_some_and(|a| *a != me) {
                    state.locations.remove(&name);
                }
            } else {
                if at != me
                    && let Some(t) = relay.registry.get(&name)
                {
                    // The server moved to another relay; this connection is stale.
                    t.close(Refusal::Replaced);
                }
                state.locations.insert(name, at);
            }
        }
        PeerMsg::Peer(p) if p.id != me => {
            let mut state = lock(&cluster.state);
            state.peers.insert(p.id.clone(), p);
            state.rebuild_ips();
        }
        PeerMsg::PeerGone(id) => {
            let mut state = lock(&cluster.state);
            state.peers.remove(&id);
            state.locations.retain(|_, at| *at != id);
            state.rebuild_ips();
        }
        PeerMsg::ClaimResult(req, ..) | PeerMsg::AdminResult(req, _) => {
            if let Some(w) = lock(&cluster.waiting).remove(&req) {
                let _ = w.send(msg);
            }
        }
        PeerMsg::Ping(v) => return tx.send(PeerMsg::Pong(v).encode()).is_ok(),
        PeerMsg::Pong(_) | PeerMsg::Peer(_) => {}
        _ => return false,
    }
    true
}

/// After a fresh copy: closes local tunnels whose name now belongs elsewhere.
fn close_mismatched(relay: &Relay, store: &NameStore) {
    for t in relay.registry.all() {
        if store.owner(&t.name).is_some_and(|k| k != t.key) {
            t.close(Refusal::Kicked);
        }
    }
}

/// The link's TLS: the certificate is not what proves the registry (the HMAC over the
/// exporter is), so any certificate is taken, its handshake signature still checked.
fn peer_client_config() -> Arc<rustls::ClientConfig> {
    let provider = crate::tls::provider();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_or_else(
            |_| {
                rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth()
            },
            |b| {
                b.dangerous()
                    .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
                    .with_no_client_auth()
            },
        );
    config.alpn_protocols = vec![PEER_ALPN.to_vec()];
    Arc::new(config)
}

#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_messages_round_trip() {
        let info = PeerInfo {
            id: "us1".into(),
            ipv4: Some(Ipv4Addr::new(198, 51, 100, 7)),
            ipv6: None,
            players_port: 25565,
            tunnels_port: 25580,
            tls_name: "us1.relays.example.org".into(),
            dns: true,
            load: 312,
            accepting: true,
        };
        let claim = Claim {
            key: [7; 32],
            last_seen: 99,
            kind: Kind::Custom,
        };
        for m in [
            PeerMsg::Auth([1; 32]),
            PeerMsg::Hello(info.clone()),
            PeerMsg::Claim {
                req: 3,
                key: [2; 32],
                name: "castle".into(),
            },
            PeerMsg::Online {
                name: "castle".into(),
                key: [2; 32],
            },
            PeerMsg::Offline("castle".into()),
            PeerMsg::Load(500, false),
            PeerMsg::Admin {
                req: 4,
                op: NameOp::Rename,
                name: "a".into(),
                new: "b".into(),
            },
            PeerMsg::Bind("castle".into(), claim),
            PeerMsg::Unbind("castle".into()),
            PeerMsg::Located("castle".into(), "us1".into()),
            PeerMsg::Peer(info),
            PeerMsg::PeerGone("us1".into()),
            PeerMsg::ClaimResult(3, 0, "castle".into()),
            PeerMsg::AdminResult(4, "ok".into()),
            PeerMsg::Synced,
            PeerMsg::Ping(1),
            PeerMsg::Pong(1),
        ] {
            assert_eq!(PeerMsg::decode(&m.encode()[2..]), Some(m));
        }
    }

    #[test]
    fn proofs_are_bound_to_role_and_secret() {
        let exp = [9; 32];
        let p = proof("s".repeat(32).as_str(), b'c', &exp);
        assert!(proof_ok(&"s".repeat(32), b'c', &exp, &p));
        assert!(!proof_ok(&"s".repeat(32), b'r', &exp, &p));
        assert!(!proof_ok(&"t".repeat(32), b'c', &exp, &p));
        assert!(!proof_ok(&"s".repeat(32), b'c', &[8; 32], &p));
    }
}
