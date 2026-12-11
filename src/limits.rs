//! Rate limits: token buckets, per-address tables, address ranges and the bandwidth shaper.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Locks a mutex, ignoring poisoning (the data stays consistent: no panics while held).
pub fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A token bucket: `rate` tokens per second up to `burst`. A rate of 0 means unlimited.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    /// A full bucket.
    pub fn new(rate: f64, burst: f64) -> Self {
        Self {
            rate,
            burst: burst.max(1.0),
            tokens: burst.max(1.0),
            last: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
    }

    /// Takes `n` tokens if there are enough.
    pub fn try_take(&mut self, n: f64, now: Instant) -> bool {
        if self.rate <= 0.0 {
            return true;
        }
        self.refill(now);
        if self.tokens >= n {
            self.tokens -= n;
            true
        } else {
            false
        }
    }

    /// Takes up to `want` tokens; `Err` holds how long to wait for the first one.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "tokens lie in 1..=burst here, so the floor fits a u64; byte counts stay far below 2^52"
    )]
    pub fn take_upto(&mut self, want: u64, now: Instant) -> Result<u64, Duration> {
        if self.rate <= 0.0 {
            return Ok(want);
        }
        self.refill(now);
        if self.tokens < 1.0 {
            return Err(Duration::from_secs_f64(
                ((1.0 - self.tokens) / self.rate).clamp(0.001, 1.0),
            ));
        }
        let got = (self.tokens.floor() as u64).min(want);
        self.tokens -= got as f64;
        Ok(got)
    }

    /// Returns unused tokens.
    #[allow(
        clippy::cast_precision_loss,
        reason = "byte counts stay far below 2^52, where f64 is exact"
    )]
    pub fn give_back(&mut self, n: u64) {
        if self.rate > 0.0 {
            self.tokens = (self.tokens + n as f64).min(self.burst);
        }
    }

    /// Changes rate and burst, keeping the tokens (capped).
    pub fn set(&mut self, rate: f64, burst: f64) {
        self.rate = rate;
        self.burst = burst.max(1.0);
        self.tokens = self.tokens.min(self.burst);
    }

    /// Whether the bucket is full (an idle entry that can be forgotten).
    pub fn is_full(&mut self, now: Instant) -> bool {
        self.rate <= 0.0 || {
            self.refill(now);
            self.tokens >= self.burst
        }
    }
}

/// The key of an address for limits: IPv4 addresses alone, IPv6 addresses by their prefix
/// (one host gets a whole /64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpKey(u128);

impl IpKey {
    /// The key of `ip` with IPv6 addresses cut to `v6_prefix` bits.
    pub fn new(ip: IpAddr, v6_prefix: u8) -> Self {
        match ip {
            IpAddr::V4(v4) => Self(u128::from(u32::from(v4)) | (1 << 127)),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return Self::new(IpAddr::V4(v4), v6_prefix);
                }
                let bits = u32::from(v6_prefix.min(128));
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                };
                Self(u128::from(v6) & mask & !(1 << 127))
            }
        }
    }
}

/// An address range (`10.0.0.0/8`, `2001:db8::/32`, or a single address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// Parses `addr` or `addr/prefix`.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let (addr, prefix) = match text.split_once('/') {
            Some((a, p)) => (a.parse::<IpAddr>().ok()?, Some(p.parse::<u8>().ok()?)),
            None => (text.parse::<IpAddr>().ok()?, None),
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        (prefix <= max).then_some(Self { addr, prefix })
    }

    /// Whether `ip` lies in the range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 @ IpAddr::V4(_) => v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

const SHARDS: usize = 32;

/// A table of per-address state, sharded so connections from many addresses do not wait on
/// one lock, and bounded: a full shard refuses new addresses.
#[derive(Debug)]
pub struct IpTable<T> {
    shards: Vec<Mutex<HashMap<IpKey, T>>>,
    per_shard: usize,
    hasher: std::collections::hash_map::RandomState,
}

impl<T> IpTable<T> {
    /// A table for up to `capacity` addresses.
    pub fn new(capacity: usize) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
            per_shard: capacity.div_ceil(SHARDS).max(16),
            hasher: std::collections::hash_map::RandomState::new(),
        }
    }

    fn shard(&self, key: IpKey) -> &Mutex<HashMap<IpKey, T>> {
        let i = usize::try_from(self.hasher.hash_one(key) % SHARDS as u64).unwrap_or(0);
        &self.shards[i]
    }

    /// Runs `f` on the entry of `key`, created by `make` if missing. `None` when the shard is
    /// full.
    pub fn with<R>(
        &self,
        key: IpKey,
        make: impl FnOnce() -> T,
        f: impl FnOnce(&mut T) -> R,
    ) -> Option<R> {
        let mut shard = lock(self.shard(key));
        if let Some(entry) = shard.get_mut(&key) {
            return Some(f(entry));
        }
        if shard.len() >= self.per_shard {
            return None;
        }
        Some(f(shard.entry(key).or_insert_with(make)))
    }

    /// Runs `f` on an existing entry.
    pub fn get<R>(&self, key: IpKey, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        lock(self.shard(key)).get_mut(&key).map(f)
    }

    /// Drops the entries `keep` says no.
    pub fn retain(&self, mut keep: impl FnMut(&mut T) -> bool) {
        for shard in &self.shards {
            lock(shard).retain(|_, v| keep(v));
        }
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| lock(s).len()).sum()
    }

    /// No entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Player connections of one address.
#[derive(Debug)]
pub struct IpEntry {
    /// New connections per second.
    pub bucket: TokenBucket,
    /// Open connections.
    pub open: u32,
}

/// Keeps a connection counted for its address until dropped.
#[derive(Debug)]
pub struct IpGuard {
    table: Arc<IpTable<IpEntry>>,
    key: IpKey,
}

impl Drop for IpGuard {
    fn drop(&mut self) {
        self.table
            .get(self.key, |e| e.open = e.open.saturating_sub(1));
    }
}

/// Admits a connection of `key`: within its rate and its open connections. `None` = refused.
pub fn admit_ip(
    table: &Arc<IpTable<IpEntry>>,
    key: IpKey,
    rate: f64,
    burst: f64,
    max_open: u32,
) -> Option<IpGuard> {
    let now = Instant::now();
    let ok = table.with(
        key,
        || IpEntry {
            bucket: TokenBucket::new(rate, burst),
            open: 0,
        },
        |e| {
            e.bucket.set(rate, burst);
            if (max_open > 0 && e.open >= max_open) || !e.bucket.try_take(1.0, now) {
                return false;
            }
            e.open += 1;
            true
        },
    )?;
    ok.then(|| IpGuard {
        table: Arc::clone(table),
        key,
    })
}

/// A shared bandwidth bucket in bytes per second (0 = unlimited).
#[derive(Debug)]
pub struct Bandwidth {
    bucket: Mutex<TokenBucket>,
}

#[allow(
    clippy::cast_precision_loss,
    reason = "rates in bytes per second stay far below 2^52, where f64 is exact"
)]
impl Bandwidth {
    /// A bucket of `rate` bytes per second with a quarter second of burst.
    pub fn new(rate: u64) -> Self {
        Self {
            bucket: Mutex::new(TokenBucket::new(rate as f64, burst_of(rate))),
        }
    }

    /// Changes the rate.
    pub fn set(&self, rate: u64) {
        lock(&self.bucket).set(rate as f64, burst_of(rate));
    }

    fn take(&self, want: u64) -> Result<u64, Duration> {
        lock(&self.bucket).take_upto(want, Instant::now())
    }

    fn give_back(&self, n: u64) {
        if n > 0 {
            lock(&self.bucket).give_back(n);
        }
    }
}

#[allow(
    clippy::cast_precision_loss,
    reason = "rates in bytes per second stay far below 2^52, where f64 is exact"
)]
fn burst_of(rate: u64) -> f64 {
    (rate as f64 / 4.0).max(64.0 * 1024.0)
}

/// Waits until both the tunnel's and the relay's bucket grant bytes; returns how many may be
/// moved (at most `want`). Unused bytes go back with [`give_back`].
pub async fn grant(tunnel: &Bandwidth, global: &Bandwidth, want: u64) -> u64 {
    loop {
        match tunnel.take(want) {
            Err(delay) => tokio::time::sleep(delay).await,
            Ok(got) => match global.take(got) {
                Ok(both) => {
                    tunnel.give_back(got - both);
                    return both;
                }
                Err(delay) => {
                    tunnel.give_back(got);
                    tokio::time::sleep(delay).await;
                }
            },
        }
    }
}

/// Returns bytes [`grant`] gave but were not moved.
pub fn give_back(tunnel: &Bandwidth, global: &Bandwidth, n: u64) {
    tunnel.give_back(n);
    global.give_back(n);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_limits_and_refills() {
        let start = Instant::now();
        let mut b = TokenBucket::new(2.0, 3.0);
        assert!(b.try_take(1.0, start));
        assert!(b.try_take(1.0, start));
        assert!(b.try_take(1.0, start));
        assert!(!b.try_take(1.0, start));
        assert!(b.try_take(1.0, start + Duration::from_millis(600)));
        assert!(TokenBucket::new(0.0, 0.0).try_take(1e9, start));
    }

    #[test]
    fn ranges() {
        let net = IpNet::parse("10.1.0.0/16").unwrap();
        assert!(net.contains("10.1.200.3".parse().unwrap()));
        assert!(net.contains("::ffff:10.1.0.1".parse().unwrap()));
        assert!(!net.contains("10.2.0.1".parse().unwrap()));
        let v6 = IpNet::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8:1::5".parse().unwrap()));
        assert!(!v6.contains("2001:db9::5".parse().unwrap()));
        assert!(
            IpNet::parse("0.0.0.0/0")
                .unwrap()
                .contains("1.2.3.4".parse().unwrap())
        );
        assert!(IpNet::parse("10.0.0.0/33").is_none());
        assert!(IpNet::parse("nope").is_none());
    }

    #[test]
    fn ipv6_hosts_share_their_prefix() {
        let a = IpKey::new("2001:db8:0:1::1".parse().unwrap(), 64);
        let b = IpKey::new("2001:db8:0:1:ffff::2".parse().unwrap(), 64);
        let c = IpKey::new("2001:db8:0:2::1".parse().unwrap(), 64);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(
            IpKey::new("0.0.0.1".parse().unwrap(), 64),
            IpKey::new("::1".parse().unwrap(), 128)
        );
    }

    #[test]
    fn open_connections_per_address() {
        let table = Arc::new(IpTable::new(100));
        let key = IpKey::new("192.0.2.1".parse().unwrap(), 64);
        let a = admit_ip(&table, key, 0.0, 0.0, 2).unwrap();
        let _b = admit_ip(&table, key, 0.0, 0.0, 2).unwrap();
        assert!(admit_ip(&table, key, 0.0, 0.0, 2).is_none());
        drop(a);
        assert!(admit_ip(&table, key, 0.0, 0.0, 2).is_some());
    }

    #[test]
    fn full_tables_refuse_new_addresses() {
        let table: IpTable<u8> = IpTable::new(0);
        let mut refused = 0;
        for i in 0..2000u32 {
            let key = IpKey::new(IpAddr::V4(i.into()), 64);
            if table.with(key, || 0, |_| ()).is_none() {
                refused += 1;
            }
        }
        assert!(refused > 0 && table.len() <= 16 * 32);
    }
}
