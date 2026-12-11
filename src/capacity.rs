//! Capacity: in `auto` mode derived from the machine (cores, memory, cgroup limits, uplink)
//! and gated by its live load; in `manual` mode the configured values.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::config::{Capacity, Mode};

/// Memory one player costs on the relay, kernel socket buffers and pipes included (estimate
/// for `auto`).
const PLAYER_BYTES: u64 = 96 * 1024;
/// Memory one tunnel costs (TLS session and buffers).
const TUNNEL_BYTES: u64 = 128 * 1024;
/// Players one core forwards (zero-copy forwarding is cheap; the load gate catches more).
const PLAYERS_PER_CORE: u64 = 4000;

/// What the machine offers.
#[derive(Debug, Clone, Copy)]
pub struct Machine {
    /// Cores the process may use.
    pub cores: u64,
    /// Memory the process may use in bytes.
    pub memory: u64,
}

/// The totals the relay works with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Totals {
    /// Tunnels at once.
    pub max_tunnels: u64,
    /// Players at once.
    pub max_players: u64,
    /// Bytes per second per direction over all tunnels (0 = unlimited).
    pub bandwidth: u64,
}

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// A `/proc/meminfo` value in bytes.
fn meminfo(text: &str, key: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with(key))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    kib.checked_mul(1024)
}

/// The process's own cgroup v2 directory: from `/proc/self/cgroup` (a systemd unit's limits
/// live in its own cgroup, not at the root); in a container with a cgroup namespace this is
/// `/sys/fs/cgroup` itself.
fn cgroup_dir() -> Option<&'static std::path::Path> {
    static DIR: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let text = read("/proc/self/cgroup")?;
        let rel = text.lines().find_map(|l| l.strip_prefix("0::"))?;
        let dir = std::path::Path::new("/sys/fs/cgroup").join(rel.trim().trim_start_matches('/'));
        dir.is_dir().then_some(dir)
    })
    .as_deref()
}

fn read_cgroup(file: &str) -> Option<String> {
    read(cgroup_dir()?.join(file).to_str()?)
}

/// The cgroup memory limit: the smallest `memory.max` of the own cgroup and its parents (v2),
/// else the v1 limit.
fn cgroup_memory_limit() -> Option<u64> {
    let mut limit: Option<u64> = None;
    let mut dir = cgroup_dir();
    while let Some(d) = dir.filter(|d| d.starts_with("/sys/fs/cgroup")) {
        if let Some(v) = std::fs::read_to_string(d.join("memory.max"))
            .ok()
            .and_then(|t| t.trim().parse::<u64>().ok())
        {
            limit = Some(limit.map_or(v, |l| l.min(v)));
        }
        dir = d.parent();
    }
    if limit.is_some() {
        return limit;
    }
    read("/sys/fs/cgroup/memory/memory.limit_in_bytes")
        .and_then(|t| t.trim().parse::<u64>().ok())
        .filter(|&v| v < (1 << 60))
}

/// The own cgroup's CPU quota as (quota, period) in microseconds, if it has one.
fn cgroup_cpu_quota() -> Option<(u64, u64)> {
    let text = read_cgroup("cpu.max")?;
    let mut parts = text.split_whitespace();
    let quota = parts.next()?.parse::<u64>().ok()?;
    let period = parts.next()?.parse::<u64>().ok()?;
    (quota > 0 && period > 0).then_some((quota, period))
}

/// Detects cores and memory.
pub fn detect() -> Machine {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    let total = read("/proc/meminfo")
        .and_then(|t| meminfo(&t, "MemTotal:"))
        .unwrap_or(1 << 30);
    let memory = cgroup_memory_limit().map_or(total, |limit| limit.min(total));
    Machine { cores, memory }
}

/// The totals for a configuration on a machine.
pub fn totals(c: &Capacity, m: Machine) -> Totals {
    match c.mode {
        Mode::Manual => Totals {
            max_tunnels: c.max_tunnels,
            max_players: c.max_players,
            bandwidth: c.bandwidth_mbit.saturating_mul(125_000),
        },
        Mode::Auto => {
            let usable = m.memory / 100 * u64::from(c.memory_percent);
            // Half of the memory for players, a quarter for tunnels, the rest for the rest.
            let mut players = (usable / 2 / PLAYER_BYTES).min(m.cores * PLAYERS_PER_CORE);
            let uplink = c.uplink_mbit.saturating_mul(125_000);
            let bandwidth = uplink / 100 * u64::from(c.bandwidth_percent);
            if bandwidth > 0 && c.player_kbit > 0 {
                players = players.min(bandwidth / (c.player_kbit * 125).max(1));
            }
            let tunnels = (usable / 4 / TUNNEL_BYTES).min(players.max(1));
            Totals {
                max_tunnels: tunnels.max(1),
                max_players: players.max(1),
                bandwidth,
            }
        }
    }
}

/// CPU time counters: (busy, total) of the machine, or of the cgroup with its quota.
#[derive(Debug, Default)]
struct CpuSample {
    busy: u64,
    total: u64,
}

fn cpu_sample() -> Option<CpuSample> {
    if let Some((quota, period)) = cgroup_cpu_quota()
        && let Some(usage) = read_cgroup("cpu.stat").and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("usage_usec "))
                .and_then(|v| v.trim().parse::<u64>().ok())
        })
    {
        // The cgroup's CPU time against what its quota allows in the same wall time.
        static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let elapsed = EPOCH
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_micros();
        let allowed = u64::try_from(elapsed * u128::from(quota) / u128::from(period)).ok()?;
        return Some(CpuSample {
            busy: usage,
            total: allowed,
        });
    }
    let stat = read("/proc/stat")?;
    let line = stat.lines().next()?;
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    let total: u64 = v.iter().take(8).sum();
    let idle = v.get(3).copied().unwrap_or(0) + v.get(4).copied().unwrap_or(0);
    Some(CpuSample {
        busy: total.saturating_sub(idle),
        total,
    })
}

/// Memory in use as a share of what the process may use (cgroup first).
#[allow(
    clippy::cast_precision_loss,
    reason = "a share: rounding byte counts above 2^52 changes nothing that matters"
)]
fn memory_use() -> Option<f64> {
    if let (Some(limit), Some(current)) = (
        cgroup_memory_limit(),
        read_cgroup("memory.current").and_then(|t| t.trim().parse::<u64>().ok()),
    ) {
        return Some(current as f64 / limit.max(1) as f64);
    }
    let info = read("/proc/meminfo")?;
    let total = meminfo(&info, "MemTotal:")?;
    let available = meminfo(&info, "MemAvailable:")?;
    Some(1.0 - available as f64 / total.max(1) as f64)
}

/// The live load and the gate it sets.
#[derive(Debug, Default)]
pub struct Load {
    busy: AtomicBool,
    /// CPU use in per mille.
    pub cpu: AtomicU64,
    /// Memory use in per mille.
    pub memory: AtomicU64,
    /// Bytes per second over all tunnels (larger direction).
    pub throughput: AtomicU64,
    last_cpu: std::sync::Mutex<CpuSample>,
}

impl Load {
    /// Whether new tunnels and players are refused because of the load.
    pub fn busy(&self) -> bool {
        self.busy.load(Ordering::Relaxed)
    }

    /// Takes a sample (every few seconds) and updates the gate (`auto` only).
    pub fn sample(&self, c: &Capacity, throughput: u64) {
        if let Some(now) = cpu_sample() {
            let mut last = crate::limits::lock(&self.last_cpu);
            let total = now.total.saturating_sub(last.total);
            if total > 0 && last.total > 0 {
                let busy = now.busy.saturating_sub(last.busy);
                self.cpu.store(busy * 1000 / total, Ordering::Relaxed);
            }
            *last = now;
        }
        if let Some(m) = memory_use() {
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a share in per mille; the cast saturates (negative or NaN become 0)"
            )]
            let per_mille = (m * 1000.0) as u64;
            self.memory.store(per_mille, Ordering::Relaxed);
        }
        self.throughput.store(throughput, Ordering::Relaxed);
        if c.mode != Mode::Auto {
            self.busy.store(false, Ordering::Relaxed);
            return;
        }
        let uplink = c.uplink_mbit.saturating_mul(125_000);
        let net = (throughput * 1000).checked_div(uplink).unwrap_or(0);
        let shares = [
            (self.cpu.load(Ordering::Relaxed), c.cpu_percent),
            (self.memory.load(Ordering::Relaxed), c.memory_percent),
            (net, c.bandwidth_percent),
        ];
        let over = shares.iter().any(|&(v, p)| v >= u64::from(p) * 10);
        let under = shares
            .iter()
            .all(|&(v, p)| v < u64::from(p.saturating_sub(10)) * 10);
        if over && !self.busy() {
            log::warn!(
                "Load high (CPU {}%, memory {}%, uplink {}%): refusing new tunnels and players",
                shares[0].0 / 10,
                shares[1].0 / 10,
                shares[2].0 / 10
            );
            self.busy.store(true, Ordering::Relaxed);
        } else if under && self.busy() {
            log::info!("Load back to normal: accepting new tunnels and players");
            self.busy.store(false, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_scales_with_the_machine_and_the_uplink() {
        let c = Capacity::default();
        let small = totals(
            &c,
            Machine {
                cores: 1,
                memory: 512 << 20,
            },
        );
        let big = totals(
            &c,
            Machine {
                cores: 16,
                memory: 32 << 30,
            },
        );
        assert!(small.max_players >= 1000 && small.max_players < big.max_players);
        assert!(small.max_tunnels >= 100);
        assert_eq!(small.bandwidth, 0);
        let limited = Capacity {
            uplink_mbit: 100,
            ..Capacity::default()
        };
        let t = totals(
            &limited,
            Machine {
                cores: 16,
                memory: 32 << 30,
            },
        );
        assert_eq!(t.bandwidth, 100 * 125_000 / 100 * 90);
        assert_eq!(t.max_players, t.bandwidth / 50_000);
    }

    #[test]
    fn manual_takes_the_values() {
        let c = Capacity {
            mode: Mode::Manual,
            max_tunnels: 3,
            max_players: 7,
            bandwidth_mbit: 8,
            ..Capacity::default()
        };
        let t = totals(&c, detect());
        assert_eq!(
            (t.max_tunnels, t.max_players, t.bandwidth),
            (3, 7, 1_000_000)
        );
    }

    #[test]
    fn detects_something() {
        let m = detect();
        assert!(m.cores >= 1 && m.memory > 0);
    }
}
