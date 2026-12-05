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

/// The cgroup memory limit (v2, then v1).
fn cgroup_memory_limit() -> Option<u64> {
    for path in [
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ] {
        if let Some(v) = read(path).and_then(|t| t.trim().parse::<u64>().ok())
            && v < (1 << 60)
        {
            return Some(v);
        }
    }
    None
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
fn memory_use() -> Option<f64> {
    if let (Some(limit), Some(current)) = (
        cgroup_memory_limit(),
        read("/sys/fs/cgroup/memory.current").and_then(|t| t.trim().parse::<u64>().ok()),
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
            self.memory.store((m * 1000.0) as u64, Ordering::Relaxed);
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
