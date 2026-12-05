//! The configuration file (`relay.toml`). Every key is documented in `relay.example.toml`,
//! which is also what `soulshale-relay example-config` prints.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The documented example configuration.
pub const EXAMPLE: &str = include_str!("../relay.example.toml");

/// The whole configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct Config {
    /// Players join `<name>.<domain>`.
    pub domain: String,
    /// Port players use (shown in addresses unless 25565).
    pub public_port: u16,
    /// Directory for the name store and a generated certificate.
    pub state_dir: PathBuf,
    /// `error`, `warn`, `info`, `debug` or `trace`.
    pub log_level: String,
    /// Listen addresses.
    pub listen: Listen,
    /// The certificate of the tunnel port.
    pub tls: Tls,
    /// Tunnel names.
    pub names: Names,
    /// How much the relay takes.
    pub capacity: Capacity,
    /// Limits per tunnel, per address and in total.
    pub limits: Limits,
    /// Timeouts.
    pub timeouts: Timeouts,
    /// Server list pings.
    pub status: Status,
    /// File with the banned keys, names and addresses.
    pub bans_file: PathBuf,
}

/// Listen addresses.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct Listen {
    /// Players connect here (the public Minecraft port).
    pub players: SocketAddr,
    /// Servers connect here (TLS control connections and player streams).
    pub tunnels: SocketAddr,
    /// Prometheus metrics (`""` = off).
    pub metrics: String,
    /// Unix socket of the admin commands (`""` = off).
    pub admin_socket: PathBuf,
}

/// The certificate of the tunnel port.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct Tls {
    /// PEM certificate chain (`""` = a self-signed certificate in the state directory).
    pub cert: PathBuf,
    /// PEM private key.
    pub key: PathBuf,
}

/// Tunnel names.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct Names {
    /// Servers may ask for an own name.
    pub custom: bool,
    /// Shortest own name.
    pub min_length: usize,
    /// Longest own name.
    pub max_length: usize,
    /// Names nobody gets.
    pub reserved: Vec<String>,
    /// Words no own name may contain.
    pub blocked_words: Vec<String>,
    /// Days an own name stays bound to its key without the server coming online (0 = ever).
    pub expire_days: u64,
}

/// `auto` or `manual`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Derived from the machine and its load.
    Auto,
    /// The fixed values below.
    Manual,
}

/// How much the relay takes.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct Capacity {
    /// `auto` or `manual`.
    pub mode: Mode,
    /// Upload bandwidth of the machine in Mbit/s (auto; 0 = unknown).
    pub uplink_mbit: u64,
    /// Average bandwidth of one player in kbit/s (auto, with `uplink-mbit`).
    pub player_kbit: u64,
    /// Above this CPU use new tunnels and players are refused (auto).
    pub cpu_percent: u8,
    /// Above this memory use new tunnels and players are refused (auto).
    pub memory_percent: u8,
    /// Above this share of `uplink-mbit` new tunnels and players are refused (auto).
    pub bandwidth_percent: u8,
    /// Tunnels at once (manual).
    pub max_tunnels: u64,
    /// Players at once over all tunnels (manual).
    pub max_players: u64,
    /// Bandwidth of all tunnels in Mbit/s per direction (manual; 0 = unlimited).
    pub bandwidth_mbit: u64,
}

/// Limits.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct Limits {
    /// Per tunnel.
    pub tunnel: TunnelLimits,
    /// Per address.
    pub ip: IpLimits,
    /// In total.
    pub global: GlobalLimits,
}

/// Per tunnel.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct TunnelLimits {
    /// Players at once.
    pub max_players: u32,
    /// Bandwidth server to players in kbit/s (0 = unlimited).
    pub bandwidth_down_kbit: u64,
    /// Bandwidth players to server in kbit/s (0 = unlimited).
    pub bandwidth_up_kbit: u64,
    /// New player connections (joins and pings) per second.
    pub connections_per_second: f64,
    /// Burst of new player connections.
    pub connections_burst: u32,
    /// Player streams the server has not opened yet.
    pub max_pending: u32,
}

/// Per address.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct IpLimits {
    /// New player connections per second.
    pub connections_per_second: f64,
    /// Burst of new player connections.
    pub connections_burst: u32,
    /// Player connections at once.
    pub max_connections: u32,
    /// New connections to the tunnel port per second.
    pub tunnel_connections_per_second: f64,
    /// Burst of new connections to the tunnel port.
    pub tunnel_connections_burst: u32,
    /// Tunnels at once.
    pub max_tunnels: u32,
    /// New keys registering per hour.
    pub registrations_per_hour: u32,
    /// IPv6 addresses count per prefix of this length.
    pub ipv6_prefix: u8,
    /// Addresses tracked at once (memory bound).
    pub table_size: usize,
}

/// In total.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct GlobalLimits {
    /// Player connections still in their handshake.
    pub max_pending: u32,
    /// Connections to the tunnel port still in their TLS handshake or authentication.
    pub max_pending_tunnels: u32,
}

/// Timeouts in seconds.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct Timeouts {
    /// A player's handshake must be complete.
    pub handshake: u64,
    /// A server must open a player's stream.
    pub open: u64,
    /// TLS handshake and authentication of a server.
    pub tunnel_handshake: u64,
    /// A player stream without any byte either way is closed.
    pub idle: u64,
    /// Keep-alive interval of the control connection (closed after three missed).
    pub keepalive: u64,
    /// A side that takes no data for this long is closed.
    pub write: u64,
}

/// Server list pings.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct Status {
    /// Seconds a server's answer is reused (0 = ask the server every time).
    pub cache_seconds: u64,
    /// Largest status answer in KiB.
    pub max_kib: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            domain: String::new(),
            public_port: 25565,
            state_dir: PathBuf::from("state"),
            log_level: "info".into(),
            listen: Listen::default(),
            tls: Tls::default(),
            names: Names::default(),
            capacity: Capacity::default(),
            limits: Limits::default(),
            timeouts: Timeouts::default(),
            status: Status::default(),
            bans_file: PathBuf::from("bans.toml"),
        }
    }
}

impl Default for Listen {
    fn default() -> Self {
        Self {
            players: SocketAddr::from(([0, 0, 0, 0], 25565)),
            tunnels: SocketAddr::from(([0, 0, 0, 0], 25580)),
            metrics: "127.0.0.1:9580".into(),
            admin_socket: PathBuf::from("relay-admin.sock"),
        }
    }
}

impl Default for Names {
    fn default() -> Self {
        Self {
            custom: true,
            min_length: 3,
            max_length: 32,
            reserved: [
                "www",
                "mail",
                "ftp",
                "admin",
                "api",
                "app",
                "relay",
                "tunnel",
                "status",
                "metrics",
                "support",
                "help",
                "login",
                "auth",
                "root",
                "mc",
                "minecraft",
                "soulshale",
                "official",
                "staff",
            ]
            .map(String::from)
            .to_vec(),
            blocked_words: Vec::new(),
            expire_days: 60,
        }
    }
}

impl Default for Capacity {
    fn default() -> Self {
        Self {
            mode: Mode::Auto,
            uplink_mbit: 0,
            player_kbit: 400,
            cpu_percent: 85,
            memory_percent: 85,
            bandwidth_percent: 90,
            max_tunnels: 500,
            max_players: 5000,
            bandwidth_mbit: 0,
        }
    }
}

impl Default for TunnelLimits {
    fn default() -> Self {
        Self {
            max_players: 50,
            bandwidth_down_kbit: 50_000,
            bandwidth_up_kbit: 10_000,
            connections_per_second: 5.0,
            connections_burst: 20,
            max_pending: 16,
        }
    }
}

impl Default for IpLimits {
    fn default() -> Self {
        Self {
            connections_per_second: 1.0,
            connections_burst: 10,
            max_connections: 8,
            tunnel_connections_per_second: 10.0,
            tunnel_connections_burst: 60,
            max_tunnels: 4,
            registrations_per_hour: 3,
            ipv6_prefix: 64,
            table_size: 200_000,
        }
    }
}

impl Default for GlobalLimits {
    fn default() -> Self {
        Self {
            max_pending: 4096,
            max_pending_tunnels: 256,
        }
    }
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            handshake: 5,
            open: 10,
            tunnel_handshake: 10,
            idle: 90,
            keepalive: 15,
            write: 30,
        }
    }
}

impl Default for Status {
    fn default() -> Self {
        Self {
            cache_seconds: 5,
            max_kib: 128,
        }
    }
}

impl Config {
    /// Reads and checks a configuration file; relative paths are resolved against its
    /// directory.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut config = Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        for p in [
            &mut config.state_dir,
            &mut config.bans_file,
            &mut config.listen.admin_socket,
            &mut config.tls.cert,
            &mut config.tls.key,
        ] {
            if !p.as_os_str().is_empty() && p.is_relative() {
                *p = base.join(&*p);
            }
        }
        Ok(config)
    }

    /// Parses and checks the text of a configuration.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut config: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        config.domain = config
            .domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<(), String> {
        if self.domain.is_empty() || !self.domain.split('.').all(crate::names::valid_chars) {
            return Err("domain must be a host name such as tunnel.example.org".into());
        }
        if self.tls.cert.as_os_str().is_empty() != self.tls.key.as_os_str().is_empty() {
            return Err("tls.cert and tls.key must be set together".into());
        }
        if !self.listen.metrics.is_empty() {
            self.listen
                .metrics
                .parse::<SocketAddr>()
                .map_err(|e| format!("listen.metrics: {e}"))?;
        }
        let c = &self.capacity;
        for (name, v) in [
            ("cpu-percent", c.cpu_percent),
            ("memory-percent", c.memory_percent),
            ("bandwidth-percent", c.bandwidth_percent),
        ] {
            if !(10..=100).contains(&v) {
                return Err(format!("capacity.{name} must be 10 to 100"));
            }
        }
        if self.limits.ip.ipv6_prefix > 128 {
            return Err("limits.ip.ipv6-prefix must be at most 128".into());
        }
        if self.names.min_length < 1 || self.names.max_length > 63 {
            return Err("names: lengths must be 1 to 63".into());
        }
        let t = &self.timeouts;
        if [
            t.handshake,
            t.open,
            t.tunnel_handshake,
            t.idle,
            t.keepalive,
            t.write,
        ]
        .contains(&0)
        {
            return Err("timeouts must be at least 1 second".into());
        }
        Ok(())
    }

    /// Players' address of a tunnel name.
    pub fn address(&self, name: &str) -> String {
        if self.public_port == 25565 {
            format!("{name}.{}", self.domain)
        } else {
            format!("{name}.{}:{}", self.domain, self.public_port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_is_complete_and_matches_the_defaults() {
        let example = Config::parse(EXAMPLE).unwrap();
        let defaults = Config::parse("domain = \"tunnel.example.org\"").unwrap();
        assert_eq!(format!("{example:?}"), format!("{defaults:?}"));
    }

    #[test]
    fn refuses_bad_values() {
        assert!(Config::parse("").is_err());
        assert!(Config::parse("domain = \"a b\"").is_err());
        assert!(Config::parse("domain = \"x.org\"\nunknown = 1").is_err());
        assert!(Config::parse("domain = \"x.org\"\n[timeouts]\nidle = 0").is_err());
        assert_eq!(
            Config::parse("domain = \"X.Org.\"").unwrap().domain,
            "x.org"
        );
    }
}
