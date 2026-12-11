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
    /// The web dashboard.
    pub dashboard: Dashboard,
    /// Several relays sharing one name registry.
    pub cluster: Cluster,
    /// Answering DNS for the domain.
    pub dns: Dns,
    /// Servers of a hosting panel, reached directly instead of through tunnels.
    pub routes: Routes,
}

/// Servers of a hosting panel: the relay fetches the panel's route table (name, server address,
/// state) and forwards players of those names straight to the server's address.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct Routes {
    /// Fetch the route table and forward its names.
    pub enabled: bool,
    /// Base URL of the panel (`https://panel.example.org`).
    pub panel: String,
    /// Environment variable with the panel's gateway token.
    pub token_env: String,
    /// Send a PROXY v2 header with the player's address to the servers (only when they accept
    /// it from this relay).
    pub proxy_protocol: bool,
    /// Seconds a login waits for a server that is starting or moving.
    pub hold_seconds: u64,
    /// UDP address of the voice chat port shared by the servers with voice chat
    /// (`0.0.0.0:24454`); empty = off.
    pub voice: String,
}

impl Default for Routes {
    fn default() -> Self {
        Self {
            enabled: false,
            panel: String::new(),
            token_env: "SOULSHALE_RELAY_ROUTES_TOKEN".into(),
            proxy_protocol: false,
            hold_seconds: 25,
            voice: String::new(),
        }
    }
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
    /// Days a name stays bound to its key without the server coming online (0 = ever).
    pub expire_days: u64,
    /// Built-in word lists checked against own names (`en`, `de`, `impersonation`).
    pub lists: Vec<String>,
    /// Directory with the operator's own word lists (`*.txt`; `""` = none).
    pub lists_dir: PathBuf,
    /// An external service that checks new own names.
    pub check: NameCheck,
}

/// Which external service checks new own names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckService {
    /// None: only the word lists decide.
    Off,
    /// Jev (TypeSafe AI): one true/false question per name.
    Jev,
    /// Any HTTP service: `POST {"name": ...}`, answer `{"allow": true|false}`.
    Http,
    /// A program: the name as its last argument, exit 0 = allowed, 1 = refused.
    Command,
}

/// What happens when the check service fails or is too slow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OnError {
    /// The name is allowed (the word lists still apply).
    Allow,
    /// The name is refused for now; the server tries again later.
    Deny,
}

/// An external service that checks new own names.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct NameCheck {
    /// `off`, `jev`, `http` or `command`.
    pub service: CheckService,
    /// The endpoint (`jev`, `http`).
    pub url: String,
    /// Environment variable holding the API key (sent as a bearer token).
    pub api_key_env: String,
    /// Jev model.
    pub model: String,
    /// Jev: refuse at this probability of a problematic name or above.
    pub threshold: f64,
    /// Program and arguments (`command`).
    pub command: Vec<String>,
    /// Milliseconds the service may take.
    pub timeout_ms: u64,
    /// `allow` or `deny` when the service fails.
    pub on_error: OnError,
    /// Minutes an answer is reused.
    pub cache_minutes: u64,
}

/// The web dashboard.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct Dashboard {
    /// Serve it.
    pub enabled: bool,
    /// Listen address.
    pub listen: SocketAddr,
    /// Login password (`""` = `SOULSHALE_RELAY_DASHBOARD_PASSWORD`, else generated into
    /// the state directory).
    pub password: String,
}

/// Several relays sharing one name registry.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct Cluster {
    /// Take part in a cluster.
    pub enabled: bool,
    /// This relay's id (`a-z`, `0-9`, `-`).
    pub id: String,
    /// The registry relay's tunnel port (`host:port`); `""` = this relay is the registry.
    pub registry: String,
    /// Shared secret of all relays (`""` = `SOULSHALE_RELAY_CLUSTER_SECRET`).
    pub secret: String,
    /// This relay's public IPv4 address.
    pub public_ipv4: String,
    /// This relay's public IPv6 address.
    pub public_ipv6: String,
    /// Host name servers check this relay's certificate against (`""` = the domain).
    pub tls_name: String,
    /// Player connections forwarded to other relays at once.
    pub max_forwarded: u32,
}

/// Answering DNS for the domain.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
pub struct Dns {
    /// UDP listen address (`""` = off).
    pub listen: String,
    /// Seconds answers may be cached.
    pub ttl: u32,
    /// Queries per address and second.
    pub queries_per_second: f64,
}

/// Environment variable with the cluster secret.
pub const CLUSTER_SECRET_ENV: &str = "SOULSHALE_RELAY_CLUSTER_SECRET";
/// Environment variable with the dashboard password.
pub const DASHBOARD_PASSWORD_ENV: &str = "SOULSHALE_RELAY_DASHBOARD_PASSWORD";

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
            dashboard: Dashboard::default(),
            cluster: Cluster::default(),
            dns: Dns::default(),
            routes: Routes::default(),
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
            lists: ["en", "de", "impersonation"].map(String::from).to_vec(),
            lists_dir: PathBuf::new(),
            check: NameCheck::default(),
        }
    }
}

impl Default for NameCheck {
    fn default() -> Self {
        Self {
            service: CheckService::Off,
            url: String::new(),
            api_key_env: "SOULSHALE_RELAY_CHECK_KEY".into(),
            model: "jev-latest".into(),
            threshold: 0.7,
            command: Vec::new(),
            timeout_ms: 3000,
            on_error: OnError::Allow,
            cache_minutes: 1440,
        }
    }
}

impl Default for Dashboard {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: SocketAddr::from(([127, 0, 0, 1], 9581)),
            password: String::new(),
        }
    }
}

impl Default for Cluster {
    fn default() -> Self {
        Self {
            enabled: false,
            id: String::new(),
            registry: String::new(),
            secret: String::new(),
            public_ipv4: String::new(),
            public_ipv6: String::new(),
            tls_name: String::new(),
            max_forwarded: 5000,
        }
    }
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            listen: String::new(),
            ttl: 30,
            queries_per_second: 20.0,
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
            &mut config.names.lists_dir,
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
        self.check_names()?;
        self.check_cluster()?;
        if self.routes.enabled
            && crate::httpc::Url::parse(self.routes.panel.trim_end_matches('/')).is_none()
        {
            return Err("routes.panel must be an http(s) URL".into());
        }
        if self.routes.hold_seconds > 120 {
            return Err("routes.hold-seconds: at most 120".into());
        }
        if !self.routes.voice.is_empty() {
            self.routes
                .voice
                .parse::<SocketAddr>()
                .map_err(|e| format!("routes.voice: {e}"))?;
        }
        if !self.dns.listen.is_empty() {
            self.dns
                .listen
                .parse::<SocketAddr>()
                .map_err(|e| format!("dns.listen: {e}"))?;
            if !(1..=86_400).contains(&self.dns.ttl) {
                return Err("dns.ttl must be 1 to 86400".into());
            }
            if self.cluster.public_ipv4.is_empty() && self.cluster.public_ipv6.is_empty() {
                return Err(
                    "dns: set cluster.public-ipv4 and/or public-ipv6 (what DNS answers)".into(),
                );
            }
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

    fn check_names(&self) -> Result<(), String> {
        for list in &self.names.lists {
            if crate::filter::builtin(list).is_none() {
                return Err(format!(
                    "names.lists: unknown list {list} (built in: {})",
                    crate::filter::BUILTIN.join(", ")
                ));
            }
        }
        let c = &self.names.check;
        match c.service {
            CheckService::Off => {}
            CheckService::Jev | CheckService::Http => {
                if !(c.url.starts_with("https://") || c.url.starts_with("http://")) {
                    return Err("names.check.url must be an http:// or https:// URL".into());
                }
            }
            CheckService::Command => {
                if c.command.first().is_none_or(String::is_empty) {
                    return Err("names.check.command needs a program".into());
                }
            }
        }
        if !(0.0..=1.0).contains(&c.threshold) {
            return Err("names.check.threshold must be 0 to 1".into());
        }
        if c.timeout_ms == 0 || c.timeout_ms > 30_000 {
            return Err("names.check.timeout-ms must be 1 to 30000".into());
        }
        Ok(())
    }

    fn check_cluster(&self) -> Result<(), String> {
        let c = &self.cluster;
        for (key, ip) in [
            ("public-ipv4", &c.public_ipv4),
            ("public-ipv6", &c.public_ipv6),
        ] {
            if !ip.is_empty() {
                let parsed: std::net::IpAddr =
                    ip.parse().map_err(|e| format!("cluster.{key}: {e}"))?;
                if parsed.is_ipv4() != (key == "public-ipv4") {
                    return Err(format!("cluster.{key}: wrong address family"));
                }
            }
        }
        if !c.tls_name.is_empty() && !c.tls_name.split('.').all(crate::names::valid_chars) {
            return Err("cluster.tls-name must be a host name".into());
        }
        if !c.enabled {
            return Ok(());
        }
        if c.id.is_empty() || c.id.len() > 16 || !crate::names::valid_chars(&c.id) {
            return Err("cluster.id must be 1 to 16 characters a-z, 0-9 and -".into());
        }
        if self.cluster_secret().len() < 32 {
            return Err(format!(
                "cluster.secret (or {CLUSTER_SECRET_ENV}) must have at least 32 characters"
            ));
        }
        if c.public_ipv4.is_empty() && c.public_ipv6.is_empty() {
            return Err("cluster: set public-ipv4 and/or public-ipv6".into());
        }
        Ok(())
    }

    /// The cluster secret: from the file, else from the environment.
    pub fn cluster_secret(&self) -> String {
        if self.cluster.secret.is_empty() {
            std::env::var(CLUSTER_SECRET_ENV).unwrap_or_default()
        } else {
            self.cluster.secret.clone()
        }
    }

    /// The host name servers check the certificate against.
    pub fn tls_name(&self) -> &str {
        if self.cluster.tls_name.is_empty() {
            &self.domain
        } else {
            &self.cluster.tls_name
        }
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
