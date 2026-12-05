//! soulshale-relay: lets players join a Minecraft server behind a router without port
//! forwarding. Servers connect outward to the relay over TLS and authenticate with an Ed25519
//! key; players join `<name>.<domain>` on the relay's public port, and the relay forwards their
//! connection to the server. Only Minecraft handshakes addressed to a connected tunnel are
//! forwarded, and only to that tunnel: the relay never connects anywhere itself.

pub mod admin;
pub mod bans;
pub mod capacity;
pub mod client;
pub mod config;
pub mod handshake;
pub mod limits;
pub mod logger;
pub mod metrics;
pub mod names;
pub mod players;
pub mod proto;
pub mod pump;
pub mod relay;
pub mod tls;
pub mod tunnels;

use std::net::SocketAddr;
use std::sync::Arc;

pub use config::Config;
pub use relay::Relay;

/// A started relay: its state and the bound addresses.
#[derive(Debug)]
pub struct Running {
    /// The state.
    pub relay: Arc<Relay>,
    /// Players' port.
    pub players: SocketAddr,
    /// Tunnel port.
    pub tunnels: SocketAddr,
    /// Metrics endpoint, if on.
    pub metrics: Option<SocketAddr>,
}

/// Binds the ports and starts serving on the current Tokio runtime.
pub async fn start(
    config: Config,
    config_path: Option<std::path::PathBuf>,
) -> Result<Running, String> {
    let relay = Relay::new(config, config_path)?;
    let config = relay.config();
    let bind = |addr: SocketAddr| async move {
        tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("{addr}: {e}"))
    };
    let players = bind(config.listen.players).await?;
    let tunnels = bind(config.listen.tunnels).await?;
    let metrics = if config.listen.metrics.is_empty() {
        None
    } else {
        let addr: SocketAddr = config
            .listen
            .metrics
            .parse()
            .map_err(|e| format!("listen.metrics: {e}"))?;
        Some(bind(addr).await?)
    };
    let running = Running {
        players: players.local_addr().map_err(|e| e.to_string())?,
        tunnels: tunnels.local_addr().map_err(|e| e.to_string())?,
        metrics: metrics.as_ref().and_then(|m| m.local_addr().ok()),
        relay: Arc::clone(&relay),
    };
    tokio::spawn(players::serve(players, Arc::clone(&relay)));
    tokio::spawn(tunnels::serve(tunnels, Arc::clone(&relay)));
    if let Some(m) = metrics {
        tokio::spawn(metrics::serve(m, Arc::clone(&relay)));
    }
    if !config.listen.admin_socket.as_os_str().is_empty() {
        tokio::spawn(admin::serve(
            config.listen.admin_socket.clone(),
            Arc::clone(&relay),
        ));
    }
    tokio::spawn(relay::maintenance(Arc::clone(&relay)));
    let totals = relay.totals();
    log::info!(
        "Relay for *.{} on {} (players) and {} (tunnels); {:?} capacity: {} tunnels, {} players; certificate sha256 {}",
        config.domain,
        running.players,
        running.tunnels,
        config.capacity.mode,
        totals.max_tunnels,
        totals.max_players,
        relay::read(&relay.tls).1
    );
    Ok(running)
}
