//! The optional web dashboard (`[dashboard]`, off by default): live counts, bandwidth,
//! connections, refusals by reason, capacity, the tunnels and the relays of the cluster, and
//! the admin actions kick, ban, rename, revoke and release. One small page with its own
//! script and style: no external assets, no tracking. Off, nothing listens and the relay keeps
//! no history.
//!
//! Login with the password (`dashboard.password`, else `SOULSHALE_RELAY_DASHBOARD_PASSWORD`,
//! else one generated into `<state-dir>/dashboard-password`); the session is an HttpOnly,
//! SameSite=Strict cookie, and actions also need a custom header, so other sites cannot send
//! them. Bind it to the loopback interface (the default) and reach it through an SSH tunnel or
//! a reverse proxy with TLS.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ring::rand::SecureRandom;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::limits::{TokenBucket, lock};
use crate::relay::Relay;

const PAGE: &str = include_str!("dashboard/index.html");
const SCRIPT: &str = include_str!("dashboard/app.js");
const STYLE: &str = include_str!("dashboard/app.css");
const SESSION_HOURS: u64 = 12;
const MAX_SESSIONS: usize = 64;
const MAX_REQUEST: usize = 16 * 1024;
const COOKIE: &str = "relay_session";

/// Login state.
struct Auth {
    password: String,
    sessions: Mutex<HashMap<String, Instant>>,
    attempts: Mutex<TokenBucket>,
}

/// Starts serving on the bound listener.
pub fn start(listener: TcpListener, relay: Arc<Relay>) -> Result<(), String> {
    let password = password(&relay)?;
    let auth = Arc::new(Auth {
        password,
        sessions: Mutex::new(HashMap::new()),
        attempts: Mutex::new(TokenBucket::new(10.0 / 60.0, 10.0)),
    });
    if let Ok(addr) = listener.local_addr() {
        log::info!("Dashboard on http://{addr}/");
    }
    tokio::spawn(serve(listener, relay, auth));
    Ok(())
}

/// The password: configured, from the environment, or generated once into the state folder.
fn password(relay: &Relay) -> Result<String, String> {
    let config = relay.config();
    if !config.dashboard.password.is_empty() {
        return Ok(config.dashboard.password.clone());
    }
    if let Ok(p) = std::env::var(crate::config::DASHBOARD_PASSWORD_ENV)
        && !p.is_empty()
    {
        return Ok(p);
    }
    let path = config.state_dir.join("dashboard-password");
    if let Ok(p) = std::fs::read_to_string(&path)
        && !p.trim().is_empty()
    {
        return Ok(p.trim().to_owned());
    }
    let mut bytes = [0u8; 18];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "no randomness for the dashboard password".to_owned())?;
    let p = crate::names::hex(&bytes);
    crate::names::write_atomic(&path, p.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    crate::tls::restrict(&path);
    log::info!("Dashboard password generated: {}", path.display());
    Ok(p)
}

async fn serve(listener: TcpListener, relay: Arc<Relay>, auth: Arc<Auth>) {
    let permits = Arc::new(tokio::sync::Semaphore::new(16));
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            continue;
        };
        let relay = Arc::clone(&relay);
        let auth = Arc::clone(&auth);
        tokio::spawn(async move {
            let _permit = permit;
            let _ =
                tokio::time::timeout(Duration::from_secs(10), handle(socket, &relay, &auth)).await;
        });
    }
}

/// A request: method, path, headers (lowercase names), body.
struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn cookie(&self, name: &str) -> Option<&str> {
        self.header("cookie")?
            .split(';')
            .filter_map(|c| c.trim().split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    }
}

async fn read_request(socket: &mut TcpStream) -> Option<Request> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(chunk.get(..n)?);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_REQUEST {
            return None;
        }
    };
    let head = std::str::from_utf8(buf.get(..head_end)?).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    if length > MAX_REQUEST {
        return None;
    }
    let mut body = buf.get(head_end + 4..)?.to_vec();
    while body.len() < length {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(chunk.get(..n)?);
    }
    body.truncate(length);
    Some(Request {
        method,
        path,
        headers,
        body,
    })
}

async fn respond(socket: &mut TcpStream, status: &str, kind: &str, extra: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'\r\n\
         X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n{extra}Connection: close\r\n\r\n",
        body.len()
    );
    let _ = socket.write_all(head.as_bytes()).await;
    let _ = socket.write_all(body).await;
    let _ = socket.shutdown().await;
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    let da = ring::digest::digest(&ring::digest::SHA256, a);
    let db = ring::digest::digest(&ring::digest::SHA256, b);
    da.as_ref()
        .iter()
        .zip(db.as_ref())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

impl Auth {
    fn valid(&self, req: &Request) -> bool {
        let Some(id) = req.cookie(COOKIE) else {
            return false;
        };
        let mut sessions = lock(&self.sessions);
        let max = Duration::from_secs(SESSION_HOURS * 3600);
        sessions.retain(|_, at| at.elapsed() < max);
        sessions
            .keys()
            .any(|k| constant_eq(k.as_bytes(), id.as_bytes()))
    }

    fn login(&self, password: &str) -> Option<String> {
        if !lock(&self.attempts).try_take(1.0, Instant::now()) {
            return None;
        }
        if !constant_eq(password.as_bytes(), self.password.as_bytes()) {
            return None;
        }
        let mut bytes = [0u8; 32];
        ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
        let id = crate::names::hex(&bytes);
        let mut sessions = lock(&self.sessions);
        if sessions.len() >= MAX_SESSIONS
            && let Some(oldest) = sessions
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| k.clone())
        {
            sessions.remove(&oldest);
        }
        sessions.insert(id.clone(), Instant::now());
        Some(id)
    }
}

async fn handle(mut socket: TcpStream, relay: &Relay, auth: &Auth) {
    let Some(req) = read_request(&mut socket).await else {
        return;
    };
    let json = "application/json";
    let path = req.path.split('?').next().unwrap_or_default();
    match (req.method.as_str(), path) {
        ("GET", "/") => {
            respond(
                &mut socket,
                "200 OK",
                "text/html; charset=utf-8",
                "",
                PAGE.as_bytes(),
            )
            .await;
        }
        ("GET", "/app.js") => {
            respond(
                &mut socket,
                "200 OK",
                "text/javascript",
                "",
                SCRIPT.as_bytes(),
            )
            .await;
        }
        ("GET", "/app.css") => {
            respond(&mut socket, "200 OK", "text/css", "", STYLE.as_bytes()).await;
        }
        ("POST", "/api/login") => {
            let password = serde_json::from_slice::<serde_json::Value>(&req.body)
                .ok()
                .and_then(|v| v.get("password")?.as_str().map(str::to_owned))
                .unwrap_or_default();
            match auth.login(&password) {
                Some(id) if req.header("x-relay") == Some("1") => {
                    let cookie = format!(
                        "Set-Cookie: {COOKIE}={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}\r\n",
                        SESSION_HOURS * 3600
                    );
                    respond(&mut socket, "200 OK", json, &cookie, b"{}").await;
                }
                _ => {
                    log::warn!("Dashboard: failed login");
                    respond(
                        &mut socket,
                        "403 Forbidden",
                        json,
                        "",
                        b"{\"error\":\"wrong password\"}",
                    )
                    .await;
                }
            }
        }
        (_, p) if p.starts_with("/api/") && !auth.valid(&req) => {
            respond(
                &mut socket,
                "401 Unauthorized",
                json,
                "",
                b"{\"error\":\"login\"}",
            )
            .await;
        }
        ("GET", "/api/stats") => {
            let body = stats(relay).to_string();
            respond(&mut socket, "200 OK", json, "", body.as_bytes()).await;
        }
        ("POST", "/api/action") if req.header("x-relay") == Some("1") => {
            let result = match action_line(&req.body) {
                Some(line) => {
                    log::info!("dashboard: {line}");
                    crate::admin::run(relay, &line).await
                }
                None => "not an action".into(),
            };
            let body = serde_json::json!({ "result": result }).to_string();
            respond(&mut socket, "200 OK", json, "", body.as_bytes()).await;
        }
        ("POST", "/api/logout") => {
            if let Some(id) = req.cookie(COOKIE) {
                lock(&auth.sessions).remove(id);
            }
            respond(&mut socket, "200 OK", json, "", b"{}").await;
        }
        _ => respond(&mut socket, "404 Not Found", "text/plain", "", b"not found").await,
    }
}

/// The admin command of an action: only these commands, only plain arguments.
fn action_line(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let command = v.get("command")?.as_str()?;
    let args: Vec<&str> = v
        .get("args")?
        .as_array()?
        .iter()
        .map(|a| a.as_str())
        .collect::<Option<_>>()?;
    let arity = match command {
        "kick" | "revoke" | "release" => 1,
        "rename" | "ban" | "unban" => 2,
        _ => return None,
    };
    let plain = |a: &&str| {
        !a.is_empty()
            && a.len() <= 128
            && a.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-.:/".contains(&b))
    };
    (args.len() == arity && args.iter().all(plain)).then(|| format!("{command} {}", args.join(" ")))
}

fn stats(relay: &Relay) -> serde_json::Value {
    let config = relay.config();
    let totals = relay.totals();
    let m = &relay.metrics;
    let get = |c: &std::sync::atomic::AtomicU64| c.load(Ordering::Relaxed);
    let history: Vec<crate::metrics::Sample> = lock(&relay.rates.history).iter().copied().collect();
    let mut tunnels: Vec<serde_json::Value> = relay
        .registry
        .all()
        .iter()
        .map(|t| {
            serde_json::json!({
                "name": t.name,
                "players": t.players.load(Ordering::Relaxed),
                "down": t.bytes_down.load(Ordering::Relaxed),
                "up": t.bytes_up.load(Ordering::Relaxed),
                "uptime": t.since.elapsed().as_secs(),
                "software": t.software,
                "ip": t.addr.ip().to_string(),
                "key": crate::names::hex(&t.key),
            })
        })
        .collect();
    tunnels.sort_by(|a, b| b["players"].as_u64().cmp(&a["players"].as_u64()));
    let relays: Vec<serde_json::Value> = relay
        .cluster
        .relays()
        .iter()
        .map(|p| {
            serde_json::json!({
                "id": p.id,
                "load": p.load,
                "accepting": p.accepting,
                "ipv4": p.ipv4.map(|i| i.to_string()),
                "ipv6": p.ipv6.map(|i| i.to_string()),
                "dns": p.dns,
            })
        })
        .collect();
    let drops: serde_json::Map<String, serde_json::Value> =
        m.drops().map(|(k, v)| (k.to_owned(), v.into())).collect();
    serde_json::json!({
        "domain": config.domain,
        "id": config.cluster.id,
        "mode": format!("{:?}", config.capacity.mode).to_lowercase(),
        "busy": relay.load.busy(),
        "machine": { "cores": relay.machine.cores, "memory_mib": relay.machine.memory >> 20 },
        "totals": {
            "max_tunnels": totals.max_tunnels,
            "max_players": totals.max_players,
            "bandwidth": totals.bandwidth,
            "players_per_tunnel": config.limits.tunnel.max_players,
        },
        "load": {
            "permille": relay.load_permille(),
            "cpu": get(&relay.load.cpu),
            "memory": get(&relay.load.memory),
        },
        "names": {
            "bound": lock(&relay.names).len(),
            "custom": config.names.custom,
            "list_entries": relay.filter().len(),
            "check": format!("{:?}", config.names.check.service).to_lowercase(),
        },
        "counters": {
            "accepted": get(&m.accepted),
            "joins": get(&m.joins),
            "pings": get(&m.pings),
            "registrations": get(&m.registrations),
            "probes": get(&m.probes),
            "forwarded": get(&m.forwarded),
            "forwarded_in": get(&m.forwarded_in),
        },
        "drops": drops,
        "history": history,
        "tunnels": tunnels,
        "cluster": {
            "enabled": relay.cluster.enabled,
            "registry": relay.cluster.registry,
            "connected": relay.cluster.connected(),
            "relays": relays,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_actions_pass() {
        assert_eq!(
            action_line(br#"{"command":"kick","args":["castle"]}"#).as_deref(),
            Some("kick castle")
        );
        assert_eq!(
            action_line(br#"{"command":"ban","args":["ip","203.0.113.0/24"]}"#).as_deref(),
            Some("ban ip 203.0.113.0/24")
        );
        assert_eq!(action_line(br#"{"command":"set","args":["a","b"]}"#), None);
        assert_eq!(action_line(br#"{"command":"kick","args":["a b"]}"#), None);
        assert_eq!(
            action_line(br#"{"command":"kick","args":["a\nreload"]}"#),
            None
        );
        assert_eq!(action_line(br#"{"command":"kick","args":[]}"#), None);
        assert!(constant_eq(b"abc", b"abc") && !constant_eq(b"abc", b"abd"));
    }
}
