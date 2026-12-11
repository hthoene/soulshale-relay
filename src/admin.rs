//! Admin commands over a Unix socket (`soulshale-relay ctl <command>`): one line in, the
//! answer out.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::bans::Bans;
use crate::cluster::{NameOp, name_op};
use crate::config::Config;
use crate::proto::Refusal;
use crate::relay::Relay;

/// The commands.
pub const HELP: &str = "\
status                       counts, limits and load
tunnels                      tunnels online
kick <name>                  close a tunnel (the server may come back)
ban key|name|ip <value>      ban a key (hex), a name or an address/range and close what matches
unban key|name|ip <value>    lift a ban
release <name>               free a name (or lift a revocation): anyone may take it again
revoke <name>                withdraw a name: nobody gets it; its server gets its generated name
                             or is refused when it asks for this one again
rename <name> <new>          give the server of <name> the name <new> (<name> is revoked)
relays                       the relays of the cluster, their load and the name registry
set <key> <value>            change a setting until restart, e.g. set capacity.mode manual,
                             set limits.tunnel.max-players 20 (listen, tls, domain: restart)
reload                       re-read relay.toml, the bans and the certificate
help                         this text";

/// Runs one command line.
pub async fn run(relay: &Relay, line: &str) -> String {
    let words: Vec<&str> = line.split_whitespace().collect();
    let lower = |w: &str| w.to_ascii_lowercase();
    match words.as_slice() {
        ["release", name] => name_op(relay, NameOp::Release, &lower(name), "").await,
        ["revoke", name] => name_op(relay, NameOp::Revoke, &lower(name), "").await,
        ["rename", name, new] => name_op(relay, NameOp::Rename, &lower(name), &lower(new)).await,
        ["relays"] => relays(relay),
        _ => run_sync(relay, &words),
    }
}

fn run_sync(relay: &Relay, words: &[&str]) -> String {
    match words {
        ["status"] => status(relay),
        ["tunnels"] => tunnels(relay),
        ["kick", name] => match relay.registry.get(&name.to_ascii_lowercase()) {
            Some(t) => {
                t.close(Refusal::Kicked);
                format!("closed {}", t.name)
            }
            None => format!("no tunnel {name}"),
        },
        ["ban", kind, value] => edit_bans(relay, kind, value, true),
        ["unban", kind, value] => edit_bans(relay, kind, value, false),
        ["set", key, value] => set(relay, key, value),
        ["reload"] => relay.reload().unwrap_or_else(|e| format!("error: {e}")),
        ["help"] | [] => HELP.to_owned(),
        _ => format!("unknown command\n{HELP}"),
    }
}

fn status(relay: &Relay) -> String {
    let c = relay.config();
    let t = relay.totals();
    let l = &relay.load;
    let (keys, names, ranges) = relay.bans().counts();
    let mut s = String::new();
    let mbit = |b: u64| {
        if b == 0 {
            "unlimited".to_owned()
        } else {
            format!("{} Mbit/s", b / 125_000)
        }
    };
    let _ = writeln!(s, "domain        {}", c.domain);
    let _ = writeln!(
        s,
        "mode          {:?}{}",
        c.capacity.mode,
        if l.busy() {
            " (busy: refusing new tunnels and players)"
        } else {
            ""
        }
    );
    let _ = writeln!(
        s,
        "machine       {} cores, {} MiB",
        relay.machine.cores,
        relay.machine.memory >> 20
    );
    let _ = writeln!(
        s,
        "tunnels       {} / {}",
        relay.registry.len(),
        t.max_tunnels
    );
    let _ = writeln!(
        s,
        "players       {} / {} ({} per tunnel)",
        relay.players(),
        t.max_players,
        c.limits.tunnel.max_players
    );
    let _ = writeln!(s, "bandwidth     {} per direction", mbit(t.bandwidth));
    let _ = writeln!(
        s,
        "load          CPU {}%, memory {}%, {} kbit/s",
        l.cpu.load(Ordering::Relaxed) / 10,
        l.memory.load(Ordering::Relaxed) / 10,
        l.throughput.load(Ordering::Relaxed) / 125
    );
    let _ = writeln!(
        s,
        "names bound   {}",
        crate::limits::lock(&relay.names).len()
    );
    let _ = writeln!(
        s,
        "bans          {keys} keys, {names} names, {ranges} ranges"
    );
    let _ = write!(
        s,
        "certificate   sha256 {}",
        crate::relay::read(&relay.tls).1
    );
    s
}

fn relays(relay: &Relay) -> String {
    let c = &relay.cluster;
    if !c.enabled {
        return "cluster off: this relay is its own name registry".into();
    }
    let mut s = format!(
        "registry {}{}\n",
        if c.registry {
            "this relay".to_owned()
        } else {
            relay.config().cluster.registry.clone()
        },
        if c.connected() {
            ""
        } else {
            " (not reachable)"
        }
    );
    for p in c.relays() {
        let _ = writeln!(
            s,
            "{:<16} load {:>3}%  {}  players {}  ipv4 {}  ipv6 {}  dns {}",
            p.id,
            p.load / 10,
            if p.accepting {
                "accepting"
            } else {
                "full     "
            },
            p.players_port,
            p.ipv4.map_or("-".into(), |i| i.to_string()),
            p.ipv6.map_or("-".into(), |i| i.to_string()),
            if p.dns { "on" } else { "off" },
        );
    }
    s
}

fn tunnels(relay: &Relay) -> String {
    let mut all = relay.registry.all();
    all.sort_by(|a, b| a.name.cmp(&b.name));
    let mut s = format!("{} tunnels\n", all.len());
    for t in all {
        let _ = writeln!(
            s,
            "{:<32} players {:>3}  down {:>8} KiB  up {:>8} KiB  online {:>6} min  from {}  {}  key {}",
            t.name,
            t.players.load(Ordering::Relaxed),
            t.bytes_down.load(Ordering::Relaxed) >> 10,
            t.bytes_up.load(Ordering::Relaxed) >> 10,
            t.since.elapsed().as_secs() / 60,
            t.addr.ip(),
            t.software,
            crate::names::hex(&t.key),
        );
    }
    s
}

fn edit_bans(relay: &Relay, kind: &str, value: &str, add: bool) -> String {
    let mut file = relay.bans().file.clone();
    let value = value.trim().to_owned();
    let list = match kind {
        "key" if crate::names::parse_key(&value).is_some() => &mut file.keys,
        "name" => &mut file.names,
        "ip" if crate::limits::IpNet::parse(&value).is_some() => &mut file.ips,
        _ => {
            return "usage: ban|unban key <64 hex digits> | name <name> | ip <address or range>"
                .into();
        }
    };
    let value = if kind == "ip" {
        value
    } else {
        value.to_ascii_lowercase()
    };
    let had = list.iter().any(|v| v.eq_ignore_ascii_case(&value));
    if add == had {
        return format!(
            "{kind} {value} is {}banned already",
            if add { "" } else { "not " }
        );
    }
    if add {
        list.push(value.clone());
    } else {
        list.retain(|v| !v.eq_ignore_ascii_case(&value));
    }
    let path = relay.config().bans_file.clone();
    if let Err(e) = Bans::from_file(file).save(&path) {
        return format!("error: {e}");
    }
    match relay.reload_bans() {
        Ok(()) => format!("{} {kind} {value}", if add { "banned" } else { "unbanned" }),
        Err(e) => format!("error: {e}"),
    }
}

/// Keys `set` may not change while running.
const RESTART_KEYS: [&str; 6] = [
    "domain",
    "public-port",
    "state-dir",
    "listen",
    "tls",
    "bans-file",
];

fn set(relay: &Relay, key: &str, value: &str) -> String {
    if RESTART_KEYS
        .iter()
        .any(|k| key == *k || key.starts_with(&format!("{k}.")))
    {
        return format!("{key} takes effect after a restart: change it in relay.toml");
    }
    let current = relay.config();
    let mut doc = match current_toml(&current) {
        Ok(d) => d,
        Err(e) => return format!("error: {e}"),
    };
    let parsed: toml::Value = toml::from_str::<toml::Table>(&format!("v = {value}"))
        .ok()
        .and_then(|mut t| t.remove("v"))
        .unwrap_or_else(|| toml::Value::String(value.to_owned()));
    let mut table = &mut doc;
    let parts: Vec<&str> = key.split('.').collect();
    let Some((last, path)) = parts.split_last() else {
        return "usage: set <key> <value>".into();
    };
    for p in path {
        match table.get_mut(*p).and_then(toml::Value::as_table_mut) {
            Some(t) => table = t,
            None => return format!("unknown key {key}"),
        }
    }
    if !table.contains_key(*last) {
        return format!("unknown key {key}");
    }
    table.insert((*last).to_owned(), parsed);
    let text = match toml::to_string(&doc) {
        Ok(t) => t,
        Err(e) => return format!("error: {e}"),
    };
    match Config::parse(&text) {
        Ok(new) => {
            relay.set_config(new);
            format!("{key} = {value} (until restart; put it into relay.toml to keep it)")
        }
        Err(e) => format!("error: {e}"),
    }
}

/// The settings as a TOML table.
fn current_toml(config: &Config) -> Result<toml::Table, String> {
    toml::Table::try_from(config).map_err(|e| e.to_string())
}

/// Serves the admin socket.
#[cfg(unix)]
pub async fn serve(path: std::path::PathBuf, relay: Arc<Relay>) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let _ = std::fs::remove_file(&path);
    let listener = match tokio::net::UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            log::error!("admin socket {}: {e}", path.display());
            return;
        }
    };
    crate::tls::restrict(&path);
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            continue;
        };
        let relay = Arc::clone(&relay);
        tokio::spawn(async move {
            let (read, mut write) = socket.into_split();
            let mut line = String::new();
            let mut reader = BufReader::new(read.take(4096));
            let got = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                reader.read_line(&mut line),
            )
            .await;
            if !matches!(got, Ok(Ok(_))) {
                return;
            }
            log::info!("admin: {}", line.trim());
            let answer = run(&relay, line.trim()).await;
            let _ = write.write_all(answer.as_bytes()).await;
            let _ = write.write_all(b"\n").await;
            let _ = write.shutdown().await;
        });
    }
}

#[cfg(not(unix))]
pub async fn serve(path: std::path::PathBuf, _relay: Arc<Relay>) {
    log::warn!("admin socket {} needs a Unix system", path.display());
}

/// Sends a command to a running relay and returns its answer.
#[cfg(unix)]
pub fn send(path: &std::path::Path, line: &str) -> std::io::Result<String> {
    use std::io::{Read, Write};
    let mut s = std::os::unix::net::UnixStream::connect(path)?;
    s.write_all(line.as_bytes())?;
    s.write_all(b"\n")?;
    let mut out = String::new();
    s.read_to_string(&mut out)?;
    Ok(out)
}

/// Sends a command to a running relay and returns its answer.
#[cfg(not(unix))]
pub fn send(_path: &std::path::Path, _line: &str) -> std::io::Result<String> {
    Err(std::io::Error::other(
        "the admin socket needs a Unix system",
    ))
}
