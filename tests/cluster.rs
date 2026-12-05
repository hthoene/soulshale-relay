//! Two relays as one cluster, name rules, the name check and the DNS responder.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests fail loudly")]

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ring::signature::Ed25519KeyPair;
use soulshale_relay::client::{self, Session, Verify};
use soulshale_relay::handshake;
use soulshale_relay::proto::Refusal;
use soulshale_relay::{Config, Running, admin, dns};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

const DOMAIN: &str = "relay.test";
const SECRET: &str = "a-test-secret-of-at-least-32-characters";

fn dir() -> std::path::PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "relay-cluster-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn free_port(ip: &str) -> u16 {
    std::net::TcpListener::bind((ip, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn relay(ip: &str, extra: &str) -> Running {
    let d = dir();
    let port = free_port(ip);
    let text = format!(
        "domain = \"{DOMAIN}\"\nstate-dir = \"{0}/state\"\nbans-file = \"{0}/bans.toml\"\npublic-port = {port}\n\
         {extra}\n\
         [listen]\nplayers = \"{ip}:{port}\"\ntunnels = \"{ip}:0\"\nmetrics = \"\"\nadmin-socket = \"\"\n\
         [limits.ip]\nconnections-per-second = 1000.0\nconnections-burst = 1000\nmax-connections = 1000\n\
         tunnel-connections-per-second = 1000.0\ntunnel-connections-burst = 1000\nregistrations-per-hour = 100\n\
         max-tunnels = 100\n",
        d.display()
    );
    let config = Config::parse(&text).unwrap();
    soulshale_relay::start(config, None).await.unwrap()
}

fn cluster(id: &str, ip: &str, registry: &str) -> String {
    format!(
        "[cluster]\nenabled = true\nid = \"{id}\"\nregistry = \"{registry}\"\nsecret = \"{SECRET}\"\npublic-ipv4 = \"{ip}\"\n\
         [dns]\nlisten = \"{ip}:0\"\n"
    )
}

fn key() -> Ed25519KeyPair {
    Ed25519KeyPair::from_pkcs8(&client::generate_key().unwrap()).unwrap()
}

async fn connect(r: &Running, key: &Ed25519KeyPair, name: &str) -> Result<Session, client::Error> {
    let fp = soulshale_relay::relay::read(&r.relay.tls).1;
    client::connect(r.tunnels, DOMAIN, key, name, &Verify::Fingerprint(fp)).await
}

/// A fake server that echoes joins and reports each player's address.
fn serve(mut session: Session) -> tokio::sync::mpsc::Receiver<SocketAddr> {
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    tokio::spawn(async move {
        while let Ok(token) = session.next().await {
            let relay = session.relay;
            let tx = tx.clone();
            tokio::spawn(async move {
                let (mut s, player) = client::open_stream(relay, token).await.unwrap();
                let _ = tx.send(player).await;
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    rx
}

fn hs(host: &str, intent: i32) -> Vec<u8> {
    let mut body = vec![0];
    handshake::write_varint(&mut body, 775);
    handshake::write_varint(&mut body, host.len() as i32);
    body.extend_from_slice(host.as_bytes());
    body.extend_from_slice(&25565u16.to_be_bytes());
    handshake::write_varint(&mut body, intent);
    let mut out = Vec::new();
    handshake::write_varint(&mut out, body.len() as i32);
    out.extend_from_slice(&body);
    out
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..100 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn dns_query(server: SocketAddr, name: &str, qtype: u16) -> (u8, Vec<IpAddr>) {
    let s = tokio::net::UdpSocket::bind("127.0.0.3:0").await.unwrap();
    s.send_to(&dns::query(name, qtype), server).await.unwrap();
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), s.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    dns::addresses(&buf[..n])
}

#[tokio::test]
async fn two_relays_share_names_locations_and_players() {
    let a = relay("127.0.0.1", &cluster("a", "127.0.0.1", "")).await;
    let b = relay(
        "127.0.0.2",
        &cluster("b", "127.0.0.2", &a.tunnels.to_string()),
    )
    .await;
    until("the member to sync", || {
        b.relay.cluster.synced.load(Ordering::Relaxed) && a.relay.cluster.relays().len() == 2
    })
    .await;
    assert_eq!(b.relay.cluster.relays().len(), 2);

    // Names are unique over both relays, generated names the same on each.
    let owner = key();
    let castle = connect(&b, &owner, "castle").await.unwrap();
    assert!(castle.address.starts_with(&format!("castle.{DOMAIN}:")));
    let other = key();
    assert!(matches!(
        connect(&a, &other, "castle").await,
        Err(client::Error::Refused(Refusal::NameTaken, _))
    ));
    let generated = connect(&a, &other, "").await.unwrap().name;
    assert!(soulshale_relay::words::looks_generated(&generated));
    assert_eq!(connect(&b, &other, "").await.unwrap().name, generated);

    // A player at the wrong relay is passed on, with the player's address.
    let mut players = serve(castle);
    until("the location", || {
        a.relay.cluster.location("castle").as_deref() == Some("b")
    })
    .await;
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.3:0".parse().unwrap()).unwrap();
    let mut p = socket.connect(a.players).await.unwrap();
    let mut first = hs(&format!("castle.{DOMAIN}"), 2);
    first.extend_from_slice(b"login start");
    p.write_all(&first).await.unwrap();
    let mut back = vec![0u8; first.len()];
    tokio::time::timeout(Duration::from_secs(5), p.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, first);
    let player = players.recv().await.unwrap();
    assert_eq!(player.ip().to_string(), "127.0.0.3");
    assert_eq!(a.relay.metrics.forwarded.load(Ordering::Relaxed), 1);

    // DNS: the tunnel's address leads to the relay it is on; the domain lists both relays.
    let dns_a = a.dns.unwrap();
    let (rcode, ips) = dns_query(dns_a, &format!("Castle.{DOMAIN}"), 1).await;
    assert_eq!(
        (rcode, ips),
        (0, vec!["127.0.0.2".parse::<IpAddr>().unwrap()])
    );
    let (_, ips) = dns_query(dns_a, DOMAIN, 1).await;
    assert_eq!(ips.len(), 2);
    let (rcode, _) = dns_query(dns_a, &format!("nobody.{DOMAIN}"), 1).await;
    assert_eq!(rcode, 3);
    let (rcode, _) = dns_query(dns_a, "example.org", 1).await;
    assert_eq!(rcode, 5);

    // Probes name the relay and its load.
    let probe = client::probe(b.tunnels).await.unwrap();
    assert_eq!(probe.id, "b");
    assert!(probe.accepting);

    // Withdrawing a name on the member goes through the registry and closes the tunnel.
    let answer = admin::run(&b.relay, "revoke castle").await;
    assert!(answer.starts_with("revoked"), "{answer}");
    until("the tunnel to close", || {
        b.relay.registry.get("castle").is_none()
    })
    .await;
    assert!(matches!(
        connect(&a, &owner, "castle").await,
        Err(client::Error::Refused(Refusal::NameInvalid, _))
    ));
    // Renamed by the operator, the server keeps the new name when it asks for the old one.
    connect(&a, &owner, "keep").await.unwrap();
    assert!(
        admin::run(&a.relay, "rename keep fortress")
            .await
            .starts_with("renamed")
    );
    until("the copy", || {
        soulshale_relay::limits::lock(&b.relay.names)
            .owner("fortress")
            .is_some()
    })
    .await;
    assert_eq!(connect(&b, &owner, "keep").await.unwrap().name, "fortress");
}

#[tokio::test]
async fn a_member_without_its_registry_keeps_known_names_only() {
    let a = relay("127.0.0.1", &cluster("a", "127.0.0.1", "")).await;
    let b = relay(
        "127.0.0.2",
        &cluster("b", "127.0.0.2", &a.tunnels.to_string()),
    )
    .await;
    until("the member to sync", || {
        b.relay.cluster.synced.load(Ordering::Relaxed)
    })
    .await;
    let known = key();
    let name = connect(&b, &known, "").await.unwrap().name;
    // The registry goes away.
    a.relay.shutdown.send_replace(true);
    let dead = relay("127.0.0.2", &cluster("c", "127.0.0.2", "127.0.0.1:1")).await;
    until("no registry", || !dead.relay.cluster.connected()).await;
    assert!(matches!(
        connect(&dead, &key(), "").await,
        Err(client::Error::Refused(Refusal::Unavailable, _))
    ));
    assert!(!client::probe(dead.tunnels).await.unwrap().accepting);
    // b still has its copy.
    assert_eq!(
        soulshale_relay::limits::lock(&b.relay.names).name_of(
            ring::signature::KeyPair::public_key(&known)
                .as_ref()
                .first_chunk::<32>()
                .unwrap()
        ),
        Some(name.as_str())
    );
}

#[tokio::test]
async fn own_names_can_be_off_and_lists_refuse_bad_ones() {
    let r = relay("127.0.0.1", "[names]\ncustom = false\n").await;
    assert!(matches!(
        connect(&r, &key(), "castle").await,
        Err(client::Error::Refused(Refusal::NamesOff, _))
    ));
    assert!(connect(&r, &key(), "").await.is_ok());

    let r = relay("127.0.0.1", "").await;
    for bad in ["fuuck-this", "sh1t", "the-admin", "mojang-support"] {
        assert!(
            matches!(
                connect(&r, &key(), bad).await,
                Err(client::Error::Refused(Refusal::NameInvalid, _))
            ),
            "{bad}"
        );
    }
    assert!(connect(&r, &key(), "classic-castle").await.is_ok());
}

#[tokio::test]
async fn the_check_service_decides_and_fails_as_configured() {
    // A tiny HTTP service: refuses names containing "bad".
    let service = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/check", service.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut s, _) = service.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap();
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let allow = !text.contains("bad");
                let body = format!("{{\"allow\": {allow}}}");
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    let r = relay(
        "127.0.0.1",
        &format!("[names.check]\nservice = \"http\"\nurl = \"{url}\"\n"),
    )
    .await;
    assert!(matches!(
        connect(&r, &key(), "badger-bad").await,
        Err(client::Error::Refused(Refusal::NameInvalid, _))
    ));
    assert!(connect(&r, &key(), "goodname").await.is_ok());

    // Unreachable and fail-closed: retry later.
    let r = relay(
        "127.0.0.1",
        "[names.check]\nservice = \"http\"\nurl = \"http://127.0.0.1:1/\"\non-error = \"deny\"\n",
    )
    .await;
    assert!(matches!(
        connect(&r, &key(), "somename").await,
        Err(client::Error::Refused(Refusal::Unavailable, _))
    ));
    // Fail-open: the lists alone decide.
    let r = relay(
        "127.0.0.1",
        "[names.check]\nservice = \"http\"\nurl = \"http://127.0.0.1:1/\"\n",
    )
    .await;
    assert!(connect(&r, &key(), "somename").await.is_ok());
}

#[tokio::test]
async fn the_dashboard_wants_a_login() {
    let r = relay(
        "127.0.0.1",
        "[dashboard]\nenabled = true\nlisten = \"127.0.0.1:0\"\npassword = \"letmein\"\n",
    )
    .await;
    let d = r.dashboard.unwrap();
    let get = |path: &str, extra: &str, body: &str| {
        let req = format!(
            "{} {path} HTTP/1.1\r\nHost: x\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            if body.is_empty() { "GET" } else { "POST" },
            body.len()
        );
        async move {
            let mut s = TcpStream::connect(d).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        }
    };
    assert!(get("/", "", "").await.starts_with("HTTP/1.1 200"));
    assert!(get("/api/stats", "", "").await.starts_with("HTTP/1.1 401"));
    let wrong = get("/api/login", "X-Relay: 1\r\n", r#"{"password":"nope"}"#).await;
    assert!(wrong.starts_with("HTTP/1.1 403"));
    let ok = get("/api/login", "X-Relay: 1\r\n", r#"{"password":"letmein"}"#).await;
    let cookie = ok
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .and_then(|c| c.split(';').next())
        .unwrap()
        .to_owned();
    let stats = get("/api/stats", &format!("Cookie: {cookie}\r\n"), "").await;
    assert!(stats.starts_with("HTTP/1.1 200"), "{stats}");
    assert!(stats.contains("\"domain\":\"relay.test\""));
    // Actions need the custom header too.
    let action = r#"{"command":"kick","args":["nobody"]}"#;
    let no_header = get("/api/action", &format!("Cookie: {cookie}\r\n"), action).await;
    assert!(no_header.starts_with("HTTP/1.1 404"));
    let done = get(
        "/api/action",
        &format!("Cookie: {cookie}\r\nX-Relay: 1\r\n"),
        action,
    )
    .await;
    assert!(done.contains("no tunnel nobody"), "{done}");
}
