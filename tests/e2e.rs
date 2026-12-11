//! End to end: a relay, servers connected with the reference client, players joining.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests fail loudly")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ring::signature::Ed25519KeyPair;
use soulshale_relay::client::{self, Session, Verify};
use soulshale_relay::handshake::{self, Parse};
use soulshale_relay::proto::Refusal;
use soulshale_relay::{Config, Running, admin};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const DOMAIN: &str = "relay.test";

fn dir() -> std::path::PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "relay-e2e-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn relay(extra: &str) -> Running {
    let d = dir();
    let text = format!(
        "domain = \"{DOMAIN}\"\nstate-dir = \"{0}/state\"\nbans-file = \"{0}/bans.toml\"\n\
         [listen]\nplayers = \"127.0.0.1:0\"\ntunnels = \"127.0.0.1:0\"\nmetrics = \"127.0.0.1:0\"\n\
         admin-socket = \"\"\n\
         [limits.ip]\nconnections-per-second = 1000.0\nconnections-burst = 1000\nmax-connections = 1000\n\
         tunnel-connections-per-second = 1000.0\ntunnel-connections-burst = 1000\nregistrations-per-hour = 100\n\
         max-tunnels = 100\n{extra}",
        d.display()
    );
    let config = Config::parse(&text).unwrap();
    soulshale_relay::start(config, None).await.unwrap()
}

fn key() -> Ed25519KeyPair {
    Ed25519KeyPair::from_pkcs8(&client::generate_key().unwrap()).unwrap()
}

async fn connect(r: &Running, key: &Ed25519KeyPair, name: &str) -> Result<Session, client::Error> {
    let fp = soulshale_relay::relay::read(&r.relay.tls).1;
    client::connect(r.tunnels, DOMAIN, key, name, &Verify::Fingerprint(fp)).await
}

/// A fake server: echoes joins (after reporting the player's address), answers status.
fn serve(mut session: Session) -> (Arc<AtomicUsize>, tokio::sync::mpsc::Receiver<SocketAddr>) {
    let statuses = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let count = Arc::clone(&statuses);
    tokio::spawn(async move {
        while let Ok(token) = session.next().await {
            let relay = session.relay;
            let count = Arc::clone(&count);
            let tx = tx.clone();
            tokio::spawn(async move {
                let (mut s, player) = client::open_stream(relay, token).await.unwrap();
                let _ = tx.send(player).await;
                let mut buf = vec![0u8; 2048];
                let mut n = 0;
                loop {
                    let read = s.read(&mut buf[n..]).await.unwrap();
                    if read == 0 {
                        return;
                    }
                    n += read;
                    if let Parse::Done(h, used) = handshake::parse(&buf[..n]) {
                        if h.intent == handshake::Intent::Status {
                            count.fetch_add(1, Ordering::Relaxed);
                            while n < used + 2 {
                                n += s.read(&mut buf[n..]).await.unwrap();
                            }
                            assert_eq!(&buf[used..used + 2], &[1, 0]);
                            let answer = handshake::string_packet("{\"description\":\"hi\"}");
                            s.write_all(&answer).await.unwrap();
                            return;
                        }
                        s.write_all(&buf[..n]).await.unwrap();
                        let (mut r, mut w) = s.split();
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                        return;
                    }
                }
            });
        }
    });
    (statuses, rx)
}

fn hs(host: &str, intent: i32) -> Vec<u8> {
    let mut body = vec![0];
    handshake::write_varint(&mut body, 775);
    handshake::write_len(&mut body, host.len());
    body.extend_from_slice(host.as_bytes());
    body.extend_from_slice(&25565u16.to_be_bytes());
    handshake::write_varint(&mut body, intent);
    let mut out = Vec::new();
    handshake::write_len(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

/// Reads until the peer closes (or 3 s pass); returns what came.
async fn read_all(s: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    out
}

#[tokio::test]
async fn a_player_joins_through_the_tunnel() {
    let r = relay("").await;
    let k = key();
    let session = connect(&r, &k, "").await.unwrap();
    assert_eq!(session.address, format!("{}.{DOMAIN}", session.name));
    let name = session.name.clone();
    let (_, mut players) = serve(session);
    let mut p = TcpStream::connect(r.players).await.unwrap();
    let mut first = hs(&format!("{}.{DOMAIN}", name.to_uppercase()), 2);
    first.extend_from_slice(b"login start");
    p.write_all(&first).await.unwrap();
    let mut back = vec![0u8; first.len()];
    p.read_exact(&mut back).await.unwrap();
    assert_eq!(back, first);
    let big = vec![7u8; 1 << 20];
    let (mut rd, mut wr) = p.into_split();
    let writer = tokio::spawn(async move {
        wr.write_all(&big).await.unwrap();
        wr
    });
    let mut got = vec![0u8; 1 << 20];
    rd.read_exact(&mut got).await.unwrap();
    assert!(got.iter().all(|&b| b == 7));
    let _ = writer.await;
    let player = players.recv().await.unwrap();
    assert_eq!(player.ip(), std::net::Ipv4Addr::LOCALHOST);
    assert_eq!(r.relay.players(), 1);
    // The same key gets the same name again.
    let again = connect(&r, &k, "").await.unwrap();
    assert_eq!(again.name, name);
}

#[tokio::test]
async fn pings_are_answered_from_the_cache() {
    let r = relay("").await;
    let session = connect(&r, &key(), "castle").await.unwrap();
    assert_eq!(session.address, format!("castle.{DOMAIN}"));
    let (statuses, _) = serve(session);
    for _ in 0..3 {
        let mut p = TcpStream::connect(r.players).await.unwrap();
        let mut req = hs("castle.relay.test", 1);
        req.extend_from_slice(&[1, 0]);
        p.write_all(&req).await.unwrap();
        let answer = handshake::string_packet("{\"description\":\"hi\"}");
        let mut got = vec![0u8; answer.len()];
        p.read_exact(&mut got).await.unwrap();
        assert_eq!(got, answer);
        let ping = [9, 1, 1, 2, 3, 4, 5, 6, 7, 8];
        p.write_all(&ping).await.unwrap();
        let mut echo = [0u8; 10];
        p.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, ping);
    }
    assert_eq!(statuses.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn everything_but_a_handshake_to_a_tunnel_is_dropped() {
    let r = relay("[timeouts]\nhandshake = 1\n").await;
    let session = connect(&r, &key(), "castle").await.unwrap();
    let _keep = serve(session);
    let cases: Vec<Vec<u8>> = vec![
        hs("other.relay.test", 2),
        hs("castle.example.org", 2),
        hs("relay.test", 2),
        b"GET / HTTP/1.1\r\nHost: castle.relay.test\r\n\r\n".to_vec(),
        vec![0xfe, 0x01, 0xfa],
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03".to_vec(),
        vec![0xff; 600],
        Vec::new(),
        hs("castle.relay.test", 2)[..5].to_vec(),
    ];
    for case in cases {
        let mut p = TcpStream::connect(r.players).await.unwrap();
        p.write_all(&case).await.unwrap();
        let started = std::time::Instant::now();
        assert!(read_all(&mut p).await.is_empty(), "{case:?}");
        assert!(started.elapsed() < Duration::from_millis(2500));
    }
}

#[tokio::test]
async fn handshake_floods_are_cut_off_before_they_cost() {
    let r = relay("[limits.global]\nmax-pending = 5\n[timeouts]\nhandshake = 1\n").await;
    let mut idle = Vec::new();
    for _ in 0..5 {
        idle.push(TcpStream::connect(r.players).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Over the cap: closed at once.
    let mut extra = TcpStream::connect(r.players).await.unwrap();
    let started = std::time::Instant::now();
    assert_eq!(read_all(&mut extra).await, Vec::<u8>::new());
    assert!(started.elapsed() < Duration::from_millis(500));
    // The silent ones are closed after the handshake timeout.
    for mut s in idle {
        assert_eq!(read_all(&mut s).await, Vec::<u8>::new());
    }
    let dropped: u64 = r.relay.metrics.drops().map(|(_, v)| v).sum();
    assert!(dropped >= 6, "{dropped}");
}

#[tokio::test]
async fn per_address_limits() {
    let r = relay("").await;
    admin::run(&r.relay, "set limits.ip.max-connections 2").await;
    let mut open = Vec::new();
    for _ in 0..2 {
        open.push(TcpStream::connect(r.players).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut third = TcpStream::connect(r.players).await.unwrap();
    assert_eq!(read_all(&mut third).await, Vec::<u8>::new());
}

#[tokio::test]
async fn full_tunnels_and_relays_say_so() {
    let r = relay("[limits.tunnel]\nmax-players = 1\n").await;
    let session = connect(&r, &key(), "castle").await.unwrap();
    let _keep = serve(session);
    let mut first = TcpStream::connect(r.players).await.unwrap();
    first.write_all(&hs("castle.relay.test", 2)).await.unwrap();
    let mut echo = vec![0u8; hs("castle.relay.test", 2).len()];
    first.read_exact(&mut echo).await.unwrap();
    let mut second = TcpStream::connect(r.players).await.unwrap();
    second.write_all(&hs("castle.relay.test", 2)).await.unwrap();
    let got = read_all(&mut second).await;
    assert!(String::from_utf8_lossy(&got).contains("This server is full"));
    admin::run(&r.relay, "set capacity.mode manual").await;
    admin::run(&r.relay, "set capacity.max-players 0").await;
    admin::run(&r.relay, "set limits.tunnel.max-players 10").await;
    let mut third = TcpStream::connect(r.players).await.unwrap();
    third.write_all(&hs("castle.relay.test", 2)).await.unwrap();
    let got = read_all(&mut third).await;
    assert!(String::from_utf8_lossy(&got).contains("relay is full"));
    admin::run(&r.relay, "set capacity.max-tunnels 1").await;
    assert!(matches!(
        connect(&r, &key(), "").await,
        Err(client::Error::Refused(Refusal::Full, _))
    ));
}

#[tokio::test]
async fn names_bans_and_kicks() {
    let r = relay("").await;
    let owner = key();
    let mut first = connect(&r, &owner, "castle").await.unwrap();
    assert!(matches!(
        connect(&r, &key(), "castle").await,
        Err(client::Error::Refused(Refusal::NameTaken, _))
    ));
    for bad in ["www", "a", "UPPER_case", "-dash"] {
        assert!(
            matches!(
                connect(&r, &key(), bad).await,
                Err(client::Error::Refused(Refusal::NameInvalid, _))
            ),
            "{bad}"
        );
    }
    assert!(
        admin::run(&r.relay, "kick castle")
            .await
            .starts_with("closed")
    );
    assert!(matches!(
        first.next().await,
        Err(Some((Refusal::Kicked, _)))
    ));
    // The name stays with its key; another key is banned by its key.
    let _back = connect(&r, &owner, "").await.unwrap();
    assert_eq!(
        r.relay.registry.get("castle").map(|t| t.key),
        Some(
            *ring::signature::KeyPair::public_key(&owner)
                .as_ref()
                .first_chunk::<32>()
                .unwrap()
        )
    );
    let evil = key();
    let hex = soulshale_relay::names::hex(ring::signature::KeyPair::public_key(&evil).as_ref());
    assert!(
        admin::run(&r.relay, &format!("ban key {hex}"))
            .await
            .starts_with("banned")
    );
    assert!(matches!(
        connect(&r, &evil, "").await,
        Err(client::Error::Refused(Refusal::Banned, _))
    ));
    assert!(
        admin::run(&r.relay, &format!("unban key {hex}"))
            .await
            .starts_with("unbanned")
    );
    assert!(connect(&r, &evil, "").await.is_ok());
    assert!(
        admin::run(&r.relay, "status")
            .await
            .contains("tunnels       2")
    );
}

#[tokio::test]
async fn registrations_per_address_are_limited() {
    let r = relay("").await;
    admin::run(&r.relay, "set limits.ip.registrations-per-hour 2").await;
    assert!(connect(&r, &key(), "").await.is_ok());
    assert!(connect(&r, &key(), "").await.is_ok());
    assert!(matches!(
        connect(&r, &key(), "").await,
        Err(client::Error::Refused(Refusal::RateLimited, _))
    ));
}

#[tokio::test]
async fn the_tunnel_port_wants_tls_or_a_known_token() {
    let r = relay("").await;
    for junk in [
        b"SSRSTRM1aaaaaaaaaaaaaaaa".to_vec(),
        b"hello".to_vec(),
        vec![0x16, 3, 1, 0, 5, 1, 2, 3, 4, 5],
    ] {
        let mut s = TcpStream::connect(r.tunnels).await.unwrap();
        s.write_all(&junk).await.unwrap();
        assert_eq!(read_all(&mut s).await, Vec::<u8>::new());
    }
    // Wrong certificate pin.
    let wrong = client::connect(
        r.tunnels,
        DOMAIN,
        &key(),
        "",
        &Verify::Fingerprint("00".repeat(32)),
    )
    .await;
    assert!(matches!(wrong, Err(client::Error::Io(_))));
}

#[tokio::test]
async fn metrics_are_counts_only() {
    let r = relay("").await;
    let mut s = TcpStream::connect(r.metrics.unwrap()).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").await.unwrap();
    let text = String::from_utf8(read_all(&mut s).await).unwrap();
    assert!(text.starts_with("HTTP/1.1 200"));
    assert!(text.contains("soulshale_relay_tunnels 0"));
    assert!(text.contains("soulshale_relay_dropped_total{reason=\"unknown_tunnel\"}"));
}
