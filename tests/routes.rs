//! A relay in front of a hosting panel: names from the panel's route table go straight to the
//! server's address, logins to a starting server wait for it, stopped servers answer.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests fail loudly")]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use soulshale_relay::{Config, Running, handshake};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const DOMAIN: &str = "play.test";
const TOKEN: &str = "gateway-test-token";

fn dir() -> std::path::PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "relay-routes-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A server that answers every connection with `ok` and the bytes of its first read.
async fn backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let mut answer = b"ok".to_vec();
                answer.extend_from_slice(&buf[..n]);
                let _ = s.write_all(&answer).await;
            });
        }
    });
    addr
}

/// A panel: version 1 has `beta` starting; version 2 (a second later) has it up.
async fn panel(backend: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                let text = String::from_utf8_lossy(&request).to_string();
                if !text.contains(&format!("Authorization: Bearer {TOKEN}")) {
                    let _ = s
                        .write_all(b"HTTP/1.1 401 No\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                let body = if text.starts_with("GET /api/gateway/routes?since=0 ") {
                    table(1, backend, "starting")
                } else if text.starts_with("GET /api/gateway/routes?since=1 ") {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    table(2, backend, "up")
                } else if text.starts_with("GET") {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                } else {
                    String::new()
                };
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(answer.as_bytes()).await;
            });
        }
    });
    addr
}

fn table(version: u64, backend: SocketAddr, beta: &str) -> String {
    format!(
        r#"{{"version":{version},"routes":[
            {{"name":"alpha","address":"{backend}","state":"up","epoch":1}},
            {{"name":"beta","address":"{backend}","state":"{beta}","epoch":4}},
            {{"name":"gamma","address":"{backend}","state":"stopped","epoch":2}}]}}"#
    )
}

async fn relay(panel: SocketAddr) -> Running {
    let d = dir();
    // SAFETY: tests of this file read the variable only; nothing else sets it.
    unsafe { std::env::set_var("SOULSHALE_RELAY_ROUTES_TOKEN", TOKEN) };
    let text = format!(
        "domain = \"{DOMAIN}\"\nstate-dir = \"{0}/state\"\nbans-file = \"{0}/bans.toml\"\n\
         [listen]\nplayers = \"127.0.0.1:0\"\ntunnels = \"127.0.0.1:0\"\nmetrics = \"\"\nadmin-socket = \"\"\n\
         [routes]\nenabled = true\npanel = \"http://{panel}\"\nhold-seconds = 10\n",
        d.display()
    );
    soulshale_relay::start(Config::parse(&text).unwrap(), None)
        .await
        .unwrap()
}

fn login(name: &str) -> Vec<u8> {
    let host = format!("{name}.{DOMAIN}");
    let mut body = vec![0];
    handshake::write_varint(&mut body, 770);
    handshake::write_varint(&mut body, host.len() as i32);
    body.extend_from_slice(host.as_bytes());
    body.extend_from_slice(&25565u16.to_be_bytes());
    handshake::write_varint(&mut body, 2);
    let mut frame = Vec::new();
    handshake::write_varint(&mut frame, body.len() as i32);
    frame.extend_from_slice(&body);
    frame
}

async fn join(relay: &Running, name: &str) -> Vec<u8> {
    let mut s = TcpStream::connect(relay.players).await.unwrap();
    s.write_all(&login(name)).await.unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut answer))
        .await
        .unwrap()
        .unwrap();
    answer
}

#[tokio::test]
async fn forwards_holds_and_refuses_by_the_route_table() {
    let backend = backend().await;
    let relay = relay(panel(backend).await).await;
    // Wait for the first table.
    for _ in 0..50 {
        if relay.relay.routes.get("alpha").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Up: straight to the server, the handshake unchanged (no PROXY header by default).
    let answer = join(&relay, "alpha").await;
    assert_eq!(&answer[..2], b"ok");
    assert_eq!(&answer[2..], &login("alpha")[..]);
    // Stopped: a message.
    let answer = String::from_utf8_lossy(&join(&relay, "gamma").await).to_string();
    assert!(answer.contains("stopped"), "{answer}");
    // Unknown: a message, nothing forwarded.
    let answer = String::from_utf8_lossy(&join(&relay, "delta").await).to_string();
    assert!(answer.contains("no server"), "{answer}");
    // Starting: the login waits until the panel reports it up, then goes through.
    let answer = join(&relay, "beta").await;
    assert_eq!(&answer[..2], b"ok", "{}", String::from_utf8_lossy(&answer));
}
