//! Load test against a running relay: one tunnel (an echo server), many idle players, then
//! bulk throughput. Prints the relay's resident memory (Linux, `--pid`) at each step.
//!
//! ```text
//! cargo run --release --example loadtest -- --tunnels 127.0.0.1:25580 --players 127.0.0.1:25565 \
//!     --domain tunnel.example.org --fingerprint <sha256> --pid <relay pid> --idle 1000 \
//!     --streams 4 --mib 256
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test tool"
)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ring::signature::Ed25519KeyPair;
use soulshale_relay::client::{self, Verify};
use soulshale_relay::handshake;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct Args {
    tunnels: SocketAddr,
    players: SocketAddr,
    domain: String,
    fingerprint: String,
    pid: Option<u32>,
    idle: usize,
    streams: usize,
    mib: usize,
}

fn args() -> Args {
    let mut a = Args {
        tunnels: "127.0.0.1:25580".parse().unwrap(),
        players: "127.0.0.1:25565".parse().unwrap(),
        domain: "tunnel.example.org".into(),
        fingerprint: String::new(),
        pid: None,
        idle: 1000,
        streams: 4,
        mib: 256,
    };
    let v: Vec<String> = std::env::args().skip(1).collect();
    for pair in v.chunks(2) {
        let (k, val) = (pair[0].as_str(), pair.get(1).cloned().unwrap_or_default());
        match k {
            "--tunnels" => a.tunnels = val.parse().unwrap(),
            "--players" => a.players = val.parse().unwrap(),
            "--domain" => a.domain = val,
            "--fingerprint" => a.fingerprint = val,
            "--pid" => a.pid = val.parse().ok(),
            "--idle" => a.idle = val.parse().unwrap(),
            "--streams" => a.streams = val.parse().unwrap(),
            "--mib" => a.mib = val.parse().unwrap(),
            _ => panic!("unknown argument {k}"),
        }
    }
    a
}

fn rss(pid: Option<u32>) -> String {
    let Some(pid) = pid else { return "?".into() };
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .map_or("?".into(), |l| {
            l.trim_start_matches("VmRSS:").trim().to_owned()
        })
}

fn hs(host: &str) -> Vec<u8> {
    let mut body = vec![0];
    handshake::write_varint(&mut body, 775);
    handshake::write_len(&mut body, host.len());
    body.extend_from_slice(host.as_bytes());
    body.extend_from_slice(&25565u16.to_be_bytes());
    handshake::write_varint(&mut body, 2);
    let mut out = Vec::new();
    handshake::write_len(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

#[tokio::main]
async fn main() {
    let opts = args();
    println!("relay RSS at start: {}", rss(opts.pid));
    let key = Ed25519KeyPair::from_pkcs8(&client::generate_key().unwrap()).unwrap();
    let mut session = client::connect(
        opts.tunnels,
        &opts.domain,
        &key,
        "",
        &Verify::Fingerprint(opts.fingerprint.clone()),
    )
    .await
    .expect("tunnel");
    let host = session.address.clone();
    println!("tunnel online: {host}");
    let relay = session.relay;
    tokio::spawn(async move {
        while let Ok(token) = session.next().await {
            tokio::spawn(async move {
                let Ok((s, _)) = client::open_stream(relay, token).await else {
                    return;
                };
                let (mut r, mut w) = s.into_split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    println!("relay RSS with one tunnel: {}", rss(opts.pid));

    let first = hs(&host);
    let mut idle = Vec::with_capacity(opts.idle);
    let started = Instant::now();
    for _ in 0..opts.idle {
        let mut p = TcpStream::connect(opts.players).await.unwrap();
        p.write_all(&first).await.unwrap();
        let mut back = vec![0u8; first.len()];
        p.read_exact(&mut back).await.unwrap();
        idle.push(p);
    }
    println!(
        "{} players joined and echoed in {:.2} s",
        opts.idle,
        started.elapsed().as_secs_f64()
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    println!(
        "relay RSS with {} idle players: {}",
        opts.idle,
        rss(opts.pid)
    );

    let bytes = opts.mib << 20;
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..opts.streams {
        let first = first.clone();
        let players = opts.players;
        tasks.push(tokio::spawn(async move {
            let mut p = TcpStream::connect(players).await.unwrap();
            p.write_all(&first).await.unwrap();
            let mut back = vec![0u8; first.len()];
            p.read_exact(&mut back).await.unwrap();
            let (mut r, mut w) = p.into_split();
            let writer = tokio::spawn(async move {
                let chunk = vec![0x5a_u8; 64 * 1024];
                let mut left = bytes;
                while left > 0 {
                    let n = left.min(chunk.len());
                    w.write_all(&chunk[..n]).await.unwrap();
                    left -= n;
                }
                w
            });
            let mut buf = vec![0u8; 64 * 1024];
            let mut got = 0;
            while got < bytes {
                let n = r.read(&mut buf).await.unwrap();
                assert!(n > 0);
                got += n;
            }
            let _ = writer.await;
        }));
    }
    let mut peak = String::new();
    while !tasks.iter().all(tokio::task::JoinHandle::is_finished) {
        tokio::time::sleep(Duration::from_millis(250)).await;
        peak = rss(opts.pid);
    }
    for t in tasks {
        t.await.unwrap();
    }
    let secs = started.elapsed().as_secs_f64();
    #[allow(
        clippy::cast_precision_loss,
        reason = "a throughput figure for display; exact below 2^52 bytes"
    )]
    let total = (bytes * opts.streams) as f64;
    println!(
        "{} streams echoed {} MiB each through the relay in {secs:.2} s: {:.0} MiB/s per direction, {:.2} Gbit/s through the relay (both directions); RSS during transfer {peak}",
        opts.streams,
        opts.mib,
        total / secs / 1_048_576.0,
        total * 2.0 * 8.0 / secs / 1e9
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    println!("relay RSS after: {}", rss(opts.pid));
    drop(idle);
}
