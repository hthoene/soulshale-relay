//! Forwards a player stream both ways: on Linux with `splice` through a pipe (the bytes never
//! enter user space), elsewhere through a small buffer. Shaped by the tunnel's and the relay's
//! bandwidth, closed when idle, when a side stops taking data or when the tunnel closes.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use crate::limits::{self, Bandwidth};
use crate::relay::{Relay, Tunnel};

/// Bytes moved per step at most.
const CHUNK: u64 = 32 * 1024;

/// One direction's accounting.
struct Way<'a> {
    tunnel_bw: &'a Bandwidth,
    global_bw: &'a Bandwidth,
    tunnel_bytes: &'a AtomicU64,
    relay_bytes: &'a AtomicU64,
    activity: &'a AtomicU64,
    start: Instant,
    write_timeout: Duration,
}

/// Milliseconds of `d`, saturating (a u64 of milliseconds spans 584 million years).
fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

impl Way<'_> {
    fn moved(&self, n: u64) {
        self.tunnel_bytes.fetch_add(n, Ordering::Relaxed);
        self.relay_bytes.fetch_add(n, Ordering::Relaxed);
        self.activity
            .store(millis(self.start.elapsed()), Ordering::Relaxed);
    }
}

/// Forwards between `player` and `server` until both sides are done or the stream is closed.
pub async fn pump(player: TcpStream, server: TcpStream, tunnel: &Arc<Tunnel>, relay: &Arc<Relay>) {
    let config = relay.config();
    let idle = Duration::from_secs(config.timeouts.idle);
    let activity = AtomicU64::new(0);
    let start = Instant::now();
    let way = |down: bool| Way {
        tunnel_bw: if down { &tunnel.down } else { &tunnel.up },
        global_bw: if down {
            &relay.global_down
        } else {
            &relay.global_up
        },
        tunnel_bytes: if down {
            &tunnel.bytes_down
        } else {
            &tunnel.bytes_up
        },
        relay_bytes: if down {
            &relay.metrics.bytes_down
        } else {
            &relay.metrics.bytes_up
        },
        activity: &activity,
        start,
        write_timeout: Duration::from_secs(config.timeouts.write),
    };
    let (up_way, down_way) = (way(false), way(true));
    let up = one_way(&player, &server, &up_way);
    let down = one_way(&server, &player, &down_way);
    tokio::pin!(up, down);
    let (mut up_done, mut down_done) = (false, false);
    let mut closed = tunnel.closed.subscribe();
    let mut shutdown = relay.shutdown.subscribe();
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    while !(up_done && down_done) {
        tokio::select! {
            r = &mut up, if !up_done => {
                up_done = true;
                if r.is_err() { break; }
            }
            r = &mut down, if !down_done => {
                down_done = true;
                if r.is_err() { break; }
            }
            _ = tick.tick() => {
                let last = Duration::from_millis(activity.load(Ordering::Relaxed));
                if start.elapsed().saturating_sub(last) > idle {
                    break;
                }
            }
            _ = closed.changed() => break,
            _ = shutdown.changed() => break,
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use tokio::io::Interest;
    use tokio::net::TcpStream;

    use super::{CHUNK, Way, limits};

    fn pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid array of two descriptors for pipe2 to fill.
        let r = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: pipe2 succeeded, both descriptors are open and owned by nobody else.
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }

    fn splice(from: RawFd, to: RawFd, len: u64) -> std::io::Result<usize> {
        // SAFETY: both descriptors are open for the call; null offsets use the file positions.
        let n = unsafe {
            libc::splice(
                from,
                std::ptr::null_mut(),
                to,
                std::ptr::null_mut(),
                usize::try_from(len).unwrap_or(usize::MAX),
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        };
        usize::try_from(n).map_err(|_| std::io::Error::last_os_error())
    }

    fn shutdown_write(s: &TcpStream) {
        // SAFETY: the descriptor belongs to `s`, which outlives the call.
        unsafe {
            libc::shutdown(s.as_raw_fd(), libc::SHUT_WR);
        }
    }

    /// Moves bytes from `src` to `dst` until `src` ends.
    pub(super) async fn one_way(
        src: &TcpStream,
        dst: &TcpStream,
        way: &Way<'_>,
    ) -> std::io::Result<()> {
        let (pipe_r, pipe_w) = pipe()?;
        loop {
            src.readable().await?;
            let grant = limits::grant(way.tunnel_bw, way.global_bw, CHUNK).await;
            let read = src.try_io(Interest::READABLE, || {
                splice(src.as_raw_fd(), pipe_w.as_raw_fd(), grant)
            });
            let n = match read {
                Ok(n) => n as u64,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    limits::give_back(way.tunnel_bw, way.global_bw, grant);
                    continue;
                }
                Err(e) => {
                    limits::give_back(way.tunnel_bw, way.global_bw, grant);
                    return Err(e);
                }
            };
            limits::give_back(way.tunnel_bw, way.global_bw, grant - n);
            if n == 0 {
                shutdown_write(dst);
                return Ok(());
            }
            way.moved(n);
            let mut left = n;
            while left > 0 {
                tokio::time::timeout(way.write_timeout, dst.writable())
                    .await
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
                match dst.try_io(Interest::WRITABLE, || {
                    splice(pipe_r.as_raw_fd(), dst.as_raw_fd(), left)
                }) {
                    Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                    Ok(m) => left -= m as u64,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use tokio::net::TcpStream;

    use super::{CHUNK, Way, limits};

    /// Moves bytes from `src` to `dst` until `src` ends.
    pub(super) async fn one_way(
        src: &TcpStream,
        dst: &TcpStream,
        way: &Way<'_>,
    ) -> std::io::Result<()> {
        let mut buf = vec![0u8; CHUNK as usize];
        loop {
            src.readable().await?;
            let grant = limits::grant(way.tunnel_bw, way.global_bw, CHUNK).await;
            let n = match src.try_read(&mut buf[..grant as usize]) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    limits::give_back(way.tunnel_bw, way.global_bw, grant);
                    continue;
                }
                Err(e) => return Err(e),
            };
            limits::give_back(way.tunnel_bw, way.global_bw, grant - n as u64);
            if n == 0 {
                return Ok(());
            }
            way.moved(n as u64);
            let mut data = &buf[..n];
            while !data.is_empty() {
                tokio::time::timeout(way.write_timeout, dst.writable())
                    .await
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
                match dst.try_write(data) {
                    Ok(m) => data = &data[m..],
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

use imp::one_way;
