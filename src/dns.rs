//! An authoritative DNS responder for the relay's domain (`dns.listen`), so a tunnel's address
//! always leads to the relay it is online on, also after the server moved to another relay.
//!
//! Answers (UDP, class IN):
//! - `<domain>` A/AAAA: every relay of the cluster (servers pick the best of them); NS: the
//!   relays that answer DNS (`<id>.ns.<domain>`); SOA.
//! - `<name>.<domain>` A/AAAA: the relay the tunnel is online on; a known name that is
//!   offline gets this relay; an unknown name NXDOMAIN.
//! - `<id>.ns.<domain>` A/AAAA: that relay (the name server names).
//! - Anything else under the domain NXDOMAIN, outside it REFUSED. No recursion, answers are
//!   small (at most twelve records) and every address has a query rate limit.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use tokio::net::UdpSocket;

use crate::cluster::PeerInfo;
use crate::limits::{IpKey, IpTable, TokenBucket};
use crate::relay::Relay;

const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_SOA: u16 = 6;
const TYPE_AAAA: u16 = 28;
const TYPE_ANY: u16 = 255;
const MAX_RECORDS: usize = 12;

const NOERROR: u8 = 0;
const NXDOMAIN: u8 = 3;
const NOTIMP: u8 = 4;
const REFUSED: u8 = 5;

/// Serves queries until the socket fails.
pub async fn serve(socket: UdpSocket, relay: Arc<Relay>) {
    let config = relay.config();
    let qps = config.dns.queries_per_second.max(1.0);
    let limits: IpTable<TokenBucket> = IpTable::new(config.limits.ip.table_size);
    let mut buf = [0u8; 1500];
    let mut round = 0u32;
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        round = round.wrapping_add(1);
        if round.is_multiple_of(4096) {
            let now = Instant::now();
            limits.retain(|b| !b.is_full(now));
        }
        let allowed = limits
            .with(
                IpKey::new(from.ip(), config.limits.ip.ipv6_prefix),
                || TokenBucket::new(qps, qps * 2.0),
                |b| b.try_take(1.0, Instant::now()),
            )
            .unwrap_or(false);
        if !allowed {
            continue;
        }
        if let Some(answer) = buf.get(..n).and_then(|q| answer(&relay, q)) {
            let _ = socket.send_to(&answer, from).await;
        }
    }
}

/// Binds the configured address, if any.
pub async fn bind(relay: &Relay) -> Result<Option<UdpSocket>, String> {
    let listen = relay.config().dns.listen.clone();
    if listen.is_empty() {
        return Ok(None);
    }
    let addr: SocketAddr = listen.parse().map_err(|e| format!("dns.listen: {e}"))?;
    UdpSocket::bind(addr)
        .await
        .map(Some)
        .map_err(|e| format!("dns.listen {addr}: {e}"))
}

/// A parsed question.
struct Question {
    /// Lowercase name without the trailing dot.
    name: String,
    qtype: u16,
    class: u16,
    /// End of the question in the query.
    end: usize,
}

fn parse_question(q: &[u8]) -> Option<Question> {
    let mut at = 12;
    let mut name = String::new();
    loop {
        let len = usize::from(*q.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 || name.len() + len > 253 {
            return None;
        }
        let label = q.get(at..at + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        for &b in label {
            name.push(char::from(b.to_ascii_lowercase()));
        }
        at += len;
    }
    let qtype = u16::from_be_bytes(q.get(at..at + 2)?.try_into().ok()?);
    let class = u16::from_be_bytes(q.get(at + 2..at + 4)?.try_into().ok()?);
    Some(Question {
        name,
        qtype,
        class,
        end: at + 4,
    })
}

/// The answer to a query; `None` drops it (not a query, malformed).
pub fn answer(relay: &Relay, q: &[u8]) -> Option<Vec<u8>> {
    let header = q.get(..12)?;
    if header[2] & 0x80 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([header[4], header[5]]);
    let opcode = (header[2] >> 3) & 0x0f;
    let question = parse_question(q).filter(|_| qdcount == 1)?;
    let mut out = Response::new(header, q.get(12..question.end)?);
    if opcode != 0 {
        return Some(out.finish(NOTIMP, false));
    }
    let config = relay.config();
    let domain = config.domain.as_str();
    let ttl = config.dns.ttl;
    let relays = relay.cluster.relays();
    let in_zone = question.name == domain || question.name.ends_with(&format!(".{domain}"));
    if question.class != 1 || !in_zone {
        return Some(out.finish(REFUSED, false));
    }
    let ns: Vec<String> = relays
        .iter()
        .filter(|r| r.dns)
        .map(|r| ns_name(&r.id, domain))
        .collect();
    let soa = |out: &mut Response| out.soa(domain, ns.first().map_or(domain, String::as_str), ttl);
    let targets: Option<Vec<&PeerInfo>> = if question.name == domain {
        match question.qtype {
            TYPE_NS => {
                for n in ns.iter().take(MAX_RECORDS) {
                    out.record(TYPE_NS, ttl, &encode_name(n));
                }
                return Some(out.finish(NOERROR, false));
            }
            TYPE_SOA => {
                soa(&mut out);
                out.answers_from_authority();
                return Some(out.finish(NOERROR, false));
            }
            _ => Some(relays.iter().collect()),
        }
    } else if let Some(id) = question
        .name
        .strip_suffix(&format!(".{domain}"))
        .and_then(ns_id)
    {
        relays.iter().find(|r| r.dns && r.id == id).map(|r| vec![r])
    } else {
        let label = question.name.strip_suffix(&format!(".{domain}"));
        label
            .filter(|l| !l.contains('.') && crate::names::valid_chars(l))
            .and_then(|name| tunnel_relay(relay, &relays, name))
            .map(|r| vec![r])
    };
    let Some(targets) = targets else {
        soa(&mut out);
        return Some(out.finish(NXDOMAIN, false));
    };
    let mut any = false;
    for r in targets.iter().take(MAX_RECORDS) {
        match question.qtype {
            TYPE_A | TYPE_ANY => {
                if let Some(ip) = r.ipv4 {
                    out.record(TYPE_A, ttl, &ip.octets());
                    any = true;
                }
            }
            TYPE_AAAA => {
                if let Some(ip) = r.ipv6 {
                    out.record(TYPE_AAAA, ttl, &ip.octets());
                    any = true;
                }
            }
            _ => {}
        }
    }
    if !any {
        soa(&mut out);
    }
    Some(out.finish(NOERROR, false))
}

/// The relay a tunnel name leads to: where it is online, else this relay for a known name.
fn tunnel_relay<'a>(relay: &Relay, relays: &'a [PeerInfo], name: &str) -> Option<&'a PeerInfo> {
    let me = relays.first()?;
    if let Some(id) = relay.cluster.location(name) {
        return relays.iter().find(|r| r.id == id).or(Some(me));
    }
    let known = relay.registry.get(name).is_some()
        || crate::limits::lock(&relay.names).owner(name).is_some();
    known.then_some(me)
}

/// The name server name of a relay: `<id>.ns.<domain>` (`ns.<domain>` without an id).
pub fn ns_name(id: &str, domain: &str) -> String {
    if id.is_empty() {
        format!("ns.{domain}")
    } else {
        format!("{id}.ns.{domain}")
    }
}

fn ns_id(prefix: &str) -> Option<&str> {
    if prefix == "ns" {
        return Some("");
    }
    prefix.strip_suffix(".ns").filter(|id| !id.contains('.'))
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(u8::try_from(label.len()).unwrap_or(63).min(63));
        out.extend_from_slice(
            label
                .as_bytes()
                .get(..label.len().min(63))
                .unwrap_or_default(),
        );
    }
    out.push(0);
    out
}

/// A response under construction.
struct Response {
    head: [u8; 12],
    question: Vec<u8>,
    answers: Vec<u8>,
    answer_count: u16,
    authority: Vec<u8>,
    authority_count: u16,
}

impl Response {
    fn new(query: &[u8], question: &[u8]) -> Self {
        let mut head = [0u8; 12];
        head[..2].copy_from_slice(query.get(..2).unwrap_or(&[0, 0]));
        // QR, AA, RD copied.
        head[2] = 0x84 | (query.get(2).copied().unwrap_or(0) & 0x01);
        Self {
            head,
            question: question.to_vec(),
            answers: Vec::new(),
            answer_count: 0,
            authority: Vec::new(),
            authority_count: 0,
        }
    }

    /// An answer for the question's name.
    fn record(&mut self, rtype: u16, ttl: u32, data: &[u8]) {
        self.answers.extend_from_slice(&[0xc0, 0x0c]);
        put_rr(&mut self.answers, rtype, ttl, data);
        self.answer_count += 1;
    }

    /// The zone's SOA in the authority section.
    fn soa(&mut self, domain: &str, primary: &str, ttl: u32) {
        let mut data = encode_name(primary);
        data.extend_from_slice(&encode_name(&format!("hostmaster.{domain}")));
        let serial = u32::try_from(crate::names::unix_now() / 60).unwrap_or(1);
        for v in [serial, 3600, 600, 604_800, ttl] {
            data.extend_from_slice(&v.to_be_bytes());
        }
        self.authority.extend_from_slice(&encode_name(domain));
        put_rr(&mut self.authority, TYPE_SOA, ttl, &data);
        self.authority_count += 1;
    }

    fn answers_from_authority(&mut self) {
        self.answers.append(&mut self.authority);
        self.answer_count += self.authority_count;
        self.authority_count = 0;
    }

    fn finish(mut self, rcode: u8, truncated: bool) -> Vec<u8> {
        self.head[2] |= u8::from(truncated) << 1;
        self.head[3] = rcode & 0x0f;
        self.head[4..6].copy_from_slice(&1u16.to_be_bytes());
        self.head[6..8].copy_from_slice(&self.answer_count.to_be_bytes());
        self.head[8..10].copy_from_slice(&self.authority_count.to_be_bytes());
        self.head[10..12].copy_from_slice(&0u16.to_be_bytes());
        let mut out = self.head.to_vec();
        out.extend_from_slice(&self.question);
        out.extend_from_slice(&self.answers);
        out.extend_from_slice(&self.authority);
        out
    }
}

fn put_rr(out: &mut Vec<u8>, rtype: u16, ttl: u32, data: &[u8]) {
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&u16::try_from(data.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(data);
}

/// A query for tests and tools: id 7, recursion desired, one question.
pub fn query(name: &str, qtype: u16) -> Vec<u8> {
    let mut q = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(&encode_name(name));
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

/// The addresses in an answer (tests and tools).
pub fn addresses(answer: &[u8]) -> (u8, Vec<IpAddr>) {
    let rcode = answer.get(3).map_or(0xff, |b| b & 0x0f);
    let count = answer
        .get(6..8)
        .map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
    let mut ips = Vec::new();
    let Some(q) = parse_question(answer) else {
        return (rcode, ips);
    };
    let mut at = q.end;
    for _ in 0..count {
        // Names in answers are pointers (two bytes) here.
        let Some(rr) = answer.get(at + 2..at + 12) else {
            break;
        };
        let rtype = u16::from_be_bytes([rr[0], rr[1]]);
        let len = usize::from(u16::from_be_bytes([rr[8], rr[9]]));
        let Some(data) = answer.get(at + 12..at + 12 + len) else {
            break;
        };
        match rtype {
            TYPE_A => {
                if let Ok(b) = <[u8; 4]>::try_from(data) {
                    ips.push(IpAddr::from(b));
                }
            }
            TYPE_AAAA => {
                if let Ok(b) = <[u8; 16]>::try_from(data) {
                    ips.push(IpAddr::from(b));
                }
            }
            _ => {}
        }
        at += 12 + len;
    }
    (rcode, ips)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn questions_and_names() {
        let q = query("Castle.Tunnel.Example.org", TYPE_A);
        let parsed = parse_question(&q).unwrap();
        assert_eq!(parsed.name, "castle.tunnel.example.org");
        assert_eq!(
            (parsed.qtype, parsed.class, parsed.end),
            (TYPE_A, 1, q.len())
        );
        assert_eq!(ns_id("eu1.ns"), Some("eu1"));
        assert_eq!(ns_id("ns"), Some(""));
        assert_eq!(ns_id("a.b.ns"), None);
        assert_eq!(ns_name("eu1", "t.example.org"), "eu1.ns.t.example.org");
        assert!(parse_question(&[0; 11]).is_none());
    }
}
