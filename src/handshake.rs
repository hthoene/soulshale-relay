//! The first packet of every player connection: the Minecraft Java handshake. Parsed from a
//! fixed buffer with bounded VarInts and strings; anything that is not a well-formed handshake
//! is rejected before the relay looks at anything else.

/// Largest handshake (length prefix included) the relay accepts. Vanilla's host string is at
/// most 255 characters; Forge adds a short marker after a NUL byte.
pub const MAX_HANDSHAKE: usize = 1024;

/// What the client wants after the handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intent {
    /// Server list ping.
    Status,
    /// Join.
    Login,
    /// Join after a transfer packet.
    Transfer,
}

/// A parsed handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake<'a> {
    /// Protocol version of the client.
    pub protocol: i32,
    /// Host name as sent (Forge markers and the like after a NUL byte included).
    pub host: &'a str,
    /// Port as sent.
    pub port: u16,
    /// Next state.
    pub intent: Intent,
}

/// Result of [`parse`].
#[derive(Debug, PartialEq, Eq)]
pub enum Parse<'a> {
    /// More bytes are needed.
    Incomplete,
    /// A complete handshake and the bytes it took (the frame with its length prefix).
    Done(Handshake<'a>, usize),
    /// Not a handshake: drop the connection.
    Invalid(&'static str),
}

/// Reads a VarInt of at most `max_bytes` bytes. `Ok(None)` = incomplete.
fn varint(buf: &[u8], max_bytes: usize) -> Result<Option<(i32, usize)>, &'static str> {
    let mut value: u32 = 0;
    for (i, &byte) in buf.iter().enumerate().take(max_bytes) {
        value |= u32::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(Some((value.cast_signed(), i + 1)));
        }
    }
    if buf.len() >= max_bytes {
        Err("VarInt too long")
    } else {
        Ok(None)
    }
}

/// Parses the handshake at the start of `buf`.
pub fn parse(buf: &[u8]) -> Parse<'_> {
    match buf.first() {
        None => return Parse::Incomplete,
        // The pre-1.7 server list ping (Vanilla takes a first byte 0xfe as one too).
        Some(0xfe) => return Parse::Invalid("legacy protocol"),
        Some(_) => {}
    }
    let (len, prefix) = match varint(buf, 2) {
        Ok(Some(v)) => v,
        Ok(None) => return Parse::Incomplete,
        Err(e) => return Parse::Invalid(e),
    };
    let Ok(len) = usize::try_from(len) else {
        return Parse::Invalid("negative length");
    };
    if len == 0 || len + prefix > MAX_HANDSHAKE {
        return Parse::Invalid("bad length");
    }
    // The packet id comes first: reject other packets without waiting for their bytes.
    if buf.get(prefix).is_some_and(|&id| id != 0) {
        return Parse::Invalid("not a handshake");
    }
    let Some(body) = buf.get(prefix..prefix + len) else {
        return Parse::Incomplete;
    };
    match body_fields(body) {
        Ok(handshake) => Parse::Done(handshake, prefix + len),
        Err(e) => Parse::Invalid(e),
    }
}

fn body_fields(body: &[u8]) -> Result<Handshake<'_>, &'static str> {
    let field = |r: Result<Option<(i32, usize)>, &'static str>| r?.ok_or("truncated");
    let (id, mut at) = field(varint(body, 5))?;
    if id != 0 {
        return Err("not a handshake");
    }
    let rest = body.get(at..).ok_or("truncated")?;
    let (protocol, n) = field(varint(rest, 5))?;
    at += n;
    let rest = body.get(at..).ok_or("truncated")?;
    let (host_len, n) = field(varint(rest, 5))?;
    at += n;
    let host_len = usize::try_from(host_len).map_err(|_| "negative string length")?;
    if host_len > 255 * 3 {
        return Err("host too long");
    }
    let host = body.get(at..at + host_len).ok_or("truncated")?;
    let host = std::str::from_utf8(host).map_err(|_| "host not UTF-8")?;
    at += host_len;
    let port = body.get(at..at + 2).ok_or("truncated")?;
    let port = u16::from_be_bytes([port[0], port[1]]);
    at += 2;
    let rest = body.get(at..).ok_or("truncated")?;
    let (intent, n) = field(varint(rest, 5))?;
    if at + n != body.len() {
        return Err("trailing bytes");
    }
    let intent = match intent {
        1 => Intent::Status,
        2 => Intent::Login,
        3 => Intent::Transfer,
        _ => return Err("bad intent"),
    };
    Ok(Handshake {
        protocol,
        host,
        port,
        intent,
    })
}

/// The tunnel name a host addresses: `<name>.<domain>` (case-insensitive, a trailing dot and
/// anything after a NUL byte ignored). `None` for every other host.
pub fn route(host: &str, domain: &str) -> Option<String> {
    let host = host.split('\0').next().unwrap_or_default();
    let host = host.strip_suffix('.').unwrap_or(host);
    if !host.is_ascii() || host.len() > 253 || domain.is_empty() {
        return None;
    }
    let split = host.len().checked_sub(domain.len() + 1)?;
    let (label, rest) = host.split_at(split);
    let suffix = rest.strip_prefix('.')?;
    if !suffix.eq_ignore_ascii_case(domain) || label.is_empty() {
        return None;
    }
    let label = label.to_ascii_lowercase();
    crate::names::valid_chars(&label).then_some(label)
}

/// Appends a VarInt.
pub fn write_varint(out: &mut Vec<u8>, value: i32) {
    let mut v = value.cast_unsigned();
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Appends a length as a VarInt. Lengths beyond `i32::MAX` cannot be framed; they are capped
/// (the packets the relay writes are far shorter).
pub fn write_len(out: &mut Vec<u8>, len: usize) {
    write_varint(out, i32::try_from(len).unwrap_or(i32::MAX));
}

/// A complete packet frame: length, id 0 and a string (a status response or a login
/// disconnect).
pub fn string_packet(text: &str) -> Vec<u8> {
    let mut body = vec![0];
    write_len(&mut body, text.len());
    body.extend_from_slice(text.as_bytes());
    let mut frame = Vec::with_capacity(body.len() + 3);
    write_len(&mut frame, body.len());
    frame.extend_from_slice(&body);
    frame
}

/// A login disconnect packet with a plain message (JSON text component).
pub fn login_disconnect(message: &str) -> Vec<u8> {
    let mut json = String::from("{\"text\":\"");
    for c in message.chars() {
        match c {
            '"' => json.push_str("\\\""),
            '\\' => json.push_str("\\\\"),
            c if c.is_control() => {}
            c => json.push(c),
        }
    }
    json.push_str("\"}");
    string_packet(&json)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a handshake frame.
    pub(crate) fn frame(protocol: i32, host: &str, port: u16, intent: i32) -> Vec<u8> {
        let mut body = vec![0];
        write_varint(&mut body, protocol);
        write_len(&mut body, host.len());
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&port.to_be_bytes());
        write_varint(&mut body, intent);
        let mut out = Vec::new();
        write_len(&mut out, body.len());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn parses_a_vanilla_handshake() {
        let f = frame(775, "abc.relay.test", 25565, 2);
        match parse(&f) {
            Parse::Done(h, n) => {
                assert_eq!(n, f.len());
                assert_eq!(h.protocol, 775);
                assert_eq!(h.host, "abc.relay.test");
                assert_eq!(h.intent, Intent::Login);
            }
            other => panic!("{other:?}"),
        }
        for cut in 0..f.len() {
            assert_eq!(parse(&f[..cut]), Parse::Incomplete, "cut {cut}");
        }
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(parse(b"GET / HTTP/1.1\r\n"), Parse::Invalid(_)));
        assert!(matches!(parse(&[0xfe, 0x01]), Parse::Invalid(_)));
        assert!(matches!(parse(&[0xff, 0xff, 0xff]), Parse::Invalid(_)));
        assert!(matches!(parse(&frame(1, "a", 1, 7)), Parse::Invalid(_)));
        let mut trailing = frame(1, "a", 1, 2);
        trailing[0] += 1;
        trailing.push(0);
        assert!(matches!(parse(&trailing), Parse::Invalid(_)));
    }

    #[test]
    fn routes_only_names_under_the_domain() {
        let d = "relay.test";
        assert_eq!(route("Abc.Relay.Test.", d).as_deref(), Some("abc"));
        assert_eq!(route("abc.relay.test\0FML3\0", d).as_deref(), Some("abc"));
        assert_eq!(route("relay.test", d), None);
        assert_eq!(route(".relay.test", d), None);
        assert_eq!(route("a.b.relay.test", d), None);
        assert_eq!(route("abc.relay.testx", d), None);
        assert_eq!(route("abcrelay.test", d), None);
        assert_eq!(route("example.org", d), None);
        assert_eq!(route("ä.relay.test", d), None);
    }

    #[test]
    fn disconnect_is_a_valid_frame() {
        let p = login_disconnect("full \"now\"");
        assert_eq!(usize::from(p[0]), p.len() - 1);
    }
}
