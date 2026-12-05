//! Property tests of the handshake parser and the router: arbitrary bytes never panic, never
//! read past their input, and well-formed handshakes always parse back.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests fail loudly")]

use proptest::prelude::*;
use soulshale_relay::handshake::{self, MAX_HANDSHAKE, Parse};
use soulshale_relay::proto;

fn frame(protocol: i32, host: &str, port: u16, intent: i32) -> Vec<u8> {
    let mut body = vec![0];
    handshake::write_varint(&mut body, protocol);
    handshake::write_varint(&mut body, host.len() as i32);
    body.extend_from_slice(host.as_bytes());
    body.extend_from_slice(&port.to_be_bytes());
    handshake::write_varint(&mut body, intent);
    let mut out = Vec::new();
    handshake::write_varint(&mut out, body.len() as i32);
    out.extend_from_slice(&body);
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..1500)) {
        match handshake::parse(&bytes) {
            Parse::Done(h, used) => {
                prop_assert!(used <= bytes.len() && used <= MAX_HANDSHAKE);
                prop_assert!(h.host.len() <= used);
            }
            Parse::Incomplete => prop_assert!(bytes.len() < MAX_HANDSHAKE),
            Parse::Invalid(_) => {}
        }
        let _ = proto::parse_proxy_v2(&bytes);
        if let Some(t) = bytes.first() {
            let _ = proto::ServerMsg::decode(&bytes);
            let _ = proto::RelayMsg::decode(&bytes);
            let _ = t;
        }
    }

    #[test]
    fn handshakes_round_trip(
        protocol in any::<i32>(),
        host in "[a-zA-Z0-9.\\-]{0,255}",
        port in any::<u16>(),
        intent in 1..=3i32,
        tail in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let f = frame(protocol, &host, port, intent);
        // A first byte 0xfe is the legacy ping, for Vanilla as well.
        prop_assume!(f[0] != 0xfe);
        let mut bytes = f.clone();
        bytes.extend_from_slice(&tail);
        match handshake::parse(&bytes) {
            Parse::Done(h, used) => {
                prop_assert_eq!(used, f.len());
                prop_assert_eq!(h.protocol, protocol);
                prop_assert_eq!(h.host, host.as_str());
                prop_assert_eq!(h.port, port);
            }
            other => prop_assert!(false, "{:?}", other),
        }
        for cut in 0..f.len() {
            prop_assert_eq!(handshake::parse(&f[..cut]), Parse::Incomplete);
        }
    }

    #[test]
    fn routing_only_ever_yields_a_label_of_the_domain(host in "\\PC{0,80}") {
        if let Some(name) = handshake::route(&host, "relay.test") {
            prop_assert!(!name.contains('.'));
            prop_assert!(soulshale_relay::names::valid_chars(&name));
            let lower = host.split('\0').next().unwrap().trim_end_matches('.').to_ascii_lowercase();
            prop_assert_eq!(lower, format!("{name}.relay.test"));
        }
    }

    #[test]
    fn mutated_handshakes_never_panic(
        flips in proptest::collection::vec((0usize..40, any::<u8>()), 1..6),
    ) {
        let mut f = frame(775, "castle.relay.test", 25565, 2);
        for (i, b) in flips {
            if let Some(x) = f.get_mut(i) {
                *x = b;
            }
        }
        let _ = handshake::parse(&f);
    }
}
