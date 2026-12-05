//! A reference client of the tunnel protocol (tests, the load test and other servers that
//! want to use a relay). Soulshale has its own implementation inside its network layer.

use std::net::SocketAddr;
use std::sync::Arc;

use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{self, ClientConfig, DigitallySignedStruct, SignatureScheme};

use crate::proto::{self, Refusal, RelayMsg, ServerMsg};

/// How the relay's certificate is checked.
#[derive(Debug, Clone)]
pub enum Verify {
    /// Against the public web PKI (a certificate from Let's Encrypt and the like).
    WebPki,
    /// The SHA-256 fingerprint of the certificate (hex), for self-signed relays.
    Fingerprint(String),
}

#[derive(Debug)]
struct Pinned {
    fingerprint: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if crate::tls::fingerprint(end_entity) == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "certificate fingerprint does not match".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The TLS client configuration.
pub fn tls_config(verify: &Verify) -> Result<ClientConfig, String> {
    let provider = crate::tls::provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?;
    let mut config = match verify {
        Verify::WebPki => {
            let roots =
                rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        Verify::Fingerprint(fp) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned {
                fingerprint: fp.to_ascii_lowercase().replace(':', ""),
                provider,
            }))
            .with_no_client_auth(),
    };
    config.alpn_protocols = vec![proto::ALPN.to_vec()];
    Ok(config)
}

/// A stream token, or the end of the tunnel (with the relay's reason).
type Event = Result<[u8; 16], Option<(Refusal, String)>>;

/// An online tunnel.
#[derive(Debug)]
pub struct Session {
    /// Tunnel name.
    pub name: String,
    /// Address for players.
    pub address: String,
    /// Players at once.
    pub max_players: u32,
    /// The relay's tunnel port (where streams are opened).
    pub relay: SocketAddr,
    opens: mpsc::Receiver<Event>,
}

impl Session {
    /// The next stream to open; `Err` when the tunnel closed (with the relay's reason).
    pub async fn next(&mut self) -> Result<[u8; 16], Option<(Refusal, String)>> {
        self.opens.recv().await.unwrap_or(Err(None))
    }
}

/// Why connecting failed.
#[derive(Debug)]
pub enum Error {
    /// Network or TLS.
    Io(std::io::Error),
    /// The relay refused.
    Refused(Refusal, String),
    /// The relay broke the protocol.
    Protocol,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Refused(code, text) => write!(f, "refused ({code:?}): {text}"),
            Self::Protocol => f.write_str("protocol error"),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Connects a server to the relay at `addr` (TLS name `host`) with its key and requested name.
pub async fn connect(
    addr: SocketAddr,
    host: &str,
    key: &Ed25519KeyPair,
    name: &str,
    verify: &Verify,
) -> Result<Session, Error> {
    let config = tls_config(verify).map_err(|e| Error::Io(std::io::Error::other(e)))?;
    let socket = TcpStream::connect(addr).await?;
    let _ = socket.set_nodelay(true);
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|e| Error::Io(std::io::Error::other(e)))?;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(server_name, socket)
        .await?;
    let mut exporter = [0u8; 32];
    tls.get_ref()
        .1
        .export_keying_material(&mut exporter, proto::EXPORTER_LABEL, None)
        .map_err(|_| Error::Protocol)?;
    let mut public = [0u8; 32];
    public.copy_from_slice(key.public_key().as_ref());
    let hello = ServerMsg::Hello {
        version: proto::VERSION,
        key: public,
        name: name.to_owned(),
        software: format!("soulshale-relay client {}", env!("CARGO_PKG_VERSION")),
    };
    tls.write_all(&hello.encode()).await?;
    let mut buf = Vec::new();
    let nonce = match next(&mut tls, &mut buf).await? {
        RelayMsg::Challenge(n) => n,
        RelayMsg::Refused(c, t) => return Err(Error::Refused(c, t)),
        _ => return Err(Error::Protocol),
    };
    let sig = key.sign(&proto::auth_message(&nonce, &exporter));
    let mut signature = [0u8; 64];
    signature.copy_from_slice(sig.as_ref());
    tls.write_all(&ServerMsg::Auth(signature).encode()).await?;
    let (name, address, max_players) = match next(&mut tls, &mut buf).await? {
        RelayMsg::Ready {
            name,
            address,
            max_players,
        } => (name, address, max_players),
        RelayMsg::Refused(c, t) => return Err(Error::Refused(c, t)),
        _ => return Err(Error::Protocol),
    };
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let mut buf = Vec::new();
        loop {
            let msg = match next(&mut tls, &mut buf).await {
                Ok(m) => m,
                Err(_) => {
                    let _ = tx.send(Err(None)).await;
                    return;
                }
            };
            match msg {
                RelayMsg::Open(token) => {
                    if tx.send(Ok(token)).await.is_err() {
                        return;
                    }
                }
                RelayMsg::Ping(v) => {
                    if tls.write_all(&ServerMsg::Pong(v).encode()).await.is_err() {
                        return;
                    }
                }
                RelayMsg::Refused(c, t) => {
                    let _ = tx.send(Err(Some((c, t)))).await;
                    return;
                }
                _ => {}
            }
        }
    });
    Ok(Session {
        name,
        address,
        max_players,
        relay: addr,
        opens: rx,
    })
}

async fn next<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut Vec<u8>,
) -> Result<RelayMsg, Error> {
    proto::read_frame(s, buf).await?;
    RelayMsg::decode(buf).ok_or(Error::Protocol)
}

/// Opens the stream of `token`: returns it after the PROXY header, with the player's address.
pub async fn open_stream(
    relay: SocketAddr,
    token: [u8; 16],
) -> std::io::Result<(TcpStream, SocketAddr)> {
    let mut s = TcpStream::connect(relay).await?;
    let _ = s.set_nodelay(true);
    let mut greeting = proto::STREAM_MAGIC.to_vec();
    greeting.extend_from_slice(&token);
    s.write_all(&greeting).await?;
    let mut head = [0u8; 16];
    s.read_exact(&mut head).await?;
    let len = usize::from(u16::from_be_bytes([head[14], head[15]]));
    if len > 216 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut full = head.to_vec();
    full.resize(16 + len, 0);
    s.read_exact(&mut full[16..]).await?;
    let (addr, _) = proto::parse_proxy_v2(&full).ok_or(std::io::ErrorKind::InvalidData)?;
    Ok((s, addr))
}

/// Asks the relay at `addr` (tunnel port) for its load, id and certificate name.
pub async fn probe(addr: SocketAddr) -> std::io::Result<proto::Probe> {
    let mut s = TcpStream::connect(addr).await?;
    s.write_all(&proto::PROBE_MAGIC).await?;
    let mut buf = Vec::new();
    proto::read_frame(&mut s, &mut buf).await?;
    proto::Probe::decode(&buf).ok_or_else(|| std::io::ErrorKind::InvalidData.into())
}

/// A new random key pair (PKCS#8).
pub fn generate_key() -> Result<Vec<u8>, String> {
    Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .map(|d| d.as_ref().to_vec())
        .map_err(|e| e.to_string())
}
