//! The certificate of the tunnel port: loaded from PEM files or generated self-signed.

use std::path::Path;
use std::sync::Arc;

use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{self, ServerConfig};

use crate::config::Config;

/// The rustls crypto provider (ring).
#[allow(
    deprecated,
    reason = "ring has no post-quantum key exchange; the control connection carries no player data and authenticates with Ed25519"
)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// SHA-256 of a certificate, as colon-free lowercase hex (what servers pin).
pub fn fingerprint(cert: &CertificateDer<'_>) -> String {
    crate::names::hex(ring::digest::digest(&ring::digest::SHA256, cert.as_ref()).as_ref())
}

/// Builds the acceptor; returns it with the leaf certificate's fingerprint.
pub fn acceptor(config: &Config) -> Result<(TlsAcceptor, String), String> {
    let (certs, key) = if config.tls.cert.as_os_str().is_empty() {
        self_signed(&config.state_dir, &config.domain)?
    } else {
        load(&config.tls.cert, &config.tls.key)?
    };
    let fp = certs.first().map(fingerprint).unwrap_or_default();
    let mut server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS certificate: {e}"))?;
    server.alpn_protocols = vec![crate::proto::ALPN.to_vec()];
    if config.cluster.enabled {
        server
            .alpn_protocols
            .push(crate::cluster::PEER_ALPN.to_vec());
    }
    // Sessions are not resumed: a control connection lives long.
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    server.send_tls13_tickets = 0;
    Ok((TlsAcceptor::from(Arc::new(server)), fp))
}

type Pair = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

fn load(cert: &Path, key: &Path) -> Result<Pair, String> {
    let certs = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificate", cert.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    Ok((certs, key))
}

fn self_signed(dir: &Path, domain: &str) -> Result<Pair, String> {
    let cert = dir.join("self-signed.crt");
    let key = dir.join("self-signed.key");
    if !cert.exists() || !key.exists() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let generated = rcgen::generate_simple_self_signed(vec![domain.to_owned()])
            .map_err(|e| e.to_string())?;
        crate::names::write_atomic(&key, generated.signing_key.serialize_pem().as_bytes())
            .map_err(|e| format!("{}: {e}", key.display()))?;
        restrict(&key);
        crate::names::write_atomic(&cert, generated.cert.pem().as_bytes())
            .map_err(|e| format!("{}: {e}", cert.display()))?;
        log::info!("Created a self-signed certificate in {}", dir.display());
    }
    load(&cert, &key)
}

/// Makes a file readable by its owner only.
pub fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}
