//! Banned keys, names and address ranges, from a TOML file that is reloaded without a
//! restart.

use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::limits::IpNet;

/// The ban file as written.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct BanFile {
    /// Public keys (64 hex digits).
    pub keys: Vec<String>,
    /// Tunnel names.
    pub names: Vec<String>,
    /// Addresses and ranges (`203.0.113.0/24`, `2001:db8::/32`).
    pub ips: Vec<String>,
}

/// Parsed bans.
#[derive(Debug, Default)]
pub struct Bans {
    keys: Vec<[u8; 32]>,
    names: Vec<String>,
    nets: Vec<IpNet>,
    /// The file as read (for `ctl ban` and `ctl unban`).
    pub file: BanFile,
}

impl Bans {
    /// Parses the file's text; bad entries are skipped with a warning.
    pub fn parse(text: &str) -> Result<Self, String> {
        let file: BanFile = toml::from_str(text).map_err(|e| e.to_string())?;
        Ok(Self::from_file(file))
    }

    /// From a parsed file.
    pub fn from_file(file: BanFile) -> Self {
        let mut bans = Self::default();
        for k in &file.keys {
            match crate::names::parse_key(k) {
                Some(key) => bans.keys.push(key),
                None => log::warn!("bans: not a key: {k}"),
            }
        }
        bans.names = file
            .names
            .iter()
            .map(|n| n.trim().to_ascii_lowercase())
            .collect();
        for ip in &file.ips {
            match IpNet::parse(ip) {
                Some(net) => bans.nets.push(net),
                None => log::warn!("bans: not an address or range: {ip}"),
            }
        }
        bans.file = file;
        bans
    }

    /// Reads the file; a missing file means no bans.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Writes the file.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = toml::to_string(&self.file).map_err(|e| e.to_string())?;
        let text = format!("# Banned keys, names and address ranges (soulshale-relay).\n{text}");
        crate::names::write_atomic(path, text.as_bytes()).map_err(|e| e.to_string())
    }

    /// Whether the address is banned.
    pub fn ip(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|n| n.contains(ip))
    }

    /// Whether the key is banned.
    pub fn key(&self, key: &[u8; 32]) -> bool {
        self.keys.contains(key)
    }

    /// Whether the name is banned.
    pub fn name(&self, name: &str) -> bool {
        self.names.iter().any(|n| n == name)
    }

    /// Counts of keys, names and ranges.
    pub fn counts(&self) -> (usize, usize, usize) {
        (self.keys.len(), self.names.len(), self.nets.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches() {
        let bans = Bans::parse(&format!(
            "keys = [\"{}\"]\nnames = [\"Evil\"]\nips = [\"203.0.113.0/24\", \"bad\"]",
            "ab".repeat(32)
        ))
        .unwrap();
        assert!(bans.key(&[0xab; 32]));
        assert!(!bans.key(&[0; 32]));
        assert!(bans.name("evil"));
        assert!(bans.ip("203.0.113.9".parse().unwrap()));
        assert!(!bans.ip("203.0.114.9".parse().unwrap()));
        assert_eq!(bans.counts(), (1, 1, 1));
        assert!(Bans::parse("what = 1").is_err());
    }
}
