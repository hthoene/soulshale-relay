//! Tunnel names: the default name derived from a server's key, custom names and the store
//! that binds them to keys.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Length of a default name.
pub const DEFAULT_NAME_LEN: usize = 10;
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Only `a-z`, `0-9` and `-`, not at the start or end.
pub fn valid_chars(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The stable name of a key: ten base32 characters of its SHA-256, at least one of them a
/// digit (custom names of that shape are refused, so they never collide).
pub fn default_name(key: &[u8; 32]) -> String {
    let hash = ring::digest::digest(&ring::digest::SHA256, key);
    let bytes = hash.as_ref();
    let mut bits: u64 = 0;
    for &b in bytes.iter().take(7) {
        bits = (bits << 8) | u64::from(b);
    }
    let mut name: Vec<u8> = (0..DEFAULT_NAME_LEN)
        .map(|i| BASE32[((bits >> (51 - 5 * i)) & 31) as usize])
        .collect();
    if !name.iter().any(u8::is_ascii_digit) {
        let digit = bytes.get(8).copied().unwrap_or(0) % 6;
        if let Some(last) = name.last_mut() {
            *last = b'2' + digit;
        }
    }
    String::from_utf8(name).unwrap_or_default()
}

/// Whether `name` has the shape of a default name.
pub fn looks_default(name: &str) -> bool {
    name.len() == DEFAULT_NAME_LEN
        && name.bytes().all(|b| BASE32.contains(&b))
        && name.bytes().any(|b| b.is_ascii_digit())
}

/// Why a custom name is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// Wrong length or characters.
    Invalid,
    /// Reserved or blocked by the operator.
    Reserved,
    /// Bound to another key.
    Taken,
}

/// Name rules from the configuration.
#[derive(Debug, Clone)]
pub struct NameRules {
    /// Custom names allowed at all.
    pub custom: bool,
    /// Shortest custom name.
    pub min_len: usize,
    /// Longest custom name.
    pub max_len: usize,
    /// Names nobody gets.
    pub reserved: Vec<String>,
    /// Substrings no custom name may contain.
    pub blocked_words: Vec<String>,
}

impl NameRules {
    /// Checks a requested custom name (lowercase).
    pub fn check(&self, name: &str) -> Result<(), NameError> {
        if !self.custom
            || name.len() < self.min_len
            || name.len() > self.max_len
            || !valid_chars(name)
            || looks_default(name)
        {
            return Err(NameError::Invalid);
        }
        if self.reserved.iter().any(|r| r == name)
            || self.blocked_words.iter().any(|w| name.contains(w.as_str()))
        {
            return Err(NameError::Reserved);
        }
        Ok(())
    }
}

/// A claimed custom name.
#[derive(Debug, Clone)]
struct Claim {
    key: [u8; 32],
    last_seen: u64,
}

/// Custom names bound to keys, kept in a file (`name<TAB>key hex<TAB>last seen unix`).
#[derive(Debug)]
pub struct NameStore {
    path: Option<PathBuf>,
    by_name: HashMap<String, Claim>,
    by_key: HashMap<[u8; 32], String>,
}

/// Seconds since the epoch.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Lowercase hex of bytes.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Parses 64 hex digits into a key.
pub fn parse_key(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 {
        return None;
    }
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(key)
}

impl NameStore {
    /// An empty store that is not saved (tests).
    pub fn memory() -> Self {
        Self {
            path: None,
            by_name: HashMap::new(),
            by_key: HashMap::new(),
        }
    }

    /// Loads the store; claims not seen for `expire_days` are dropped.
    pub fn load(path: &Path, expire_days: u64) -> std::io::Result<Self> {
        let mut store = Self {
            path: Some(path.to_owned()),
            ..Self::memory()
        };
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e),
        };
        let oldest = unix_now().saturating_sub(expire_days.saturating_mul(86_400));
        for line in text.lines() {
            let mut parts = line.split('\t');
            let (Some(name), Some(key), Some(seen)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let (Some(key), Ok(last_seen)) = (parse_key(key), seen.parse::<u64>()) else {
                continue;
            };
            if expire_days == 0 || last_seen >= oldest {
                store.insert(name.to_owned(), key, last_seen);
            }
        }
        Ok(store)
    }

    fn insert(&mut self, name: String, key: [u8; 32], last_seen: u64) {
        if let Some(old) = self.by_key.insert(key, name.clone()) {
            self.by_name.remove(&old);
        }
        self.by_name.insert(name, Claim { key, last_seen });
    }

    /// The custom name bound to a key.
    pub fn name_of(&self, key: &[u8; 32]) -> Option<&str> {
        self.by_key.get(key).map(String::as_str)
    }

    /// The key a name is bound to.
    pub fn owner(&self, name: &str) -> Option<[u8; 32]> {
        self.by_name.get(name).map(|c| c.key)
    }

    /// Binds `name` to `key` (releasing the key's earlier name). Fails when another key holds
    /// it.
    pub fn claim(&mut self, name: &str, key: &[u8; 32]) -> Result<(), NameError> {
        match self.by_name.get(name) {
            Some(c) if &c.key != key => return Err(NameError::Taken),
            _ => {}
        }
        self.insert(name.to_owned(), *key, unix_now());
        self.save();
        Ok(())
    }

    /// Notes that the key was online (keeps its name from expiring); saved at most daily.
    pub fn touch(&mut self, key: &[u8; 32]) {
        let Some(name) = self.by_key.get(key) else {
            return;
        };
        let now = unix_now();
        if let Some(c) = self.by_name.get_mut(name)
            && now.saturating_sub(c.last_seen) > 86_400
        {
            c.last_seen = now;
            self.save();
        }
    }

    /// Releases a name (admin).
    pub fn release(&mut self, name: &str) -> bool {
        let Some(c) = self.by_name.remove(name) else {
            return false;
        };
        self.by_key.remove(&c.key);
        self.save();
        true
    }

    /// Number of claimed names.
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// No claimed names.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    fn save(&self) {
        let Some(path) = &self.path else { return };
        let mut text = String::new();
        let mut names: Vec<_> = self.by_name.iter().collect();
        names.sort_by(|a, b| a.0.cmp(b.0));
        for (name, c) in names {
            text.push_str(&format!("{name}\t{}\t{}\n", hex(&c.key), c.last_seen));
        }
        if let Err(e) = write_atomic(path, text.as_bytes()) {
            log::error!("Could not save {}: {e}", path.display());
        }
    }
}

/// Writes a file through a temporary file and a rename.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> NameRules {
        NameRules {
            custom: true,
            min_len: 3,
            max_len: 32,
            reserved: vec!["www".into()],
            blocked_words: vec!["admin".into()],
        }
    }

    #[test]
    fn default_names_are_stable_and_never_custom() {
        for i in 0..200u8 {
            let key = [i; 32];
            let name = default_name(&key);
            assert_eq!(name, default_name(&key));
            assert!(looks_default(&name), "{name}");
            assert!(valid_chars(&name));
            assert_eq!(rules().check(&name), Err(NameError::Invalid));
        }
    }

    #[test]
    fn custom_name_rules() {
        let r = rules();
        assert_eq!(r.check("my-server"), Ok(()));
        assert_eq!(r.check("ab"), Err(NameError::Invalid));
        assert_eq!(r.check("-ab"), Err(NameError::Invalid));
        assert_eq!(r.check("a_b"), Err(NameError::Invalid));
        assert_eq!(r.check("www"), Err(NameError::Reserved));
        assert_eq!(r.check("theadmins"), Err(NameError::Reserved));
    }

    #[test]
    fn names_bind_to_keys_and_survive_a_reload() {
        let dir = std::env::temp_dir().join(format!("relay-names-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("names.tsv");
        let mut store = NameStore::load(&path, 60).unwrap();
        store.claim("castle", &[1; 32]).unwrap();
        assert_eq!(store.claim("castle", &[2; 32]), Err(NameError::Taken));
        store.claim("castle2", &[1; 32]).unwrap();
        assert_eq!(store.owner("castle"), None);
        let store = NameStore::load(&path, 60).unwrap();
        assert_eq!(store.name_of(&[1; 32]), Some("castle2"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keys_round_trip_through_hex() {
        let key = [0xab; 32];
        assert_eq!(parse_key(&hex(&key)), Some(key));
        assert_eq!(parse_key("zz"), None);
    }
}
