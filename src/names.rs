//! Tunnel names: the rules for own names and the store that binds names to keys. Every key
//! gets a generated name (`brave-otter-2741`, see `words`) the first time it comes online; a
//! server may ask for an own name instead. The relay that is the name registry (the only relay,
//! or the cluster's registry) decides; the others keep a copy.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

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

/// Why a custom name is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// Wrong length or characters.
    Invalid,
    /// Reserved or blocked by the operator.
    Reserved,
    /// Bound to another key.
    Taken,
    /// On a word list or refused by the check service.
    Blocked,
    /// Withdrawn by the operator.
    Revoked,
    /// The relay gives no own names.
    Off,
    /// The name registry cannot be reached.
    Unavailable,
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
        if !self.custom {
            return Err(NameError::Off);
        }
        if name.len() < self.min_len
            || name.len() > self.max_len
            || !valid_chars(name)
            || crate::words::looks_generated(name)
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

/// How a name is bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Generated for its key.
    Generated,
    /// Asked for by its key (or given by the operator).
    Custom,
    /// Withdrawn by the operator: nobody gets it.
    Revoked,
}

impl Kind {
    /// The letter in the file and on the wire.
    pub fn letter(self) -> u8 {
        match self {
            Self::Generated => b'g',
            Self::Custom => b'c',
            Self::Revoked => b'r',
        }
    }

    /// From its letter.
    pub fn from_letter(b: u8) -> Option<Self> {
        match b {
            b'g' => Some(Self::Generated),
            b'c' => Some(Self::Custom),
            b'r' => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// A bound name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claim {
    /// The key (zero for a revoked name).
    pub key: [u8; 32],
    /// When the key was last online (unix seconds).
    pub last_seen: u64,
    /// How it is bound.
    pub kind: Kind,
}

/// The names of one key.
#[derive(Debug, Clone, Default)]
struct KeyNames {
    generated: Option<String>,
    custom: Option<String>,
}

/// Names bound to keys, kept in a file (`name<TAB>key hex<TAB>last seen unix<TAB>g|c|r`).
#[derive(Debug)]
pub struct NameStore {
    path: Option<PathBuf>,
    by_name: HashMap<String, Claim>,
    by_key: HashMap<[u8; 32], KeyNames>,
    batch: bool,
    changes: Vec<(String, Option<Claim>)>,
}

/// Generated candidates tried before giving up (each is taken with a tiny chance only).
const CANDIDATES: u32 = 64;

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
    /// An empty store that is not saved.
    pub fn memory() -> Self {
        Self {
            path: None,
            by_name: HashMap::new(),
            by_key: HashMap::new(),
            batch: false,
            changes: Vec::new(),
        }
    }

    /// Loads the store; names whose key was not online for `expire_days` are dropped.
    pub fn load(path: &Path, expire_days: u64) -> std::io::Result<Self> {
        let mut store = Self {
            path: Some(path.to_owned()),
            batch: true,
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
            let kind = parts
                .next()
                .and_then(|k| Kind::from_letter(*k.as_bytes().first()?))
                .unwrap_or(Kind::Custom);
            let (Some(key), Ok(last_seen)) = (parse_key(key), seen.parse::<u64>()) else {
                continue;
            };
            if kind == Kind::Revoked || expire_days == 0 || last_seen >= oldest {
                store.bind(name, key, kind, last_seen);
            }
        }
        store.batch = false;
        store.changes.clear();
        Ok(store)
    }

    /// Binds a name as given (replication and loading); replaces what the name and the key had
    /// of that kind.
    pub fn bind(&mut self, name: &str, key: [u8; 32], kind: Kind, last_seen: u64) {
        self.unbind_quiet(name);
        if kind != Kind::Revoked {
            let names = self.by_key.entry(key).or_default();
            let slot = match kind {
                Kind::Generated => &mut names.generated,
                _ => &mut names.custom,
            };
            if let Some(old) = slot.replace(name.to_owned()) {
                self.by_name.remove(&old);
            }
        }
        let claim = Claim {
            key,
            last_seen,
            kind,
        };
        self.by_name.insert(name.to_owned(), claim);
        self.changes.push((name.to_owned(), Some(claim)));
        self.save();
    }

    fn unbind_quiet(&mut self, name: &str) -> Option<Claim> {
        let claim = self.by_name.remove(name)?;
        self.changes.push((name.to_owned(), None));
        if let Some(names) = self.by_key.get_mut(&claim.key) {
            if names.generated.as_deref() == Some(name) {
                names.generated = None;
            }
            if names.custom.as_deref() == Some(name) {
                names.custom = None;
            }
            if names.generated.is_none() && names.custom.is_none() {
                self.by_key.remove(&claim.key);
            }
        }
        Some(claim)
    }

    /// Removes a binding or a revocation; true when there was one.
    pub fn unbind(&mut self, name: &str) -> bool {
        let had = self.unbind_quiet(name).is_some();
        if had {
            self.save();
        }
        had
    }

    /// The name a key goes by: its own name, else its generated one.
    pub fn name_of(&self, key: &[u8; 32]) -> Option<&str> {
        let names = self.by_key.get(key)?;
        names.custom.as_deref().or(names.generated.as_deref())
    }

    /// The binding of a name.
    pub fn get(&self, name: &str) -> Option<Claim> {
        self.by_name.get(name).copied()
    }

    /// The key a name is bound to (`None` for free and revoked names).
    pub fn owner(&self, name: &str) -> Option<[u8; 32]> {
        self.by_name
            .get(name)
            .filter(|c| c.kind != Kind::Revoked)
            .map(|c| c.key)
    }

    /// The name a key gets for `requested` (empty = the one it goes by). Only on the name
    /// registry; `accept` says whether a generated candidate may be used (word lists, bans).
    /// Rules for own names are checked before.
    pub fn assign(
        &mut self,
        key: &[u8; 32],
        requested: &str,
        accept: impl Fn(&str) -> bool,
    ) -> Result<(String, Kind), NameError> {
        let names = self.by_key.get(key).cloned().unwrap_or_default();
        if requested.is_empty() {
            if let Some(custom) = names.custom {
                return Ok((custom, Kind::Custom));
            }
            return self.generated(key, &accept).map(|n| (n, Kind::Generated));
        }
        if names.generated.as_deref() == Some(requested) || crate::words::looks_generated(requested)
        {
            // Asking for the generated name gives up the own one.
            if let Some(custom) = names.custom {
                self.unbind(&custom);
            }
            return self.generated(key, &accept).map(|n| (n, Kind::Generated));
        }
        match self.by_name.get(requested) {
            Some(c) if c.kind == Kind::Revoked => {
                // The operator renamed this server: it keeps the name it was given.
                return names
                    .custom
                    .map(|n| (n, Kind::Custom))
                    .ok_or(NameError::Revoked);
            }
            Some(c) if &c.key != key => return Err(NameError::Taken),
            _ => {}
        }
        self.bind(requested, *key, Kind::Custom, unix_now());
        Ok((requested.to_owned(), Kind::Custom))
    }

    /// The key's generated name: the bound one, or the first free candidate.
    fn generated(
        &mut self,
        key: &[u8; 32],
        accept: &impl Fn(&str) -> bool,
    ) -> Result<String, NameError> {
        if let Some(name) = self.by_key.get(key).and_then(|n| n.generated.clone()) {
            return Ok(name);
        }
        let name = (0..CANDIDATES)
            .filter_map(|n| crate::words::candidate(key, n))
            .find(|c: &String| !self.by_name.contains_key(c.as_str()) && accept(c))
            .ok_or(NameError::Taken)?;
        self.bind(&name, *key, Kind::Generated, unix_now());
        Ok(name)
    }

    /// Notes that the key was online (keeps its names from expiring); saved at most daily.
    /// Returns the names it touched.
    pub fn touch(&mut self, key: &[u8; 32]) -> Vec<String> {
        let Some(names) = self.by_key.get(key) else {
            return Vec::new();
        };
        let now = unix_now();
        let mut touched = Vec::new();
        for name in [&names.generated, &names.custom].into_iter().flatten() {
            if let Some(c) = self.by_name.get_mut(name)
                && now.saturating_sub(c.last_seen) > 86_400
            {
                c.last_seen = now;
                touched.push(name.clone());
                self.changes.push((name.clone(), Some(*c)));
            }
        }
        if !touched.is_empty() {
            self.save();
        }
        touched
    }

    /// Withdraws a name: nobody gets it again until it is released. Returns its key.
    pub fn revoke(&mut self, name: &str) -> Option<[u8; 32]> {
        let claim = self.unbind_quiet(name);
        self.bind(name, [0; 32], Kind::Revoked, unix_now());
        claim.map(|c| c.key).filter(|k| k != &[0; 32])
    }

    /// Gives the server of `old` the name `new` (operator): `old` is withdrawn. Returns the
    /// key.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<[u8; 32], NameError> {
        let key = self.owner(old).ok_or(NameError::Invalid)?;
        match self.by_name.get(new) {
            Some(c) if c.key != key || c.kind == Kind::Revoked => return Err(NameError::Taken),
            _ => {}
        }
        self.revoke(old);
        self.bind(new, key, Kind::Custom, unix_now());
        Ok(key)
    }

    /// All bindings.
    pub fn all(&self) -> impl Iterator<Item = (&str, Claim)> {
        self.by_name.iter().map(|(n, c)| (n.as_str(), *c))
    }

    /// Replaces all bindings (a copy from the registry) and saves once.
    pub fn replace(&mut self, other: Self) {
        self.by_name = other.by_name;
        self.by_key = other.by_key;
        self.changes.clear();
        self.save();
    }

    /// What changed since the last call: names with their new binding (`None` = free).
    pub fn take_changes(&mut self) -> Vec<(String, Option<Claim>)> {
        std::mem::take(&mut self.changes)
    }

    /// Number of bound names.
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// No bound names.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    fn save(&self) {
        if self.batch {
            return;
        }
        let Some(path) = &self.path else { return };
        let mut text = String::new();
        let mut names: Vec<_> = self.by_name.iter().collect();
        names.sort_by(|a, b| a.0.cmp(b.0));
        for (name, c) in names {
            let _ = writeln!(
                text,
                "{name}\t{}\t{}\t{}",
                hex(&c.key),
                c.last_seen,
                char::from(c.kind.letter())
            );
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
    fn custom_name_rules() {
        let r = rules();
        assert_eq!(r.check("my-server"), Ok(()));
        assert_eq!(r.check("ab"), Err(NameError::Invalid));
        assert_eq!(r.check("-ab"), Err(NameError::Invalid));
        assert_eq!(r.check("a_b"), Err(NameError::Invalid));
        assert_eq!(r.check("brave-otter-1234"), Err(NameError::Invalid));
        assert_eq!(r.check("www"), Err(NameError::Reserved));
        assert_eq!(r.check("theadmins"), Err(NameError::Reserved));
        let off = NameRules {
            custom: false,
            ..rules()
        };
        assert_eq!(off.check("my-server"), Err(NameError::Off));
    }

    #[test]
    fn generated_names_are_stable_and_unique() {
        let mut store = NameStore::memory();
        let (a, kind) = store.assign(&[1; 32], "", |_| true).unwrap();
        assert_eq!(kind, Kind::Generated);
        assert!(crate::words::looks_generated(&a));
        assert_eq!(store.assign(&[1; 32], "", |_| true).unwrap().0, a);
        // A candidate the lists refuse is skipped.
        let (b, _) = store
            .assign(&[2; 32], "", |n| {
                n != crate::words::candidate(&[2; 32], 0).unwrap_or_default()
            })
            .unwrap();
        assert_ne!(Some(b), crate::words::candidate(&[2; 32], 0));
    }

    #[test]
    fn names_bind_revoke_rename_and_survive_a_reload() {
        let dir = std::env::temp_dir().join(format!("relay-names-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("names.tsv");
        let mut store = NameStore::load(&path, 60).unwrap();
        let any = |_: &str| true;
        store.assign(&[1; 32], "castle", any).unwrap();
        assert_eq!(store.assign(&[2; 32], "castle", any), Err(NameError::Taken));
        store.assign(&[1; 32], "castle2", any).unwrap();
        assert_eq!(store.owner("castle"), None);
        // Asking for the generated name gives up the own one.
        let (generated, _) = store.assign(&[1; 32], "brave-otter-1234", any).unwrap();
        assert_eq!(store.owner("castle2"), None);
        assert_eq!(store.name_of(&[1; 32]), Some(generated.as_str()));
        store.assign(&[3; 32], "badname", any).unwrap();
        assert_eq!(store.revoke("badname"), Some([3; 32]));
        assert_eq!(
            store.assign(&[4; 32], "badname", any),
            Err(NameError::Revoked)
        );
        store.assign(&[5; 32], "oldname", any).unwrap();
        store.rename("oldname", "newname").unwrap();
        // The renamed server asks for its old name and keeps the new one.
        assert_eq!(store.assign(&[5; 32], "oldname", any).unwrap().0, "newname");
        let store = NameStore::load(&path, 60).unwrap();
        assert_eq!(store.name_of(&[1; 32]), Some(generated.as_str()));
        assert_eq!(store.get("badname").map(|c| c.kind), Some(Kind::Revoked));
        assert_eq!(store.name_of(&[5; 32]), Some("newname"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keys_round_trip_through_hex() {
        let key = [0xab; 32];
        assert_eq!(parse_key(&hex(&key)), Some(key));
        assert_eq!(parse_key("zz"), None);
    }
}
