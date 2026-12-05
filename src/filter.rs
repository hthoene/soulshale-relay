//! Word lists against offensive, hateful and impersonating tunnel names: built-in lists per
//! language and the operator's own files. Names are compared after normalisation: dashes
//! removed, leetspeak digits read as letters (`0`→o, `1`→i or l, `3`→e, `4`→a, `5`→s, `7`→t,
//! `8`→b, `9`→g, `2`→z) and repeated letters collapsed, so `f-u-u-u-k`, `fuuck` and `fvck`-like
//! spellings of a listed word are caught.
//!
//! List format: one entry per line, `#` starts a comment. A plain entry blocks every name that
//! contains it; `=entry` blocks it only as the whole name or as one dash-separated part (short
//! words that hide inside harmless ones, like `ass` in `classic`).

use std::path::Path;

/// Names of the built-in lists.
pub const BUILTIN: [&str; 3] = ["en", "de", "impersonation"];

/// The text of a built-in list.
pub fn builtin(name: &str) -> Option<&'static str> {
    match name {
        "en" => Some(include_str!("lists/en.txt")),
        "de" => Some(include_str!("lists/de.txt")),
        "impersonation" => Some(include_str!("lists/impersonation.txt")),
        _ => None,
    }
}

/// One list entry, normalised.
#[derive(Debug, Clone)]
struct Entry {
    /// As written (lowercase, dashes removed).
    plain: String,
    /// Leetspeak read as letters, repeated letters collapsed.
    folded: String,
    /// Only as a whole name or part.
    whole: bool,
}

/// The lists in effect.
#[derive(Debug, Clone, Default)]
pub struct NameFilter {
    entries: Vec<Entry>,
}

fn leet(c: u8, one: u8) -> u8 {
    match c {
        b'0' => b'o',
        b'1' => one,
        b'2' => b'z',
        b'3' => b'e',
        b'4' => b'a',
        b'5' => b's',
        b'7' => b't',
        b'8' => b'b',
        b'9' => b'g',
        c => c,
    }
}

fn collapse(s: &[u8]) -> String {
    let mut out = Vec::with_capacity(s.len());
    for &c in s {
        if out.last() != Some(&c) {
            out.push(c);
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

/// The forms a name (or part) is compared in: as written and folded with `1` read as i and l.
fn forms(text: &str) -> [String; 3] {
    let raw: Vec<u8> = text
        .bytes()
        .filter(|&b| b != b'-')
        .map(|b| b.to_ascii_lowercase())
        .collect();
    let fold = |one| collapse(&raw.iter().map(|&c| leet(c, one)).collect::<Vec<_>>());
    [
        String::from_utf8(raw.clone()).unwrap_or_default(),
        fold(b'i'),
        fold(b'l'),
    ]
}

impl NameFilter {
    /// Parses lists; returns the filter.
    pub fn from_texts<'a>(texts: impl IntoIterator<Item = &'a str>) -> Self {
        let mut entries = Vec::new();
        for text in texts {
            for line in text.lines() {
                let line = line.split('#').next().unwrap_or_default().trim();
                let (whole, word) = match line.strip_prefix('=') {
                    Some(w) => (true, w.trim()),
                    None => (false, line),
                };
                if word.is_empty() {
                    continue;
                }
                let [plain, folded, _] = forms(word);
                if plain.is_empty() {
                    continue;
                }
                entries.push(Entry {
                    plain,
                    folded,
                    whole,
                });
            }
        }
        Self { entries }
    }

    /// The built-in lists named in the configuration and every `*.txt` in `dir` (`""` = none).
    pub fn load(lists: &[String], dir: &Path) -> Result<Self, String> {
        let mut texts: Vec<String> = Vec::new();
        for name in lists {
            texts.push(
                builtin(name)
                    .ok_or_else(|| format!("unknown name list {name}"))?
                    .to_owned(),
            );
        }
        if !dir.as_os_str().is_empty() {
            let read = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let mut files: Vec<_> = read
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "txt"))
                .collect();
            files.sort();
            for f in files {
                texts.push(
                    std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?,
                );
            }
        }
        Ok(Self::from_texts(texts.iter().map(String::as_str)))
    }

    /// Entries in effect.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// No entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The first entry a name hits, as written in the list.
    pub fn hit(&self, name: &str) -> Option<&str> {
        let whole = forms(name);
        let parts: Vec<[String; 3]> = name.split('-').map(forms).collect();
        self.entries
            .iter()
            .find(|e| {
                if e.whole {
                    std::iter::once(&whole)
                        .chain(&parts)
                        .any(|f| f.iter().any(|x| *x == e.plain || *x == e.folded))
                } else {
                    whole
                        .iter()
                        .any(|x| x.contains(e.plain.as_str()) || x.contains(e.folded.as_str()))
                }
            })
            .map(|e| e.plain.as_str())
    }

    /// Whether a name passes.
    pub fn allows(&self, name: &str) -> bool {
        self.hit(name).is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> NameFilter {
        NameFilter::from_texts(BUILTIN.iter().filter_map(|n| builtin(n)))
    }

    #[test]
    fn spellings_are_caught() {
        let f = all();
        for bad in [
            "fuck",
            "f-u-c-k",
            "fuuuck",
            "phuck-fuck",
            "sh1t",
            "5hit-happens",
            "my-admin",
            "adm1n",
            "ass",
            "big-ass",
            "the-n4zi-base",
            "hure",
            "official",
            "mojang-team",
            "1488",
        ] {
            assert!(!f.allows(bad), "{bad}");
        }
    }

    #[test]
    fn harmless_names_pass() {
        let f = all();
        for good in [
            "classic",
            "peacock",
            "grape-farm",
            "torpedo",
            "therapist",
            "uranus",
            "heilbronn",
            "assassins",
            "castle",
            "brave-otter-2741",
            "minecrafters",
            "raccoon-den",
            "admins-x",
        ] {
            assert!(f.allows(good), "{good}: {:?}", f.hit(good));
        }
    }

    #[test]
    fn generated_names_never_hit_a_list() {
        let f = all();
        for a in crate::words::ADJECTIVES {
            for n in crate::words::NOUNS {
                let name = format!("{a}-{n}-1000");
                assert!(f.allows(&name), "{name}: {:?}", f.hit(&name));
            }
        }
    }
}
