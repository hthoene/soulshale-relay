//! Generated tunnel names: `<adjective>-<noun>-<number>`, from curated lists of harmless words
//! (nature, animals, colours) that do not form bad combinations, and numbers without
//! problematic digit runs.

/// Adjectives.
pub const ADJECTIVES: [&str; 128] = [
    "agile",
    "alpine",
    "amber",
    "ancient",
    "arctic",
    "autumn",
    "azure",
    "bold",
    "brave",
    "breezy",
    "bright",
    "brisk",
    "bubbly",
    "calm",
    "cheery",
    "clever",
    "cloudy",
    "coastal",
    "cobalt",
    "cosmic",
    "cozy",
    "crisp",
    "curious",
    "dapper",
    "daring",
    "dewy",
    "dreamy",
    "eager",
    "early",
    "earthy",
    "elegant",
    "emerald",
    "epic",
    "fabled",
    "fearless",
    "festive",
    "fluffy",
    "frosty",
    "gentle",
    "gilded",
    "glad",
    "gleaming",
    "glowing",
    "golden",
    "graceful",
    "grand",
    "grassy",
    "happy",
    "hardy",
    "hazel",
    "hearty",
    "hidden",
    "honest",
    "hopeful",
    "humble",
    "icy",
    "indigo",
    "jade",
    "jolly",
    "jovial",
    "keen",
    "kind",
    "lilac",
    "lively",
    "loyal",
    "lucky",
    "lunar",
    "magic",
    "mellow",
    "merry",
    "mighty",
    "minty",
    "misty",
    "modest",
    "mossy",
    "nimble",
    "noble",
    "northern",
    "oaken",
    "patient",
    "peaceful",
    "plucky",
    "polar",
    "polished",
    "proud",
    "quick",
    "quiet",
    "radiant",
    "rainy",
    "rapid",
    "rosy",
    "ruby",
    "rustic",
    "sandy",
    "sapphire",
    "serene",
    "shiny",
    "silent",
    "silver",
    "sleepy",
    "smart",
    "snowy",
    "solar",
    "sparkling",
    "spry",
    "starry",
    "steady",
    "stellar",
    "stormy",
    "sturdy",
    "sunlit",
    "sunny",
    "swift",
    "teal",
    "thrifty",
    "tidy",
    "tranquil",
    "trusty",
    "upbeat",
    "valiant",
    "velvet",
    "violet",
    "vivid",
    "wandering",
    "wise",
    "witty",
    "wooden",
    "zesty",
];

/// Nouns.
pub const NOUNS: [&str; 128] = [
    "acorn",
    "albatross",
    "anchor",
    "anvil",
    "apple",
    "aurora",
    "badger",
    "bamboo",
    "beacon",
    "beetle",
    "birch",
    "bison",
    "blizzard",
    "boulder",
    "bridge",
    "brook",
    "butterfly",
    "cabin",
    "cactus",
    "canyon",
    "castle",
    "cedar",
    "cliff",
    "clover",
    "comet",
    "compass",
    "condor",
    "coral",
    "cottage",
    "crane",
    "cricket",
    "crystal",
    "cypress",
    "daisy",
    "dolphin",
    "dragonfly",
    "dune",
    "eagle",
    "falcon",
    "fern",
    "firefly",
    "fjord",
    "forest",
    "forge",
    "fox",
    "gazelle",
    "glacier",
    "glade",
    "grove",
    "harbor",
    "hawk",
    "hedgehog",
    "heron",
    "hill",
    "hummingbird",
    "island",
    "jaguar",
    "kettle",
    "kingfisher",
    "koala",
    "lagoon",
    "lake",
    "lantern",
    "lemon",
    "lighthouse",
    "lily",
    "lotus",
    "lynx",
    "maple",
    "meadow",
    "meteor",
    "mill",
    "moose",
    "mountain",
    "nebula",
    "nomad",
    "oak",
    "oasis",
    "ocean",
    "orchard",
    "orchid",
    "osprey",
    "otter",
    "owl",
    "panda",
    "parrot",
    "pebble",
    "pelican",
    "penguin",
    "pine",
    "planet",
    "poppy",
    "prairie",
    "puffin",
    "quarry",
    "quill",
    "rabbit",
    "ranger",
    "reef",
    "ridge",
    "river",
    "robin",
    "rocket",
    "salmon",
    "scout",
    "sequoia",
    "sparrow",
    "spruce",
    "squirrel",
    "summit",
    "swan",
    "thunder",
    "tiger",
    "torch",
    "tower",
    "trout",
    "tulip",
    "tundra",
    "turtle",
    "valley",
    "village",
    "volcano",
    "walrus",
    "waterfall",
    "whale",
    "willow",
    "wizard",
    "wolf",
];

/// Digit runs a generated number never contains.
const BAD_DIGITS: [&str; 6] = ["88", "69", "420", "666", "1312", "1488"];

/// Candidate `n` for a key: words and a four-digit number from the SHA-256 of the key and `n`.
/// `None` when the number has a problematic digit run (the caller takes the next candidate).
pub fn candidate(key: &[u8; 32], n: u32) -> Option<String> {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(b"soulshale-relay name\0");
    ctx.update(key);
    ctx.update(&n.to_be_bytes());
    let hash = ctx.finish();
    let mut bits = [0u8; 8];
    bits.copy_from_slice(hash.as_ref().get(..8)?);
    let v = u64::from_be_bytes(bits);
    let adjective = ADJECTIVES.get((v & 127) as usize)?;
    let noun = NOUNS.get((v >> 7 & 127) as usize)?;
    let number = 1000 + (v >> 14) % 9000;
    let digits = number.to_string();
    if BAD_DIGITS.iter().any(|d| digits.contains(d)) {
        return None;
    }
    Some(format!("{adjective}-{noun}-{digits}"))
}

/// Whether a name has the shape of a generated one (such names are never given as own names,
/// so they cannot be taken from the key they belong to).
pub fn looks_generated(name: &str) -> bool {
    let mut parts = name.split('-');
    let (Some(a), Some(n), Some(d), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    ADJECTIVES.binary_search(&a).is_ok()
        && NOUNS.binary_search(&n).is_ok()
        && d.len() == 4
        && d.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_sorted_and_names_have_the_shape() {
        assert!(ADJECTIVES.windows(2).all(|w| w[0] < w[1]));
        assert!(NOUNS.windows(2).all(|w| w[0] < w[1]));
        let mut seen = 0;
        for n in 0..500 {
            if let Some(name) = candidate(&[3; 32], n) {
                assert!(looks_generated(&name), "{name}");
                assert!(crate::names::valid_chars(&name));
                seen += 1;
            }
        }
        assert!(seen > 400);
        assert!(!looks_generated("brave-otter"));
        assert!(!looks_generated("brave-otter-12345"));
        assert!(!looks_generated("brave-castle-x123"));
    }
}
