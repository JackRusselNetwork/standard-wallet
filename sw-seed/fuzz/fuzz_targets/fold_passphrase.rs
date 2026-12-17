//! `fold` + `normalize_passphrase` on any UTF-8 (Claude pre Jacka 2026-12-06). Never a panic; the
//! buffer is allocated once at the input size and never outgrown; both are idempotent; a normalized
//! passphrase has no combining mark left and NFD-izing it again (via the crate's own COMPOSE table)
//! gives the same canonical form.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sw_seed::fold::{fold, normalize_passphrase, COMPOSE};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Ok(f) = fold(s) {
        assert_eq!(f.capacity(), s.len(), "one allocation at the input size");
        assert!(f.len() <= s.len());
        assert!(f.bytes().all(|b| b.is_ascii_lowercase()), "fold gives only a-z: {:?}", f.as_str());
        assert_eq!(fold(&f).unwrap().as_str(), f.as_str(), "fold is idempotent");
    }
    if let Ok(n) = normalize_passphrase(s) {
        assert_eq!(n.capacity(), s.len());
        assert!(n.len() <= s.len());
        assert!(!n.chars().any(|c| ('\u{0300}'..='\u{036F}').contains(&c)), "no combining mark left");
        assert!(!n.starts_with(' ') && !n.ends_with(' ') && !n.contains("  "), "S7 spacing");
        assert!(!n.contains(['\u{015F}', '\u{015E}', '\u{0163}', '\u{0162}']), "S8: cedilla s/t never survive");
        assert_eq!(normalize_passphrase(&n).unwrap().as_str(), n.as_str(), "idempotent");
        // NFD the canonical form again (lowercase letters only: that is what COMPOSE lists).
        let mut nfd = String::new();
        for c in n.chars() {
            match COMPOSE.iter().find(|(_, _, k)| *k == c) {
                Some((b, m, _)) => {
                    nfd.push(*b);
                    nfd.push(*m);
                }
                None => nfd.push(c),
            }
        }
        assert_eq!(normalize_passphrase(&nfd).unwrap().as_str(), n.as_str(), "NFC = NFD");
    }
});
