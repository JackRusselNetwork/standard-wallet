//! `sw-seed` — the Jack Chain wallet backup (W-S1 part B, P8). Claude pre Jacka 2026-12-06.
//!
//! OUR OWN scheme, deliberately NOT BIP-39 (a BIP-39 wallet cannot read it and vice versa):
//!
//! * a seed is 256 bits from `H(OS randomness ‖ user input)` ([`new_seed`]) — a weak OS RNG alone
//!   or a weak user alone is not enough to guess it;
//! * the backup is **24 words** of a 4096-word list (12 bits each): 256 bits seed + 32 bits
//!   checksum; the checksum binds the list (its digest, so the language) and the kind;
//! * optionally **Shamir 2-of-3** ([`shamir`]): three 26-word shares (8-bit kind+index, 16-bit set
//!   id, 256-bit value, 32-bit checksum), any two rebuild the seed, a digest refuses wrong pairs;
//! * an optional passphrase is put in one canonical form ([`fold::normalize_passphrase`]: "č" as
//!   NFC or NFD is the same wallet) and stretched with **Argon2id** at the FIXED format-v1 cost
//!   ([`wallet_seed`]; the cost is part of the format, not a knob);
//! * word lists exist only as pinned digests in this crate ([`wordlist::PINNED`]); a list is
//!   accepted only if it hashes to its pin;
//! * every secret lives in `Zeroizing`, in a buffer allocated once at its final size, and is wiped
//!   on drop (this does not protect against swap; the OS must).
//!
//! Small by design (Jack: "čím menej funkcií, malé jadro, bezpečné"): no I/O, no RNG of its own (the
//! caller passes OS bytes in), no Unicode tables, no network, no `unsafe`.

#![forbid(unsafe_code)]

pub mod fold;
pub mod shamir;
pub mod wordlist;

use wordlist::Wordlist;
use zeroize::Zeroizing;

/// Words in a seed backup and in a share.
pub const SEED_WORDS: usize = 24;
pub const SHARE_WORDS: usize = 26;

const KIND_SEED: u8 = 0x00;
/// Share kind byte: high nibble 0x2 (= "2-of-3, format 1"), low bits the index.
const KIND_SHARE: u8 = 0x20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedError {
    WordCount { want: usize, got: usize },
    /// Word `pos` (0-based) is not in the list (after folding case and diacritics).
    UnknownWord { pos: usize },
    Checksum,
    BadShareHeader,
    Shamir(shamir::ShamirError),
    Kdf,
    /// The passphrase holds a character the wallet cannot reproduce in one canonical form (Fable S1).
    Passphrase(fold::FoldError),
    /// Whitespace other than the ASCII space or U+3000 between words (Fable S9).
    Separator(char),
}

/// A new seed: `BLAKE3-derive("JACK/SW-SEED/v1 entropy", OS ‖ len ‖ user)`. `os` must be fresh OS
/// randomness; `user` is whatever the person adds (dice, typed noise) — it can only add entropy.
pub fn new_seed(os: &[u8; 32], user: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key("JACK/SW-SEED/v1 entropy");
    h.update(os);
    h.update(&(user.len() as u64).to_le_bytes());
    h.update(user);
    Zeroizing::new(*h.finalize().as_bytes())
}

fn checksum(list: &Wordlist, kind: u8, payload: &[u8]) -> [u8; 4] {
    let mut h = blake3::Hasher::new_derive_key("JACK/SW-SEED/v1 checksum");
    h.update(&list.digest());
    h.update(&[kind]);
    h.update(payload);
    let mut out = [0u8; 4];
    out.copy_from_slice(&h.finalize().as_bytes()[..4]);
    out
}

/// Bytes (a multiple of 3) → words, 12 bits each, big-endian. The buffer is allocated once for the
/// longest possible phrase (every word [`wordlist::MAX_WORD_BYTES`] + a space), so it never grows
/// and leaves no copy of the words behind (Fable S4).
fn to_words(bytes: &[u8], list: &Wordlist) -> Zeroizing<String> {
    let words = bytes.len() / 3 * 2;
    let mut s = Zeroizing::new(String::with_capacity(words * (wordlist::MAX_WORD_BYTES + 1)));
    for c in bytes.chunks(3) {
        let v = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        for i in [((v >> 12) & 0xFFF) as u16, (v & 0xFFF) as u16] {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(list.word(i));
        }
    }
    s
}

/// Fable S9 (Claude pre Jacka 2026-12-06): words are separated ONLY by the ASCII space and the
/// ideographic space U+3000 (what JA/ZH/KO IMEs type; see `docs/NAVRH_PISMA_SW-SEED.md`). Any other
/// whitespace (tab, newline, NBSP, thin space…) is refused, not silently treated as a separator.
pub const WORD_SEPARATORS: [char; 2] = [' ', '\u{3000}'];

fn from_words(text: &str, want: usize, list: &Wordlist) -> Result<Zeroizing<Vec<u8>>, SeedError> {
    if let Some(c) = text.chars().find(|c| c.is_whitespace() && !WORD_SEPARATORS.contains(c)) {
        return Err(SeedError::Separator(c));
    }
    let words: Vec<&str> = text.split(WORD_SEPARATORS).filter(|w| !w.is_empty()).collect();
    if words.len() != want {
        return Err(SeedError::WordCount { want, got: words.len() });
    }
    let mut out = Zeroizing::new(Vec::with_capacity(want * 3 / 2));
    for (k, pair) in words.chunks(2).enumerate() {
        let a = list.index_of(pair[0]).ok_or(SeedError::UnknownWord { pos: 2 * k })?;
        let b = list.index_of(pair[1]).ok_or(SeedError::UnknownWord { pos: 2 * k + 1 })?;
        let v = (u32::from(a) << 12) | u32::from(b);
        out.extend_from_slice(&[(v >> 16) as u8, (v >> 8) as u8, v as u8]);
    }
    Ok(out)
}

/// The 24-word backup of a seed.
pub fn encode_seed(seed: &[u8; 32], list: &Wordlist) -> Zeroizing<String> {
    let mut b = Zeroizing::new([0u8; 36]);
    b[..32].copy_from_slice(seed);
    b[32..].copy_from_slice(&checksum(list, KIND_SEED, seed));
    to_words(&b[..], list)
}

/// Read a 24-word backup (any case, with or without diacritics).
pub fn decode_seed(text: &str, list: &Wordlist) -> Result<Zeroizing<[u8; 32]>, SeedError> {
    let b = from_words(text, SEED_WORDS, list)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&b[..32]);
    if b[32..] != checksum(list, KIND_SEED, &seed[..]) {
        return Err(SeedError::Checksum);
    }
    Ok(seed)
}

/// A share as 26 words.
pub fn encode_share(s: &shamir::Share, list: &Wordlist) -> Zeroizing<String> {
    let mut b = Zeroizing::new([0u8; 39]);
    b[0] = KIND_SHARE | s.index;
    b[1..3].copy_from_slice(&s.set_id.to_be_bytes());
    b[3..35].copy_from_slice(&s.y[..]);
    let c = checksum(list, KIND_SHARE, &b[..35]);
    b[35..].copy_from_slice(&c);
    to_words(&b[..], list)
}

pub fn decode_share(text: &str, list: &Wordlist) -> Result<shamir::Share, SeedError> {
    let b = from_words(text, SHARE_WORDS, list)?;
    if b[35..] != checksum(list, KIND_SHARE, &b[..35]) {
        return Err(SeedError::Checksum);
    }
    if b[0] & 0xF0 != KIND_SHARE || b[0] & 0x0F >= shamir::SHARES {
        return Err(SeedError::BadShareHeader);
    }
    let mut y = Zeroizing::new([0u8; 32]);
    y.copy_from_slice(&b[3..35]);
    Ok(shamir::Share { set_id: u16::from_be_bytes([b[1], b[2]]), index: b[0] & 0x0F, y })
}

/// Any two shares (as words) → the seed.
pub fn recover_from_shares(a: &str, b: &str, list: &Wordlist) -> Result<Zeroizing<[u8; 32]>, SeedError> {
    let (a, b) = (decode_share(a, list)?, decode_share(b, list)?);
    shamir::combine(&a, &b).map_err(SeedError::Shamir)
}

/// Argon2id cost. Part of FORMAT v1 (Fable S2): the same backup + passphrase must give the same
/// wallet on every device forever, so the cost is a constant of the format, never a parameter a
/// caller (or an attacker-controlled config) can lower. Other values exist only in tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KdfParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

/// Format v1: 64 MiB, 3 passes, 1 lane (OWASP's Argon2id floor is 19 MiB / 2 passes).
const KDF_V1: KdfParams = KdfParams { m_kib: 64 * 1024, t: 3, p: 1 };

/// The seed a wallet derives its keys from: the backup seed stretched with the passphrase.
/// The passphrase is first put in its one canonical form ([`fold::normalize_passphrase`]), then
/// `Argon2id_v1(password = passphrase, salt = derive("…argon2 salt", seed))`, then
/// `derive("…wallet seed", seed ‖ argon2)`. An empty passphrase is allowed (same cost). A
/// passphrase the normalizer refuses is an error, never a silently different wallet.
pub fn wallet_seed(seed: &[u8; 32], passphrase: &str) -> Result<Zeroizing<[u8; 32]>, SeedError> {
    wallet_seed_with(seed, passphrase, &KDF_V1)
}

fn wallet_seed_with(seed: &[u8; 32], passphrase: &str, k: &KdfParams) -> Result<Zeroizing<[u8; 32]>, SeedError> {
    let passphrase = fold::normalize_passphrase(passphrase).map_err(SeedError::Passphrase)?;
    let passphrase = passphrase.as_bytes();
    let salt = blake3::derive_key("JACK/SW-SEED/v1 argon2 salt", seed);
    let params = argon2::Params::new(k.m_kib, k.t, k.p, Some(32)).map_err(|_| SeedError::Kdf)?;
    let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut stretched = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(passphrase, &salt, &mut stretched[..]).map_err(|_| SeedError::Kdf)?;
    let mut h = blake3::Hasher::new_derive_key("JACK/SW-SEED/v1 wallet seed");
    h.update(seed);
    h.update(&stretched[..]);
    Ok(Zeroizing::new(*h.finalize().as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wordlist::tests::synthetic_list;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn seed_round_trip_and_checksum() {
        let l = synthetic_list(0);
        let seed = new_seed(&[1u8; 32], b"dice 3 5 6");
        let words = encode_seed(&seed, &l);
        assert_eq!(words.split(' ').count(), SEED_WORDS);
        assert_eq!(*decode_seed(&words, &l).unwrap(), *seed);
        assert_eq!(*decode_seed(&words.to_uppercase(), &l).unwrap(), *seed, "case does not matter");
        // A word swapped for another valid word: the checksum catches it.
        let mut w: Vec<String> = words.split(' ').map(str::to_owned).collect();
        w[3] = l.word((l.index_of(&w[3]).unwrap() + 1) % 4096).to_owned();
        assert_eq!(decode_seed(&w.join(" "), &l).err(), Some(SeedError::Checksum));
        // A typo: never another word (validator rule 4), so it is named.
        let mut w: Vec<String> = words.split(' ').map(str::to_owned).collect();
        w[7].push('q');
        assert_eq!(decode_seed(&w.join(" "), &l).err(), Some(SeedError::UnknownWord { pos: 7 }));
        // An even position is named exactly too (mutation 107:78 "2 * k" -> "2 + k" survived without this).
        let mut w: Vec<String> = words.split(' ').map(str::to_owned).collect();
        w[6].push('q');
        assert_eq!(decode_seed(&w.join(" "), &l).err(), Some(SeedError::UnknownWord { pos: 6 }));
        assert_eq!(decode_seed("aaaa", &l).err(), Some(SeedError::WordCount { want: 24, got: 1 }));
    }

    #[test]
    fn the_checksum_binds_the_list() {
        let (a, b) = (synthetic_list(0), synthetic_list(1));
        let words = encode_seed(&[3u8; 32], &a);
        assert_eq!(decode_seed(&words, &b).err(), Some(SeedError::Checksum), "same words, other language index");
    }

    #[test]
    fn user_input_changes_the_seed_and_os_bytes_too() {
        let a = new_seed(&[1; 32], b"x");
        assert_ne!(*a, *new_seed(&[1; 32], b"y"));
        assert_ne!(*a, *new_seed(&[2; 32], b"x"));
        assert_ne!(*new_seed(&[1; 32], b""), *new_seed(&[1; 32], b"\0"), "length is bound");
    }

    #[test]
    fn shares_round_trip_through_words() {
        let l = synthetic_list(0);
        let seed = [0x42u8; 32];
        let s = shamir::split(&seed, &[5u8; 32]);
        let w: Vec<_> = s.iter().map(|x| encode_share(x, &l)).collect();
        assert!(w.iter().all(|x| x.split(' ').count() == SHARE_WORDS));
        assert_eq!(*recover_from_shares(&w[2], &w[0], &l).unwrap(), seed);
        assert_eq!(decode_seed(&w[0], &l).err(), Some(SeedError::WordCount { want: 24, got: 26 }));
        let other = shamir::split(&[1u8; 32], &[6u8; 32]);
        let wo = encode_share(&other[1], &l);
        assert_eq!(recover_from_shares(&w[0], &wo, &l).err(), Some(SeedError::Shamir(shamir::ShamirError::DifferentSets)));
    }

    #[test]
    fn argon2id_stretch_depends_on_both_inputs() {
        let tiny = KdfParams { m_kib: 64, t: 1, p: 1 };
        let a = wallet_seed_with(&[1; 32], "heslo", &tiny).unwrap();
        assert_ne!(*a, *wallet_seed_with(&[1; 32], "hesla", &tiny).unwrap());
        assert_ne!(*a, *wallet_seed_with(&[2; 32], "heslo", &tiny).unwrap());
        assert_ne!(*a, *wallet_seed_with(&[1; 32], "heslo", &KdfParams { m_kib: 128, ..tiny }).unwrap());
        assert_eq!(wallet_seed_with(&[1; 32], "", &KdfParams { m_kib: 1, t: 1, p: 1 }).err(), Some(SeedError::Kdf));
        assert_eq!(KDF_V1, KdfParams { m_kib: 65536, t: 3, p: 1 }, "format v1 cost");
    }

    /// Known-answer vectors (synthetic test list, language 0). Any change of the format, a domain
    /// string, the checksum, the share layout or the KDF breaks them — on purpose.
    #[test]
    fn test_vectors() {
        let l = synthetic_list(0);
        let seed = new_seed(&[0u8; 32], b"jack");
        let words = encode_seed(&seed, &l);
        let shares = shamir::split(&seed, &[1u8; 32]);
        let s0 = encode_share(&shares[0], &l);
        let ws = wallet_seed_with(&seed, "TREZOR? nie: jack", &KdfParams { m_kib: 64, t: 1, p: 1 }).unwrap();
        let got = format!(
            "list   {}\nseed   {}\nwords  {}\nshare0 {}\nwallet {}\n",
            hex(&l.digest()), hex(&seed[..]), *words, *s0, hex(&ws[..])
        );
        let want = include_str!("../tests/vectors_v1.txt");
        if std::env::var_os("SW_SEED_BLESS").is_some() {
            std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors_v1.txt"), &got).unwrap();
            return;
        }
        assert_eq!(got, want);
    }

    /// Fable S1: "č" typed as NFC (U+010D) or NFD (c + U+030C) opens the SAME wallet; a passphrase
    /// the normalizer cannot reproduce is an error, never a silently different wallet.
    #[test]
    fn passphrase_nfc_and_nfd_open_the_same_wallet() {
        let tiny = KdfParams { m_kib: 64, t: 1, p: 1 };
        let seed = [7u8; 32];
        let nfc = wallet_seed_with(&seed, "\u{010D}ierny K\u{00F4}\u{0148}", &tiny).unwrap();
        let nfd = wallet_seed_with(&seed, "c\u{030C}ierny Ko\u{0302}n\u{030C}", &tiny).unwrap();
        assert_eq!(*nfc, *nfd);
        assert_ne!(*nfc, *wallet_seed_with(&seed, "cierny Kon", &tiny).unwrap(), "diacritics still matter");
        assert_eq!(
            wallet_seed_with(&seed, "\u{0436}", &tiny).err(),
            Some(SeedError::Passphrase(fold::FoldError::Unsupported('\u{0436}'))),
            "outside the whitelist: refused"
        );
    }

    /// Fable S4: the word buffer is allocated once for the longest phrase and never grows.
    #[test]
    fn word_buffers_are_allocated_once_at_the_maximum() {
        let l = synthetic_list(0);
        let w = encode_seed(&[9u8; 32], &l);
        assert_eq!(w.capacity(), SEED_WORDS * (wordlist::MAX_WORD_BYTES + 1));
        assert!(w.len() < w.capacity());
        let s = shamir::split(&[9u8; 32], &[1u8; 32]);
        let ws = encode_share(&s[0], &l);
        assert_eq!(ws.capacity(), SHARE_WORDS * (wordlist::MAX_WORD_BYTES + 1));
    }

    /// Fable S8: a passphrase typed with ş/ţ (cedilla) or ș/ț (comma below) opens the SAME wallet.
    #[test]
    fn cedilla_and_comma_below_passphrases_give_the_same_seed() {
        let tiny = KdfParams { m_kib: 64, t: 1, p: 1 };
        let seed = [8u8; 32];
        let cedilla = wallet_seed_with(&seed, "\u{015E}tefan \u{0163}ara", &tiny).unwrap();
        let comma = wallet_seed_with(&seed, "\u{0218}tefan \u{021B}ara", &tiny).unwrap();
        assert_eq!(*cedilla, *comma);
        assert_ne!(*comma, *wallet_seed_with(&seed, "Stefan tara", &tiny).unwrap());
        assert_eq!(wallet_seed_with(&seed, "heslo ", &tiny).err(), Some(SeedError::Passphrase(fold::FoldError::Spacing)), "S7");
    }

    /// Fable S9: only the ASCII space and U+3000 separate words; other whitespace is refused.
    #[test]
    fn words_split_only_on_ascii_space_and_ideographic_space() {
        let l = synthetic_list(0);
        let seed = [4u8; 32];
        let words = encode_seed(&seed, &l);
        assert_eq!(*decode_seed(&words.replace(' ', "\u{3000}"), &l).unwrap(), seed, "U+3000 is a separator");
        assert_eq!(*decode_seed(&format!("  {}  ", words.replace(' ', "  ")), &l).unwrap(), seed, "extra ASCII spaces are harmless");
        for bad in ['\t', '\n', '\r', '\u{00A0}', '\u{2009}', '\u{202F}', '\u{2003}'] {
            let text = words.replacen(' ', &bad.to_string(), 1);
            assert_eq!(decode_seed(&text, &l).err(), Some(SeedError::Separator(bad)), "{bad:?}");
        }
        assert_eq!(l.index_of("\u{00A0}aaaa"), None, "index_of does not trim other whitespace either");
        assert_eq!(l.index_of(" aaaa\u{3000}"), Some(0));
    }

    /// Fable S6: property tests. Generators are checked to reach the interesting states (every pair,
    /// every byte, every non-zero flip), per the Jack Chain rule "property tests must not be empty".
    mod props {
        use super::*;
        use proptest::prelude::*;
        use std::sync::OnceLock;

        fn list() -> &'static Wordlist {
            static L: OnceLock<Wordlist> = OnceLock::new();
            L.get_or_init(|| synthetic_list(0))
        }

        /// Ordered pairs of distinct share indexes: all 6 are generated.
        fn pair() -> impl Strategy<Value = (usize, usize)> {
            (0usize..3, 1usize..3).prop_map(|(i, d)| (i, (i + d) % 3))
        }

        #[test]
        fn the_pair_generator_covers_all_six_pairs() {
            let mut seen = std::collections::BTreeSet::new();
            for i in 0..3 {
                for d in 1..3 {
                    seen.insert((i, (i + d) % 3));
                }
            }
            assert_eq!(seen.len(), 6);
            assert!(seen.iter().all(|(a, b)| a != b));
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            /// Any 2 of 3 shares give back the original seed — as bytes and through the words.
            #[test]
            fn any_two_of_three_give_the_seed(secret in any::<[u8; 32]>(), rnd in any::<[u8; 32]>(), (i, j) in pair()) {
                let s = shamir::split(&secret, &rnd);
                prop_assert_eq!(*shamir::combine(&s[i], &s[j]).unwrap(), secret);
                let (wi, wj) = (encode_share(&s[i], list()), encode_share(&s[j], list()));
                prop_assert_eq!(*recover_from_shares(&wi, &wj, list()).unwrap(), secret);
            }

            /// A share with any byte flipped by any non-zero mask is refused (digest), never a wrong
            /// seed. (A false accept has probability 2^-32 per case.)
            #[test]
            fn a_corrupted_share_is_refused(
                secret in any::<[u8; 32]>(), rnd in any::<[u8; 32]>(), (i, j) in pair(),
                pos in 0usize..32, mask in 1u8..=255,
            ) {
                let s = shamir::split(&secret, &rnd);
                let mut bad = shamir::Share { set_id: s[j].set_id, index: s[j].index, y: s[j].y.clone() };
                bad.y[pos] ^= mask;
                prop_assert_eq!(shamir::combine(&s[i], &bad).err(), Some(shamir::ShamirError::Digest));
            }

            /// A share phrase with one word replaced by ANOTHER valid word is refused by its
            /// checksum (or its header), never decoded into a different share.
            #[test]
            fn a_share_phrase_with_a_swapped_word_is_refused(
                secret in any::<[u8; 32]>(), rnd in any::<[u8; 32]>(), k in 0usize..3,
                pos in 0usize..SHARE_WORDS, step in 1u16..4096,
            ) {
                let s = shamir::split(&secret, &rnd);
                let words = encode_share(&s[k], list());
                let mut w: Vec<&str> = words.split(' ').collect();
                let idx = list().index_of(w[pos]).unwrap();
                let other = list().word((idx + step) % 4096);
                prop_assert_ne!(other, w[pos]);
                w[pos] = other;
                let r = decode_share(&w.join(" "), list());
                prop_assert!(matches!(r, Err(SeedError::Checksum) | Err(SeedError::BadShareHeader)), "{:?}", r.as_ref().map(|x| x.index));
            }

            /// The same for the 24-word seed backup.
            #[test]
            fn a_seed_phrase_with_a_swapped_word_is_refused(seed in any::<[u8; 32]>(), pos in 0usize..SEED_WORDS, step in 1u16..4096) {
                let words = encode_seed(&seed, list());
                let mut w: Vec<&str> = words.split(' ').collect();
                let idx = list().index_of(w[pos]).unwrap();
                w[pos] = list().word((idx + step) % 4096);
                prop_assert_eq!(decode_seed(&w.join(" "), list()).err(), Some(SeedError::Checksum));
            }
        }
    }
}

/// Independent known-answer vectors (Claude pre Jacka 2026-12-06). `tests/vectors_independent_v1.txt`
/// is produced by `tests/independent/indep_vectors.py` — a second implementation written from the
/// spec (own BLAKE3 checked against the official vectors, reference C Argon2id, own GF(2^8) and
/// Lagrange). This test only READS it: there is no bless path, a mismatch is a real disagreement.
#[cfg(test)]
mod independent_vectors {
    use super::*;
    use crate::wordlist::tests::synthetic_list;

    fn unhex(s: &str) -> Vec<u8> {
        if s == "-" {
            return Vec::new();
        }
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn arr(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    fn kdf(name: &str) -> KdfParams {
        match name {
            "tiny" => KdfParams { m_kib: 64, t: 1, p: 1 },
            "v1" => KDF_V1,
            other => panic!("unknown kdf {other}"),
        }
    }

    #[test]
    fn matches_the_independent_python_implementation() {
        let l = synthetic_list(0);
        let text = include_str!("../tests/vectors_independent_v1.txt");
        let (mut derives, mut argons, mut cases) = (0, 0, 0);
        let mut case: std::collections::HashMap<&str, &str> = Default::default();
        for line in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
            let (key, val) = line.split_once(' ').unwrap_or((line, ""));
            match key {
                "list0" => assert_eq!(l.digest(), arr(val), "word list digest"),
                "derive" => {
                    let v: Vec<&str> = val.split('|').collect();
                    assert_eq!(blake3::derive_key(v[0], &unhex(v[1])), arr(v[2]), "{}", v[0]);
                    derives += 1;
                }
                "argon2id" => {
                    let v: Vec<&str> = val.split(' ').collect();
                    let (m, t, p) = (v[2].parse().unwrap(), v[3].parse().unwrap(), v[4].parse().unwrap());
                    let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon2::Params::new(m, t, p, Some(32)).unwrap());
                    let mut out = [0u8; 32];
                    a2.hash_password_into(&unhex(v[0]), &unhex(v[1]), &mut out).unwrap();
                    assert_eq!(out, arr(v[5]), "argon2id {line}");
                    argons += 1;
                }
                "end" => {
                    let seed = new_seed(&arr(case["os"]), &unhex(case["user"]));
                    assert_eq!(*seed, arr(case["seed"]), "case {} seed", case["case"]);
                    assert_eq!(encode_seed(&seed, &l).as_str(), case["words"], "case {} words", case["case"]);
                    assert_eq!(*decode_seed(case["words"], &l).unwrap(), *seed);
                    let shares = shamir::split(&seed, &arr(case["rnd"]));
                    let names = ["share0", "share1", "share2"];
                    for (s, n) in shares.iter().zip(names) {
                        assert_eq!(encode_share(s, &l).as_str(), case[n], "case {} {n}", case["case"]);
                    }
                    for a in names {
                        for b in names.iter().filter(|b| **b != a) {
                            assert_eq!(*recover_from_shares(case[a], case[b], &l).unwrap(), *seed, "case {} {a}+{b}", case["case"]);
                        }
                    }
                    let pass = String::from_utf8(unhex(case["pass"])).unwrap();
                    let ws = wallet_seed_with(&seed, &pass, &kdf(case["kdf"])).unwrap();
                    assert_eq!(*ws, arr(case["wallet"]), "case {} wallet seed", case["case"]);
                    if case["kdf"] == "v1" {
                        assert_eq!(*wallet_seed(&seed, &pass).unwrap(), *ws, "the public fn uses format v1");
                    }
                    cases += 1;
                    case.clear();
                }
                _ => {
                    case.insert(key, val);
                }
            }
        }
        assert_eq!((derives, argons, cases), (6, 3, 5), "every vector in the file was checked");
    }
}

/// Attacker's eyes (Claude pre Jacka 2026-12-06, OVERENIE W-S1): each test is one concrete attack on
/// the backup core and proves it does not get through. Numbers match `docs/OVERENIE_W-S1_2026-12-06.md`.
#[cfg(test)]
mod attacks {
    use super::*;
    use crate::wordlist::tests::synthetic_list;

    fn tiny() -> KdfParams {
        KdfParams { m_kib: 64, t: 1, p: 1 }
    }

    /// U5 — a forged backup share. The attacker knows the list and the format, so every forged share
    /// carries a VALID checksum; it still never yields a seed: changed index, changed value, a share
    /// of another backup relabelled with this set id, a foreign kind nibble, an out-of-range index.
    #[test]
    fn u5_forged_share_with_a_valid_checksum_never_yields_a_seed() {
        let l = synthetic_list(0);
        let seed = *new_seed(&[0x11; 32], b"obet");
        let s = shamir::split(&seed, &[0x22; 32]);
        let honest = encode_share(&s[0], &l);
        let forge = |set_id: u16, index: u8, y: [u8; 32]| encode_share(&shamir::Share { set_id, index, y: Zeroizing::new(y) }, &l);
        // (a) the same value claimed at another x.
        let moved = forge(s[1].set_id, 2, *s[1].y);
        assert_eq!(recover_from_shares(&honest, &moved, &l).err(), Some(SeedError::Shamir(shamir::ShamirError::Digest)));
        // (b) a value nudged by one bit / replaced by the attacker's choice.
        for (pos, mask) in [(0usize, 1u8), (4, 0x80), (31, 0xFF)] {
            let mut y = *s[1].y;
            y[pos] ^= mask;
            assert_eq!(recover_from_shares(&honest, &forge(s[1].set_id, 1, y), &l).err(), Some(SeedError::Shamir(shamir::ShamirError::Digest)));
        }
        // (c) a share of the ATTACKER's backup, relabelled with the victim's set id.
        let theirs = shamir::split(&[0x66; 32], &[0x77; 32]);
        let relabelled = forge(s[0].set_id, 1, *theirs[1].y);
        assert_eq!(recover_from_shares(&honest, &relabelled, &l).err(), Some(SeedError::Shamir(shamir::ShamirError::Digest)));
        // (d) a header the format does not know, with a checksum the attacker computes himself.
        for head in [0x30u8, 0x00, 0x23, 0x2F, 0xFF] {
            let mut b = [0u8; 39];
            b[0] = head;
            b[1..3].copy_from_slice(&s[1].set_id.to_be_bytes());
            b[3..35].copy_from_slice(&s[1].y[..]);
            let c = checksum(&l, KIND_SHARE, &b[..35]);
            b[35..].copy_from_slice(&c);
            assert_eq!(decode_share(&to_words(&b, &l), &l).err(), Some(SeedError::BadShareHeader), "{head:#x}");
        }
        // (e) the honest share twice, and a 24-word seed phrase passed off as a share.
        assert_eq!(recover_from_shares(&honest, &honest, &l).err(), Some(SeedError::Shamir(shamir::ShamirError::SameShare)));
        let phrase = encode_seed(&seed, &l);
        assert_eq!(recover_from_shares(&honest, &phrase, &l).err(), Some(SeedError::WordCount { want: SHARE_WORDS, got: SEED_WORDS }));
    }

    /// U6 — the passphrase in another Unicode form. NFC and NFD open the same wallet; every form a
    /// normalizer would rewrite DIFFERENTLY on another device (compatibility letters, look-alikes from
    /// other scripts, invisible and direction controls) is refused, never a silently other wallet.
    #[test]
    fn u6_passphrase_in_another_unicode_form_is_one_wallet_or_refused() {
        let seed = [0x31u8; 32];
        let base = wallet_seed_with(&seed, "Kôň Ťava", &tiny()).unwrap();
        for same in ["Ko\u{0302}n\u{030C} T\u{030C}ava", "K\u{00F4}\u{0148} \u{0164}ava"] {
            assert_eq!(*wallet_seed_with(&seed, same, &tiny()).unwrap(), *base, "{same:?}");
        }
        let refused = [
            "\u{FF2B}o\u{0148} \u{0164}ava", // fullwidth K
            "\u{212A}\u{00F4}\u{0148} \u{0164}ava", // KELVIN SIGN looks like K
            "K\u{043E}\u{0148} \u{0164}ava", // Cyrillic o
            "K\u{03BF}\u{0148} \u{0164}ava", // Greek omicron
            "K\u{00F4}\u{0148}\u{00A0}\u{0164}ava", // NBSP
            "K\u{00F4}\u{200D}\u{0148} \u{0164}ava", // ZWJ
            "\u{FEFF}K\u{00F4}\u{0148} \u{0164}ava", // BOM
            "K\u{00F4}\u{0148} \u{202E}\u{0164}ava", // RTL override
            "K\u{00F4}\u{0148} \u{0164}ava\u{FE0F}", // variation selector
            "\u{0130}stanbul", // Turkish dotted I: lowercases to two characters
            "\u{FB01}nale", // ligature fi
            "o\u{0302}\u{0301}", // two marks
        ];
        for p in refused {
            assert!(matches!(wallet_seed_with(&seed, p, &tiny()), Err(SeedError::Passphrase(_))), "{p:?} must be refused");
        }
    }

    /// U10 — look-alike and invisible characters inside the phrase. A word with a Cyrillic letter, a
    /// fullwidth letter, a zero-width joiner, a soft hyphen or a direction override is not a list word
    /// (refused by position), a foreign separator is refused, and a phrase of another list fails its
    /// checksum. Diacritics on a word (NFC or NFD) are folded away by design.
    #[test]
    fn u10_lookalike_and_invisible_characters_in_a_phrase_are_refused() {
        let l = synthetic_list(0);
        let seed = [0x52u8; 32];
        let words = encode_seed(&seed, &l);
        let w: Vec<&str> = words.split(' ').collect();
        let with = |pos: usize, word: String| {
            let mut v: Vec<String> = w.iter().map(|x| (*x).to_owned()).collect();
            v[pos] = word;
            v.join(" ")
        };
        let first = w[5].chars().next().unwrap();
        let tail: String = w[5].chars().skip(1).collect();
        for bad in [
            format!("{}{tail}", if first == 'a' { '\u{0430}' } else { '\u{0435}' }), // Cyrillic a / e
            format!("{}{tail}", char::from_u32(0xFF41 + (first as u32 - 'a' as u32)).unwrap()), // fullwidth
            format!("{first}\u{200D}{tail}"),
            format!("{first}\u{00AD}{tail}"),
            format!("\u{202E}{}", w[5]),
        ] {
            assert_eq!(decode_seed(&with(5, bad.clone()), &l).err(), Some(SeedError::UnknownWord { pos: 5 }), "{bad:?}");
        }
        assert_eq!(decode_seed(&words.replacen(' ', "\u{2028}", 1), &l).err(), Some(SeedError::Separator('\u{2028}')));
        // A diacritic typed on a list word is folded away (NFC and NFD): same seed.
        let acc = format!("{}\u{0301}{tail}", first);
        assert_eq!(*decode_seed(&with(5, acc), &l).unwrap(), seed);
        // The same words under another language index: refused by the checksum, never decoded.
        assert_eq!(decode_seed(&words, &synthetic_list(3)).err(), Some(SeedError::Checksum));
    }
}

/// Fuzz-style property tests (Claude pre Jacka 2026-12-06, OVERENIE W-S1). cargo-fuzz could not run
/// here (libFuzzer does not link on Windows MSVC with this nightly, and WSL had no RAM to spare), so
/// the fuzz targets in `fuzz/` are ALSO run as proptests: `SW_FUZZ_CASES=200000 cargo test fuzz_`.
/// Default 256 cases, so the normal test run stays fast. Never a panic; the invariants of each target.
#[cfg(test)]
mod fuzz_props {
    use super::*;
    use crate::wordlist::tests::synthetic_list;
    use crate::wordlist::{typo_distance, validate_rules, within_one};
    use proptest::prelude::*;
    use std::sync::OnceLock;

    fn cases() -> u32 {
        std::env::var("SW_FUZZ_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(256)
    }

    fn list() -> &'static Wordlist {
        static L: OnceLock<Wordlist> = OnceLock::new();
        L.get_or_init(|| synthetic_list(0))
    }

    /// Characters an attacker would try: ASCII, the whitelist in both forms, combining marks,
    /// look-alikes, invisible and direction controls, whitespace of every kind, CJK, emoji.
    fn nasty_char() -> impl Strategy<Value = char> {
        prop_oneof![
            4 => proptest::char::range('a', 'q'),
            2 => proptest::char::range(' ', '~'),
            2 => proptest::sample::select("áäčďéíľĺňóôŕšťúýžřůěőűöüßłøđșțşţÁČŠŽÔĽẞ".chars().collect::<Vec<_>>()),
            2 => proptest::char::range('\u{0300}', '\u{036F}'),
            1 => proptest::sample::select(vec!['\u{0430}', '\u{0435}', '\u{03BF}', '\u{FF41}', '\u{212A}', '\u{212B}', '\u{0130}', '\u{0131}', '\u{FB01}', '\u{200D}', '\u{200B}', '\u{00AD}', '\u{FEFF}', '\u{202E}', '\u{2066}', '\u{FE0F}', '\u{3000}', '\u{00A0}', '\u{2028}', '\t', '\n', '\r', '\u{0}', '漢', '😀']),
            1 => any::<char>(),
        ]
    }

    fn nasty_string(max: usize) -> impl Strategy<Value = String> {
        proptest::collection::vec(nasty_char(), 0..max).prop_map(|v| v.into_iter().collect())
    }

    /// Phrases: mostly real list words (so the checksum path is reached), with nasty edits.
    fn phrase() -> impl Strategy<Value = String> {
        let word = prop_oneof![
            6 => (0u16..4096).prop_map(|i| list().word(i).to_owned()),
            1 => nasty_string(8),
        ];
        let sep = prop_oneof![8 => Just(" ".to_owned()), 1 => Just("\u{3000}".to_owned()), 1 => nasty_string(2)];
        proptest::collection::vec((word, sep), 0..30).prop_map(|v| v.into_iter().map(|(w, s)| w + &s).collect())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases()))]

        #[test]
        fn fuzz_fold_and_passphrase(s in nasty_string(40)) {
            if let Ok(f) = fold::fold(&s) {
                prop_assert_eq!(f.capacity(), s.len());
                prop_assert!(f.bytes().all(|b| b.is_ascii_lowercase()));
                prop_assert!(fold::fold(&f).unwrap().as_str() == f.as_str(), "fold idempotent");
            }
            if let Ok(n) = fold::normalize_passphrase(&s) {
                prop_assert_eq!(n.capacity(), s.len());
                prop_assert!(!n.chars().any(|c| ('\u{0300}'..='\u{036F}').contains(&c)), "combining mark left");
                prop_assert!(!n.starts_with(' ') && !n.ends_with(' ') && !n.contains("  "));
                prop_assert!(!n.contains(['\u{015F}', '\u{015E}', '\u{0163}', '\u{0162}']), "cedilla s/t survived");
                prop_assert!(fold::normalize_passphrase(&n).unwrap().as_str() == n.as_str(), "idempotent");
                let nfd: String = n.chars().flat_map(|c| match fold::COMPOSE.iter().find(|(_, _, k)| *k == c) {
                    Some((b, m, _)) => vec![*b, *m],
                    None => vec![c],
                }).collect();
                prop_assert!(fold::normalize_passphrase(&nfd).unwrap().as_str() == n.as_str(), "NFC = NFD");
            }
        }

        #[test]
        fn fuzz_from_words_seed_and_share(text in phrase()) {
            // A random phrase that passes: only with a valid checksum, and it re-encodes to the same seed.
            if let Ok(seed) = decode_seed(&text, list()) {
                let again = encode_seed(&seed, list());
                prop_assert_eq!(*decode_seed(&again, list()).unwrap(), *seed);
            }
            if let Ok(s) = decode_share(&text, list()) {
                prop_assert!(s.index < shamir::SHARES);
                let back = decode_share(&encode_share(&s, list()), list()).unwrap();
                prop_assert_eq!(back.y.as_slice(), s.y.as_slice());
            }
            let _ = recover_from_shares(&text, &text, list());
        }

        #[test]
        fn fuzz_share_parse_and_combine(a in any::<(u16, u8, [u8; 32])>(), b in any::<(u16, u8, [u8; 32])>(), secret in any::<[u8; 32]>(), rnd in any::<[u8; 32]>()) {
            let mk = |(set_id, index, y): (u16, u8, [u8; 32])| shamir::Share { set_id, index, y: Zeroizing::new(y) };
            let (sa, sb) = (mk(a), mk(b));
            let (ab, ba) = (shamir::combine(&sa, &sb), shamir::combine(&sb, &sa));
            prop_assert_eq!(ab.as_ref().map(|s| **s).ok(), ba.as_ref().map(|s| **s).ok());
            // Header byte of a share phrase: every value either decodes to index < 3 or is refused.
            let mut raw = [0u8; 39];
            raw[0] = a.1;
            raw[3..35].copy_from_slice(&a.2);
            let c = checksum(list(), KIND_SHARE, &raw[..35]);
            raw[35..].copy_from_slice(&c);
            match decode_share(&to_words(&raw, list()), list()) {
                Ok(s) => prop_assert!(a.1 & 0xF0 == KIND_SHARE && s.index == a.1 & 0x0F && s.index < 3),
                Err(e) => prop_assert_eq!(e, SeedError::BadShareHeader),
            }
            let s = shamir::split(&secret, &rnd);
            for (i, j) in [(0, 1), (0, 2), (1, 2), (2, 1)] {
                prop_assert_eq!(*shamir::combine(&s[i], &s[j]).unwrap(), secret);
            }
        }

        #[test]
        fn fuzz_wordlist_rules(words in proptest::collection::vec(nasty_string(12), 0..24), lang in any::<u8>()) {
            let refs: Vec<&str> = words.iter().map(String::as_str).collect();
            let _ = validate_rules(&refs);
            let _ = wordlist::digest(lang, &refs);
            prop_assert_eq!(Wordlist::pinned(lang, &refs).err(), Some(vec![wordlist::Violation::NotPinned(lang)]));
            for w in refs.windows(2) {
                let (a, b): (Vec<char>, Vec<char>) = (w[0].chars().collect(), w[1].chars().collect());
                prop_assert_eq!(within_one(&a, &b), typo_distance(&a, &b, 9) <= 1);
                prop_assert_eq!(typo_distance(&a, &b, 9), typo_distance(&b, &a, 9));
            }
        }
    }
}
