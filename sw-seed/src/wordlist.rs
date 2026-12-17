//! Word lists and their validator (P8, Jack 6. 12.: 4096 words). Claude pre Jacka 2026-12-06.
//!
//! Rules for every list (checked here, and by a test for every list that ships):
//!
//! 1. exactly [`WORDS`] = 4096 words (12 bits each);
//! 2. every word 3–10 letters, lowercase, precomposed, only whitelisted letters ([`crate::fold`]);
//! 3. no word is a prefix of another — on the written form AND on the folded form;
//! 4. every two words differ by ≥ 2 typos (Damerau-Levenshtein, optimal string alignment) — on the
//!    written form AND without diacritics, so a missing háček never lands on another valid word;
//! 5. lists that ship together are disjoint the same way (≥ 2 typos across lists, folded), so the
//!    language of a backup is never ambiguous;
//! 6. the list's digest is pinned in this crate ([`PINNED`]); [`Wordlist::pinned`] is the only
//!    public constructor.
//!
//! The rules replace "unique in the first 4 letters", which 4096 words cannot meet.

use crate::fold::{fold, is_list_letter};
use std::collections::HashMap;

/// Words in a list: 2^12.
pub const WORDS: usize = 4096;
pub const MIN_LEN: usize = 3;
pub const MAX_LEN: usize = 10;
/// Longest word in UTF-8 bytes: every whitelisted letter is at most 2 bytes (Fable S4: buffers are
/// allocated for the maximum once).
pub const MAX_WORD_BYTES: usize = 2 * MAX_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    Count(usize),
    BadLetter { word: String },
    Length { word: String, len: usize },
    /// Same word twice (after folding).
    Duplicate { a: String, b: String },
    Prefix { a: String, b: String },
    /// One typo apart (`folded`: only once the diacritics are removed).
    TooClose { a: String, b: String, folded: bool },
    /// Two shipped lists share a word or come within one typo (folded).
    CrossList { a: String, b: String },
    DigestMismatch,
    /// No digest is pinned in this crate for this language index.
    NotPinned(u8),
    /// More than [`MAX_VIOLATIONS`] problems: validation stopped there (Fable F3/TooMany). A list
    /// with this is refused like any other violation.
    TooMany,
}

/// The validator stops after this many violations, so a bad list cannot make it allocate millions
/// of entries (a 4096-word list has ~8.4 M pairs; two lists ~16.7 M cross pairs).
pub const MAX_VIOLATIONS: usize = 1000;

/// True once `out` is full; then it ends with exactly one [`Violation::TooMany`].
fn full(out: &mut Vec<Violation>) -> bool {
    if out.len() < MAX_VIOLATIONS {
        return false;
    }
    // Already-capped parts may be joined (validate: Count + rules): keep exactly cap + one TooMany.
    out.retain(|v| *v != Violation::TooMany);
    out.truncate(MAX_VIOLATIONS);
    out.push(Violation::TooMany);
    true
}

/// Damerau-Levenshtein distance (optimal string alignment), with an early exit once it is ≥ `cap`.
pub fn typo_distance(a: &[char], b: &[char], cap: usize) -> usize {
    let (n, m) = (a.len(), b.len());
    if n.abs_diff(m) >= cap {
        return cap;
    }
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = v;
        }
    }
    d[n][m].min(cap)
}

/// Is the typo distance ≤ 1 (one substitution, insertion, deletion or adjacent transposition)?
/// The validator only needs this question; it is exact and O(n), so the 8.4 M pairs of a
/// 4096-word list stay cheap. Cross-checked against [`typo_distance`] in a test.
pub fn within_one(a: &[char], b: &[char]) -> bool {
    let (s, l) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let i = s.iter().zip(l).take_while(|(x, y)| x == y).count();
    match l.len() - s.len() {
        0 => {
            i == s.len()
                || s[i + 1..] == l[i + 1..]
                || (i + 1 < s.len() && s[i] == l[i + 1] && s[i + 1] == l[i] && s[i + 2..] == l[i + 2..])
        }
        1 => s[i..] == l[i + 1..],
        _ => false,
    }
}

struct Entry {
    word: String,
    chars: Vec<char>,
    folded: String,
    fchars: Vec<char>,
}

fn entries(words: &[&str], out: &mut Vec<Violation>) -> Vec<Entry> {
    let mut v = Vec::with_capacity(words.len());
    for w in words {
        let chars: Vec<char> = w.chars().collect();
        if chars.is_empty() || !chars.iter().all(|c| is_list_letter(*c)) {
            out.push(Violation::BadLetter { word: (*w).to_owned() });
            continue;
        }
        if !(MIN_LEN..=MAX_LEN).contains(&chars.len()) {
            out.push(Violation::Length { word: (*w).to_owned(), len: chars.len() });
        }
        let folded = fold(w).map(|f| String::clone(&f)).unwrap_or_default();
        let fchars = folded.chars().collect();
        v.push(Entry { word: (*w).to_owned(), chars, folded, fchars });
    }
    v
}

fn pair_rules(a: &Entry, b: &Entry, out: &mut Vec<Violation>) {
    if a.folded == b.folded {
        out.push(Violation::Duplicate { a: a.word.clone(), b: b.word.clone() });
        return;
    }
    if a.word.starts_with(&b.word) || b.word.starts_with(&a.word) || a.folded.starts_with(&b.folded) || b.folded.starts_with(&a.folded) {
        out.push(Violation::Prefix { a: a.word.clone(), b: b.word.clone() });
    }
    if within_one(&a.chars, &b.chars) {
        out.push(Violation::TooClose { a: a.word.clone(), b: b.word.clone(), folded: false });
    } else if within_one(&a.fchars, &b.fchars) {
        out.push(Violation::TooClose { a: a.word.clone(), b: b.word.clone(), folded: true });
    }
}

/// Rules 2–4 for any number of words (small test lists included). Empty = valid.
pub fn validate_rules(words: &[&str]) -> Vec<Violation> {
    let mut out = Vec::new();
    let e = entries(words, &mut out);
    if full(&mut out) {
        return out;
    }
    for i in 0..e.len() {
        for j in i + 1..e.len() {
            pair_rules(&e[i], &e[j], &mut out);
            if full(&mut out) {
                return out;
            }
        }
    }
    out
}

/// Rules 1–4: a list that can ship.
pub fn validate(words: &[&str]) -> Vec<Violation> {
    let mut out = Vec::new();
    if words.len() != WORDS {
        out.push(Violation::Count(words.len()));
    }
    out.extend(validate_rules(words));
    full(&mut out);
    out
}

/// Rule 5 across lists that ship together.
pub fn validate_disjoint(lists: &[&Wordlist]) -> Vec<Violation> {
    let mut out = Vec::new();
    for (i, a) in lists.iter().enumerate() {
        for b in &lists[i + 1..] {
            let cbs: Vec<Vec<char>> = b.folded.iter().map(|w| w.chars().collect()).collect();
            for wa in &a.folded {
                let ca: Vec<char> = wa.chars().collect();
                for (wb, cb) in b.folded.iter().zip(&cbs) {
                    if within_one(&ca, cb) {
                        out.push(Violation::CrossList { a: wa.clone(), b: wb.clone() });
                        if full(&mut out) {
                            return out;
                        }
                    }
                }
            }
        }
    }
    out
}

/// A validated list of 4096 words for language `lang` (its index is bound into every checksum).
pub struct Wordlist {
    lang: u8,
    words: Vec<String>,
    folded: Vec<String>,
    index: HashMap<String, u16>,
    digest: [u8; 32],
}

/// Rule 6 (Fable S3, Claude pre Jacka 2026-12-06): the digest of every list that ships, pinned IN
/// THIS CRATE, by language index. A list is data (it may come from a file or an app bundle); only a
/// list that hashes to its pin here becomes a [`Wordlist`]. A shipped entry is never changed or
/// removed (old backups must keep opening); new languages are appended. Empty until the first real
/// list passes the validator and a native speaker's review.
pub const PINNED: &[(u8, [u8; 32])] = &[];

/// The pinned digest of language `lang`, if that language ships.
pub fn pinned_digest(lang: u8) -> Option<[u8; 32]> {
    PINNED.iter().find(|(l, _)| *l == lang).map(|(_, d)| *d)
}

impl Wordlist {
    /// The ONLY public constructor: `words` must hash to the digest [`PINNED`] for `lang` (rule 6),
    /// then pass rules 1–4. A list that is not pinned here is refused, whatever it contains.
    pub fn pinned(lang: u8, words: &[&str]) -> Result<Self, Vec<Violation>> {
        let pin = pinned_digest(lang).ok_or_else(|| vec![Violation::NotPinned(lang)])?;
        Self::against_pin(lang, words, &pin)
    }

    fn against_pin(lang: u8, words: &[&str], pin: &[u8; 32]) -> Result<Self, Vec<Violation>> {
        if &digest(lang, words) != pin {
            return Err(vec![Violation::DigestMismatch]);
        }
        Self::validated(lang, words)
    }

    /// Validate `words` (rules 1–4) and index them. Crate-private: outside, only [`Self::pinned`].
    fn validated(lang: u8, words: &[&str]) -> Result<Self, Vec<Violation>> {
        let bad = validate(words);
        if !bad.is_empty() {
            return Err(bad);
        }
        let folded: Vec<String> = words.iter().map(|w| fold(w).map(|f| String::clone(&f)).unwrap_or_default()).collect();
        let index = folded.iter().enumerate().map(|(i, f)| (f.clone(), u16::try_from(i).unwrap_or(u16::MAX))).collect();
        Ok(Wordlist { lang, words: words.iter().map(|w| (*w).to_owned()).collect(), folded, index, digest: digest(lang, words) })
    }

    pub fn lang(&self) -> u8 {
        self.lang
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn word(&self, i: u16) -> &str {
        &self.words[usize::from(i) % WORDS]
    }
    /// The index of a typed word (any case, with or without diacritics, NFC or NFD).
    pub fn index_of(&self, typed: &str) -> Option<u16> {
        // The folded word is a secret: `Zeroizing`, allocated once (Fable S4).
        self.index.get(fold(typed.trim_matches(crate::WORD_SEPARATORS)).ok()?.as_str()).copied()
    }
}

/// The pinned digest of a list: BLAKE3, domain `JACK/SW-SEED/v1 wordlist`, over the language index
/// and the words (each length-prefixed).
pub fn digest(lang: u8, words: &[&str]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("JACK/SW-SEED/v1 wordlist");
    h.update(&[lang]);
    for w in words {
        h.update(&(w.len() as u64).to_le_bytes());
        h.update(w.as_bytes());
    }
    *h.finalize().as_bytes()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A synthetic 4096-word TEST list that meets every rule by construction: 4 letters from a
    /// 17-letter alphabet, c3 = (c0 + 2·c1 + 3·c2) mod 17 — a weighted check letter that catches any
    /// single substitution and any adjacent transposition (17 is prime). `shift` moves the alphabet
    /// so two such lists can be compared. NOT a real list (those are built and reviewed separately).
    pub(crate) fn synthetic(shift: u8) -> Vec<String> {
        let letter = |v: u32| char::from(b'a' + shift + u8::try_from(v).unwrap());
        let mut v = Vec::with_capacity(WORDS);
        for n in 0..4096u32 {
            let (c0, c1, c2) = (n >> 8, (n >> 4) & 15, n & 15);
            let c3 = (c0 + 2 * c1 + 3 * c2) % 17;
            v.push([c0, c1, c2, c3].iter().map(|c| letter(*c)).collect());
        }
        v
    }

    pub(crate) fn synthetic_list(lang: u8) -> Wordlist {
        let w = synthetic(0);
        let refs: Vec<&str> = w.iter().map(String::as_str).collect();
        Wordlist::validated(lang, &refs).unwrap()
    }

    #[test]
    fn typo_distance_counts_transpositions_as_one() {
        let d = |a: &str, b: &str| typo_distance(&a.chars().collect::<Vec<_>>(), &b.chars().collect::<Vec<_>>(), 9);
        assert_eq!(d("kost", "kots"), 1);
        assert_eq!(d("kost", "kosti"), 1);
        assert_eq!(d("kost", "most"), 1);
        assert_eq!(d("kost", "mosty"), 2);
        assert_eq!(d("abc", "abc"), 0);
    }

    #[test]
    fn within_one_agrees_with_the_full_distance() {
        let w = ["kost", "kots", "most", "kosti", "ost", "kos", "okst", "kostt", "abcd", "badc", "a", "", "ab", "ba", "abc"];
        for a in w {
            for b in w {
                let (ca, cb): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
                assert_eq!(within_one(&ca, &cb), typo_distance(&ca, &cb, 9) <= 1, "{a} {b}");
            }
        }
    }

    #[test]
    fn the_synthetic_4096_list_passes_every_rule() {
        let l = synthetic_list(0);
        assert_eq!(l.word(0), "aaaa");
        assert_eq!(l.index_of("AAAA"), Some(0));
        assert_eq!(l.index_of("aaab"), None, "one typo away is never a valid word");
    }

    #[test]
    fn the_validator_catches_every_rule() {
        let v = validate_rules(&["kost", "kosť", "most", "dom", "domov", "ab", "abcdefghijk", "lúka", "luka", "šťava", "stava", "pes1", "ořech", "orech"]);
        let has = |p: &dyn Fn(&Violation) -> bool| v.iter().any(p);
        assert!(has(&|x| matches!(x, Violation::Duplicate { a, b } if a == "kost" && b == "kosť")), "same word without diacritics");
        assert!(has(&|x| matches!(x, Violation::TooClose { a, b, folded: false } if a == "kost" && b == "most")));
        assert!(has(&|x| matches!(x, Violation::Prefix { a, b } if a == "dom" && b == "domov")));
        assert!(has(&|x| matches!(x, Violation::Length { word, .. } if word == "ab")));
        assert!(has(&|x| matches!(x, Violation::Length { word, .. } if word == "abcdefghijk")));
        assert!(has(&|x| matches!(x, Violation::Duplicate { a, b } if a == "lúka" && b == "luka")));
        assert!(has(&|x| matches!(x, Violation::Duplicate { a, b } if a == "šťava" && b == "stava")));
        assert!(has(&|x| matches!(x, Violation::BadLetter { word } if word == "pes1")));
        assert!(has(&|x| matches!(x, Violation::Duplicate { a, b } if a == "ořech" && b == "orech")));
        // One typo apart only once the diacritics are gone.
        let v = validate_rules(&["žaba", "zabo"]);
        assert!(v.iter().any(|x| matches!(x, Violation::TooClose { folded: true, .. })), "{v:?}");
        assert!(validate_rules(&["slnko", "voda", "chlieb"]).is_empty());
        assert_eq!(validate(&["slnko"]), vec![Violation::Count(1)]);
        assert!(validate_rules(&["Pes"]).iter().any(|x| matches!(x, Violation::BadLetter { .. })), "uppercase is not a list form");
    }

    #[test]
    fn shipped_lists_must_be_disjoint_and_the_digest_is_pinned() {
        let a = synthetic_list(0);
        let b = synthetic_list(1); // the same words under another language index
        assert!(!validate_disjoint(&[&a, &b]).is_empty(), "two lists with the same words collide");
        // "zz" + every word: 2 letters longer than any word of `a`, so never within one typo of it.
        let shifted: Vec<String> = synthetic(0).iter().map(|w| format!("zz{w}")).collect();
        let refs: Vec<&str> = shifted.iter().map(String::as_str).collect();
        let c = Wordlist::validated(2, &refs).unwrap();
        assert!(validate_disjoint(&[&a, &c]).is_empty());
        let w = synthetic(0);
        let refs: Vec<&str> = w.iter().map(String::as_str).collect();
        assert!(Wordlist::against_pin(0, &refs, &a.digest()).is_ok());
        assert_eq!(Wordlist::pinned(0, &refs).err(), Some(vec![Violation::NotPinned(0)]), "the test list is not pinned: refused");
        assert_eq!(Wordlist::against_pin(0, &refs, &[0; 32]).err(), Some(vec![Violation::DigestMismatch]));
        assert_ne!(a.digest(), b.digest(), "the language index is in the digest");
    }

    /// Fable S3: the pinned table is well formed — one digest per language, never two.
    #[test]
    fn the_pinned_table_has_one_digest_per_language() {
        for (i, (l, d)) in PINNED.iter().enumerate() {
            assert!(!PINNED[i + 1..].iter().any(|(m, _)| m == l), "language {l} pinned twice");
            assert_eq!(pinned_digest(*l), Some(*d));
        }
        assert_eq!(pinned_digest(250), None);
    }

    /// Fable S4: `MAX_WORD_BYTES` really bounds a word — every whitelisted letter is ≤ 2 bytes.
    #[test]
    fn max_word_bytes_bounds_every_list_word() {
        let letters = crate::fold::COMPOSE.iter().map(|e| e.2).chain(['đ', 'ł', 'ø', 'ß']).chain('a'..='z');
        for c in letters {
            assert!(is_list_letter(c), "{c}");
            assert!(c.len_utf8() * MAX_LEN <= MAX_WORD_BYTES, "{c}");
        }
    }

    /// U9 (OVERENIE W-S1, Claude pre Jacka 2026-12-06) — a substituted word list. The list is data (a
    /// file, an app bundle); a list with one word swapped, the words reordered, or the same words
    /// under another language index does not match the pin and never becomes a `Wordlist` (so it can never decode a phrase).
    #[test]
    fn u9_a_substituted_word_list_is_refused_by_its_pin() {
        let pin = synthetic_list(0).digest();
        let words = synthetic(0);
        let refs: Vec<&str> = words.iter().map(String::as_str).collect();
        assert!(Wordlist::against_pin(0, &refs, &pin).is_ok());
        let mut swapped = refs.clone();
        swapped[1234] = "zzzz";
        assert_eq!(Wordlist::against_pin(0, &swapped, &pin).err(), Some(vec![Violation::DigestMismatch]));
        let mut reordered = refs.clone();
        reordered.swap(0, 1);
        assert_eq!(Wordlist::against_pin(0, &reordered, &pin).err(), Some(vec![Violation::DigestMismatch]));
        assert_eq!(Wordlist::against_pin(1, &refs, &pin).err(), Some(vec![Violation::DigestMismatch]));
        assert_eq!(Wordlist::pinned(0, &refs).err(), Some(vec![Violation::NotPinned(0)]), "nothing ships unpinned");
    }

    /// Fable F3 (TooMany): a list where every pair collides stops at the cap with one TooMany,
    /// instead of ~8.4 M entries; below the cap nothing is cut.
    #[test]
    fn validator_stops_at_the_cap() {
        let words: Vec<String> = (0..200).map(|i| format!("ab{}", ["a", "b", "c", "d", "e"][i % 5].repeat(1 + i / 5))).collect();
        let refs: Vec<&str> = words.iter().map(String::as_str).collect();
        let v = validate_rules(&refs);
        assert_eq!(v.len(), MAX_VIOLATIONS + 1, "cap + TooMany");
        assert_eq!(v.last(), Some(&Violation::TooMany));
        assert_eq!(v.iter().filter(|x| **x == Violation::TooMany).count(), 1);
        let w = validate(&refs);
        assert_eq!(w.len(), MAX_VIOLATIONS + 1);
        assert_eq!(w.first(), Some(&Violation::Count(200)));
        assert_eq!(w.last(), Some(&Violation::TooMany));
        // Few problems: all reported, no TooMany.
        let few = validate_rules(&["kost", "most", "dom", "domov"]);
        assert!(!few.is_empty() && few.len() < MAX_VIOLATIONS && !few.contains(&Violation::TooMany));
    }
}
