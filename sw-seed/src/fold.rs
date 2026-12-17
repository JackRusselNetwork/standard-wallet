//! Folding of what a person types: lowercase, diacritics removed, by a FIXED whitelist.
//! Claude pre Jacka 2026-12-06.
//!
//! P8 asks for "jednoznačné aj po odstránení diakritiky a po NFKD". Full NFKD would need the Unicode
//! tables (a new dependency); the backup only ever needs the Latin letters of SK, CZ, DE, HU, PL, IT
//! (and close neighbours), so the fold is an explicit table and everything outside it is REFUSED
//! (fail-closed): a word list or a typed word can never contain a character whose folding we did
//! not decide. Decomposed input (a letter followed by a combining mark U+0300–U+036F, what NFD/NFKD
//! produce) folds to the same result as the precomposed letter, so "č" typed either way is "c".
//! Other scripts (Cyrillic, CJK, …) need a fold of their own per script: see
//! `docs/NAVRH_PISMA_SW-SEED.md` (design only, not implemented).
//!
//! **The passphrase (Fable S1).** The second password is NOT folded (case and diacritics matter, it
//! is a secret), but it is put in ONE canonical form before Argon2id: [`normalize_passphrase`]
//! composes a whitelisted letter + combining mark into the precomposed letter (what NFC does for
//! these letters), so "č" typed as NFC (U+010D) or as NFD (c + U+030C) opens the SAME wallet. The
//! composition table [`COMPOSE`] was derived from .NET's `String.Normalize(FormD)` for every
//! decomposable whitelisted letter (an implementation independent of this crate), and a test
//! checks it against the fold table. Anything outside the whitelist is refused, never guessed.
//!
//! **Memory (Fable S4).** Every output is a `Zeroizing<String>` allocated once at its final size
//! (the output is never longer than the input in bytes), so no reallocation leaves a copy behind.
//! This does not protect against swap or a core dump; the OS must (Sejf: no swap).

use zeroize::Zeroizing;

/// Why a string cannot be folded / normalized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldError {
    /// A character outside the whitelist.
    Unsupported(char),
    /// A combining mark with no letter before it.
    DanglingMark,
    /// Passphrase spacing that is easy to get wrong when retyped (Fable S7): a space at the start
    /// or the end, or two spaces in a row. Refused, not trimmed or collapsed.
    Spacing,
}

fn base(c: char) -> Option<&'static str> {
    Some(match c {
        'a'..='z' => return None, // handled by the caller (identity)
        'á' | 'ä' | 'à' | 'â' | 'ã' | 'å' | 'ā' | 'ą' | 'ă' => "a",
        'č' | 'ç' | 'ć' => "c",
        'ď' | 'đ' => "d",
        'é' | 'ě' | 'è' | 'ê' | 'ë' | 'ē' | 'ę' => "e",
        'í' | 'ì' | 'î' | 'ï' | 'ī' => "i",
        'ľ' | 'ĺ' | 'ł' => "l",
        'ň' | 'ñ' | 'ń' => "n",
        'ó' | 'ô' | 'ö' | 'ò' | 'õ' | 'ő' | 'ø' | 'ō' => "o",
        'ŕ' | 'ř' => "r",
        'š' | 'ś' | 'ş' | 'ș' => "s",
        'ť' | 'ţ' | 'ț' => "t",
        'ú' | 'ů' | 'ü' | 'ù' | 'û' | 'ű' | 'ū' => "u",
        'ý' | 'ÿ' => "y",
        'ž' | 'ź' | 'ż' => "z",
        'ß' => "ss",
        _ => return None,
    })
}

/// Canonical composition of the whitelisted letters: (base, combining mark, precomposed), lowercase.
/// `đ ł ø ß` have no canonical decomposition and are not here. Source: .NET `Normalize(FormD)`.
pub const COMPOSE: &[(char, char, char)] = &[
    ('a', '\u{0301}', 'á'), ('a', '\u{0308}', 'ä'), ('a', '\u{0300}', 'à'), ('a', '\u{0302}', 'â'), ('a', '\u{0303}', 'ã'),
    ('a', '\u{030A}', 'å'), ('a', '\u{0304}', 'ā'), ('a', '\u{0328}', 'ą'), ('a', '\u{0306}', 'ă'),
    ('c', '\u{030C}', 'č'), ('c', '\u{0327}', 'ç'), ('c', '\u{0301}', 'ć'),
    ('d', '\u{030C}', 'ď'),
    ('e', '\u{0301}', 'é'), ('e', '\u{030C}', 'ě'), ('e', '\u{0300}', 'è'), ('e', '\u{0302}', 'ê'), ('e', '\u{0308}', 'ë'),
    ('e', '\u{0304}', 'ē'), ('e', '\u{0328}', 'ę'),
    ('i', '\u{0301}', 'í'), ('i', '\u{0300}', 'ì'), ('i', '\u{0302}', 'î'), ('i', '\u{0308}', 'ï'), ('i', '\u{0304}', 'ī'),
    ('l', '\u{030C}', 'ľ'), ('l', '\u{0301}', 'ĺ'),
    ('n', '\u{030C}', 'ň'), ('n', '\u{0303}', 'ñ'), ('n', '\u{0301}', 'ń'),
    ('o', '\u{0301}', 'ó'), ('o', '\u{0302}', 'ô'), ('o', '\u{0308}', 'ö'), ('o', '\u{0300}', 'ò'), ('o', '\u{0303}', 'õ'),
    ('o', '\u{030B}', 'ő'), ('o', '\u{0304}', 'ō'),
    ('r', '\u{0301}', 'ŕ'), ('r', '\u{030C}', 'ř'),
    ('s', '\u{030C}', 'š'), ('s', '\u{0301}', 'ś'), ('s', '\u{0327}', 'ş'), ('s', '\u{0326}', 'ș'),
    ('t', '\u{030C}', 'ť'), ('t', '\u{0327}', 'ţ'), ('t', '\u{0326}', 'ț'),
    ('u', '\u{0301}', 'ú'), ('u', '\u{030A}', 'ů'), ('u', '\u{0308}', 'ü'), ('u', '\u{0300}', 'ù'), ('u', '\u{0302}', 'û'),
    ('u', '\u{030B}', 'ű'), ('u', '\u{0304}', 'ū'),
    ('y', '\u{0301}', 'ý'), ('y', '\u{0308}', 'ÿ'),
    ('z', '\u{030C}', 'ž'), ('z', '\u{0301}', 'ź'), ('z', '\u{0307}', 'ż'),
];

fn is_combining(c: char) -> bool {
    ('\u{0300}'..='\u{036F}').contains(&c)
}

/// The one lowercase form of `c`, if it is a single character.
fn lower1(c: char) -> Option<char> {
    let mut l = c.to_lowercase();
    match (l.next(), l.next()) {
        (Some(x), None) => Some(x),
        _ => None,
    }
}

/// The one uppercase form of `c`, if it is a single character.
fn upper1(c: char) -> Option<char> {
    let mut u = c.to_uppercase();
    match (u.next(), u.next()) {
        (Some(x), None) => Some(x),
        _ => None,
    }
}

/// Is `c` a letter a word list may contain (lowercase, precomposed, whitelisted)?
pub fn is_list_letter(c: char) -> bool {
    c.is_ascii_lowercase() || base(c).is_some()
}

/// Fold `s`: lowercase, diacritics removed, combining marks dropped. Refuses anything outside the
/// whitelist (digits, punctuation, other scripts, spaces inside the word).
pub fn fold(s: &str) -> Result<Zeroizing<String>, FoldError> {
    // Never longer than `s` in bytes (a letter folds to ≤ its own UTF-8 length, marks vanish).
    let mut out = Zeroizing::new(String::with_capacity(s.len()));
    let mut after_letter = false;
    for upper in s.chars() {
        if is_combining(upper) {
            if !after_letter {
                return Err(FoldError::DanglingMark);
            }
            continue;
        }
        let c = lower1(upper).ok_or(FoldError::Unsupported(upper))?;
        if c.is_ascii_lowercase() {
            out.push(c);
        } else if let Some(b) = base(c) {
            out.push_str(b);
        } else {
            return Err(FoldError::Unsupported(upper));
        }
        after_letter = true;
    }
    Ok(out)
}

/// A whitelisted letter (either case) that a combining mark may follow.
fn composable(c: char) -> bool {
    c.is_ascii_alphabetic()
}

/// The canonical (composed) form of the passphrase (Fable S1). Kept: printable ASCII (U+0020–U+007E,
/// case and spaces matter) and the whitelisted letters of [`fold`] in either case. A combining mark
/// is composed with the letter before it via [`COMPOSE`]; a mark that does not compose, a dangling
/// mark, a second mark, or any other character (other scripts, NBSP, emoji, control) is REFUSED —
/// the wallet asks for another passphrase rather than derive a seed it may not reproduce later.
pub fn normalize_passphrase(p: &str) -> Result<Zeroizing<String>, FoldError> {
    // Composition only shortens (base 1 B + mark 2 B → letter 2 B): one allocation, final size.
    let mut out = Zeroizing::new(String::with_capacity(p.len()));
    let mut prev_composable = false;
    for c in p.chars() {
        if is_combining(c) {
            if !prev_composable {
                return Err(if out.is_empty() { FoldError::DanglingMark } else { FoldError::Unsupported(c) });
            }
            let b = out.pop().ok_or(FoldError::DanglingMark)?;
            let lb = b.to_ascii_lowercase();
            let composed = COMPOSE.iter().find(|(x, m, _)| *x == lb && *m == c).map(|(_, _, k)| *k).ok_or(FoldError::Unsupported(c))?;
            let composed = if b.is_ascii_uppercase() { upper1(composed).ok_or(FoldError::Unsupported(c))? } else { composed };
            out.push(comma_below(composed));
            prev_composable = false; // a second mark is refused
            continue;
        }
        // A non-ASCII letter only in its standard form: U+212B (Ångström sign) lowercases to å but is
        // not Å; NFC would rewrite it, so it is refused rather than kept as a second spelling.
        let ok = (' '..='~').contains(&c) || lower1(c).is_some_and(|l| base(l).is_some() && (l == c || upper1(l) == Some(c)));
        if !ok {
            return Err(FoldError::Unsupported(c));
        }
        // S7: a space never at the start, never twice in a row (the end is checked below).
        if c == ' ' && (out.is_empty() || out.ends_with(' ')) {
            return Err(FoldError::Spacing);
        }
        out.push(comma_below(c));
        prev_composable = composable(c);
    }
    if out.ends_with(' ') {
        return Err(FoldError::Spacing);
    }
    Ok(out)
}

/// Fable S8 (Claude pre Jacka 2026-12-06): Romanian (and Turkish-keyboard) users type s/t with a
/// cedilla or with a comma below for the same letter, depending on the keyboard. NFC keeps them
/// apart, so the passphrase unifies them to ONE form: the comma below (ș ț, the correct Romanian
/// letters). Same UTF-8 length, so the buffer still never grows.
fn comma_below(c: char) -> char {
    match c {
        'ş' => 'ș',
        'Ş' => 'Ș',
        'ţ' => 'ț',
        'Ţ' => 'Ț',
        _ => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_diacritics_case_and_decomposed_input() {
        assert_eq!(fold("Šťastný").unwrap().as_str(), "stastny");
        assert_eq!(fold("ŽĽUŤOUČKÝ").unwrap().as_str(), "zlutoucky");
        assert_eq!(fold("c\u{030C}aj").unwrap().as_str(), "caj", "NFD č = precomposed č");
        assert_eq!(fold("čaj").unwrap().as_str(), "caj");
        assert_eq!(fold("Straße").unwrap().as_str(), "strasse");
        assert_eq!(fold("łódź").unwrap().as_str(), "lodz");
        assert_eq!(fold("őrült").unwrap().as_str(), "orult");
    }

    #[test]
    fn refuses_what_it_did_not_decide() {
        assert_eq!(fold("a1"), Err(FoldError::Unsupported('1')));
        assert_eq!(fold("a b"), Err(FoldError::Unsupported(' ')));
        assert_eq!(fold("ж"), Err(FoldError::Unsupported('ж')));
        assert_eq!(fold("\u{030C}a"), Err(FoldError::DanglingMark));
        assert_eq!(fold("ﬁ"), Err(FoldError::Unsupported('ﬁ')), "compatibility ligatures are refused, not guessed");
    }

    /// S4: one allocation at the final size — the buffer never grows (no stale copy on the heap).
    #[test]
    fn fold_allocates_once_at_the_final_size() {
        for s in ["ŽĽUŤOUČKÝ", "c\u{030C}aj", "Straße", "aaaa", "\u{1E9E}", "\u{212A}"] {
            let f = fold(s).unwrap();
            assert_eq!(f.capacity(), s.len(), "{s}");
            assert!(f.len() <= s.len(), "{s}");
        }
    }

    /// The composition table agrees with the fold table: every entry composes a whitelisted base +
    /// mark into a whitelisted letter that folds back to the base, the uppercase form is a single
    /// character, and no (base, mark) pair is listed twice.
    #[test]
    fn compose_table_agrees_with_the_fold_table() {
        for (i, (b, m, c)) in COMPOSE.iter().enumerate() {
            assert!(b.is_ascii_lowercase() && is_combining(*m), "{c}");
            assert_eq!(fold(&c.to_string()).unwrap().as_str(), b.to_string(), "{c}");
            assert_eq!(fold(&format!("{b}{m}")).unwrap().as_str(), b.to_string(), "{c}");
            assert!(upper1(*c).is_some(), "{c}");
            assert!(!COMPOSE[i + 1..].iter().any(|(x, y, _)| x == b && y == m), "{b}+{m:?} twice");
        }
        // Every decomposable whitelisted letter is in the table (đ ł ø ß have no decomposition).
        let listed: Vec<char> = COMPOSE.iter().map(|e| e.2).collect();
        for c in "áäàâãåāąăčçćďéěèêëēęíìîïīľĺňñńóôöòõőōŕřšśşșťţțúůüùûűūýÿžźż".chars() {
            assert!(listed.contains(&c), "{c} missing");
        }
        assert_eq!(listed.len(), 58);
    }

    /// Fable S1: NFC and NFD spellings of the same passphrase normalize to the same bytes.
    #[test]
    fn passphrase_nfc_and_nfd_are_one_form() {
        let n = |s: &str| normalize_passphrase(s).unwrap();
        assert_eq!(n("\u{010D}"), n("c\u{030C}"), "č NFC = NFD");
        assert_eq!(n("\u{010C}"), n("C\u{030C}"), "Č NFC = NFD");
        assert_eq!(n("\u{010D}").as_str(), "\u{010D}", "the canonical form is the composed one");
        assert_eq!(n("Kôň ŽLTÝ 7!").as_str(), n("Ko\u{0302}n\u{030C} Z\u{030C}LTY\u{0301} 7!").as_str());
        for (b, m, c) in COMPOSE {
            assert_eq!(n(&format!("x{b}{m}y")).as_str(), format!("x{}y", comma_below(*c)));
            let (ub, uc) = (b.to_ascii_uppercase(), upper1(*c).unwrap());
            assert_eq!(n(&format!("{ub}{m}")).as_str(), comma_below(uc).to_string());
        }
        // Case, spaces and punctuation are kept: they are part of the secret.
        assert_ne!(n("Heslo"), n("heslo"));
        assert_ne!(n("a b"), n("ab"));
        assert_eq!(n("").as_str(), "");
    }

    #[test]
    fn passphrase_refuses_what_it_cannot_reproduce() {
        assert_eq!(normalize_passphrase("\u{030C}c"), Err(FoldError::DanglingMark));
        assert_eq!(normalize_passphrase("q\u{030C}"), Err(FoldError::Unsupported('\u{030C}')), "no such letter");
        assert_eq!(normalize_passphrase("c\u{030C}\u{0301}"), Err(FoldError::Unsupported('\u{0301}')), "two marks");
        assert_eq!(normalize_passphrase("1\u{0301}"), Err(FoldError::Unsupported('\u{0301}')), "mark on a digit");
        assert_eq!(normalize_passphrase("ж"), Err(FoldError::Unsupported('ж')));
        assert_eq!(normalize_passphrase("a\u{00A0}b"), Err(FoldError::Unsupported('\u{00A0}')), "NBSP");
        assert_eq!(normalize_passphrase("tab\t"), Err(FoldError::Unsupported('\t')));
        assert_eq!(normalize_passphrase("ﬁ"), Err(FoldError::Unsupported('ﬁ')));
        assert_eq!(normalize_passphrase("\u{212B}"), Err(FoldError::Unsupported('\u{212B}')), "Ångström sign: NFC would map it; we refuse");
    }

    /// Fable S7: leading, trailing and doubled spaces are refused (fail-closed), never trimmed.
    #[test]
    fn passphrase_spacing_is_refused_not_guessed() {
        for bad in [" heslo", "heslo ", "dve  medzery", " ", "  ", "a  "] {
            assert_eq!(normalize_passphrase(bad), Err(FoldError::Spacing), "{bad:?}");
        }
        assert_eq!(normalize_passphrase("jedna medzera tu").unwrap().as_str(), "jedna medzera tu");
        assert_eq!(normalize_passphrase("").unwrap().as_str(), "", "no passphrase stays allowed");
    }

    /// Fable S8: s/t with a cedilla and with a comma below are one letter in the passphrase.
    #[test]
    fn passphrase_cedilla_and_comma_below_are_one_form() {
        let n = |s: &str| normalize_passphrase(s).unwrap();
        assert_eq!(n("\u{015F}\u{0163}"), n("\u{0219}\u{021B}"), "ş ţ = ș ț");
        assert_eq!(n("\u{015E}\u{0162}"), n("\u{0218}\u{021A}"), "Ş Ţ = Ș Ț");
        assert_eq!(n("s\u{0327}t\u{0327}"), n("s\u{0326}t\u{0326}"), "NFD cedilla = NFD comma");
        assert_eq!(n("\u{015F}").as_str(), "\u{0219}", "the canonical form is the comma below");
        assert_ne!(n("\u{0219}"), n("s"), "the diacritic still matters");
    }
}
