//! Word-list validator on arbitrary lists (Claude pre Jacka 2026-12-06): never a panic, the O(n)
//! `within_one` agrees with the full Damerau-Levenshtein distance, and an unpinned list is refused
//! whatever it holds (PINNED is empty until the first real list).
#![no_main]
use libfuzzer_sys::fuzz_target;
use sw_seed::wordlist::{digest, typo_distance, validate_rules, within_one, Violation, Wordlist};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let words: Vec<&str> = s.split('\n').take(64).collect();
    let _ = validate_rules(&words);
    let lang = data.first().copied().unwrap_or(0);
    let _ = digest(lang, &words);
    assert_eq!(Wordlist::pinned(lang, &words).err(), Some(vec![Violation::NotPinned(lang)]));
    for w in words.windows(2) {
        let (a, b): (Vec<char>, Vec<char>) = (w[0].chars().take(40).collect(), w[1].chars().take(40).collect());
        assert_eq!(within_one(&a, &b), typo_distance(&a, &b, 9) <= 1, "{:?} {:?}", w[0], w[1]);
        assert_eq!(typo_distance(&a, &b, 9), typo_distance(&b, &a, 9), "symmetric");
    }
});
