//! Shamir on arbitrary shares (Claude pre Jacka 2026-12-06): `combine` never panics, is symmetric,
//! and `split` then any pair gives the secret back.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sw_seed::shamir::{combine, split, Share};
use zeroize::Zeroizing;

fn share(b: &[u8]) -> Share {
    let mut y = Zeroizing::new([0u8; 32]);
    y.copy_from_slice(&b[3..35]);
    Share { set_id: u16::from_be_bytes([b[0], b[1]]), index: b[2], y }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 70 {
        return;
    }
    let (a, b) = (share(&data[..35]), share(&data[35..70]));
    let ab = combine(&a, &b);
    let ba = combine(&b, &a);
    assert_eq!(ab.as_ref().map(|s| **s).ok(), ba.as_ref().map(|s| **s).ok(), "symmetric");
    assert_eq!(ab.err(), ba.err());
    // Split/combine round trip with fuzzed secret and randomness.
    let mut secret = [0u8; 32];
    let mut rnd = [0u8; 32];
    secret.copy_from_slice(&data[3..35]);
    rnd.copy_from_slice(&data[38..70]);
    let s = split(&secret, &rnd);
    for (i, j) in [(0, 1), (0, 2), (1, 2), (1, 0), (2, 0), (2, 1)] {
        assert_eq!(*combine(&s[i], &s[j]).unwrap(), secret);
    }
});
