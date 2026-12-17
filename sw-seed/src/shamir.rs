//! Shamir 2-of-3 over GF(2^8), with a digest and a set id (P8). Claude pre Jacka 2026-12-06.
//!
//! Layout (the SLIP-39 idea, our own format): a line through two fixed points — x = 255 holds the
//! secret, x = 254 holds `digest(4) ‖ R(28)` with `digest = H(R ‖ secret)[..4]` — evaluated at
//! x = 1, 2, 3 gives the three shares. Any two rebuild both fixed points and the digest proves the
//! rebuilt secret is the one that was split (two shares of different sets, or a corrupted share
//! that still passed its own checksum, are refused instead of silently giving a wrong seed). The
//! set id (16 bits) lets the wallet say "these two shares are not from the same backup" before any
//! math.
//!
//! **What ONE share reveals (Fable S5, corrected; Claude pre Jacka 2026-12-06).** It is NOT
//! "nothing". Bytes 4..32 of a share are the secret masked by the uniform R: alone they say nothing.
//! But bytes 0..4 carry the digest, and the digest is a function of R and the secret. Whoever holds
//! one share and GUESSES the whole 32-byte secret can compute the R that guess implies, then its
//! digest, and check it against the share: a wrong guess survives with probability 2^-32. So one
//! share is a 32-bit check value on a full guess — it leaks at most 32 bits (≥ 224 of a uniform
//! 256-bit secret stay unknown) and turns an offline guess of the secret into a verifiable one. For
//! a seed from [`crate::new_seed`] (256 bits, OS ‖ user) that is harmless; a LOW-entropy secret
//! must never be split this way. It also reveals its set id and index (public by design). SLIP-39,
//! which this follows, has the same property.

use zeroize::Zeroizing;

/// Shares in a set, and how many rebuild the secret.
pub const SHARES: u8 = 3;
pub const THRESHOLD: u8 = 2;

const X_SECRET: u8 = 255;
const X_DIGEST: u8 = 254;

/// GF(2^8) product, AES polynomial x^8+x^4+x^3+x+1, without data-dependent branches.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & carry);
        b >>= 1;
    }
    p
}

/// a^254 = a^-1 (a ≠ 0), square-and-multiply with a fixed schedule.
fn inv(a: u8) -> u8 {
    let mut r = 1u8;
    let mut base = a;
    let mut e = 254u8;
    for _ in 0..8 {
        let m = mul(r, base);
        let bit = 0u8.wrapping_sub(e & 1);
        r = (m & bit) | (r & !bit);
        base = mul(base, base);
        e >>= 1;
    }
    r
}

/// The line through (x1, y1) and (x2, y2), evaluated at x (x1 ≠ x2), byte-wise.
fn line_at(x1: u8, y1: &[u8; 32], x2: u8, y2: &[u8; 32], x: u8) -> Zeroizing<[u8; 32]> {
    // f(x) = y1·(x−x2)/(x1−x2) + y2·(x−x1)/(x2−x1); − is ⊕ in GF(2^8).
    let d = inv(x1 ^ x2);
    let (l1, l2) = (mul(x ^ x2, d), mul(x ^ x1, d));
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        out[i] = mul(y1[i], l1) ^ mul(y2[i], l2);
    }
    out
}

fn digest(r: &[u8], secret: &[u8; 32]) -> [u8; 4] {
    let mut h = blake3::Hasher::new_derive_key("JACK/SW-SEED/v1 share digest");
    h.update(r);
    h.update(secret);
    let d = h.finalize();
    let mut out = [0u8; 4];
    out.copy_from_slice(&d.as_bytes()[..4]);
    out
}

/// One share: index 0..3 (x = index + 1), its set, and its value (secret: zeroized on drop).
pub struct Share {
    pub set_id: u16,
    pub index: u8,
    pub y: Zeroizing<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShamirError {
    /// The two shares come from different backups.
    DifferentSets,
    /// The same share twice.
    SameShare,
    /// Index outside 0..3.
    BadIndex(u8),
    /// The rebuilt secret does not match the digest: a share is wrong.
    Digest,
}

/// Split `secret` into 3 shares, any 2 rebuild it. `rnd` is fresh randomness from the caller
/// (OS): bytes 0..28 = R, 28..30 = set id. The same `rnd` gives the same shares (test vectors).
pub fn split(secret: &[u8; 32], rnd: &[u8; 32]) -> [Share; 3] {
    let r = &rnd[..28];
    let mut p_digest = Zeroizing::new([0u8; 32]);
    p_digest[..4].copy_from_slice(&digest(r, secret));
    p_digest[4..].copy_from_slice(r);
    let set_id = u16::from_be_bytes([rnd[28], rnd[29]]);
    let share = |index: u8| Share { set_id, index, y: line_at(X_SECRET, secret, X_DIGEST, &p_digest, index + 1) };
    [share(0), share(1), share(2)]
}

/// Rebuild the secret from two shares of the same set; the digest must match.
pub fn combine(a: &Share, b: &Share) -> Result<Zeroizing<[u8; 32]>, ShamirError> {
    for s in [a, b] {
        if s.index >= SHARES {
            return Err(ShamirError::BadIndex(s.index));
        }
    }
    if a.set_id != b.set_id {
        return Err(ShamirError::DifferentSets);
    }
    if a.index == b.index {
        return Err(ShamirError::SameShare);
    }
    let (xa, xb) = (a.index + 1, b.index + 1);
    let secret = line_at(xa, &a.y, xb, &b.y, X_SECRET);
    let p_digest = line_at(xa, &a.y, xb, &b.y, X_DIGEST);
    // Compared on 4 public-after-the-fact bytes; no early exit needed for secrecy.
    if p_digest[..4] != digest(&p_digest[4..], &secret) {
        return Err(ShamirError::Digest);
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_arithmetic() {
        assert_eq!(mul(0x57, 0x83), 0xc1, "FIPS-197 example");
        assert_eq!(mul(0x57, 0x13), 0xfe, "FIPS-197 example");
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "{a}");
        }
        assert_eq!(inv(0), 0);
    }

    #[test]
    fn any_two_of_three_rebuild_the_secret() {
        let secret = [0xA5u8; 32];
        let s = split(&secret, &[7u8; 32]);
        for (i, j) in [(0, 1), (0, 2), (1, 2), (2, 0)] {
            assert_eq!(*combine(&s[i], &s[j]).unwrap(), secret, "{i}{j}");
        }
        assert_eq!(s[0].set_id, 0x0707);
    }

    #[test]
    fn one_share_is_not_the_secret_and_bad_pairs_are_refused() {
        let secret = [1u8; 32];
        let s = split(&secret, &[9u8; 32]);
        assert!(s.iter().all(|x| *x.y != secret));
        assert_eq!(combine(&s[0], &s[0]).err(), Some(ShamirError::SameShare));
        let other = split(&[2u8; 32], &[3u8; 32]);
        assert_eq!(combine(&s[0], &other[1]).err(), Some(ShamirError::DifferentSets));
        // Same set id, different secret: only the digest catches it.
        let same_id = split(&[2u8; 32], &[9u8; 32]);
        assert_eq!(combine(&s[0], &same_id[1]).err(), Some(ShamirError::Digest));
        // A flipped bit in a share.
        let mut bad = Share { set_id: s[1].set_id, index: 1, y: s[1].y.clone() };
        bad.y[5] ^= 1;
        assert_eq!(combine(&s[0], &bad).err(), Some(ShamirError::Digest));
        let wrong = Share { set_id: s[1].set_id, index: 3, y: s[1].y.clone() };
        assert_eq!(combine(&s[0], &wrong).err(), Some(ShamirError::BadIndex(3)));
    }

    /// Fable S5: the module doc's claim, checked. With ONE share, a full guess of the secret can be
    /// verified through the digest (the true secret passes, wrong guesses fail) — so a share is a
    /// 32-bit check value, not "nothing". Harmless for a 256-bit seed; never split a weak secret.
    #[test]
    fn one_share_is_a_32_bit_check_on_a_full_guess() {
        let secret = new_secret(5);
        let s = split(&secret, &[0x3Cu8; 32]);
        let check = |share: &Share, guess: &[u8; 32]| {
            let x = share.index + 1;
            let d = inv(X_SECRET ^ X_DIGEST);
            let (l1, l2) = (mul(x ^ X_DIGEST, d), mul(x ^ X_SECRET, d));
            let mut p = [0u8; 32];
            for i in 0..32 {
                p[i] = mul(share.y[i] ^ mul(guess[i], l1), inv(l2));
            }
            p[..4] == digest(&p[4..], guess)
        };
        for sh in &s {
            assert!(check(sh, &secret), "the true secret is confirmed by one share");
            let misses = (0..64u8).filter(|k| !check(sh, &new_secret(*k + 100))).count();
            assert_eq!(misses, 64, "wrong guesses are rejected by one share");
        }
    }

    fn new_secret(k: u8) -> [u8; 32] {
        *blake3::hash(&[k]).as_bytes()
    }
}
