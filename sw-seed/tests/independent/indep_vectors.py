#!/usr/bin/env python3
"""Independent test vectors for sw-seed format v1 (Claude pre Jacka 2026-12-06).

Written FROM THE SPECIFICATION (module docs of sw-seed lib.rs / shamir.rs / wordlist.rs, PLAN P8),
not by translating the Rust code. Second implementations used:

* BLAKE3   -- own pure-Python implementation written from the BLAKE3 paper (compression function,
              chunk/parent tree, derive_key mode). Self-checked against the OFFICIAL test vectors
              (BLAKE3-team/BLAKE3 test_vectors/test_vectors.json, all lengths, hash + derive_key),
              and cross-checked against the PyPI `blake3` package (note: that package wraps the
              Rust crate, so it is NOT independent -- only the pure-Python code is).
* Argon2id -- argon2-cffi low_level.hash_secret_raw = the reference C implementation (libargon2,
              phc-winner-argon2), independent of RustCrypto `argon2`.
* GF(2^8)  -- own "Russian peasant" multiplication mod x^8+x^4+x^3+x+1 (FIPS-197 4.2),
              checked against the FIPS-197 examples; Shamir split AND combine by Lagrange.
* Unicode  -- passphrases are put in NFC by Python's own `unicodedata` (not the crate's table),
              then s/t-cedilla -> s/t-comma-below (sw-seed rule S8).

Usage (WSL):  venv/bin/python3 -I indep_vectors.py <test_vectors.json> > vectors_independent_v1.txt
"""
import json
import struct
import sys
import unicodedata

# ---------------------------------------------------------------- BLAKE3 (from the paper) ------
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8
DERIVE_KEY_CONTEXT, DERIVE_KEY_MATERIAL = 32, 64
M32 = 0xFFFFFFFF


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def _g(s, a, b, c, d, x, y):
    s[a] = (s[a] + s[b] + x) & M32
    s[d] = _rotr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32
    s[b] = _rotr(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + y) & M32
    s[d] = _rotr(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32
    s[b] = _rotr(s[b] ^ s[c], 7)


def _compress(cv, block, counter, block_len, flags):
    m = list(struct.unpack("<16I", block))
    s = list(cv) + IV[:4] + [counter & M32, (counter >> 32) & M32, block_len, flags]
    for r in range(7):
        _g(s, 0, 4, 8, 12, m[0], m[1]); _g(s, 1, 5, 9, 13, m[2], m[3])
        _g(s, 2, 6, 10, 14, m[4], m[5]); _g(s, 3, 7, 11, 15, m[6], m[7])
        _g(s, 0, 5, 10, 15, m[8], m[9]); _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7, 8, 13, m[12], m[13]); _g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[PERM[i]] for i in range(16)]
    return [s[i] ^ s[i + 8] for i in range(8)] + [s[i + 8] ^ cv[i] for i in range(8)]


def _chunk_output(key, chunk, counter, flags):
    """(cv, last_block, last_len, last_flags) of one chunk, before the ROOT decision."""
    cv = list(key)
    blocks = [chunk[i:i + 64] for i in range(0, len(chunk), 64)] or [b""]
    for i, b in enumerate(blocks):
        f = flags | (CHUNK_START if i == 0 else 0)
        if i == len(blocks) - 1:
            return cv, b.ljust(64, b"\0"), len(b), f | CHUNK_END
        cv = _compress(cv, b, counter, 64, f)[:8]


def _words_le(ws):
    return struct.pack("<%dI" % len(ws), *ws)


def _blake3_root(data, key, flags, out_len):
    # The root node is either the single chunk's last block or
    # the top parent; output blocks use counter t = 0, 1, … with the ROOT flag.
    chunks = [data[i:i + 1024] for i in range(0, len(data), 1024)] or [b""]
    cvs = []
    for n, ch in enumerate(chunks[:-1]):
        cv, blk, ln, f = _chunk_output(key, ch, n, flags)
        cvs.append(_compress(cv, blk, n, ln, f)[:8])
    n = len(chunks) - 1
    cv, blk, ln, f = _chunk_output(key, chunks[-1], n, flags)
    if n == 0:
        node = (cv, blk, ln, f)  # chunk counter for output = position counter t
    else:
        cvs.append(_compress(cv, blk, n, ln, f)[:8])
        node = _tree(cvs, key, flags)
    out = b""
    t = 0
    while len(out) < out_len:
        out += _words_le(_compress(node[0], node[1], t, node[2], node[3] | ROOT))
        t += 1
    return out[:out_len]


def _tree(cvs, key, flags):
    """Root parent node of the BLAKE3 tree: left subtree = largest power-of-two number of chunks
    strictly less than the total (the paper's rule)."""
    def cv_of(xs):
        if len(xs) == 1:
            return xs[0]
        l, r = split(xs)
        return _compress(list(key), _words_le(cv_of(l) + cv_of(r)), 0, 64, flags | PARENT)[:8]

    def split(xs):
        p = 1
        while p * 2 < len(xs):
            p *= 2
        return xs[:p], xs[p:]

    l, r = split(cvs)
    return (list(key), _words_le(cv_of(l) + cv_of(r)), 64, flags | PARENT)


def b3_hash(data, out_len=32):
    return _blake3_root(data, IV, 0, out_len)


def b3_derive(context, material, out_len=32):
    ck = _blake3_root(context.encode(), IV, DERIVE_KEY_CONTEXT, 32)
    return _blake3_root(material, list(struct.unpack("<8I", ck)), DERIVE_KEY_MATERIAL, out_len)


def self_check_blake3(path):
    tv = json.load(open(path, encoding="utf-8"))
    ctx = tv["context_string"]
    n = 0
    for case in tv["cases"]:
        data = bytes(i % 251 for i in range(case["input_len"]))
        want_h, want_d = bytes.fromhex(case["hash"]), bytes.fromhex(case["derive_key"])
        assert b3_hash(data, len(want_h)) == want_h, ("hash", case["input_len"])
        assert b3_derive(ctx, data, len(want_d)) == want_d, ("derive_key", case["input_len"])
        n += 1
    return n


# ---------------------------------------------------------------- GF(2^8), Shamir ---------------
def gmul(a, b):
    p = 0
    while b:
        if b & 1:
            p ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return p


def ginv(a):
    assert a
    for x in range(1, 256):
        if gmul(a, x) == 1:
            return x


assert gmul(0x57, 0x83) == 0xC1 and gmul(0x57, 0x13) == 0xFE  # FIPS-197 4.2 examples


def lagrange_at(points, x):
    """Value at x of the polynomial through `points` [(xi, bytes)], byte-wise."""
    out = bytearray(32)
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _) in enumerate(points):
            if i != j:
                num = gmul(num, x ^ xj)
                den = gmul(den, xi ^ xj)
        li = gmul(num, ginv(den))
        for k in range(32):
            out[k] ^= gmul(yi[k], li)
    return bytes(out)


D_ENTROPY = "JACK/SW-SEED/v1 entropy"
D_CHECKSUM = "JACK/SW-SEED/v1 checksum"
D_SHARE = "JACK/SW-SEED/v1 share digest"
D_SALT = "JACK/SW-SEED/v1 argon2 salt"
D_WALLET = "JACK/SW-SEED/v1 wallet seed"
D_LIST = "JACK/SW-SEED/v1 wordlist"


def share_digest(r, secret):
    return b3_derive(D_SHARE, r + secret)[:4]


def split(secret, rnd):
    r = rnd[:28]
    p254 = share_digest(r, secret) + r
    set_id = rnd[28] << 8 | rnd[29]
    pts = [(255, secret), (254, p254)]
    return [(set_id, i, lagrange_at(pts, i + 1)) for i in range(3)]


def combine(a, b):
    assert a[0] == b[0] and a[1] != b[1]
    pts = [(a[1] + 1, a[2]), (b[1] + 1, b[2])]
    secret, p254 = lagrange_at(pts, 255), lagrange_at(pts, 254)
    assert share_digest(p254[4:], secret) == p254[:4], "digest"
    return secret


# ---------------------------------------------------------------- words ------------------------
def synthetic_list():
    """The synthetic TEST list, from its description: 4 letters of a 17-letter alphabet a..q,
    n = (c0, c1, c2) as 4-bit digits, check letter c3 = (c0 + 2*c1 + 3*c2) mod 17."""
    out = []
    for n in range(4096):
        c0, c1, c2 = n >> 8, (n >> 4) & 15, n & 15
        c3 = (c0 + 2 * c1 + 3 * c2) % 17
        out.append("".join(chr(ord("a") + c) for c in (c0, c1, c2, c3)))
    return out


def list_digest(lang, words):
    m = bytes([lang])
    for w in words:
        b = w.encode()
        m += struct.pack("<Q", len(b)) + b
    return b3_derive(D_LIST, m)


def checksum(ldig, kind, payload):
    return b3_derive(D_CHECKSUM, ldig + bytes([kind]) + payload)[:4]


def to_words(data, words):
    assert len(data) % 3 == 0
    out = []
    for i in range(0, len(data), 3):
        v = int.from_bytes(data[i:i + 3], "big")
        out += [words[v >> 12], words[v & 0xFFF]]
    return " ".join(out)


def from_words(text, words):
    idx = {w: i for i, w in enumerate(words)}
    ws = text.split(" ")
    out = b""
    for i in range(0, len(ws), 2):
        out += ((idx[ws[i]] << 12) | idx[ws[i + 1]]).to_bytes(3, "big")
    return out


def new_seed(os_bytes, user):
    return b3_derive(D_ENTROPY, os_bytes + struct.pack("<Q", len(user)) + user)


def encode_seed(seed, ldig, words):
    return to_words(seed + checksum(ldig, 0x00, seed), words)


def encode_share(share, ldig, words):
    set_id, index, y = share
    b = bytes([0x20 | index]) + set_id.to_bytes(2, "big") + y
    return to_words(b + checksum(ldig, 0x20, b), words)


# ---------------------------------------------------------------- passphrase + Argon2id --------
def canon_passphrase(p):
    p = unicodedata.normalize("NFC", p)
    return p.translate(str.maketrans({"ş": "ș", "Ş": "Ș", "ţ": "ț", "Ţ": "Ț"}))


def argon2id(pwd, salt, m_kib, t, p):
    from argon2.low_level import Type, hash_secret_raw
    return hash_secret_raw(pwd, salt, time_cost=t, memory_cost=m_kib, parallelism=p, hash_len=32, type=Type.ID, version=19)


def wallet_seed(seed, passphrase, m_kib, t, p):
    salt = b3_derive(D_SALT, seed)
    stretched = argon2id(canon_passphrase(passphrase).encode("utf-8"), salt, m_kib, t, p)
    return b3_derive(D_WALLET, seed + stretched)


KDF = {"tiny": (64, 1, 1), "v1": (65536, 3, 1)}

CASES = [
    # name, os, user, rnd, passphrase AS TYPED (may be NFD), kdf
    ("A", bytes(32), b"jack", bytes([1] * 32), "TREZOR? nie: jack", "tiny"),
    ("B", bytes(range(32)), "kocky 6 6 1 3".encode(), bytes(range(32, 64)), unicodedata.normalize("NFD", "Kôň ŽLTÝ 7!"), "tiny"),
    ("C", bytes([0xFF] * 32), b"", bytes([0xFF] * 32), "", "v1"),
    ("D", bytes(range(100, 132)), "Šťastný Ľudo".encode(), bytes(range(200, 232)), "Ştefan ţara", "v1"),
    ("E", bytes([0x5A] * 32), bytes(range(256)) * 3, bytes([0] * 32), "čierny kôň", "tiny"),
]


def main():
    tv_path = sys.argv[1]
    n_b3 = self_check_blake3(tv_path)
    try:
        import blake3 as pyb3  # Rust-backed: a sanity cross-check only
        have_py = True
    except ImportError:
        have_py = False
    words = synthetic_list()
    assert len(set(words)) == 4096
    ldig = list_digest(0, words)
    out = []
    w = out.append
    w("# sw-seed format v1 -- INDEPENDENT test vectors (Claude pre Jacka 2026-12-06).")
    w("# Produced by sw-seed/tests/independent/indep_vectors.py (Python 3.12, WSL Ubuntu 24.04), NOT by the")
    w("# Rust crate. BLAKE3: own pure-Python code from the BLAKE3 paper, self-checked against the official")
    w("# test_vectors.json (%d cases, hash + derive_key, sha256 dcb91ea8...f624). Argon2id: argon2-cffi" % n_b3)
    w("# 25.1.0 (reference C libargon2). GF(2^8)/Shamir/words/checksums: written from the spec.")
    w("# Passphrase canonical form: Python unicodedata NFC + cedilla->comma-below (S8).")
    w("# This file is NEVER written by a Rust test (no BLESS); regenerate only with the script above.")
    w("list0 %s" % ldig.hex())
    # Raw primitive vectors with the format's own domains.
    for d in (D_ENTROPY, D_CHECKSUM, D_SHARE, D_SALT, D_WALLET, D_LIST):
        x = b3_derive(d, b"jack")
        if have_py:
            assert pyb3.blake3(b"jack", derive_key_context=d).digest() == x
        w("derive %s|6a61636b|%s" % (d, x.hex()))
    for (pwd, salt, kdf) in [(b"password", b"somesalt", "tiny"), (b"", bytes(16), "v1"), ("Kôň".encode(), bytes(range(32)), "tiny")]:
        m, t, p = KDF[kdf]
        w("argon2id %s %s %d %d %d %s" % (pwd.hex() or "-", salt.hex(), m, t, p, argon2id(pwd, salt, m, t, p).hex()))
    for name, os_b, user, rnd, pp, kdf in CASES:
        seed = new_seed(os_b, user)
        if have_py:
            h = pyb3.blake3(derive_key_context=D_ENTROPY)
            h.update(os_b + struct.pack("<Q", len(user)) + user)
            assert h.digest() == seed
        sw = encode_seed(seed, ldig, words)
        assert from_words(sw, words)[:32] == seed
        shares = split(seed, rnd)
        for i in range(3):
            for j in range(3):
                if i != j:
                    assert combine(shares[i], shares[j]) == seed
        m, t, p = KDF[kdf]
        ws = wallet_seed(seed, pp, m, t, p)
        w("case %s" % name)
        w("os %s" % os_b.hex())
        w("user %s" % (user.hex() or "-"))
        w("seed %s" % seed.hex())
        w("words %s" % sw)
        w("rnd %s" % rnd.hex())
        for i in range(3):
            w("share%d %s" % (i, encode_share(shares[i], ldig, words)))
        w("pass %s" % (pp.encode("utf-8").hex() or "-"))
        w("kdf %s" % kdf)
        w("wallet %s" % ws.hex())
        w("end")
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
