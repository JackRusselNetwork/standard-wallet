# Jack Standard Wallet

Wallet standard for Jack Chain (state as of 2026-12-17). **Testnet only — no real funds.**
Jack Chain is a project by its owner, developed since August 2021; AI models assist in separate roles (implementation, review, opposition). Reviews are AI pattern searches, not audits.

- `sw-seed/` — Rust library: seed phrase generation and checking, folding, test vectors. `cargo test --locked`: 44 passed, 0 failed (2026-12-17, Windows, toolchain from `rust-toolchain.toml`).
- `docs/` — design document, W-S1 plan, reviews and open items (Slovak).
- Test vectors in `sw-seed/tests/` are public test data, not real wallets. **Never use test seeds for real funds.**
- Not yet done: see `docs/NEDOKONCENE_W-S1.md`. No external audit.
- License: all rights reserved (`LICENSE`). Security reports: `SECURITY.md`.

---

## Slovensky

Štandard peňaženky pre Jack Chain (stav k 17. 12. 2026). Hlavný dokument: `docs/JACK_STANDARD_WALLET_KOMPLET_2026-12-10.md`; plán a revízie W-S1 v `docs/`; knižnica `sw-seed/` (seed a jeho kontrola, testovacie vektory).

Testovacie vektory v `sw-seed/tests/` sú verejné testovacie dáta, nie skutočné peňaženky. Nikdy nepoužívaj testovacie seedy na skutočné prostriedky.
