# OVERENIE W-S1 — jadro Standard Wallet (2026-12-06)

Claude pre Jacka 2026-12-06. Zlúčenie do kánonu: **NIE** (podľa zadania). Žiadny push ani merge, kánon, `jack-chain-v4lab` ani `jack-core` som nemenila.

Predmet: `sw-seed` (`%USERPROFILE%\standard-wallet\sw-seed`) a `jack-wallet` (worktree `C:\JC\wallet_ws1`, vetva `feat/wallet-ws1-2026-12-06`, pôvodný HEAD `4d1d44a`, nový commit `bb3b73c`).
Cargo išlo vždy cez slot `D:/RUN_AUDIT8_2026-12-06/cargo_slot.sh`, `CARGO_TARGET_DIR=D:\WALLET_WS1\target`, len `-p sw-seed` / `-p jack-wallet`.

## 1. Súhrn

| Oblasť | Výsledok |
|---|---|
| Nezávislé vektory (2. implementácia) | 14 riadkov, všetky sedia s Rust kódom; prípad A je bajt po bajte zhodný s `vectors_v1.txt` |
| Fuzz (proptest, release + overflow-checks) | 4 ciele sw-seed × 300 000 prípadov, 3 ciele jack-wallet (100 000 / 100 000 / ≈333 keystore). 0 paník, 0 zacyklení |
| cargo-fuzz (libFuzzer) | ciele napísané a skompilujú sa, ale na Windows MSVC sa nedajú zlinkovať (`__start___sancov_cntrs`) a WSL malo len ~460 MB voľnej RAM → nespustené |
| cargo deny (online, advisory DB stiahnutá dnes) | standard-wallet aj jack-wallet: advisories / bans / licenses / sources ok |
| Mutácie jack-wallet (ručne, W01–W12: guard.rs, keys.rs, keystore) | 12/12 zabitých |
| Mutácie sw-seed (cargo-mutants 27.1.0, --jobs 1) | **čiastočne**: 47 z 372 (33 zabitých, 11 nespustiteľných, 3 prežité → 2 ekvivalentné, 1 skutočná medzera = nový test). Zvyšok zastavený (≈4,5 h pri 27 s/mutant by držalo cargo slot) |
| Útočné scenáre | 10/10 s testami (U1–U10) |
| Testy spolu | sw-seed 43 overených zelených (z 34) + 1 nový test párnej pozície (pozri 5.0), jack-wallet: lib 49, bin 62 (+3) + 2 ign, ws1_attacks 3 + 1 ign (RED V-1), ws1_behaviour 24, ostatné integračné bez zmeny, doctesty 2 — všetko zelené, fixtúry bez BLESS |
| Kód knižnice | nezmenený (žiadna skutočná chyba, ktorá by si vyžadovala opravu v W-S1) |

## 2. Čo a ako

### 2.1 Nezávislé vektory
`sw-seed/tests/independent/indep_vectors.py` — napísané od nuly bez Rust kódu:
- BLAKE3 v čistom Pythone podľa špecifikácie; samotest proti oficiálnemu `test_vectors.json` (35 prípadov, sha256 `dcb91ea8…f624`, vrátane derive_key).
- Argon2id: `argon2-cffi 25.1.0` (iná implementácia než Rust `argon2`), vo venv `D:\WALLET_WS1\indep\venv` vo WSL, bez sudo.
- GF(2^8) (AES polynóm), Lagrange, kontrolné súčty, delenie a skladanie Shamir 2-z-3 — vlastný kód.
- NFC cez `unicodedata` + S8 (cedilla → čiarka).
Výstup: `sw-seed/tests/vectors_independent_v1.txt` (82 riadkov, s pôvodom v hlavičke): 5 prípadov A–E (A, B, E malý KDF; C, D plný KDF_V1 64 MiB/t3/p1), 6 riadkov derive, 3 argon2id. Test `independent_vectors` ho číta (bez BLESS) a overuje počty (6, 3, 5).

### 2.2 Fuzz
Proptesty (`mod fuzz_props`, počet cez `SW_FUZZ_CASES` / `JW_FUZZ_CASES`, predvolene 256 v bežnom `cargo test`):
- sw-seed: `fuzz_fold_and_passphrase` (fold + normalize_passphrase), `fuzz_from_words_seed_and_share`, `fuzz_share_parse_and_combine`, `fuzz_wordlist_rules` (Wordlist::pinned/validátor). 300 000 prípadov každý: 6,7 s / 7,8 s / 5 s / 31 s.
- jack-wallet: `fuzz_wallet_files` (.pending parser, parse_expiry), `fuzz_node_answers` (/account JSON, DNA hlavičky a dôkazy), `fuzz_keystore_open`.
Overované vlastnosti: žiadna panika, ohraničené alokácie (bounded_json), idempotencia normalizácie, round-trip, odmietnutie = chyba, nie pád.
cargo-fuzz crates: `sw-seed/fuzz` (fold_passphrase, shamir_combine, wordlist_rules), `jack-wallet/fuzz` (wallet_files, node_answers, keystore_open) — pripravené na spustenie na Linuxe.

### 2.3 Mutácie
- jack-wallet ručne (`D:\WALLET_WS1\mut2\muts.tsv`, výsledky `results.txt`): W01–W12 (N12 zhoda nonce, opakovanie toho istého nonce, overenie dôkazu, TOFU, sieť, expirácia, záznam .pending, väzba FN-DSA, formát keystore) → všetky zabité.
- sw-seed cargo-mutants (`D:\WALLET_WS1\mut_sw\mutants.out`): prežité
  - `lib.rs:81:41` a `81:66` `|` → `^` v `to_words`: **ekvivalentné** (bity sa neprekrývajú, OR = XOR).
  - `lib.rs:107:78` `2 * k` → `2 + k` (pozícia neznámeho slova v chybe): skutočná medzera v testoch, len kozmetická (zlá pozícia v hlásení). **Pridaný test** pre párnu pozíciu 6.

### 2.4 Útočné scenáre (U1–U10)
| # | Scenár | Kde | Výsledok |
|---|---|---|---|
| U1 | Klamlivý uzol podstrčí nonce (falošný dôkaz, hlavička podpísaná útočníkom, N12 nezhoda, uzol pozadu, iná sieť) | `jack-wallet/tests/ws1_attacks.rs` | odmietnuté, kontrolný posun OK |
| U2 | Nekonečné / chybné JSON odpovede uzla, varianty nonce v /account | `main.rs` testy | ohraničené, odmietnuté |
| U3 | Poškodenie keystore — každý bajt, skrátenie, výmena | `ws1_attacks.rs` | vždy chyba, nikdy iný kľúč |
| U3b | Zapečatený keystore nahradený 32-bajtovým súborom | `ws1_attacks.rs` (#[ignore] RED) | **V-1** |
| U4 | Pretečenia (expirácia, nonce, veľké čísla) | `ws1_attacks.rs` | odmietnuté, bez paniky (V-3 info) |
| U5 | Podvrhnutý diel Shamir s platným kontrolným súčtom | `sw-seed/src/lib.rs` attacks | vždy `Digest`, nikdy semienko |
| U6 | Heslo v rôznych formách Unicode (NFC/NFD, cedilla) | `lib.rs` attacks | rovnaké semienko |
| U7 | Súbežní zapisovatelia/čitatelia .pending | `main.rs` testy | žiadny roztrhnutý záznam, žiadny tmp |
| U8 | Pád po príprave zápisu, zlyhanie disku | `main.rs` testy | starý záznam ostáva |
| U9 | Podvrhnutý zoznam slov | `wordlist.rs` testy | odmietnutý pinom |
| U10 | Podobné / neviditeľné znaky vo fráze | `lib.rs` attacks | odmietnuté alebo bezpečne normalizované |

## 3. Nálezy

| ID | Závažnosť | Popis | Odporúčanie |
|---|---|---|---|
| V-1 | NÍZKA | 32-bajtový holý súbor namiesto zapečateného keystore sa prijme ako legacy kľúč iba s varovaním. Ed25519 nie je viazaný (N10). Reťaz podpisy cudzím kľúčom odmietne → bez krádeže, ale ticho zmenená identita. | W-S3: legacy kľúč len s explicitným prepínačom / migráciou; test `u3b` je pripravený (RED). |
| V-2 | INFO | Heslo keystore sa nenormalizuje Unicode (sw-seed áno, S1). NFC vs NFD → zamknutie (fail-closed). | Zmena formátu = rozhodnutie W-S3. |
| V-3 | INFO | `parse_expiry` / Pending prijmú jedno úvodné `+` (`"++1"` → chyba, `"+1"` → 1), lebo `u64::from_str` povoľuje `+`. | Prísny parser len číslic. |
| V-4 | INFO | `authorize` volá `nonce_chosen` pred `parse_expiry` (známe, kryté testom `red_advanced_then_bad_expiry`). | Bez zmeny. |
| V-5 | INFO | `Pending::parse` ignoruje riadky za prvým záznamom. | Odmietnuť nadbytočné riadky. |
| V-6 | INFO | `bind_account` porovnáva FN-DSA hex citlivo na veľkosť písmen (fail-closed). | Normalizovať hex. |

Žiadny KRITICKÝ ani VYSOKÝ nález.

## 4. Pravidlo 5 (písmo)
V `NAVRH_PISMA_SW-SEED.md` zapísané ako **ROZHODNUTÉ** (Jack): slová v rôznych jazykoch sa smú podobať; prísne odlišné musia byť len zameniteľné dvojice SK spisovný ↔ SK nárečový. Validátor v kóde (`wordlist.rs`) treba zladiť pri reálnych zoznamoch.

## 5. Čo ostáva
**5.0 POZOR:** záverečný beh `cargo clippy` + `cargo test -p sw-seed` po pridaní testu pozície 6 (lib.rs, test s pozíciou 7) systém zastavil pre nedostatok RAM ešte pred štartom — nový test je NEOVERENÝ, spustiť ako prvé.

**Pred zlúčením do kánonu:**
1. Dobehnúť cargo-mutants sw-seed (325 mutantov, najmä wordlist.rs a shamir.rs), keď je cargo slot voľný — alebo zrýchliť test plného KDF.
2. Spustiť cargo-fuzz ciele na Linuxe s voľnou RAM (`-rss_limit_mb=1024`, ≤ 10 min/cieľ).
3. Revízia bratov tohto overenia + commitov.
4. Opraviť V-3/V-5 (lacné) a rozhodnúť V-1.

**Pred W-S3:**
- V-1 (legacy kľúč), V-2 (normalizácia hesla keystore, zmena formátu), väzba Ed25519 (N10), N3/N7–N9.
- Zladiť PINNED a validátor s rozhodnutým pravidlom 5; reálne zoznamy slov (zatiaľ len syntetický testovací).
- Nezávislé vektory pregenerovať pre reálne zoznamy.

## 6. Súbory
- `%USERPROFILE%\standard-wallet\sw-seed\tests\independent\indep_vectors.py`, `...\tests\vectors_independent_v1.txt`
- `%USERPROFILE%\standard-wallet\sw-seed\src\lib.rs`, `...\wordlist.rs` (len testy), `...\sw-seed\fuzz\`
- `C:\JC\wallet_ws1\jack-wallet\tests\ws1_attacks.rs`, `...\src\main.rs` (len testy), `...\jack-wallet\fuzz\`
- Logy: `D:\WALLET_WS1\logs\`, mutácie `D:\WALLET_WS1\mut2\`, `D:\WALLET_WS1\mut_sw\`

— Claude pre Jacka 2026-12-06
