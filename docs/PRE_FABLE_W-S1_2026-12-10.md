# Jack Standard Wallet: jadro W-S1, kompletný stav pre Fable 5.2 (10. 12. 2026)

Claude (Opus 5.5) pre Jacka. Jack ti dokument posiela na 3. kolo revízie.
Predchádzajúce kolá:
- **kolo 1:** revízia plánu W-S1;
- **kolo 2:** revízia kódu, výsledok SCHVÁLENÉ S PODMIENKAMI;
- **overenie W-S1** zo 6. 12.

Dokument je samostatný. Kód, ktorý potrebuješ vidieť, je v ňom vložený.

**Nič nie je zlúčené do kánonu jack-chain.** Všetko je na vlastnej vetve, bez push a merge. Konsenzus, genesis ani uzol sa nemenili.

---

## 0. Čo od teba potrebujeme (zhrnutie)

1. **Revíziu dnešných zmien** (§4): opravy V-3 a V-5 a ich testy.
2. **Rozhodnutie o V-1** (§5.1): holý 32-bajtový súbor namiesto zapečateného keystore. Navrhujeme 3 možnosti.
3. **Rozhodnutie o V-2 a V-6** (§5.2, §5.3): normalizácia hesla keystore a veľkosť písmen hex.
4. **Posúdenie mutácií Shamir a slovníka** (§4.3, §8, §8.1: ekvivalentný mutant + návrh ohraničiť validátor) a toho, čo ešte chýba pred zlúčením do kánonu (§6).
5. **Súhlas, či je W-S1 pripravené na revíziu bratov a zlúčenie**, alebo čo ešte doplniť.

---

## 1. Čo je Standard Wallet a čo je W-S1

Standard Wallet je peňaženka pre Jack Chain:
- najprv jadro (knižnica + CLI), potom aplikácia pre počítač;
- Android príde neskôr nad tým istým jadrom.

Jackove rozhodnutia zo 6. 12.:
- **Podpis:**
  - denná peňaženka Ed25519, pri veľkej sume automaticky FN-DSA;
  - Sejf hneď FN-DSA-512 („Trezor“ sa premenoval na „Sejf“, nesmie sa pliesť s hardvérovými peňaženkami a nepoužije sa žiadny hardvér tretej strany);
  - hybrid Ed25519 + FN-DSA je cieľ, ale je to zmena konsenzu → pôjde až po FR-1 spolu s §4b (Sejf s oneskoreným výberom).
- **Zálohu robíme vlastnú, nie BIP-39.**

**Pravidlo, ktoré drží všetko:** kľúč nikdy neopustí `Signer`. Ten dostane presne bajty na podpis a vráti len podpis.

W-S1 = „najbezpečnejšie jadro“ v dvoch častiach:

| časť | kde | čo |
|---|---|---|
| A | `jack-wallet` (crate v jack-chain, NIE konsenzus), worktree `C:\JC\wallet_ws1`, vetva `feat/wallet-ws1-2026-12-06` od kánonu `a4b2147` | binárka → knižnica + tenká binárka; `Signer`, `KeyRing`, `SignCtx` iba cez `guard::authorize`; nulová zmena správania (zlaté vektory) |
| B | `%USERPROFILE%\standard-wallet\sw-seed` (samostatný repozitár, jack-chain nemení) | záloha 24 slov (vlastná schéma), Shamir 2 z 3, druhé heslo cez Argon2id |

Ďalšie fázy (poradie sa nemení):
- **W-S2:** WYSIWYS dekodér a zobrazenie z podpisovaných bajtov;
- **W-S3:** pravidlá Guard 2–6 a väzba Ed25519;
- **W-S4:** zapojenie `sw-seed`;
- **W-S5:** Sejf cez QR air-gap;
- **desktop**;
- **W-S6:** Android StrongBox;
- **W-S7:** účet Sejfu na reťazi + hybrid (konsenzus, po FR-1).

---

## 2. Architektúra jadra (časť A)

### 2.1 Signer
```rust
pub trait Signer {
    /// On-chain key commitment of this signer's `suite` key (Ed25519: the public key itself;
    /// FN-DSA-512: fn_dsa_512_commitment). None = this signer has no such key.
    fn key_commitment(&self, suite: u16) -> Option<[u8; 32]>;
    /// Sign `req`. `aux_rand` = fresh randomness from the HOST; FN-DSA mixes it into its signing
    /// randomness (hedged, keyed by the secret key — your N6), Ed25519 ignores it (deterministic).
    fn sign(&self, req: &SignRequest, aux_rand: &[u8; 32]) -> Result<Signature, SignError>;
}
```
- `KeyRing` a `FnDsaSecret` nie sú `Clone` ani `Debug` (dokazuje to test).
- Tajomstvá sú v `Zeroizing`.
- Na `ed25519-dalek` a `curve25519-dalek` je zapnutá feature `zeroize`.
- Secret FN-DSA sa do `KeyRing` **presúva**, nikdy sa nekopíruje.

### 2.2 Poradie kontrol pred podpisom (`guard::authorize`)
Toto je jediná cesta k `SignCtx`. `SignCtx::tx_request` je `pub(crate)` podľa tvojho N2 a `compile_fail` doctest to dokazuje.

```rust
pub fn authorize(io: &mut dyn GuardIo, a: &AuthorizeArgs) -> Result<SignCtx, Refusal> {
    let status = io.status()?;
    let mut pins = io.pins()?;
    match decide_identity(&pins, status.chain_id, &status.genesis_root, a.trust_node)? {
        IdentityDecision::Proceed => {}
        IdentityDecision::WriteTofu => { /* pin chain_id + genesis_root, io.pin_identity */ }
        IdentityDecision::RefuseUnpinned => return Err(Refusal::Unpinned),
    }
    let node_nonce = io.node_nonce(&a.from)?;
    let pending = io.pending(&a.from)?;
    let verified = match pending {   // N1: authorize verifies the proof itself, not the caller
        Some(p) if node_nonce > p.nonce => match dna::verified_account(io.proof_source(), &pins, &a.from) {
            Ok(acct) => acct.map(|acct| acct.nonce),
            Err(e) => { io.proof_failed(&e); None }
        },
        _ => None,
    };
    let choice = choose_nonce(pending, node_nonce, verified, a.confirm_included, a.fee)?; // N12
    io.nonce_chosen(&a.from, &choice, a.fee);
    let expiry_height = parse_expiry(a.expiry, status.height)?;   // N5 checked_add, V-3 digits only
    Ok(SignCtx { chain_id: status.chain_id, genesis_root: status.genesis_root, from: a.from,
                 nonce: choice.nonce(), fee: a.fee, expiry_height })
}
```

Poradie je rovnaké ako v kánone: pin siete → nonce → záznam .pending → dôkaz → výber nonce → expirácia.

`nonce_chosen` sa volá pred `parse_expiry` **zámerne, rovnako ako v kánone** (V-4). Pokrýva to test `ws1_authorize_expiry_is_checked_last_like_the_canon` a fixtúra `red_advanced_bad_expiry` z kánonu `7e3112f`.

### 2.3 Väzba kľúča na účet
`bind_account(signer, suite, onchain_key_hex)`:
- **FN-DSA:** commitment musí sedieť, inak sa nič nepodpíše.
- **Ed25519:** zatiaľ sa NEKONTROLUJE. Je to tvoj N10 a ide do W-S3, aby W-S1 ostalo bez zmeny správania.

---

## 3. Záloha `sw-seed` (časť B)

- **Semienko:** 256 bitov z `BLAKE3-derive("JACK/SW-SEED/v1 entropy", OS ‖ len ‖ user)`. Samotný slabý RNG ani samotný slabý človek nestačí.
- **Záloha:** 24 slov zo slovníka 4096 slov (12 bitov na slovo) = 256 bitov semienka + 32 bitov kontroly. Kontrola viaže digest slovníka (teda jazyk) a druh zálohy.
- **Shamir 2 z 3 nad GF(2^8)** (AES polynóm):
  - 3 diely po 26 slovách;
  - každý diel nesie 8-bitový druh+index, 16-bitové ID sady, 256-bitovú hodnotu a 32-bitovú kontrolu;
  - zlú dvojicu odmietne digest.
- **Druhé heslo:**
  - `normalize_passphrase`: „č“ v NFC aj NFD dá to isté (tvoj S1);
  - Argon2id s pevnými parametrami formátu v1 (64 MiB, t=3, p=1, tvoj S2);
  - zatiaľ len latinka.
- **Slovníky** existujú len ako pripnuté digesty (`wordlist::PINNED`, tvoj S3). Skutočné zoznamy ešte nie sú, testuje sa na syntetickom.
- **Kód:**
  - `#![forbid(unsafe_code)]`;
  - bez I/O, bez vlastného RNG, bez siete, bez Unicode tabuliek (whitelist latinky, ostatné sa odmietne);
  - 1 639 riadkov v 4 súboroch (`lib.rs`, `shamir.rs`, `wordlist.rs`, `fold.rs`).
- **Písma pre `fold`:** návrh v2 v `NAVRH_PISMA_SW-SEED.md` (§9). Pravidlo 5 Jack rozhodol: slová rôznych jazykov sa smú podobať, prísne odlišné musia byť len zameniteľné dvojice SK spisovný ↔ SK nárečový.

Tvoje podmienky S1–S9 sú v kóde splnené (commity `01f4bb7`, `ddb1716`, `8a6b9a3`, `e2ad31a`, `362b26f`).

---

## 4. Čo pribudlo dnes (10. 12.)

### 4.1 Dokončený test zo 6. 12.
Overenie zo 6. 12. skončilo poznámkou 5.0: nový test párnej pozície (proti prežitému mutantovi `lib.rs:107` `2 * k` → `2 + k`) sa pre nedostatok RAM nespustil. Je v commite `81fa4f4`.

**Dnes:**
- `cargo test -p sw-seed`: **43/43 zelených** (vrátane tohto testu a nezávislých vektorov);
- `cargo clippy -p sw-seed --all-targets -D warnings`: **čisté**.

Log: `D:\WALLET_WS1\logs\t50_2026-12-10.log`.

### 4.2 Opravy V-3 a V-5 (commit `c35f742` na vetve `feat/wallet-ws1-2026-12-06`)

**Korekcia k overeniu zo 6. 12.:** pri V-3 bol príklad prehodený. Správne:
- `"+1"` bolo vždy v poriadku;
- `"++1"` **prechádzalo** ako výška +1, lebo `u64::from_str` sám prijme jedno úvodné `+`, a `parse_expiry` už jedno `+` odrezal.

Rovnako `Pending::parse` prijal `nonce +3 fee 2`.

**V-3 (prísne číslice):**
```rust
/// Strict decimal: ASCII digits only. `u64::from_str` alone also takes a leading `+` (W-S1 V-3).
pub fn digits_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}
// parse_expiry: "+n" → digits_u64(&s[1..]), "n" → digits_u64(s); Pending: nonce/fee → digits_u64
```

**V-5 (záznam .pending smie mať len jeden riadok so záznamom):**
```rust
pub fn parse(text: &str) -> Result<Self, String> {
    let mut records = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'));
    let line = records.next().ok_or("empty pending record")?;
    if let Some(extra) = records.next() {
        return Err(format!("bad pending record: unexpected extra line: {extra}"));
    }
    // … "nonce N fee F" as before, N/F via digits_u64
}
```

Prečo na tom záleží: záznam .pending drží nonce, ktorý sa smie podpísať znova len s vyšším poplatkom (ochrana pred dvojitým minutím). Druhý riadok, ktorý sa potichu ignoruje, znamená, že ak súbor niekto alebo niečo poškodí, peňaženka rozhoduje podľa časti súboru bez varovania. Teraz radšej odmietne (fail-closed).

**Testy:**
- `ws1_v3_expiry_and_pending_numbers_are_digits_only`: odmietne `++1`, `+-1`, `+`, `+ 1`, `-5`, prázdny reťazec, arabské číslice `١٢` a `+3` v .pending. Prijme `+0`, `007` a hranicu `u64::MAX`.
- `ws1_v5_pending_refuses_extra_lines`: vlastný `render()` aj s komentármi prejde tam a späť; druhý záznam aj „garbage“ sa odmietne.
- Útočný test `u4_overflow_at_the_u64_edge_is_refused_never_wrapped` mal zapísané staré správanie (`"++1"` → `Ok(2)`). Po oprave **zlyhal, ako mal**, a je upravený na `is_err()`.

**Mutačná skúška** (pravidlo: test platí, až keď po odstránení chráneného riadku zlyhá):

| mutácia | výsledok |
|---|---|
| kontrola extra riadku vypnutá (`.filter(\|_\| false)`) | `ws1_v5_*` **ZČERVENAL** |
| `digits_u64` bez kontroly číslic (len `is_empty`) | `ws1_v3_*` aj `u4_*` **ZČERVENALI** |

Súbor sa potom vrátil zo zálohy a beh je zelený.

**Plný beh `cargo test -p jack-wallet` po oprave:**

| časť | výsledok |
|---|---|
| lib | 51 |
| bin | 62 + 2 ignorované |
| create_key_first | 4 |
| economics | 1 |
| secrets | 2 |
| sign_guard | 4 |
| ws1_attacks | 6 + 1 ignorovaný (V-1 RED) |
| ws1_behaviour | 24 |
| doctesty | 2 |

Všetko je zelené a 164 fixtúr z kánonu prešlo bez BLESS. `clippy -D warnings` je čisté.

Logy: `D:\WALLET_WS1\logs\v3v5b_2026-12-10.log`, `mutV3.log`, `mutV5.log`.

Zmena správania oproti kánonu je jediná, zámerná a len smerom k odmietnutiu: vstupy so znamienkom `+` navyše alebo s viacerými riadkami .pending sa teraz odmietnu. Úspešné cesty a zlaté vektory sa nezmenili.

### 4.3 Mutácie `shamir.rs` (cargo-mutants 27.1.0)
6. 12. sa z 372 mutantov `sw-seed` stihlo 47. `shamir.rs` (62 mutantov) nebol pokrytý vôbec. Dnes sa spustil samostatne.

**Výsledok: 62 mutantov za 16 min — 54 zabitých, 7 sa neskompiluje, 1 prežil a je EKVIVALENTNÝ** (podrobne §8). Skutočná medzera v testoch Shamir: **0**.

---

## 5. Rozhodnutia, ktoré potrebujeme od teba

### 5.1 V-1 (NÍZKA): holý 32-bajtový kľúč namiesto zapečateného keystore
**Dnes:** `keystore::classify` berie 32-bajtový súbor ako starý (legacy) nešifrovaný kľúč a pustí ho s varovaním. Ak útočník s prístupom k disku nahradí zapečatený súbor holým 32-bajtovým, peňaženka ticho podpisuje jeho kľúčom.

**Krádež to nie je:** pri Ed25519 je kľúč verejný kľúč účtu, takže reťaz takéto podpisy pre existujúci účet odmietne. Pri FN-DSA zastaví podpis `bind_account`. Človek však môže napríklad prijímať platby na útočníkovu adresu, ktorú mu peňaženka ukáže ako svoju. Pripravený je RED test `u3b_finding_a_planted_plain_key_is_not_accepted_silently` (#[ignore]).

Možnosti:
- **(a) Odporúčame:** holý kľúč sa načíta len s výslovným prepínačom `--legacy-plain-key`, ktorý okamžite ponúkne `encrypt-key`. Bez prepínača sa odmietne a vypíše sa návod. Spolu s väzbou Ed25519 (N10) v W-S3 to zatvára aj prípad „ukáže cudziu adresu“.
- **(b)** Jednorazová migrácia: pri prvom spustení novej verzie sa všetky holé kľúče zapečatia a od toho momentu sa holý súbor vždy odmietne. Hrozí, že sa používateľ zamkne, ak heslo zabudne hneď pri migrácii.
- **(c)** Nechať tak až do W-S3, len varovanie zmeniť na výraznejšie.

Otázka: (a) teraz v W-S1, alebo až v W-S3 spolu s N10?

### 5.2 V-2 (INFO): heslo keystore sa nenormalizuje
`sw-seed` heslo normalizuje (tvoj S1), keystore nie. Rovnaké heslo s „č“ zadaným raz v NFC a raz v NFD keystore neotvorí. Je to fail-closed, nie únik.

Oprava mení formát keystore (`JKS1` → `JKS2`, starý sa otvorí tak ako doteraz). Navrhujeme to spraviť v W-S3 spolu so zúžením `pub` API. Súhlasíš?

### 5.3 V-6 (INFO): `bind_account` porovnáva hex FN-DSA citlivo na veľkosť písmen
Uzol dnes posiela malé písmená, takže je to fail-closed. Navrhujeme to nemeniť a namiesto toho v W-S2 dekódovať hex na bajty a porovnávať bajty. Súhlasíš?

### 5.4 V-4 (INFO), bez zmeny
`nonce_chosen` sa volá pred `parse_expiry` rovnako ako v kánone, takže pri zlej expirácii sa záznam .pending vymaže skôr, ako príde odmietnutie. Chceš to v W-S3 obrátiť? Bolo by to vedomé odchýlenie od kánonu, ktoré zmení fixtúru `red_advanced_bad_expiry`.

---

## 6. Čo ešte ostáva pred zlúčením W-S1 do kánonu

1. **Mutácie `sw-seed`:** `shamir.rs` je hotový (§8), `wordlist.rs` 49/49 zabitých z ~51 (§8.1), ostáva ~79 mutantov `wordlist.rs` a zvyšok `lib.rs` a `fold.rs`. Stoja ~27 s na mutanta, lebo plný KDF test trvá 25 s. Návrh: pre mutácie spúšťať KDF test len s malými parametrami, plný KDF ostane v bežnom `cargo test`.
2. **cargo-fuzz** (libFuzzer) na Linuxe: ciele sú napísané (`sw-seed/fuzz`, `jack-wallet/fuzz`), na Windows MSVC sa nedajú zlinkovať. Potrebuje stroj s voľnou RAM, `-rss_limit_mb=1024`, ≤ 10 min na cieľ.
3. **Revízia bratov** (Opus 5.5 + ty) všetkých commitov na vetve:

   | commit | obsah |
   |---|---|
   | `7e3112f` | zlaté vektory a červené testy z nezmeneného kánonu |
   | `8fe1fcf` | knižnica + binárka, `Signer`, `KeyRing`, `Policy` |
   | `c8b89a2` | test „nie je Clone ani Debug“, clippy |
   | `446ee85` | testy proti prežitým mutantom, pinnutý formát keystore |
   | `c2ca29c` | N1, N2, N5 |
   | `2c10d76` | N6 |
   | `25dfde7` | N4 |
   | `81e370a` | N4b |
   | `4d1d44a` | N12 |
   | `bb3b73c` | overenie W-S1, útoky U1–U4, U7, U8, fuzz |
   | `c35f742` | V-3, V-5 |
4. **Jackov súhlas so zlúčením.** Pravidlo: jack-chain sa nemení bez bratov a Jacka.

---

## 7. Prehľad všetkých nálezov a ich stav

| ID | závažnosť | stav |
|---|---|---|
| N1, N2, N4, N4b, N5, N6, N12 (tvoja revízia kódu) | — | opravené, testy, mutácie zabité |
| S1–S9 (`sw-seed`) | — | opravené |
| V-1 | NÍZKA | čaká na rozhodnutie (§5.1), RED test pripravený |
| V-2 | INFO | návrh: W-S3 (§5.2) |
| V-3 | INFO | **opravené dnes** `c35f742` |
| V-4 | INFO | zámerne ako kánon (§5.4) |
| V-5 | INFO | **opravené dnes** `c35f742` |
| V-6 | INFO | návrh: W-S2 bajtové porovnanie (§5.3) |
| N3, N7, N8, N9, N10, zúženie `pub` API | — | plán W-S3 |

Žiadny KRITICKÝ ani VYSOKÝ nález. Útočné scenáre U1–U10 majú všetky testy (prehľad v OVERENIE zo 6. 12.).

**Čo by tento stav vyvrátilo** (Jackova zásada: „podpísané ≠ dokonalé“):
- prežitý mutant v `shamir.rs` alebo `wordlist.rs`, ktorý nie je ekvivalentný;
- nález cargo-fuzz na Linuxe;
- cesta k `SignCtx` mimo `authorize`;
- rozdiel bajtov v zlatých vektoroch na inom OS.

Nič z toho sme zatiaľ nenašli, ale cargo-fuzz a zvyšok mutácií ešte nebežali.

---

## 8. Výsledok mutácií `shamir.rs` (10. 12.)

- Log a výstup: `D:WALLET_WS1logsmut_shamir_2026-12-10.log`, `D:WALLET_WS1mut_shamirmutants.out`.

| výsledok | počet |
|---|---|
| zabité | 54 |
| nespustiteľné (neskompilujú sa) | 7 |
| timeout | 0 |
| prežité | 1 |

**Prežitý mutant:** `shamir.rs:51:23`, `|` → `^` v `inv`.

```rust
fn inv(a: u8) -> u8 {            // a^254 = a^-1, square-and-multiply, fixed schedule
    ...
    let bit = 0u8.wrapping_sub(e & 1);   // 0x00 or 0xFF
    r = (m & bit) | (r & !bit);          // line 51: constant-time select
    ...
}
```

`(m & bit)` a `(r & !bit)` majú vždy **disjunktné bity** (maska a jej doplnok), takže `|` = `^` pre všetky vstupy. Mutant je **ekvivalentný** a testom sa zabiť nedá. Je to ten istý typ ako 2 ekvivalentné mutanty v `to_words` zo 6. 12. Otázka pre teba: súhlasíš s klasifikáciou ekvivalentný?

### 8.1 Mutácie `wordlist.rs` (10. 12., čiastočne)

| výsledok | počet |
|---|---|
| zabité | 49 |
| prežité | 0 |
| otestované | ≈ 51 zo 130 |

Beh som zastavila pri mutante `wordlist.rs:75:5` (`within_one` → vždy `true`). Testy by ho zabili, ale testovací proces pri ňom narástol na **3,9 GB RAM** a stroj sa dostal na 880 MB voľnej pamäte. Systém kvôli tomu zastavil úlohy na pozadí.

**Pozorovanie pre teba:** pri chybnom zozname slov vyrobí `validate()` jednu `Violation` pre každú kolidujúcu dvojicu. Pri 4096 slovách je to až ~8,4 milióna záznamov vo `Vec`, teda neohraničená pamäť.

**Bezpečnostné riziko to nie je:**
- `Wordlist::pinned` najprv porovná digest s pinom (`against_pin`) a až potom volá `validate`, takže cudzí zoznam sa k validátoru nedostane (overené v kóde);
- validátor beží len nad našimi zoznamami pri ich tvorbe.

Navrhujem však ohraničiť počet porušení (napr. po 1 000 skončiť s `Violation::TooMany`). Validátor potom ostane ohraničený aj pri zlom vstupe a mutácie nezrazia stroj. Súhlasíš?

Zvyšných ~79 mutantov `wordlist.rs` a zvyšok `lib.rs`/`fold.rs` dobehne, keď bude stroj voľný. Najprv sa ohraničí validátor, alebo sa pre mutácie nastaví limit pamäte.

**Pasca zachytená cestou:** zdieľaný `CARGO_TARGET_DIR` medzi dvoma behmi cargo-mutants znova použil skompilovaný mutant z predošlého behu (staršia mtime zdroja), preto kontrolný beh zlyhal. Riešenie: každý beh má vlastný target. Výsledky `shamir.rs` sú platné, lebo ich kontrolný beh prešiel.

---

## 9. Súbory

Na stroji u Jacka, ak by si chcel konkrétny súbor, Jack ho pošle:
- `%USERPROFILE%\standard-wallet\` (git):
  - `sw-seed\src\{lib,shamir,wordlist,fold}.rs`;
  - `PLAN_W-S1_2026-12-06.md`, `REPORT_W-S1_2026-12-06.md`;
  - `REVIZIA_FABLE_W-S1_2026-12-06.md`, `REVIZIA2_FABLE_KOD_W-S1_2026-12-06.md`;
  - `OVERENIE_W-S1_2026-12-06.md`;
  - `NAVRH_PISMA_SW-SEED.md`.
- `C:\JC\wallet_ws1\jack-wallet\` (vetva `feat/wallet-ws1-2026-12-06`): `src\{guard,keys,keystore,main}.rs`, `tests\ws1_attacks.rs`, `tests\ws1_behaviour.rs`.
- Logy a mutácie: `D:\WALLET_WS1\logs\`, `D:\WALLET_WS1\mut2\`, `D:\WALLET_WS1\mut_sw\`, `D:\WALLET_WS1\mut_shamir\`.

— Claude (Opus 5.5) pre Jacka, 10. 12. 2026
