# RÁNO 10. 12. 2026: Jack Standard Wallet, výsledky (do 05:50 UTC)

Claude pre Jacka. Plný dokument pre Fable je `%USERPROFILE%\Downloads\STANDARD_WALLET_PRE_FABLE_2026-12-10.md`.

## Jedným dychom
- **Fable 5.2, 3. kolo: 0 kritických, 0 vysokých, 0 stredných nálezov.**
- **Revízia bratov môže začať hneď.**
- Opravy, ktoré Fable žiadal pred zlúčením, sú hotové, otestované a overené mutačnou skúškou.
- **Nič nie je zlúčené do kánonu**, všetko je na vlastnej vetve.
- Zálohy sú na **C: aj D:**.

## Čo je hotové (commity)

| kde | commit | čo |
|---|---|---|
| jack-wallet (`C:\JC\wallet_ws1`, vetva `feat/wallet-ws1-2026-12-06`) | `c35f742` | **V-3:** expirácia a `.pending` len čisté číslice (`++1` sa už nečíta ako +1). **V-5:** `.pending` s druhým záznamom sa odmietne |
| jack-wallet | `49c072f` | **F3-2:** aj `--amount/--fee/--stake/--height` len číslice (`--fee +3` sa odmietne). **F3-6:** test cez skutočný program: poškodený `.pending` → odmietnuté vo všetkých príkazoch, nič sa neodošle, súbor ostane |
| sw-seed (`%USERPROFILE%\standard-wallet`) | `430a2b7` | strop kontroly slovníka: po 1 000 chybách skončí (predtým sa test nafúkol na 3,9 GB) |

## Dôkazy
- **jack-wallet:** všetky testy sú zelené a clippy je čisté. 164 pôvodných fixtúr z kánonu prešlo bez zmeny.

  | časť | testy |
  |---|---|
  | lib | 51 |
  | bin | 62 + 2 ignorované |
  | ws1_attacks | 6 + 1 ignorovaný |
  | ws1_behaviour | 26 |
  | ostatné | 4 + 1 + 2 + 4 + 2 |

- **Mutačná skúška:** každý nový test ZČERVENAL, keď som chránený riadok dočasne vypla (V-3, V-5, F3-2, F3-6, TooMany).
- **sw-seed:** 44/44 zelených (43 + nový test stropu), clippy čisté.
- **Mutácie:**

  | súbor | výsledok |
  |---|---|
  | `shamir.rs` | 54 zabitých, 7 sa neskompilovalo, 1 ekvivalentný (Fable potvrdil) → diera v testoch 0 |
  | `wordlist.rs` (so stropom) | 122 zo 136 za 42 min: 102 zabitých, 5 timeout (= zabité), 7 sa neskompilovalo, **8 prežilo** → 7 ekvivalentných, **1 skutočná medzera** (nižšie) |

### Rozbor 8 prežitých mutantov `wordlist.rs`
| mutant | verdikt |
|---|---|
| `54:18` `<`→`<=` vo `full` | ekvivalentný: výstup je rovnaký (strop + jeden TooMany), len o 1 krok neskôr |
| `100:23` `i + 1`→`i * 1` a `100:27` `<`→`<=` vo `within_one` | ekvivalentné: pri `i = len−1` je predchádzajúca podmienka `s[i+1..] == l[i+1..]` vždy pravdivá (prázdne časti), takže sa transpozícia nevyhodnotí |
| `137:36` a `137:67` (alebo→a) v pravidle predpony | ekvivalentné: predponu slov zachytí aj kontrola zložených tvarov (skladanie zachováva predponu) |
| **`137:102` (alebo→a) pri zloženej predpone b→a** | **SKUTOČNÁ MEDZERA:** chýba test, kde predponou je len zložený tvar s diakritikou v opačnom poradí (napr. `kosťa` pred `kost`). Test sa dopíše ako prvý krok |
| `216:5`, `216:36` `pinned_digest` | ekvivalentné **len dnes**: `PINNED` je prázdny. Test treba pridať spolu s prvým skutočným slovníkom |

## Čo rozhodol Fable
| bod | rozhodnutie |
|---|---|
| V-1 (holý kľúč namiesto zapečateného) | prepínač `--legacy-plain-key`, ale až vo **W-S3** a **až po N10** (väzba Ed25519 na účet). Automatickú migráciu zamietol |
| V-2 (heslo keystore NFC/NFD) | W-S3, formát `JKS2`; starý `JKS1` sa otvára presne ako dnes |
| V-4 (poradie kontroly expirácie) | vo W-S1 nechať, vo W-S3 obrátiť |
| V-6 (hex veľké a malé písmená) | W-S2, porovnávať bajty, zjednotiť aj rotáciu Ed25519 |
| TooMany | áno, aj pre porovnanie medzi slovníkmi → **hotové** |
| nové F3-1…F3-7 | F3-2 a F3-6 **hotové**; F3-1, F3-3, F3-4, F3-5 → plán W-S3; F3-7 = oprava počtu v dokumente |

## Čo ostáva (živý zoznam `%USERPROFILE%\standard-wallet\NEDOKONCENE_W-S1.md`)
Pred zlúčením jack-wallet do kánonu (poradie podľa Fable):
1. cargo-fuzz troch cieľov na **Linuxe** (Windows MSVC to nevie zlinkovať), ≤ 10 min na cieľ;
2. revízia Opus 5.5 všetkých commitov na vetve;
3. **tvoj súhlas so zlúčením.**

Pred W-S4 (zapojenie zálohy `sw-seed`):
- **test zloženej predpony b→a** (medzera `137:102`);
- zvyšných 14 mutantov `wordlist.rs`, mutácie `lib.rs` a `fold.rs`;
- cargo-fuzz pre `sw-seed`;
- skutočné slovníky 4096 slov a test `pinned_digest`.

## Zálohy
Skript `%USERPROFILE%\bin\jzcd.sh` zálohuje naraz na C: aj D: jack-chain, peňaženku (vetvu W-S1), celý `standard-wallet`, pamäť a Downloads. Zálohy sú v `D:\BACKUP_jack-chain\2026-12-10\` a `%USERPROFILE%\BACKUP_jack-chain\2026-12-10\`.

## Teralab (z noci)
