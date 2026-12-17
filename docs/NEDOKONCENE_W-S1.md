# W-S1 — čo sa NEDOKONČILO (živý zoznam, Claude pre Jacka, od 10. 12. 2026)

| # | čo | stav | prečo / čo treba |
|---|---|---|---|
| 1 | mutácie `wordlist.rs` | 49/49 z ~51, ~79 nespustených | mutant `within_one→true` nafúkol test na 3,9 GB; najprv ohraničiť `validate()` (TooMany) |
| 2 | mutácie zvyšok `lib.rs`, `fold.rs` | nespustené (~200) | ~27 s/mutant kvôli plnému KDF testu; návrh malý KDF pre mutácie |
| 3 | cargo-fuzz (libFuzzer) | ciele napísané, nespustené | Windows MSVC nelinkuje; treba Linux s voľnou RAM |
| 4 | V-1 legacy holý kľúč | RED test pripravený | čaká rozhodnutie Fable/Jack (a/b/c) |
| 5 | V-2, V-4, V-6 | INFO | čaká rozhodnutie Fable |
| 6 | revízia bratov + Jackov súhlas so zlúčením | nezačaté | po kole 3 Fable |
| 7 | skutočné slovníky 4096 slov + digesty | nezačaté | pred W-S4 |

## Aktualizácia 10. 12. 05:30 UTC (po Fable kolo 3)
- **#1 wordlist.rs:** 122/136 hotové (102 zabitých, 5 timeout, 7 unviable, 8 prežitých = 7 ekvivalentných + **1 medzera `137:102`** → dopísať test zloženej predpony b→a), 14 nespustených.
- **#4 V-1:** ROZHODNUTÉ Fable: (a) prepínač vo W-S3, až po N10; RED test u3b prepísať na test binárky.
- **#5 V-2/V-4/V-6:** ROZHODNUTÉ: V-2 → W-S3 `JKS2`; V-4 → W-S3 obrátiť; V-6 → W-S2 bajty (aj rotácia Ed25519 main.rs:884).
- **HOTOVÉ dnes:** V-3, V-5 (`c35f742`), F3-2, F3-6 (`49c072f`), TooMany (`430a2b7`).
- **Nové do W-S3:** F3-1 (súkromné memo podstrčeným kľúčom → N10 prvé), F3-3 (návod pri poškodenom .pending), F3-4 (`{:?}` v hláškach), F3-5 (`digits_u64` → pub(crate)).
- **BLOKUJE zlúčenie jack-wallet:** cargo-fuzz 3 cieľov na Linuxe → revízia Opus 5.5 → Jackov súhlas.
