# JACK STANDARD WALLET: kompletný prehľad, kde sme a čo treba
Claude pre Jacka, 10. 12. 2026 ráno. Spája všetky doterajšie dokumenty do jedného.

---

## 1. Čo staviame (jedna veta)
**Kľúč nikdy neopustí zariadenie. Podpíše sa len to, čo človek naozaj vidí. Peňaženka nikomu neverí, všetko si overí sama. Veľké peniaze sú v Sejfe, ktorý sa nedá vybrať jedným ukradnutým telefónom.**

Jackov pokyn (15. 11.): *„maximálne bezpečná, level 99999“.*

### Tvoje rozhodnutia (6. 12.)
- **Poradie:** najprv jadro (knižnica + CLI), potom aplikácia pre počítač, Android neskôr nad tým istým jadrom.
- **Názov:** „Trezor“ sa premenoval na **„Sejf“**, aby sa nepletol s hardvérovými peňaženkami. Nepoužije sa žiadny cudzí hardvér, len náš softvér na zariadení, ktoré má človek v rukách.
- **Podpisy:**
  - denná peňaženka Ed25519, pri veľkej sume automaticky FN-DSA (post-kvantový);
  - Sejf FN-DSA-512 hneď;
  - hybrid Ed25519 + FN-DSA je cieľ, ale je to zmena konsenzu, takže až po FR-1.
- **Sejf s oneskoreným výberom na reťazi** (výber čaká napr. 24 h a dá sa zrušiť): až po FR-1.
- **Záloha je NAŠA vlastná, nie BIP-39.**
- **Pravidlo 5 (slovníky):** slová rôznych jazykov sa smú podobať. Prísne odlišné musia byť len zameniteľné dvojice SK spisovný ↔ SK nárečový.

---

## 2. Ako to bude vyzerať (architektúra)
```
┌──────────── obrazovka (CLI dnes · počítač · Android neskôr) ─────────┐
│  ukazuje LEN to, čo jadro vyrobí z bajtov, ktoré sa podpisujú        │
├──────────────────── jadro peňaženky (Rust, knižnica) ────────────────┤
│  Strážca (Guard): pin siete, adresy, limity, strop poplatku           │
│  Overovanie (DNA): hlavičky + dôkaz + finalita + ≥3 uzly → istota %   │
│  Zostavenie tx: kanonická tx, krátka expirácia, nonce                 │
│  Signer ◄── softvér (dnes) | čip v telefóne (W-S6) | Sejf cez QR (W-S5)│
├──────────────────── sieť (nikomu sa neverí) ─────────────────────────┤
│  ≥3 uzly sa musia zhodnúť · voliteľne Tor                              │
└───────────────────────────────────────────────────────────────────────┘
```

### Dve peňaženky v jednej
| | **Denná** | **Sejf** |
|---|---|---|
| kde je kľúč | telefón / počítač, šifrovaný | druhé zariadenie bez internetu |
| podpis | hneď | cez QR kód (air-gap): denná pripraví, Sejf ukáže a podpíše |
| algoritmus | Ed25519 | FN-DSA-512 (neskôr hybrid) |
| limit | denný strop | bez stropu |
| čo ukradne zlodej kľúča (telefónu) | Zlodej kľúča dennej peňaženky môže vziať celý jej zostatok. Drž na nej len to, čo si ochotný stratiť. Denný strop chráni pred chybou a podvrhnutou transakciou, nie pred zlodejom kľúča. | **nič** (kľúč Sejfu nie je na telefóne) |

### Záloha
- **24 slov** (256 bitov) s kontrolným súčtom.
- Voliteľne **Shamir 2 z 3**: tri diely (napr. doma, u rodiny, v banke), stačia ľubovoľné dva, jeden sám neprezradí nič.
- **Druhé heslo** otvorí úplne inú peňaženku. Pod nátlakom sa dá otvoriť tá „malá“.
- **Kontrola zálohy:** peňaženka po vytvorení vypýta 3 náhodné slová späť.
- Obnovenie **nikdy** cez server, e-mail ani cloud.

### Strážca pred každým podpisom
Peňaženka **nepodpíše**, keď:
1. nesedí sieť (chain_id, genesis), **hotové**;
2. adresa nemá platný kontrolný súčet, alebo pri novom príjemcovi človek nepotvrdil posledné 4 znaky;
3. poplatok je nad stropom;
4. suma je nad denným limitom;
5. zostatok nie je overený (istota pod prahom);
6. expirácia je dlhšia, než je nastavené.

---

## 3. Fázy a kde sme

| fáza | čo | stav |
|---|---|---|
| **W-S1** | jadro ako knižnica, `Signer`, záloha `sw-seed` | 🟢 **takmer hotová.** Fable schválil (0 kritických, 0 vysokých, 0 stredných), chýbajú posledné 3 kroky pred zlúčením (§5) |
| W-S2 | WYSIWYS: obrazovka sa vyrába z podpisovaných bajtov + fuzz (200 tis. prípadov) | ⚪ nezačaté |
| W-S3 | Strážca, pravidlá 2–6, adresy s kontrolným súčtom, nový príjemca, väzba kľúča na účet | ⚪ nezačaté, zoznam úloh je pripravený (§6) |
| W-S4 | zapojenie zálohy `sw-seed` do peňaženky | 🟡 knižnica hotová a otestovaná, zapojenie nezačaté |
| W-S5 | Sejf cez QR air-gap (FN-DSA-512) | ⚪ nezačaté |
| desktop | aplikácia pre počítač nad jadrom | ⚪ nezačaté (vizuálny návrh: `Downloads\STANDARD_WALLET_dizajn_2026-11-15.html`) |
| W-S6 | Android: čip StrongBox + biometria | ⚪ nezačaté |
| W-S7 | Sejf na reťazi s oneskoreným výberom + hybridný podpis | ⚪ **zmena konsenzu**, až po FR-1, s bratmi a genesis |

---

## 4. Čo je hotové (W-S1 podrobne)

### Časť A: jadro peňaženky (`jack-wallet`)
- **Kde:** `C:\JC\wallet_ws1`, vetva `feat/wallet-ws1-2026-12-06`, od kánonu `a4b2147`.
- **Stav:** 12 commitov, **nezlúčené do kánonu**, bez push. Konsenzus, genesis ani uzol sa nemenili.

**Čo urobilo:**
- Peňaženka sa zmenila z jedného programu na **knižnicu + tenký program**.
- Kľúč vidí jedine `Signer`. Dostane bajty, vráti podpis, nič viac.
- Podpisovať sa dá **len cez Strážcu** (`authorize`). Poradie kontrol je rovnaké ako v kánone: sieť → nonce → čakajúca tx → dôkaz → výber nonce → expirácia.
- Tajomstvá sa po použití mažú z pamäte (zeroize). Kľúč sa nedá skopírovať ani vypísať (je to dokázané testom).
- **Nulová zmena správania:** 164 zlatých vektorov z kánonu sedí bajt po bajte.

**Opravy podľa Fable:**

| kolo | čo |
|---|---|
| 2. kolo | N1, N2, N4, N4b, N5, N6, N12 |
| 3. kolo, dnes | V-3 a F3-2: všetky čísla berú len číslice. V-5 a F3-6: poškodený záznam čakajúcej transakcie sa odmietne, nič sa neodošle |

### Časť B: záloha `sw-seed`
- **Kde:** `%USERPROFILE%\standard-wallet` (vlastný repozitár).
- **Čo obsahuje:**
  - 24 slov;
  - Shamir 2 z 3;
  - druhé heslo (Argon2id, pevné parametre);
  - slovníky len cez pripnutý odtlačok (digest);
  - kód bez `unsafe`, bez siete, bez I/O.
- **Overenie:**
  - nezávislá druhá implementácia v Pythone dáva rovnaké výsledky (14 vektorov);
  - Fableove podmienky S1–S9 sú splnené;
  - dnes pribudol **strop kontroly slovníka** (`TooMany`).

### Dôkazy (stav 10. 12.)
| čo | výsledok |
|---|---|
| testy jack-wallet | všetky zelené (lib 51, bin 62, útoky 6, správanie 26, ostatné), clippy čisté |
| testy sw-seed | 44/44, clippy čisté |
| útočné scenáre U1–U10 | všetky odrazené (klamlivý uzol, poškodený kľúč, podvrhnutý diel zálohy, Unicode triky…) |
| fuzz (proptest) | 7 cieľov, státisíce prípadov, 0 pádov |
| mutácie jack-wallet | M01–M19 všetky zabité, W01–W12 12/12, nové testy dnes všetky overené |
| mutácie Shamir | 54 zabitých, 1 neškodný (Fable potvrdil), **diera 0** |
| mutácie slovník | 122/136: 7 neškodných, **1 medzera** (test predpony s diakritikou) |
| cargo-deny (závislosti, licencie) | čisté |
| Fable 5.2 | 3 kolá, posledné **0 KRIT / 0 VYS / 0 STR** |

---

## 5. Čo treba spraviť, aby sa W-S1 zlúčilo do kánonu
Poradie podľa Fable:

1. **cargo-fuzz troch cieľov na Linuxe** (súbory peňaženky, odpovede uzla, keystore), ≤ 10 min na cieľ. Na Windows sa nedá zlinkovať, treba Linux s voľnou RAM, napríklad lacný server na 1 hodinu.
2. **Revízia Opus 5.5** všetkých commitov na vetve.
3. **Tvoj súhlas so zlúčením.**

Toto zlúčenie neblokuje, ale musí byť hotové **pred W-S4** (zapojenie zálohy):
- test predpony s diakritikou (medzera `137:102`);
- zvyšných 14 mutantov slovníka a mutácie `lib.rs` a `fold.rs`;
- cargo-fuzz pre `sw-seed`;
- **skutočné slovníky 4096 slov** (SK, EN, potom ďalšie jazyky podľa návrhu písma) a ich pripnuté odtlačky.

---

## 6. Čo je naplánované v ďalších fázach (zo všetkých revízií)

### W-S2
- **WYSIWYS:** dekodér tx peňaženky, obrazovka priamo z podpisovaných bajtov, fuzz 200 tis. prípadov.
- **V-6:** kľúč FN-DSA porovnávať ako bajty, nie text. To isté aj pri rotácii Ed25519.

### W-S3 (v tomto poradí)
1. **N10:** väzba Ed25519 kľúča na účet. Je prvé, lebo uzatvára aj V-1 a F3-1.
2. **V-1:** holý nešifrovaný kľúč sa načíta len s prepínačom `--legacy-plain-key`, inak sa odmietne. Pred tou zmenou treba prejsť skripty flotily a testnetu, či nepoužívajú holé kľúče.
3. **V-2:** nový formát keystore `JKS2`, ktorý normalizuje heslo (č v NFC = č v NFD). Starý `JKS1` sa otvára presne ako dnes.
4. **V-4:** kontrolu expirácie dať pred výber nonce.
5. **F3-3, F3-4, F3-5:** návod pri poškodenom zázname, bezpečné hlášky a zúženie verejného rozhrania.
6. **N3, N7–N9:** odomknutie, zvyšky v pamäti, memo z kontextu, testy.
7. **Strážca, pravidlá 2–6** (§2).

### W-S4
- Zapojiť `sw-seed`: odvodenie účtov zo semienka a migrácia existujúcich kľúčov.
- Povinná kontrola zálohy (3 slová).
- Skutočné slovníky a pravidlá písma (návrh v2 je hotový: cyrilika, CJK, kana, vietnamčina…).

### W-S5 a ďalej
- Sejf cez QR.
- Aplikácia pre počítač.
- Android so StrongBox.
- Sejf na reťazi (konsenzus).

### Pred prvým vydaním
- Bezpečnostný audit (bratia + sitá + hackeri).
- Reprodukovateľný build a vydanie podpísané 2 z 3 kľúčov.

---

## 7. Rozhodnutia, ktoré čakajú na teba
| # | otázka | moje odporúčanie |
|---|---|---|
| 1 | Zlúčiť W-S1 do kánonu po bodoch 1–2 zo §5? | **áno** |
| 2 | Spustiť na cargo-fuzz lacný Linux server na ~1 h? | **áno** (< 1 $) |
| 3 | Ktoré jazyky slovníkov sú prvé? | **SK + EN**, potom CZ, DE, HU, PL |
| 4 | Začať W-S2 (WYSIWYS) hneď po zlúčení? | **áno**, je to najväčšia ochrana proti podvrhnutej tx |

---

## 8. Riziká a čo by tento stav vyvrátilo
Jackova zásada: podpísané ≠ dokonalé.
- **Nález cargo-fuzz** na Linuxe. Fuzz ešte nebežal, a to je najväčšia neznáma.
- Prežitý mutant v zvyšku `sw-seed`, ktorý nie je neškodný.
- Skript flotily, ktorý píše záznam čakajúcej transakcie v inom tvare. To by teraz odmietla oprava V-5.
- Rozdiel bajtov v zlatých vektoroch na inom OS (Linux CI).
- Zatiaľ **neoverené vôbec:**
  - WYSIWYS na mobile;
  - podpora Ed25519 a FN-DSA v čipe StrongBox;
  - útok na QR air-gap (podvrhnutý QR späť).

---

## 9. Všetky dokumenty a miesta
**Návrh a plán:**
- `%USERPROFILE%\Downloads\STANDARD_WALLET_navrh_2026-11-15.md`: pôvodný návrh, celá vízia.
- `%USERPROFILE%\Downloads\STANDARD_WALLET_dizajn_2026-11-15.html`: vizuálny návrh obrazoviek.
- `%USERPROFILE%\standard-wallet\PLAN_W-S1_2026-12-06.md`: plán prvej fázy.
- `%USERPROFILE%\standard-wallet\NAVRH_PISMA_SW-SEED.md`: písma pre slovníky (v2).

**Revízie a overenia:**
- `%USERPROFILE%\standard-wallet\REVIZIA_FABLE_W-S1_2026-12-06.md` a `REVIZIA2_FABLE_KOD_W-S1_2026-12-06.md`: Fable, kolá 1 a 2.
- `%USERPROFILE%\standard-wallet\REPORT_W-S1_2026-12-06.md` a `OVERENIE_W-S1_2026-12-06.md`: report a overenie.
- `%USERPROFILE%\Downloads\STANDARD_WALLET_PRE_FABLE_2026-12-10.md`: dokument pre Fable, kolo 3.
- `%USERPROFILE%\Downloads\RANO_2026-12-10_STANDARD_WALLET.md`: ranné výsledky 10. 12.

**Živé súbory a zálohy:**
- `%USERPROFILE%\standard-wallet\NEDOKONCENE_W-S1.md`: **živý zoznam nedokončeného.**
- Kód: `C:\JC\wallet_ws1\jack-wallet\` (vetva `feat/wallet-ws1-2026-12-06`) a `%USERPROFILE%\standard-wallet\sw-seed\`.
- Logy a mutácie: `D:\WALLET_WS1\`.
- Zálohy: `D:\BACKUP_jack-chain\2026-12-10\` a `%USERPROFILE%\BACKUP_jack-chain\2026-12-10\`. Skript `%USERPROFILE%\bin\jzcd.sh` zálohuje vždy na oba disky.

— Claude pre Jacka
