# Revízia W-S1 (brat Fable 5.2, 6. 12. 2026): SCHVÁLENÉ S PODMIENKAMI
Zapísala Claude pre Jacka. Revízia bola len čítanie kódu, cargo nebežalo. Plný text je v prepise relácie.

## Hlavné zistenia
1. **Plán v dnešnej podobe nesplní vlastné pravidlo „kľúč nikdy neopustí Signer“:**
   - súkromné memá potrebujú výmenu kľúča X25519 (`main.rs:625`, `:707`), nie podpis;
   - rotate a register-validator potrebujú z jedného seedu 2 až 3 kľúče.
2. **`pub` buildery obchádzajú guard:**
   - `staking::TxCtx` má všetky polia `pub` (`staking.rs:38-45`) a `SignCtx` (`main.rs:330`) je obyčajná štruktúra;
   - z knižnice by sa dalo podpísať bez pinu siete aj bez kontroly nonce;
   - guard teda musí byť nutnou podmienkou podpisu priamo v type.
3. **Surové `sign(&[u8])` je slepé podpisové orákulum.** Doménová separácia (`JACK/TX/v3`, `JACK/POP/v1`, `JACK/ROTATE/v1`) je dnes len v obsahu správy, rozhranie ju nevynucuje. Treba typované požiadavky `SignRequest::{Tx, ValidatorPop, RotatePop}`.
4. **Skutočné poradie krokov** je: status → pin → nonce → pending → kľúč → druhý dopyt `/account` → kontroly → podpis → `.pending` → odoslanie.
   - Tri vedľajšie účinky prebehnú ešte pred podpisom: TOFU pin (`:365`), zmazanie `.pending` (`:411`), zápis kontaktu (`:663`).
   - Refaktor ich musí zachovať presne.
5. **Zlaté vektory bajt po bajte nevyjdú ani pre Ed25519.** V tele tx sú náhodné bajty: PoP pri rotate, soľ pri memách, nový seed pri create. Riešenie: porovnávať s maskou a vektory vyrobiť z binárky kánonu ešte pred zmenou.
6. **Ed25519 cesta neoveruje, že uložený kľúč patrí účtu.**
   - FN-DSA cesta to robí (`:482`), Ed25519 nie.
   - Suite sa berie z neovereného JSON.
   - Patrí do W-S3, ale väzba kľúč ↔ účet má byť v knižnici na jednom mieste.
7. **Úniky tajomstva mimo zeroize:**
   - `FnDsa512Keypair` je `Clone` s `pub secret: Vec<u8>` a bez zeroize (`wallet.rs:73-77`);
   - seed sa kopíruje hodnotou;
   - je tam `ed.clone()` a `sk.clone()`.
8. **Knižnica by s nulovým diffom závislostí ťahala `ureq` (sieť)** aj na air-gap zariadenie. Riešenie: feature `cli` alebo samostatný `jack-wallet-core`.
9. **`sw-seed` (24 slov, druhé heslo, Shamir):**
   - Fable odporúča vlastnú schému, výslovne nekompatibilnú s BIP-39, s Argon2id a doménou.
   - Slovenský slovník musí byť jednoznačný aj po odstránení diakritiky.
   - Shamir potrebuje digest a ID sady, inak pokazený diel dá „platnú“ prázdnu peňaženku.
   - Výpočty musia bežať v konštantnom čase.
   - Druhé heslo sa nesmie dať overiť.
   - Entropia sa vždy mieša: `H(OS ‖ kocky)`.

## Podmienky schválenia P1–P8
| | podmienka |
|---|---|
| P1 | Guard je nutná podmienka podpisu v type: jeden kontext so súkromnými poľami (zlúčiť `SignCtx` a `TxCtx`) |
| P2 | `Signer` dostáva typované požiadavky, rieši memo ECDH, viac kľúčov z jedného seedu a `aux_rand` pre FN-DSA |
| P3 | `pin_or_refuse` a `prepare_signing` rozrezať na rozhodnutie a I/O; knižnica bez `exit` a `eprintln` |
| P4 | Zlaté vektory z binárky kánonu, s maskou na PoP a soľ; pokryť aj unstake, report-evidence, všetky 3 memá a `Replace` |
| P5 | Vymenované červené testy pre každý príkaz; každý tvrdí stav disku, postupnosť požiadaviek na uzol a exit kód |
| P6 | Mutácie aj na novom kóde; wrapper, ktorý maže FN-DSA tajomstvo; overiť zeroize v `ed25519-dalek` |
| P7 | B pripnúť na commit kánonu s vlastným lockom a `cargo-deny`; rozhodnúť, či `ureq` patrí do knižnice |
| P8 | `sw-seed`: písomne rozhodnúť BIP-39 a SLIP-39, pravidlá slovníka, integritu dielov a miešanie entropie |

## Sejf (Jackova obava z upravených hardvérových peňaženiek)
- **Proti podvrhnutému hardvéru tretej strany je Sejf bezpečný**, ak platia tieto zásady:
  - žiadny kúpený hardvér;
  - seed vzniká lokálne;
  - build je reprodukovateľný a vydanie podpísané 2 z 3;
  - peňaženka nikomu neverí, ani vlastnému Sejfu.
- **Navyše treba:**
  - Sejf pri štarte odmietne bežať, keď vidí sieť;
  - hostiteľ overí, že podpísané telo je bajt po bajte to, ktoré sám poslal;
  - soľ FN-DSA sa odvodí z náhody hostiteľa, inak je to skrytý kanál na únik kľúča;
  - QR odpoveď je viazaná na konkrétnu požiadavku;
  - Sejf má vlastný pin siete;
  - hash APK sa dá overiť aj mimo obchodu.
- **Poctivo:** starý telefón nemá bezpečný displej. Zvyškový skrytý kanál cez náhodné vzorkovanie FN-DSA sa úplne zavrieť nedá.
- Fable odporúča **rozlíšiť dve veci, ktoré dnes nesú jedno meno:**
  - **Sejf** = zariadenie bez siete (4a);
  - **Účet s oneskorením** = pravidlo na reťazi (4b).
