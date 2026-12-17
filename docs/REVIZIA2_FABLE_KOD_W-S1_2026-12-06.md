# Revízia KÓDU W-S1 (Fable 5.2, 6. 12. 2026): SCHVÁLENÉ S PODMIENKAMI
Zapísala Claude pre Jacka. Plný text je v prepise relácie.

`jack-wallet`: 0 CRIT, 0 HIGH. Refaktor je čistý a poradie krokov sedí s kánonom.

## Stav podmienok
- **Splnené:** P1–P6.
- **Čiastočne:** P7 (chýba `deny.toml` v `standard-wallet`) a P8 (pripnuté digesty slovníkov, buffery, proptest).

## Opraviť pred zlúčením
- **N1:** overenie dôkazu nonce sa presunie do `authorize`. Dnes ho robí `GuardIo` u volajúceho, takže iný frontend by vedel umožniť dvojitú platbu.
- **N2:** `SignCtx::tx_request` na `pub(crate)`. Dnes je kontext bianko šek na jeden nonce.
- **N4:** testy `ws1` sú viazané na Windows, CI beží na Ubuntu.
- **N5:** `parse_expiry` použije `checked_add`.
- **N6:** test, že hedge FN-DSA závisí od tajného kľúča. V reporte opraviť počet mutantov na 19.
- **Report:** P7 a P8 sú splnené len čiastočne; doplniť pôvod fixtúry `red_advanced_bad_expiry`.

## Pred zapojením `sw-seed` (W-S4)
- **S1:** normalizovať druhé heslo. Inak „č“ zadané v tvare NFC a v tvare NFD otvorí inú peňaženku.
- **S2:** parametre KDF pevne ako konštanta formátu v1.
- **S3:** digesty slovníkov pripnuté v crate.
- **S4:** vopred alokované buffery v `Zeroizing`.
- **S5:** opraviť komentár, že jeden diel neprezradí nič, ani digest.
- **S6:** proptest „ľubovoľné 2 z 3 dajú seed“ a nezávislé vektory.
- **Písma pre `fold`:** navrhnúť pre každé písmo zvlášť (cyrilika, CJK…) ešte pred prvým slovníkom.
- **`deny.toml`.**

## Do W-S3
- N3 (`KeyRing::unlock`).
- Kontext sa spotrebuje a nesie zámer tx.
- Väzba Ed25519 kľúča na účet.
- N7 (zvyšky v pamäti).
- N8 (memo z kontextu).
- N9 a N10 (testy).
- Zúženie `pub` API.
