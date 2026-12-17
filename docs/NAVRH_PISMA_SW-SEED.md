# Návrh: písma pre `fold` v `sw-seed` (NÁVRH, neimplementované)
Claude pre Jacka 2026-12-06. Podklad: revízia Fable W-S1 (2. kolo), bod „Písma pre `fold`“. Stav: **na revíziu bratov a Jacka**, kód sa zatiaľ nepíše.

**v2 (6. 12. večer): zapracované úpravy a odpovede Fable.**
- čínština presne 2 znaky;
- japončina len kana, minimálne 3 znaky;
- cyrilika skladá `ё/й/ї/ґ`, ukrajinský apostrof sa nepripúšťa;
- pravidlo 5 platí len pre zameniteľné dvojice slovníkov — **ROZHODNUTÉ (Jack, 6. 12.)**, pozri zásadu 8;
- pribudla vietnamčina;
- heslo zatiaľ len latinka.

Zmenené miesta sú označené „v2“.

## Prečo
Dnes `fold` pozná len latinku (SK, CZ, DE, HU, PL, IT a susedov). Všetko ostatné odmietne (fail-closed). To je bezpečné, ale vlny 1 až 3 slovníkov (UK, RU, BG, SR, EL, JA, KO, ZH, HI, AR, HE…) potrebujú vlastné pravidlá. Tie treba rozhodnúť **pred prvým slovníkom**: po vydaní slovníka sa už jeho skladanie nesmie zmeniť, inak by staré zálohy prestali fungovať.

## Zásady pre všetky písma
1. **Jeden `fold` pre každé písmo.**
   - Každé písmo má vlastnú tabuľku skladania: `Script::{Latin, Cyrillic, Greek, Kana, Hangul, HanS, HanT, Arabic, Hebrew, Devanagari}`.
   - Slovník nesie svoje písmo v pripnutej tabuľke: `PINNED: (lang, script, digest)`.
   - Slovo sa skladá **len tabuľkou písma svojho slovníka**, nikdy „všetkými naraz“.
2. **Zmiešané písma sa odmietnu.**
   - Znak iného písma v slove = `FoldError::MixedScript`. Platí to aj pre znaky, ktoré vyzerajú rovnako, napr. latinské `a` a cyrilské `а`.
   - Všetkých 24 (26) slov frázy patrí jednému slovníku. Peňaženka pri obnove skúša pripnuté slovníky po jednom a rozhodne kontrolný súčet (index jazyka je v ňom).
   - Validátor slovníkov odmietne slovo, v ktorom sú dve písma.
3. **Pripnutá tabuľka.**
   - Každá tabuľka skladania je `const` dáta v crate. Jej BLAKE3 digest (doména `JACK/SW-SEED/v1 fold <script>`) je pripnutý v kóde a test ho prepočíta.
   - Zmena tabuľky znamená nový formát (`fold v2`) a nový index jazyka, nikdy tichú zmenu.
   - Tabuľky NFD → NFC (kompozícia) sa vygenerujú **nezávislou implementáciou** (.NET `Normalize`, ICU) a commitnú sa ako dáta. Test v Ruste ich porovná so vstupmi z tej istej nezávislej implementácie. Takto vznikla aj latinská tabuľka `COMPOSE` (S1).
4. **NFC aj NFD dajú to isté slovo.** Rozložený vstup (písmeno + kombinačný znak) sa zloží podľa tabuľky. Kombinačný znak, ktorý sa nezloží, sa odmietne.
5. **Vždy sa odmietnu:**
   - riadiace a formátovacie znaky: ZWJ/ZWNJ U+200C–200D, bidi U+200E–200F, U+202A–202E, U+2066–2069, BOM, variačné selektory U+FE00–FE0F a U+E0100–E01EF;
   - kompatibilné formy (NFKC by ich prepísal): ligatúry, polovičná a plná šírka, prezentačné formy arabčiny, kompatibilné ideogramy U+F900–FAFF;
   - číslice ľubovoľného písma, interpunkcia vnútri slova a emoji.

   Oddeľovač slov je iba ASCII medzera a ideografická medzera U+3000 (IME v JA/ZH/KO ju píšu samy).
6. **Dĺžka a pamäť pre každé písmo.**
   - Každé písmo má `MIN_LEN`, `MAX_LEN` (v jednotkách písma, nie bajtoch) a `MAX_WORD_BYTES`. CJK, kana, hangul a dévanágarí majú 3 B na znak.
   - Buffery `Zeroizing` sa alokujú raz na maximum (S4).
7. **Vzdialenosť preklepov v jednotkách písma.**
   - Pravidlo „≥ 2 preklepy“ sa ráta v jednotkách, ktoré človek naozaj píše: hangul po jamo, dévanágarí po akšarách (grafémach), kana po znakoch.
   - Ráta sa aj po zložení (bez diakritiky, niqqudu, harakátu).
8. **Medzi slovníkmi (pravidlo 5) — ROZHODNUTÉ (Jack, 6. 12. 2026).**
   - **Jackovo rozhodnutie:** *slová v rôznych jazykoch sa smú podobať. Prísne odlišné musia byť len zameniteľné dvojice slovníkov, teda SK spisovný ↔ SK nárečový.*
   - **Platí:** `validate_disjoint` (žiadne spoločné slovo, ≥ 2 preklepy po zložení) sa vyžaduje len pre zameniteľné dvojice: SK spisovný ↔ SK nárečový a ďalšie dvojice, ktoré Jack výslovne označí. Pre všetky ostatné dvojice (SK ↔ EN, EN ↔ JA, latinka ↔ cyrilika…) sa podobné aj rovnaké slová smú vyskytnúť. Jazyk zálohy rozlíši index jazyka v 32-bitovom kontrolnom súčte (test `the_checksum_binds_the_list`, útok U10 v `OVERENIE_W-S1_2026-12-06.md`).
   - Kostry UTS #39 medzi písmami, ktoré vyzerajú rovnako (predchádzajúci predvolený návrh nižšie), sa pre pravidlo 5 **nevyžadujú**. Ostáva zásada 2: zmiešané písmo v jednom slove sa pri zadávaní odmietne.
   - **Do kódu (s prvým skutočným slovníkom):** `PINNED` dostane označenie zameniteľných dvojíc, test zavolá `validate_disjoint` pre každú takú dvojicu a komentár pravidla 5 v `wordlist.rs` sa zúži na „zameniteľné dvojice“. Dnes je to len dokumentácia, žiadny slovník ešte nie je pripnutý.
   - Zapísala Claude pre Jacka 2026-12-06.

   *Pôvodný návrh (história):* Fable navrhuje uplatniť pravidlo „slovníky bez kolízií“ **len na zameniteľné dvojice slovníkov**, teda na tie, ktoré si človek reálne môže pomýliť pri obnove: SK spisovný ↔ SK nárečový (a podobne CZ ↔ SK). Pre ostatné dvojice (napr. EN ↔ JA) rozhodne index jazyka v kontrolnom súčte (32 b), takže spoločné slovo nevadí a výber slov ostane širší.
   - *Predvolene (kým Jack nerozhodne; nahradené rozhodnutím vyššie):* prísne pravidlo pre zameniteľné dvojice a pre písma, ktoré vyzerajú rovnako (latinka ↔ cyrilika ↔ gréčtina, cez kostry podľa Unicode confusables UTS #39, napr. cyrilské `сор` vs latinské `cop`); pre ostatné dvojice nič.
   - Za behu to rieši už odmietnutie zmiešaného písma.
9. **Druhé heslo — v2: zatiaľ LEN LATINKA.** `normalize_passphrase` pripúšťa tlačiteľné ASCII a písmená latinského whitelistu (oba tvary NFC/NFD sa zložia do jedného). Iné písma v hesle sa odmietnu, kým každé nedostane vlastnú pripnutú tabuľku kompozície; potom sa môžu pridávať po jednom.
   - Už implementované (S7, S8): medzera na začiatku, na konci a dve medzery za sebou sa odmietnu; `ş/ș` a `ţ/ț` (cedilla aj čiarka) sú jeden tvar, čiarka pod.
   - Odmietnuté je všetko, čo by NFC/NFKC prepísal inak, napríklad znak angström U+212B (už dnes).

## Pravidlá jednotlivých písiem

### Cyrilika (UK, RU, BG, SR, MK)
- Malé písmená sa skladajú podľa tabuľky. Kompozícia: `й` = `и` + U+0306, `ё` = `е` + U+0308, `ї` = `і` + U+0308, `ў` = `у` + U+0306.
- **Skladanie:**
  - `ё → е` (v RU sa bodky bežne vynechávajú);
  - `й → и`;
  - `ї → і`;
  - `ґ → г`.

  Validátor potom zaručí, že slovník nemá dve slová líšiace sa len týmito znakmi.
- **Bez skladania** ostávajú samostatné písmená `є`, `ы`, `э`, `ъ`, `ь`, `щ`.
- **v2: ukrajinský apostrof sa nepripúšťa.** Slová s apostrofom (`м'ясо`, U+0027 / U+02BC / U+2019 — tri rôzne znaky pre to isté) nesmú byť v slovníku a apostrof sa pri zadávaní odmietne.
- **Srbčina** má dva slovníky: cyrilský (písmo Cyrillic) a latinský (písmo Latin, `đ` už v tabuľke je). Nikdy sa nemiešajú.
- **Homoglyfy** `а е о р с у х і ј` sú rovnaké ako latinské. Rieši ich zákaz zmiešaných písiem a kontrola kostier medzi slovníkmi (zásada 8).

### CJK
- **Japončina, iba kana (hiragana):**
  - **Bez kandži**: majú viac čítaní a IME ponúka varianty.
  - **Skladanie:**
    - katakana → hiragana;
    - dakuten a handakuten: `か` + U+3099 → `が`, `は` + U+309A → `ぱ` (tabuľka);
    - samostatné `゛` a `゜` (U+309B/C) sa odmietnu;
    - polovičná šírka (U+FF61–FF9F) sa odmietne.
  - **Bez skladania:** malé kana (`ゃ ゅ ょ っ`) sú samostatné písmená. Validátor však žiada ≥ 2 preklepy aj po zámene malé ↔ veľké.
  - `ー` sa povolí, iba ak ho slovník obsahuje.
  - **v2:** dĺžka **3–6 kana** (minimálne 3 znaky, kratšie slová sú si príliš blízko).
- **Čínština:** zjednodušená (HanS) a tradičná (HanT) sú **dva slovníky s vlastným indexom**.
  - **v2: slovo = presne 2 znaky** (nie 1 ako BIP-39): 4096 jednoznakových slov by si vyžiadalo aj menej bežné znaky; dvojice sú zrozumiteľnejšie a dajú sa ľahšie zapísať.
  - Skladanie žiadne, okrem odmietnutia kompatibilných ideogramov a variačných selektorov.
  - Validátor:
    - žiadne dva znaky zo zoznamu vizuálne zameniteľných (pripnutá tabuľka);
    - HanS a HanT bez dvojíc zjednodušený ↔ tradičný variant toho istého znaku. Index jazyka v kontrolnom súčte to rozlíši, ale človek by sa pomýlil pri zápise.
  - Vzdialenosť preklepov sa ráta po znakoch: dve dvojznakové slová sa musia líšiť v oboch znakoch, alebo v jednom znaku, ktorý nie je zameniteľný s druhým (pripnutá tabuľka).
- **Kórejčina (hangul):**
  - Kanonická forma sú predskladané slabiky U+AC00–D7A3. Rozložené jamo (U+1100–11FF) sa skladajú **algoritmicky** (aritmetika Unicode, nie tabuľka; pripnutý je len algoritmus a jeho test).
  - Kompatibilné jamo U+3131–318E sa odmietnu.
  - Vzdialenosť preklepov sa ráta po jamo: jedno zlé stlačenie zmení jedno jamo.
  - Dĺžka 2–4 slabiky.

### Arabčina
- **Skladanie:**
  - harakát (U+064B–0652, U+0670) a tatwíl U+0640 sa odstránia;
  - varianty alefu `أ إ آ ٱ → ا`;
  - `ى → ي`;
  - `ة → ه`;
  - perzské a urdské tvary `ک → ك`, `ی → ي` (len v arabskom slovníku; perzský slovník bude mať vlastné písmo a tabuľku).
- **Odmietnuté:** prezentačné formy U+FB50–FDFF a U+FE70–FEFF, arabsko-indické číslice a všetky bidi znaky.
- Ukladá a porovnáva sa v logickom poradí. Zobrazenie sprava doľava je vec UI. Jadro nikdy neobracia poradie a neprijíma znaky na riadenie smeru (útok typu Trojan Source).

### Hebrejčina
- **Skladanie:**
  - niqqud (U+05B0–05BD, 05BF, 05C1–05C2, 05C4–05C5, 05C7) a kantilácia (U+0591–05AF) sa odstránia;
  - koncové tvary `ך ם ן ף ץ → כ מ נ פ צ`.

  Validátor teda nepustí dve slová, ktoré sa líšia len koncovým tvarom.
- **Odmietnuté:** geresh, gershayim, maqaf vnútri slova a bidi znaky.

### Hindčina (dévanágarí)
Najťažšie písmo. Pôjde v poslednej vlne a s rodeným hovoriacim.
- **Nukta:** `क़` (U+0958) je **vylúčené z kompozície**, takže NFC ho rozloží na `क` + U+093C. Kanonická forma je preto rozložená a `fold` nuktu **odstráni**, lebo ľudia ju často vynechávajú. Validátor nepustí dve slová, ktoré sa líšia len nuktou.
- **Skladanie:** čandrabindu `ँ → ं` (anusvára).
- **Virám (halant) je významný.** ZWJ/ZWNJ sa odmietnu. Slovník nesmie obsahovať slovo, ktoré ich potrebuje.
- **Odmietnuté:** dévanágarské číslice a `।`.
- Vzdialenosť preklepov a dĺžka sa rátajú v akšarách (grafémové zhluky podľa pripnutého pravidla), nie v kódových bodoch.

### Gréčtina (EL, vlna 2)
- **Skladanie:** tonos a dialytika sa odstránia (`ά → α`, `ϊ → ι`), koncová sigma `ς → σ`.
- **Homoglyfy** s latinkou (`ο ρ τ υ ν`…) sa riešia ako pri cyrilike.

### Vietnamčina (VI, vlna 3) — v2, nové
- **Písmo:** latinka, ale s vlastnou tabuľkou `LatinVi`. Jedno písmeno nesie až **dve** diakritiky (`ệ` = `e` + U+0323 + U+0302), čo dnešný latinský `fold` zámerne odmietne.
- **Kompozícia:** kombinačné znaky za písmenom sa najprv zoradia podľa kanonickej triedy (pripnutá malá tabuľka tried pre U+0300, 0301, 0303, 0309, 0323, 0302, 0306, 031B), potom sa zložia podľa tabuľky vygenerovanej z .NET/ICU. NFC aj NFD, aj ľubovoľné poradie značiek, dajú jeden tvar.
- **Skladanie:** všetky tóny a značky samohlások sa odstránia, `đ → d`.
- **Dôsledok pre slovník:** po odstránení tónov splýva veľa slov (`ma má mà mả mã mạ` → `ma`). Slovník preto smie mať z každej takej skupiny **najviac jedno** slovo; validátor to vynúti pravidlom duplicity po zložení.
- **Slovo = jedna slabika.** Vietnamské viacslabičné slová sa píšu s medzerou, tie sa do slovníka nedajú (medzera je oddeľovač slov).
- Dĺžka 2–7 písmen, `MAX_WORD_BYTES` počíta s 3 B na písmeno (predskladané znaky s dvoma značkami sú v U+1E00–1EFF).
## Ako sa to zavedie (keď to bratia a Jack schvália)
1. `fold.rs` sa rozdelí na `fold/{latin, cyrillic, …}.rs`. Spoločné rozhranie bude `fold_word(script, &str) -> Result<Zeroizing<String>, FoldError>`. Latinka ostane **bajt po bajte** taká ako dnes, potvrdia to existujúce vektory.
2. `PINNED` dostane stĺpec `script`. Digest slovníka bude zahŕňať aj digest tabuľky skladania jeho písma.
3. Pre každé písmo sa pridajú:
   - tabuľka z nezávislej implementácie;
   - test NFC = NFD;
   - test odmietnutia zmiešaného písma a riadiacich znakov;
   - proptest „`fold` je idempotentný a nikdy nepredĺži buffer“;
   - fuzz ľubovoľných reťazcov (nikdy panika).
4. Validátor sa rozšíri o kostry zameniteľných znakov (UTS #39) ako pripnuté dáta.
5. Prvý slovník každého písma skontroluje rodený hovoriaci. Až potom sa jeho digest zapíše do `PINNED`.

## Rozhodnuté (Fable, 2. kolo) a otvorené
1. **Čínske slovo:** rozhodnuté — presne **2 znaky**.
2. **Japončina:** rozhodnuté — **len kana**, bez kandži, minimálne 3 znaky.
3. **Cyrilika:** rozhodnuté — skladať `ё/й/ї/ґ`; ukrajinský apostrof sa nepripúšťa.
4. **Heslo:** rozhodnuté — zatiaľ len latinka.
5. **Pravidlo 5 len pre zameniteľné dvojice slovníkov** (SK spisovný ↔ SK nárečový): **ROZHODNUTÉ — Jack, 6. 12. 2026.** Slová v rôznych jazykoch sa smú podobať; prísne odlišné musia byť len zameniteľné dvojice (pozri zásadu 8).
