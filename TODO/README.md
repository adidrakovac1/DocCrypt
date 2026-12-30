# TODO — urađeno i preostali poslovi

Ovaj dokument prati put od projektnog kostura do funkcionalne, testirane
aplikacije: šta je urađeno, kako je urađeno i šta je još ostalo.

## Trenutno stanje

| Kategorija | Stanje | Gdje |
| --- | --- | --- |
| 1. Kriptografija | ✅ Urađeno — vlastita implementacija, **tri verzije** | `src/doccrypt/crypto/` |
| 2. Fajlovi i serijalizacija | ✅ Urađeno | `src/doccrypt/files/` |
| 3. Benchmark i izvještaji | ✅ Urađeno — `doccrypt-benchmark` (faze, veličine, CSV, izvještaj, grafikoni) | `src/doccrypt/benchmark/`, `src/doccrypt/reports/` |
| 4. Testovi i sigurnosne provjere | ✅ 498 testova prolaze | `tests/` |
| 5. Aplikacija | ✅ Desktop aplikacija `doccrypt-app` (početni prozor, uređaji i Eve kao prozori jedne aplikacije) i demo u terminalu | `src/doccrypt/app/`, `src/doccrypt/demo.py` |
| 6. Prezentacija za vježbu | ✅ Urađeno; dodani slajdovi 26–30 o aplikaciji | lokalni `TODO/PREZENTACIJA.md` i `.pptx` (nisu u gitu) |
| 7. Pisani rad | ✅ Urađeno — rad i PDF | `izvjestaj/` (LaTeX, `AdiDrakovac_RijadOkeric.tex`) |

**Sljedeće što radimo:**

1. Statičke provjere (`ruff`, `mypy`) i testovi na više Python verzija
   (kategorija 4).
2. Primjeri/fixture fajlovi bez stvarnih ključeva i osjetljivih podataka
   (kategorija 5).
3. Politika za logove i izvještaje (kategorija 5).
4. *(Opcionalno)* Binarni format paketa (kategorija 2) i prikaz benchmark
   rezultata u samoj aplikaciji.

---

## Rezime: tri verzije implementacije kriptografije

Kriptografiju smo napisali **sami**, bez kripto biblioteka (iz standardne
biblioteke samo `hashlib` za SHA-256/PBKDF2 i `os.urandom` za slučajne brojeve).
Ista kriptografija postoji u **tri verzije**. Sve tri implementiraju potpuno
isti protokol i daju **bajt-identične rezultate** — paket napravljen jednom
verzijom dešifruje se svakom drugom. Razlikuju se samo po načinu računanja i
brzini.

Pored njih postoji i **verzija 0** — prva verzija projekta, koja je koristila
biblioteku `cryptography` (OpenSSL). Zamijenjena je jer je zadatak bio sve
implementirati samostalno; danas služi samo kao **referenca** u testovima
(ispravnost) i u mjerenjima (brzina), i nije zavisnost aplikacije.

### Pregled na jednom mjestu

| | **1. Osnovna** (`python`) | **2. Bitsliced** (`bitsliced`) | **3. C** (`c`) |
| --- | --- | --- | --- |
| Jezik | čisti Python | čisti Python | vlastiti C kod + Python |
| AES | T-tabele, blok po blok | bitsliced: svi blokovi odjednom | T-tabele u C petlji, dijelovi od 1 MiB u više niti |
| GHASH | tabele po ključu, Python | tabele po ključu, Python, po dijelovima | tabele po ključu, C |
| RSA stepenovanje | Pythonov `pow` | Pythonov `pow` | vlastiti Montgomery (C) |
| Paralelizam | ne (1 proces) | AES-GCM po dijelovima, potpis uporedo, prosti brojevi na svim jezgrima | AES-GCM po dijelovima u C nitima, potpis uporedo, CRT polovine u 2 niti, prosti brojevi na svim jezgrima |
| Potreban kompajler | ne | ne | da (inače se ne koristi) |
| Podrazumijevana kada | nikad (samo za poređenje) | nema C ekstenzije | C ekstenzija je izgrađena |
| Hibridna enkr. + dekr. 1 MiB | ~1,4 s | ~68 ms | **~9,5 ms** |
| Ubrzanje vs. osnovna | 1× | ~20× | **~145×** |

Referenca (verzija 0, OpenSSL): ~2,7 ms za isti posao — naša C verzija je ~3,5×
sporija, a kod RSA ~2,4×.

**Kako se bira verzija:**

```bash
DOCCRYPT_BACKEND=python    doccrypt-demo   # 1. osnovna
DOCCRYPT_BACKEND=bitsliced doccrypt-demo   # 2. bitsliced
DOCCRYPT_BACKEND=c         doccrypt-demo   # 3. C (ako je izgrađena)
doccrypt-demo --backend bitsliced          # isto, opcijom
```

U kodu: `from doccrypt.crypto.primitives import backend` → `backend.current()`,
`backend.available()`, `with backend.use("python"): ...`.

> [!NOTE]
> **Verzija 1 — osnovna (`python`)**
>
> - **Šta je:** prva naša implementacija, napisana da bude jasna i tačna.
> - **AES** (`primitives/aes.py`): S-box se računa iz aritmetike polja GF(2⁸)
>   (inverz + afina transformacija), a SubBytes + ShiftRows + MixColumns jedne
>   runde spojeni su u 4 T-tabele, pa je runda 16 pretraga i XOR-ova. Blok po
>   blok, preko `AES.ctr_keystream(..., bitsliced=False)`.
> - **GCM** (`primitives/gcm.py`): CTR + GHASH; množenje sa fiksnim `H` je
>   pretvoreno u 16 tabela po ključu (16 pretraga po bloku umjesto 128 koraka).
> - **RSA** (`primitives/rsa.py`): Pythonov ugrađeni `pow`; prosti brojevi se
>   traže u jednom procesu.
> - **Brzina (1 MiB):** AES-GCM ~660 ms; RSA privatna operacija ~16 ms;
>   RSA-3072 ključ ~1,1 s (0,3–1,3 s, jako varira). 93% vremena troši AES-CTR.
> - **Kada je korisna:** za razumijevanje algoritma i kao polazna tačka za
>   poređenje ubrzanja.

> [!TIP]
> **Verzija 2 — bitsliced + paralelno (`bitsliced`)**
>
> - **Šta je:** i dalje **čisti Python**, ali drugačiji način računanja i
>   korištenje svih jezgara procesora.
> - **Bitsliced AES-CTR** (`primitives/bitslice.py`): stanje svih blokova se
>   čuva kao 128 "bit-ravni" — svaka ravan je jedan Python cijeli broj od `n`
>   bita (bit `k` = taj bit u bloku `k`). Jedan XOR/AND je jedan C poziv nad
>   svim blokovima. S-box je logičko kolo od 132 operacije (Boyar–Peralta,
>   provjereno na svih 256 ulaza), ShiftRows je preimenovanje ravni, MixColumns
>   su XOR-ovi, a ulazni brojači se grade aritmetički. Koristi se od 128 blokova
>   (2 KiB) naviše; ispod toga T-tabele. **~14× brže u jednom procesu.**
> - **Paralelni AES-GCM** (`gcm.py`, `primitives/_pool.py`): ulazi od 128 KiB i
>   više dijele se na dijelove (≥ 32 KiB) na svim jezgrima. GHASH dijelova se
>   spaja algebarski: `Y = Y · Hᵐ ⊕ G`, pa je tag identičan.
> - **Potpis uporedo sa enkripcijom**: potpis je poseban zadatak u radnom
>   procesu, istovremeno sa AES-GCM-om.
> - **Prosti brojevi** za RSA se traže na svim jezgrima.
> - `DOCCRYPT_WORKERS=1` isključuje paralelni rad; bez mogućnosti pokretanja
>   procesa sve automatski radi u jednom procesu.
> - **Brzina (1 MiB, 10 jezgara):** AES-GCM ~25 ms; hibridna enkripcija
>   ~26 ms, dekripcija ~42 ms; RSA-3072 ključ ~0,4 s. RSA operacije su iste
>   kao u verziji 1 (Pythonov `pow`).
> - **Probano i odbačeno** (izmjereno bez dobitka): paralelni CRT preko procesa
>   (štedljiva jezgra su prespora) i potpis u pozadinskoj niti (`pow` drži GIL).

> [!IMPORTANT]
> **Verzija 3 — vlastiti C kod (`c`)**
>
> - **Šta je:** najsporiji dijelovi napisani u C-u kao Python ekstenzija
>   (`primitives/_cfast.c`), **bez ikakve biblioteke** — samo C standardna
>   biblioteka i Python C API. Gradi se automatski sa `pip install -e .`
>   (`setup.py`, `optional=True`); bez C kompajlera instalacija i dalje uspije, a
>   projekat koristi verziju 2.
> - **AES-GCM u C-u:** iste T-tabele (S-box se računa pri učitavanju modula) i
>   iste GHASH tabele po ključu, u C petlji. Dokument se dijeli na dijelove od
>   1 MiB koje obrađuje više niti u C-u (POSIX / Win32), a potpis se za to vrijeme
>   računa u drugoj niti. AES-GCM za 1 GiB: 3,4 s u jednoj niti → 0,54 s.
> - **Montgomery modularno stepenovanje** (zamjenjuje `pow` za RSA i
>   Miller-Rabin): množenje po modulu bez dijeljenja (CIOS), 64-bitne riječi
>   (na MSVC-u preko `_umul128` / `_addcarry_u64`), 5-bitni prozor. 1536-bitno stepenovanje 1,4 ms umjesto
>   7,5 ms.
> - **GIL:** C funkcije oslobađaju GIL, pa se dvije CRT polovine RSA računaju u
>   dvije niti istovremeno.
> - **Brzina (1 MiB):** AES-GCM ~3,3 ms; hibridna enkripcija/dekripcija ~3,5 / 5,9 ms;
>   RSA potpis ~2,5 ms, odmotavanje ~2,2 ms; RSA-3072 ključ ~0,08 s.
> - **Razlika prema OpenSSL-u:** ~3,5× ukupno (RSA ~2,4×). Kod AES-a OpenSSL koristi
>   posebne instrukcije procesora (AES-NI / ARMv8 Crypto), a mi algoritam
>   namjerno računamo sami.

### Brzine (`doccrypt-benchmark`)

RSA-3072, medijana od 5 mjerenja po fazi, laptop na punjaču
(`python docs/benchmark/mjerenja.py`).
Mjerni uslovi, grafikoni i sve tabele su u `README.md` (odjeljak Brzine), a
sirovi podaci u `docs/benchmark/`.

Operacije za 1 MiB:

| Operacija | 1. Osnovna | 2. Bitsliced | 3. C | 0. Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| Generisanje RSA ključa | 1,09 s | 396 ms | 84 ms | 61 ms |
| RSA-PSS potpis | 15,7 ms | 16,1 ms | 2,5 ms | 1,2 ms |
| AES-256-GCM enkripcija | 663 ms | 25,0 ms | 3,3 ms | 0,11 ms |
| RSA-OAEP omotavanje | 0,27 ms | 0,27 ms | 0,19 ms | 0,02 ms |
| RSA-OAEP odmotavanje | 15,7 ms | 16,4 ms | 2,2 ms | 0,9 ms |
| AES-256-GCM dekripcija | 666 ms | 24,7 ms | 3,3 ms | 0,11 ms |
| RSA-PSS provjera | 0,61 ms | 0,61 ms | 0,49 ms | 0,32 ms |
| Hibridna enkripcija | 685 ms | 26,5 ms | 3,5 ms | 1,4 ms |
| Hibridna dekripcija | 685 ms | 41,8 ms | 5,9 ms | 1,4 ms |

Hibridna enkripcija / dekripcija po veličini dokumenta:

| Veličina | 1. Osnovna | 2. Bitsliced | 3. C | 0. Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| 1 KiB | 17,7 / 17,3 ms | 17,4 / 17,3 ms | 2,5 / 2,5 ms | 0,96 / 0,92 ms |
| 1 MiB | 685 / 685 ms | 26,5 / 41,8 ms | 3,5 / 5,9 ms | 1,4 / 1,4 ms |
| 10 MiB | 6,73 / 6,74 s | 177 / 184 ms | 7,5 / 11,8 ms | 5,1 / 5,0 ms |
| 100 MiB | 67,5 / 67,5 s | 1,91 / 1,82 s | 57 / 87 ms | 43 / 43 ms |
| 1 GiB | nije mjereno | 27,1 / 29,5 s | 0,61 / 0,91 s | 0,44 / 0,45 s |

AES-256-GCM za 1 GiB: bitsliced 21,4 s, C 0,54 s (u jednoj niti
3,4 s), OpenSSL 0,12 s.

### Poređenje sa literaturom

Naša C verzija prema radovima iz `literature/` (različiti uređaji, okvirno):

- **Ahialey et al. 2025** (RSA-3072 + AES-256-GCM, 251–1004 MB): oni 0,71–3,42 s
  enkripcija, mi 0,14–0,59 s — enkripcija ~5,1–6,1× brža, dekripcija ~3,3–3,9×.
- **Murad i Rahouma 2021**: 3,77 s za 500 MB (AES-RSA; dvostruki AES ~8 s); mi 0,28 s
  za 503,61 MB (~13,4×).
- **Sinha 2026** (RSA-2048, kratke poruke): RSA 5–50 ms, potpis ~10 ms; naš cijeli
  hibrid za 1 KiB ~0,9 ms.

---

## 1. Kriptografija

- [x] Implementirati `generate_rsa_keypair` u `src/doccrypt/crypto/keys.py`:
  generisati RSA privatni/javni ključ i odbiti nesigurne veličine ključa.
- [x] Implementirati `export_key_pem` i `load_key_pem`:
  podržati javne i privatne PEM ključeve, šifrovanje privatnog ključa lozinkom,
  provjeru tipa ključa i jasne greške za neispravan PEM ili lozinku.
- [x] Implementirati `sign_document` i `verify_signature` u
  `src/doccrypt/crypto/signatures.py` koristeći RSA-PSS sa SHA-256.
- [x] Implementirati `encrypt_document_hybrid` u
  `src/doccrypt/crypto/hybrid.py`: generisati svjež AES-256 ključ i nonce,
  šifrovati AES-GCM-om, potpisati originalne bajtove i omotati AES ključ
  RSA-OAEP/SHA-256 algoritmom.
- [x] Implementirati `decrypt_document_hybrid`: provjeriti verziju i strukturu
  paketa, odmotati AES ključ, autentikovati AES-GCM sadržaj i provjeriti potpis.
  Ne vratiti niti zapisati dokument ako bilo koja provjera ne uspije.
- [x] Definisati i dosljedno koristiti ponašanje grešaka za nevažeći tag,
  potpis, neispravne ključeve i nepodržanu verziju paketa.
- [x] Vezati metapodatke paketa (verzija, algoritmi) kao AES-GCM associated data,
  da i oni budu kriptografski autentikovani.
- [x] Implementirati sve algoritme samostalno, bez kripto biblioteka: AES,
  AES-GCM, CBC, RSA (prosti brojevi, OAEP, PSS), ASN.1/DER, PEM, PBES2 u
  `src/doccrypt/crypto/primitives/` (verzija 1).
- [x] Ubrzati čisti Python: bitsliced AES-CTR, paralelni AES-GCM, potpis
  uporedo sa enkripcijom, paralelno traženje prostih brojeva (verzija 2).
- [x] Dodati vlastiti C kod za AES-GCM i Montgomery stepenovanje, uz izbor
  verzije (`backend.py`, `DOCCRYPT_BACKEND`) i poređenje svih verzija u demu i
  u `tests/speed_comparison.py` (verzija 3); danas mjeri `doccrypt-benchmark`.

> [!NOTE]
> **Rezime — kako je urađena kriptografija** (`src/doccrypt/crypto/`)
>
> **Javni API** (isti za sve tri verzije):
>
> - **`keys.py`**: generisanje RSA ključeva (podrazumijevano 3072 bita; ispod
>   2048 i iznad 16384 se odbija). Izvoz/učitavanje u standardnim formatima koje
>   pišemo sami: **SubjectPublicKeyInfo** (javni), **PKCS#8** (privatni) i
>   **PBES2** za ključ sa lozinkom (PBKDF2-HMAC-SHA256 sa 600 000 iteracija +
>   AES-256-CBC). Pri učitavanju se provjerava tip ključa, da je RSA, da nije
>   preslab i da su brojevi konzistentni (`p·q = n`, `e·d ≡ 1`, CRT parametri).
>   Format je bajt-identičan OpenSSL-ovom.
> - **`signatures.py`**: RSA-PSS sa SHA-256 i saltom od 32 B.
>   `verify_signature` vraća `False` za neispravan potpis, a baca grešku za
>   pogrešnu vrstu ključa.
> - **`hybrid.py`**:
>   - *Šifrovanje*: za svaki dokument nov AES-256 ključ i 96-bitni nonce;
>     AES-GCM nad dokumentom, RSA-PSS potpis originalnih bajtova (u verziji 2
>     uporedo sa enkripcijom), RSA-OAEP/SHA-256 omotavanje AES ključa.
>   - *Dešifrovanje* ide redom: provjera verzije i strukture paketa (tipovi i
>     dužine polja) → odmotavanje AES ključa → provjera GCM taga → provjera
>     potpisa. Dokument se vraća tek kad sve provjere prođu.
>   - Associated data: `doccrypt/v1/AES-256-GCM+RSA-OAEP-SHA256+RSA-PSS-SHA256`.
> - **`errors.py`**: bazna klasa `DocCryptError`; `InvalidKeyError`,
>   `MalformedPackageError` i `UnsupportedVersionError` su ujedno `ValueError`;
>   `DecryptionError` pokriva i pogrešnog primaoca i pokvaren tag, sa istom
>   porukom, da napadač ne može saznati koja provjera je pala;
>   `SignatureVerificationError` za neispravan potpis.
>
> **Naši algoritmi** (`primitives/`):
>
> - **`aes.py`** — AES-128/192/256 (FIPS 197): S-box se računa, T-tabele,
>   raspored ključeva, dekripcija, CBC sa PKCS#7.
> - **`gcm.py`** — AES-GCM (SP 800-38D): CTR + GHASH sa tabelama po ključu, tag
>   se provjerava prije vraćanja plaintexta, samo 96-bitni nonce, ograničenje
>   2³²−2 blokova; paralelni rad i izbor verzije.
> - **`rsa.py`** — generisanje ključa (sito + Miller-Rabin, provjere iz FIPS
>   186-5), privatna operacija sa CRT-om, blindingom i provjerom rezultata,
>   RSAES-OAEP (sve greške → ista poruka) i RSASSA-PSS (RFC 8017).
> - **`asn1.py`, `pem.py`** — strogi DER enkoder/dekoder i PEM.
> - **`bitslice.py`** — bitsliced AES-CTR (verzija 2).
> - **`_cfast.c`** — AES-GCM i Montgomery stepenovanje u C-u (verzija 3).
> - **`backend.py`** — izbor verzije; **`_pool.py`** — zajednički pool procesa.
>
> **Poznata ograničenja:**
>
> - Nijedna verzija nije pisana da radi u konstantnom vremenu (moguć
>   side-channel napad) → nije za produkciju.
> - Potpis je posebno polje u paketu i nije šifrovan, pa neko ko ima javni ključ
>   pošiljaoca može provjeriti pretpostavku o sadržaju dokumenta. Rješenje bi
>   bilo šifrovati i potpis.
> - Paket sam po sebi ne uspostavlja povjerenje u javni ključ pošiljaoca.

## 2. Fajlovi i serijalizacija

- [x] Implementirati čitanje i pisanje dokumenta u
  `src/doccrypt/files/manager.py`.
- [x] Implementirati zapis i učitavanje paketa; koristiti atomarno zapisivanje
  gdje je primjereno i ne prepisivati fajlove bez jasnog ponašanja/odobrenja.
- [x] Implementirati `package_to_dict` / `package_from_dict` u
  `src/doccrypt/files/serialization.py`, uključujući Base64 kodiranje binarnih
  polja, validaciju tipova/polja i provjeru verzije.
- [x] Utvrditi transportni format i metapodatke algoritama tako da format bude
  verzionisan i odbija nepoznate algoritme, a ne da ih tiho pretpostavlja.
- [x] Osigurati da greške pri čitanju, pisanju i dekodiranju budu prijavljene
  pozivaocu; ne vraćati uspješan rezultat za neispravne podatke.
- [ ] *(Opcionalno, trenutno nije potrebno)* Binarni format paketa (verzija 2):
  kratko JSON zaglavlje + sirovi ciphertext bez Base64. Mjerenje je pokazalo da
  je zapis/učitavanje samo ~0,4% ukupnog vremena (1 MiB: ~5 ms od ~1,4 s u
  osnovnoj verziji), pa ne bi primjetno ubrzao rad; ima smisla samo ako zatreba
  ~25% manji paket. Verziju 1 (JSON) zadržati zbog kompatibilnosti.

> [!NOTE]
> **Rezime — fajlovi i serijalizacija** (`src/doccrypt/files/`)
>
> - **`serialization.py`**: paket je JSON objekat sa poljima `format`,
>   `version`, `algorithms` i Base64 binarnim poljima (`encrypted_key`, `nonce`,
>   `ciphertext`, `tag`, `signature`). Učitavanje je strogo: odbijaju se
>   nedostajuća ili nepoznata polja, drugi format, druga verzija, nepoznati
>   algoritmi, neispravan Base64 i pogrešna dužina noncea/taga.
> - **`manager.py`**: svaki upis je atomaran (privremeni fajl u istom folderu →
>   `fsync` → premještanje), pa neuspio upis ne ostavlja polovičan fajl.
>   Postojeći fajl se ne prepisuje bez `overwrite=True` (`FileExistsError`), i to
>   ni kad se pojavi u međuvremenu (hard link koji ne prepisuje). Novi fajlovi
>   dobijaju dozvole `0600`. `load_package` odbija fajlove veće od 256 MiB,
>   neispravan UTF-8/JSON, `NaN` i duplirane ključeve.
> - **Greške**: I/O problemi su `OSError`; neispravni podaci su
>   `MalformedPackageError` / `UnsupportedVersionError` (oba `ValueError`).
> - **Testovi**: `test_serialization.py`, `test_files.py` i
>   `test_integration.py` (slanje/prijem preko fajlova; izmijenjen paket nikad
>   ne proizvodi izlazni dokument).

## 3. Benchmarking i izvještaji

- [x] Implementirati `measure_phase` u `src/doccrypt/benchmark/runner.py`:
  mjeriti monotono proteklo vrijeme (`time.perf_counter`), validirati broj
  iteracija i sačuvati pojedinačne uzorke.
- [x] Implementirati `benchmark_document` i bilježiti zasebno faze potpisivanja,
  AES enkripcije, RSA omotavanja, RSA odmotavanja, AES dekripcije i provjere
  potpisa, plus cijelu hibridnu enkripciju i dekripciju.
- [x] Mjeriti za **više veličina dokumenata** (1 KiB – 1 GiB) i za **sve tri
  verzije** (`backend.use(...)`), uz biblioteku kao referencu
  (`benchmark/reference.py`, samo ako je `cryptography` instalirana).
- [x] Agregati: medijana, p10, p90, prosjek, min, max (`reports.phase_stats`);
  prazni uzorci daju `ValueError`; ključevi i sadržaj dokumenta se ne zapisuju.
- [x] Implementirati `plot_benchmark_results` (panel po fazi) i
  `plot_hybrid_totals` (hibrid po veličini) u `src/doccrypt/reports/plots.py`:
  log skale, jedinice, veličine ulaza, traka p10–p90, PNG + vektorski PDF.
- [x] Implementirati `write_benchmark_summary` u
  `src/doccrypt/reports/summary.py`: `.csv` sa svim mjerenjima ili tekstualni
  izvještaj (medijana i p10–p90 po veličini, fazi i verziji).
- [x] Komanda `doccrypt-benchmark` (`python -m doccrypt.benchmark`): rezultati u
  `demo-out/benchmark/<datum-vrijeme>/`.
- [x] Starije skripte `tests/speed_comparison.py` i `tests/size_comparison.py`
  ostaju i rade; u README-u su označene kao starije.

> [!NOTE]
> **Rezime — kako je urađen benchmark** (`src/doccrypt/benchmark/`, `src/doccrypt/reports/`)
>
> **Mjerenje** (`benchmark/`):
>
> - **`models.py`**: `PhaseTiming` (ime faze + svi uzorci u sekundama) i
>   `BenchmarkResult` (veličina dokumenta, broj ponavljanja, faze, verzija i
>   veličina ključa). Stalna imena faza: `sign`, `aes_encrypt`, `rsa_wrap`,
>   `rsa_unwrap`, `aes_decrypt`, `verify`, `hybrid_encrypt`, `hybrid_decrypt`, a
>   uz `--keygen` i `rsa_keygen` (zapis sa veličinom 0, jer ne zavisi od
>   dokumenta). Tu su i nazivi faza i verzija za izvještaje i grafikone.
> - **`runner.py`**:
>   - `measure_phase` izvrši operaciju `iterations` puta i mjeri svako
>     izvršenje sa `time.perf_counter`; vraća zadnji rezultat i sve uzorke.
>     Broj ponavljanja mora biti pozitivan cijeli broj (inače `ValueError`), a
>     greške operacije se prosljeđuju.
>   - `benchmark_document` mjeri faze redom protokola, svaku posebno, preko
>     naših funkcija (`sign_document`, `gcm_encrypt`, `oaep_encrypt`,
>     `oaep_decrypt`, `gcm_decrypt`, `verify_signature`), pa provjeri da je
>     round-trip vratio isti dokument i ključ. Zatim mjeri javni API
>     (`encrypt_document_hybrid` / `decrypt_document_hybrid`); hibridna
>     enkripcija je kraća od zbira faza jer se potpis računa uporedo sa
>     AES-GCM-om. Koristi trenutnu verziju (`backend.use(...)`).
>   - `run_benchmark` generiše dva para ključeva jednom, za svaku veličinu
>     napravi jedan nasumičan dokument (`os.urandom`) i mjeri ga svakom
>     verzijom i bibliotekom, pa su rezultati direktno uporedivi. Osnovna
>     verzija se iznad 1 MiB mjeri jednom (`iterations_for`), a iznad
>     `max_python_size` (100 MiB) se preskače. `progress` se poziva za svaki
>     gotov rezultat (ispis u komandi).
> - **`reference.py`**: iste faze sa bibliotekom `cryptography` (OpenSSL) na
>   istim ključevima (učitani iz našeg PEM-a). Biblioteka se uvozi tek pri
>   pozivu (`available()`), pa nije zavisnost aplikacije. Njen hibrid je
>   AES-GCM + OAEP + PSS jedno za drugim.
> - **`cli.py`** (`doccrypt-benchmark`, `python -m doccrypt.benchmark`): opcije
>   `--sizes`, `--backends`, `--key-size`, `--repeat`, `--keygen`,
>   `--no-reference`, `--max-python-size`, `--workdir`, `--no-plot`. U
>   zaglavlje izvještaja upisuje datum, sistem, broj jezgara, verziju Pythona i
>   postavke, ispisuje napredak i pravi novi folder
>   `demo-out/benchmark/<datum-vrijeme>/` (nikad ne prepisuje stari).
>
> **Izvještaji** (`reports/`):
>
> - **`summary.py`**: `phase_stats` (broj, medijana, p10 i p90 linearnom
>   interpolacijom, prosjek, min, max); `write_benchmark_summary` piše `.csv`
>   sa svakim mjerenjem (verzija, ključ, veličina, faza, redni broj, sekunde)
>   ili tekstualni izvještaj: za svaku veličinu tabela medijana i tabela
>   p10–p90 po fazi i verziji, vremena u µs/ms/s sa decimalnim zarezom.
> - **`plots.py`** (matplotlib, bez ekrana): `plot_hybrid_totals` (hibridna
>   enkripcija i dekripcija po veličini, natpisi uz linije koji se ne
>   preklapaju) i `plot_benchmark_results` (panel za svaku od 8 faza). Log
>   skale na obje ose, linija = medijana, traka = p10–p90. Boje su slotovi 1–4
>   referentne palete provjereni validatorom (razdvojivost za daltonizam), a
>   svaka verzija ima i svoj marker, pa se grafikon čita i u crno-bijeloj
>   štampi. Uz PNG se pravi i vektorski PDF za pisani izvještaj.
> - **`literature.py`**: vremena iz sva tri rada, sa izvorom u kodu, i po jedan
>   grafikon poređenja sa našom najboljom verzijom:
>   - `plot_literature_comparison` — Ahialey et al. 2025 (Tabela 1, RSA-AES):
>     grupisani stupci za iste četiri veličine, sa vrijednostima i ubrzanjem;
>   - `plot_murad_comparison` — Murad i Rahouma 2021: ~8 s za 500 MB (dvostruki
>     AES, jedini broj u tekstu) prema našim 503,61 MB;
>   - `plot_sinha_comparison` — Sinha 2026: AES, RSA (raspon 5–50 ms) i potpis
>     po operaciji prema našoj medijani za 1 KiB sa RSA-2048; tačke na log
>     skali (stupci na log osi nemaju smislenu dužinu), sa faktorom ubrzanja.
>   Komanda ih pravi sama (`literature-ahialey.png`, `literature-murad.png`,
>   `literature-sinha.png`) kad se mjeri postavka iz rada. Grafikoni porede
>   vremena; propusnost (MB/s) je navedena samo u tekstu, kao zaključak.
>   Ljubičasta boja radova je izabrana jer je
>   magenta pala provjeru razdvojivosti za daltonizam.
>
> **Rezultati:** izmjereno sa `docs/benchmark/mjerenja.py`, za 1 KiB – 1 GiB
> i za veličine iz radova; grafikoni, izvještaji i sva mjerenja su u
> `docs/benchmark/`, a analiza u `README.md` (odjeljak Brzine).
>
> **Testovi** (`test_benchmark.py`, 37): faze i broj uzoraka za svaku verziju i
> referencu, pogrešni argumenti, preskakanje osnovne verzije, statistika,
> formatiranje, CSV i izvještaj (i da ne sadrže sadržaj dokumenta), grafikoni
> (PNG + PDF), grafikoni poređenja sa sva tri rada, komanda sa i bez grafikona.

## 4. Testovi i sigurnosne provjere

- [x] Dodati `tests/` testove za generisanje, PEM izvoz/učitavanje i nevažeće
  kombinacije ključeva/lozinki.
- [x] Testirati potpisivanje: uspješan potpis, izmijenjen dokument, izmijenjen
  potpis i pogrešan javni ključ.
- [x] Testirati hibridni tok: prazan i običan dokument, pogrešan primalac,
  izmijenjen ciphertext/tag/potpis, nevažeći nonce i nepodržana verzija.
- [x] Testirati serijalizaciju round-tripom i slučajevima neispravnog JSON-a,
  Base64-a, nedostajućih polja i pogrešnih tipova.
- [x] Testirati upravljanje fajlovima, uključujući nepostojeće putanje i greške
  upisa.
- [x] Dodati integracijski test slanja/prijema koji potvrđuje da neispravan paket
  nikad ne proizvodi izlazni dokument.
- [x] Provjeriti vlastite algoritme zvaničnim test vektorima (AES FIPS 197 za sve
  veličine ključa, AES-GCM test cases 13–16), S-box kolo na svih 256 ulaza i
  bitsliced keystream prema bloku po bloku (uključujući prelaz brojača 2³²).
- [x] Uporediti sa bibliotekom `cryptography` (`test_reference_compat.py`):
  AES/GCM/CBC/PEM bajt-identični; ključevi, OAEP i PSS rade u oba smjera.
- [x] Provjeriti da sve tri verzije daju iste rezultate i da je C stepenovanje
  jednako Pythonovom `pow` (`test_backends.py`); bez C ekstenzije se ti testovi
  preskaču.
- [x] Testirati da benchmark bilježi sva očekivana imena faza i da izvještaji
  rade s više veličina ulaznih dokumenata (`test_benchmark.py`).
- [ ] Dodati statičke provjere (npr. `ruff`, `mypy`) i pokretanje testova na
  više Python verzija. *(Razvojne zavisnosti su već u `pyproject.toml`:
  `pip install -e ".[dev]"` → `pytest`, `cryptography`.)*

> [!NOTE]
> **Rezime — testovi** (498, svi prolaze; `pytest -q`)
>
> | Fajl | Šta provjerava |
> | --- | --- |
> | `test_keys.py` | generisanje, PEM/PKCS#8/PBES2, pogrešne lozinke, slabi i ne-RSA ključevi, PKCS#1 |
> | `test_signatures.py` | ispravan i izmijenjen potpis/dokument, pogrešan ključ |
> | `test_hybrid.py` | round-trip, izmjena svakog polja, pogrešan primalac/pošiljalac, verzije, dužine |
> | `test_primitives.py` | test vektori AES/GCM, Miller-Rabin, OAEP, PSS, DER, PEM, bitslicing, paralelni GCM |
> | `test_reference_compat.py` | poređenje sa OpenSSL-om (bajt-identično i u oba smjera) |
> | `test_backends.py` | sve tri verzije daju isti rezultat; C `modexp` = `pow`; višenitni C GCM = OpenSSL (1, 2, 3, 8 niti) |
> | `test_benchmark.py` | faze i ponavljanja, sve verzije i referenca, statistika, CSV/izvještaj, grafikoni, komanda |
> | `test_serialization.py`, `test_files.py`, `test_integration.py` | format paketa, fajlovi, tok preko fajlova |
> | `test_demo.py` | demo prolazi, izvještaj, poređenje verzija, svaka verzija posebno, koraci numerisani bez rupa |
> | `test_app_gui.py` | početni prozor, prozori unutar aplikacije, način rada, izbor foldera, relej, opcije komandne linije |
> | `test_relay.py` | relej server: uparivanje po kodu sobe, slanje, isticanje/otkazivanje, nepošten server (izmjena odbijena) |
> | `test_app.py` | aplikacija bez prozora: protokol, objave (mreža i Tailscale), slanje u oba smjera, odobravanje/utišavanje zahtjeva, potvrda otisaka, „zauzeto“, Evini napadi i replay, zamjena ključeva |

## 5. Aplikacija i dokumentacija

- [x] Dodati demonstracioni tok koji pokazuje odabranu implementaciju u Pythonu:
  uspješno slanje/prijem, round-trip provjeru i odbijanje izmijenjenog paketa.
  *(Urađeno: `doccrypt-demo` / `src/doccrypt/demo.py` — 9 napada, vremena po
  fazama, poređenje sve tri verzije i biblioteke, izvještaj u
  `demo-out/results/`; primjer ispisa u `docs/demo/izlaz.txt`.)*
- [x] **Desktop aplikacija** (GUI) kao glavni korisnički interfejs: generisanje
  i učitavanje ključeva, odabir dokumenta, šifrovanje/pakovanje za primaoca,
  prijem/dešifrovanje i provjera potpisa — sve kroz interfejs, bez ručnog
  pozivanja internih funkcija. *(Urađeno: `doccrypt-app`, `src/doccrypt/app/` —
  slanje između računara u lokalnoj mreži i preko Tailscalea, pronalazak uređaja
  (UDP objave, i direktno preko Tailscalea), odobravanje i utišavanje dolaznih
  zahtjeva, poređenje otisaka ključeva, ključ sačuvan/učitan pod lozinkom (PBES2),
  prozor napadača Eve sa izmjenama paketa, replay napadom i zamjenom ključeva;
  41 test u
  `tests/test_app.py`. Sve je jedna aplikacija: početni prozor bira način rada
  (bez/sa napadačem) i otvara prozore uređaja i Eve; folder za čuvanje se bira
  u aplikaciji; 9 testova u `tests/test_app_gui.py`; ilustrovano uputstvo u
  `docs/app/DocCrypt-uputstvo-aplikacija.pdf`. Uređaji iz različitih mreža se
  spajaju preko relej servera (`doccrypt-relay` ili „Pokreni server ovdje“,
  kod sobe); 11 testova u `tests/test_relay.py`.)*
- [x] U aplikaciji prikazati jasan ishod svake operacije i greške (npr. crveno
  upozorenje za izmijenjen paket ili pogrešan potpis); ne prikazivati niti
  zapisivati privatne ključeve, lozinke ili sadržaj dokumenta. *(Zeleno/crveno
  po paketu, kod primaoca i pošiljaoca; prikazuju se samo imena, veličine,
  vremena i SHA-256 otisci.)*
- [x] Izbor verzije implementacije u aplikaciji i prikaz vremena po fazama.
  *(Padajući meni i `--backend`; vremena po paketu u detaljima reda.)*
- [x] Prikazati benchmark rezultate (iz kategorije 3) u aplikaciji ili
  izvještaju: vremena po fazama za više veličina dokumenata, grafikon i sažetak.
  *(Urađeno u izvještaju: grafikoni i tabele su u pisanom radu, `README.md` i
  `docs/benchmark/`; u aplikaciji se ne prikazuju.)*
- [x] Analizirati rezultate: mjerni uslovi, broj ponavljanja, agregacija
  uzoraka, uočene razlike i ograničenja; ne predstavljati benchmark kao dokaz
  sigurnosti. *(Pisani rad: poglavlja „Evaluacija i rezultati“ i „Diskusija“;
  kratka analiza i poređenje sa literaturom su i u `README.md`.)*
- [x] Definisati kako se javni ključ pošiljaoca potvrđuje primaocu (npr.
  pouzdan registar ili out-of-band provjera otiska ključa). *(U aplikaciji:
  otisci se porede naglas i obje strane ih moraju potvrditi prije slanja; Eve u
  načinu „zamjena ključeva“ pokazuje šta se desi ako se to preskoči.)*
- [ ] Dodati primjere/fixture fajlove koji ne sadrže stvarne privatne ključeve,
  lozinke ni osjetljive dokumente.
- [ ] Definisati politiku za logove i izvještaje: ne bilježiti sadržaj
  dokumenata, privatne ključeve, lozinke ili nepotrebne identifikatore. *(Demo
  i benchmark već poštuju ovo: demo ispisuje samo SHA-256 otisak dokumenta, a
  benchmark samo vremena, veličine i nazive verzija.)*
- [x] Dokumentovati instalaciju (macOS/Linux/Windows, opcionalni C kompajler),
  komande, format paketa, verzije implementacije, očekivane greške i
  ograničenja u `README.md`.
- [x] Ažurirati `README.md` i dokumentaciju za benchmark.
- [x] Ažurirati `README.md` i dokumentaciju kada se dovrši desktop aplikacija.

## 6. Prezentacija za vježbu

- [x] `TODO/PREZENTACIJA.md` (lokalno, nije u gitu) — materijal po slajdovima 12–25: protokol, naši
  algoritmi sa isječcima koda, tri verzije i ubrzanja, fajlovi, demo, testovi,
  demo (Alice, Bob, Eve), benchmark, brzine (1 MiB i po veličini dokumenta),
  poređenje sa literaturom i
  zaključak.
- [x] Govor za izlaganje (`TODO/GOVOR_PREZENTACIJA.txt`) — isti tekst kao bilješke
  slajdova; **samo lokalno**, u `.gitignore`.
- [x] Slajdovi (`TODO/DocCrypt_prezentacija.pptx`) — **samo lokalno**, u
  `.gitignore`.

## 7. Pisani rad

Rad o onome što smo implementirali piše se u folderu `izvjestaj/` (LaTeX, ACM
šablon `acmart`, format `acmsmall`).

- [x] Šablon postavljen: `AdiDrakovac_RijadOkeric.tex`, `acmart.cls`,
  `ACM-Reference-Format.bst`.
- [x] Tekst rada: protokol, tri verzije implementacije, testovi i sigurnosne
  provjere, rezultati mjerenja (grafikoni iz `docs/benchmark/`) i poređenje sa
  literaturom.
- [x] Literatura u `.bib` fajlu (umjesto primjera iz šablona).
- Pomoćni fajlovi prevođenja nisu u gitu, a finalni PDF jeste (`izvjestaj/.gitignore`).

## Kriteriji spremnosti

- [x] Svi javni interfejsi imaju implementaciju i dokumentovano ponašanje
  grešaka. *(Docstringovi u kodu; greške u `README.md`.)*
- [x] Unit i integracijski testovi prolaze, uključujući izmijenjene/nevažeće
  pakete.
- [x] Uspješan round-trip vrati bajt-po-bajt isti dokument, a neuspješna
  autentikacija nikad ne izloži plaintext.
- [x] Benchmark prikazuje uzorke po fazi, a grafikon/sažetak se mogu ponovljivo
  generisati (`doccrypt-benchmark`).
- [x] Aplikacija (desktop) se može pokrenuti po uputama i demonstrirati cijeli
  tok bez ručnog pozivanja internih funkcija.
- [x] Predaja prikazuje implementaciju i rezultate te ih analizira prema
  ispravnosti algoritma, efikasnosti, kvaliteti koda i kvaliteti prikaza
  (tačnost i vizualizacija). *(Pisani rad u `izvjestaj/`.)*

---

## Kako provjeriti urađeno

```bash
source .venv/bin/activate
pip install -e ".[dev]"                              # gradi i C verziju ako postoji kompajler
pytest -q                                            # 498 testova
doccrypt-app                                         # desktop aplikacija (sa napadačem: --eve)
doccrypt-demo                                        # tok, 9 napada, poređenje verzija
DOCCRYPT_BACKEND=python doccrypt-demo --no-compare   # samo osnovna verzija
doccrypt-benchmark                                   # faze i veličine -> CSV, izvještaj, grafikoni
python tests/speed_comparison.py                     # starije: brzine po operacijama
python tests/size_comparison.py                      # starije: brzine po veličini dokumenta
python -c "from doccrypt.crypto.primitives import backend; print(backend.available(), backend.current())"
```
