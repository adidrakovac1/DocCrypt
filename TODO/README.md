# TODO — urađeno i preostali poslovi

Ovaj dokument prati put od projektnog kostura do funkcionalne, testirane
aplikacije: šta je urađeno, kako je urađeno i šta je još ostalo.

## Trenutno stanje

| Kategorija | Stanje | Gdje |
| --- | --- | --- |
| 1. Kriptografija | ✅ Urađeno — vlastita implementacija, **tri verzije** | `src/doccrypt/crypto/` |
| 2. Fajlovi i serijalizacija | ✅ Urađeno | `src/doccrypt/files/` |
| 3. Benchmark i izvještaji | ⏳ **Sljedeći korak** (postoji samo skripta za poređenje brzine) | `src/doccrypt/benchmark/`, `src/doccrypt/reports/` |
| 4. Testovi i sigurnosne provjere | ✅ 398 testova prolaze (ostaje dio za benchmark) | `tests/` |
| 5. Aplikacija | ⏳ **Sljedeći korak: desktop aplikacija** (postoji demo u terminalu) | `src/doccrypt/demo.py` |
| 6. Prezentacija za vježbu | ✅ Urađeno | `TODO/PREZENTACIJA.md` (+ lokalni `.pptx`) |

**Sljedeće što radimo:**

1. **Benchmark modul** — mjerenje svake faze (potpis, AES enkripcija, RSA
   omotavanje, RSA odmotavanje, AES dekripcija, provjera potpisa) za više
   veličina dokumenata i za sve tri verzije implementacije, sa grafikonima i
   izvještajem.
2. **Desktop aplikacija** — grafički interfejs u kom se pokazuje stvarno slanje i
   prijem dokumenta (ključevi, odabir fajla, šifrovanje, prijem, provjera
   potpisa, jasan prikaz greške kod izmijenjenog paketa).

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
| AES | T-tabele, blok po blok | bitsliced: svi blokovi odjednom | T-tabele u C petlji |
| GHASH | tabele po ključu, Python | tabele po ključu, Python, po dijelovima | tabele po ključu, C |
| RSA stepenovanje | Pythonov `pow` | Pythonov `pow` | vlastiti Montgomery (C) |
| Paralelizam | ne (1 proces) | AES-GCM po dijelovima, potpis uporedo, prosti brojevi na svim jezgrima | AES-GCM po dijelovima u C nitima, potpis uporedo, CRT polovine u 2 niti, prosti brojevi na svim jezgrima |
| Potreban kompajler | ne | ne | da (inače se ne koristi) |
| Podrazumijevana kada | nikad (samo za poređenje) | nema C ekstenzije | C ekstenzija je izgrađena |
| Hibridna enkr. + dekr. 1 MiB | ~2660 ms | ~100 ms | **~20 ms** |
| Ubrzanje vs. osnovna | 1× | ~25× | **~130×** |

Referenca (verzija 0, OpenSSL): ~6,3 ms za isti posao — naša C verzija je ~3×
sporija, a kod RSA samo ~2×.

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
> - **Brzina (1 MiB):** AES-GCM ~1300 ms; RSA privatna operacija ~32 ms;
>   RSA-3072 ključ ~2,4–3,8 s. 93% vremena troši AES-CTR.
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
>   svim blokovima. S-box je logičko kolo od 113 operacija (Boyar–Peralta,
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
> - **Brzina (1 MiB, 10 jezgara):** AES-GCM ~33 ms; hibridna enkripcija
>   ~37–45 ms, dekripcija ~66 ms; RSA-3072 ključ ~0,7 s. RSA operacije su iste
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
>   računa u drugoj niti. Na 1 GiB: 6,4 s → 1,18 s na M4.
> - **Montgomery modularno stepenovanje** (zamjenjuje `pow` za RSA i
>   Miller-Rabin): množenje po modulu bez dijeljenja (CIOS), 64-bitne riječi
>   (32-bitne na MSVC-u), 5-bitni prozor. 1536-bitno stepenovanje 2,6 ms umjesto
>   14,7 ms.
> - **GIL:** C funkcije oslobađaju GIL, pa se dvije CRT polovine RSA računaju u
>   dvije niti istovremeno.
> - **Brzina (1 MiB):** AES-GCM ~6,5 ms; hibridna enkripcija/dekripcija ~8 / 12 ms;
>   RSA potpis ~5,1 ms, odmotavanje ~4,5 ms; RSA-3072 ključ ~0,14 s.
> - **Razlika prema OpenSSL-u:** ~3× ukupno (RSA ~2×). Kod AES-a OpenSSL koristi
>   posebne instrukcije procesora (AES-NI / ARMv8 Crypto), a mi algoritam
>   namjerno računamo sami.

### Brzine po operacijama — sve 4 verzije

1 MiB, RSA-3072, MacBook sa 10 jezgara (4 brza + 6 štedljivih), Python 3.15,
medijana mjerenja (`python tests/speed_comparison.py`):

| Operacija | 1. Osnovna | 2. Bitsliced | 3. C | 0. Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| Generisanje RSA ključa | ~2,4 s | ~0,7 s | ~0,14 s | ~0,05–0,3 s |
| AES-256-GCM enkripcija | 1318 ms | 33–49 ms | 6,5 ms | 0,29 ms |
| RSA-OAEP odmotavanje | 32 ms | 32 ms | 4,5 ms | 2,0 ms |
| RSA-PSS potpis | 33 ms | 33 ms | 5,1 ms | 2,7 ms |
| RSA-PSS provjera | 1,2 ms | 1,2 ms | 1,0 ms | 0,7 ms |
| Hibridna enkripcija | 1343 ms | 37–45 ms | 8,1 ms | 2,8 ms |
| Hibridna dekripcija | 1316 ms | 66 ms | 12,0 ms | 3,5 ms |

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
  u `tests/speed_comparison.py` (verzija 3).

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
  je zapis/učitavanje samo ~0,2% ukupnog vremena (1 MiB: ~7 ms od ~3 s u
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

## 3. Benchmarking i izvještaji — sljedeći korak

Postoji samo `tests/speed_comparison.py`, koji mjeri pojedinačne operacije za sve
verzije i biblioteku i upisuje izvještaj u `demo-out/results-speed/`. Pravi
benchmark modul još nije urađen.

- [ ] Implementirati `measure_phase` u `src/doccrypt/benchmark/runner.py`:
  mjeriti monotono proteklo vrijeme, validirati broj iteracija i sačuvati
  pojedinačne uzorke.
- [ ] Implementirati `benchmark_document` i bilježiti zasebno faze potpisivanja,
  AES enkripcije, RSA omotavanja, RSA odmotavanja, AES dekripcije i provjere
  potpisa.
- [ ] Mjeriti za **više veličina dokumenata** (npr. 1 KiB – 64 MiB) i za **sve
  tri verzije** implementacije (`backend.use(...)`), uz biblioteku kao
  referencu.
- [ ] Definisati agregate (npr. medijana i percentili) i ponašanje za prazne ili
  nepotpune uzorke; ne uključivati tajne ključeve ni sadržaj dokumenta u
  rezultate.
- [ ] Implementirati `plot_benchmark_results` u
  `src/doccrypt/reports/plots.py`, uključujući oznake, jedinice, veličine ulaza
  i čuvanje grafikona na zadatu putanju.
- [ ] Implementirati `write_benchmark_summary` u
  `src/doccrypt/reports/summary.py` i dokumentovati izlazni format (tekst ili
  CSV).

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
- [ ] Testirati da benchmark bilježi sva očekivana imena faza i da izvještaji
  rade s više veličina ulaznih dokumenata.
- [ ] Dodati statičke provjere (npr. `ruff`, `mypy`) i pokretanje testova na
  više Python verzija. *(Razvojne zavisnosti su već u `pyproject.toml`:
  `pip install -e ".[dev]"` → `pytest`, `cryptography`.)*

> [!NOTE]
> **Rezime — testovi** (398, svi prolaze; `pytest -q`)
>
> | Fajl | Šta provjerava |
> | --- | --- |
> | `test_keys.py` | generisanje, PEM/PKCS#8/PBES2, pogrešne lozinke, slabi i ne-RSA ključevi, PKCS#1 |
> | `test_signatures.py` | ispravan i izmijenjen potpis/dokument, pogrešan ključ |
> | `test_hybrid.py` | round-trip, izmjena svakog polja, pogrešan primalac/pošiljalac, verzije, dužine |
> | `test_primitives.py` | test vektori AES/GCM, Miller-Rabin, OAEP, PSS, DER, PEM, bitslicing, paralelni GCM |
> | `test_reference_compat.py` | poređenje sa OpenSSL-om (bajt-identično i u oba smjera) |
> | `test_backends.py` | sve tri verzije daju isti rezultat; C `modexp` = `pow` |
> | `test_serialization.py`, `test_files.py`, `test_integration.py` | format paketa, fajlovi, tok preko fajlova |
> | `test_demo.py` | demo prolazi, izvještaj, poređenje verzija, svaka verzija posebno |

## 5. Aplikacija i dokumentacija — sljedeći korak: desktop aplikacija

- [x] Dodati demonstracioni tok koji pokazuje odabranu implementaciju u Pythonu:
  uspješno slanje/prijem, round-trip provjeru i odbijanje izmijenjenog paketa.
  *(Urađeno: `doccrypt-demo` / `src/doccrypt/demo.py` — 9 napada, vremena po
  fazama, poređenje sve tri verzije i biblioteke, izvještaj u
  `demo-out/results/`.)*
- [ ] **Desktop aplikacija** (GUI) kao glavni korisnički interfejs: generisanje
  i učitavanje ključeva, odabir dokumenta, šifrovanje/pakovanje za primaoca,
  prijem/dešifrovanje i provjera potpisa — sve kroz interfejs, bez ručnog
  pozivanja internih funkcija.
- [ ] U aplikaciji prikazati jasan ishod svake operacije i greške (npr. crveno
  upozorenje za izmijenjen paket ili pogrešan potpis); ne prikazivati niti
  zapisivati privatne ključeve, lozinke ili sadržaj dokumenta.
- [ ] Izbor verzije implementacije u aplikaciji i prikaz vremena po fazama.
- [ ] Prikazati benchmark rezultate (iz kategorije 3) u aplikaciji ili
  izvještaju: vremena po fazama za više veličina dokumenata, grafikon i sažetak.
- [ ] Analizirati rezultate: mjerni uslovi, broj ponavljanja, agregacija
  uzoraka, uočene razlike i ograničenja; ne predstavljati benchmark kao dokaz
  sigurnosti.
- [ ] Definisati kako se javni ključ pošiljaoca potvrđuje primaocu (npr.
  pouzdan registar ili out-of-band provjera otiska ključa).
- [ ] Dodati primjere/fixture fajlove koji ne sadrže stvarne privatne ključeve,
  lozinke ni osjetljive dokumente.
- [ ] Definisati politiku za logove i izvještaje: ne bilježiti sadržaj
  dokumenata, privatne ključeve, lozinke ili nepotrebne identifikatore. *(Demo
  već poštuje ovo: ispisuje samo SHA-256 otisak dokumenta.)*
- [x] Dokumentovati instalaciju (macOS/Linux/Windows, opcionalni C kompajler),
  komande, format paketa, verzije implementacije, očekivane greške i
  ograničenja u `README.md`.
- [ ] Ažurirati `README.md` i dokumentaciju kada se dovrše benchmark i desktop
  aplikacija.

## 6. Prezentacija za vježbu

- [x] `TODO/PREZENTACIJA.md` — materijal po slajdovima 12–23: protokol, naši
  algoritmi sa isječcima koda, tri verzije i ubrzanja, fajlovi, demo, testovi,
  brzine i zaključak.
- [x] Slajdovi (`TODO/DocCrypt_prezentacija.pptx`) — **samo lokalno**, u
  `.gitignore`.

## Kriteriji spremnosti

- [ ] Svi javni interfejsi imaju implementaciju i dokumentovano ponašanje
  grešaka. *(Kriptografija i fajlovi: da; benchmark i izvještaji: ne.)*
- [x] Unit i integracijski testovi prolaze, uključujući izmijenjene/nevažeće
  pakete.
- [x] Uspješan round-trip vrati bajt-po-bajt isti dokument, a neuspješna
  autentikacija nikad ne izloži plaintext.
- [ ] Benchmark prikazuje uzorke po fazi, a grafikon/sažetak se mogu ponovljivo
  generisati.
- [ ] Aplikacija (desktop) se može pokrenuti po uputama i demonstrirati cijeli
  tok bez ručnog pozivanja internih funkcija.
- [ ] Predaja prikazuje implementaciju i rezultate te ih analizira prema
  ispravnosti algoritma, efikasnosti, kvaliteti koda i kvaliteti prikaza
  (tačnost i vizualizacija).

---

## Kako provjeriti urađeno

```bash
source .venv/bin/activate
pip install -e ".[dev]"                              # gradi i C verziju ako postoji kompajler
pytest -q                                            # 398 testova
doccrypt-demo                                        # tok, 9 napada, poređenje verzija
DOCCRYPT_BACKEND=python doccrypt-demo --no-compare   # samo osnovna verzija
python tests/speed_comparison.py                     # brzine po operacijama
python -c "from doccrypt.crypto.primitives import backend; print(backend.available(), backend.current())"
```
