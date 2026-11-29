# TODO — preostali poslovi

Ovaj spisak prati razliku između projektnog kostura i funkcionalne, testirane
aplikacije.

**Trenutno stanje:** kriptografija (vlastita implementacija u tri verzije:
osnovna, bitsliced + paralelno i vlastiti C kod), fajlovi i serijalizacija, te
demo u terminalu su implementirani i testirani (394 testa). Benchmark modul, izvještaji i puna
aplikacija (CLI/GUI) još nisu urađeni.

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
- [x] Implementirati sve algoritme samostalno, bez kripto biblioteka:
  AES, AES-GCM, CBC, RSA (prosti brojevi, OAEP, PSS), ASN.1/DER, PEM, PBES2
  u `src/doccrypt/crypto/primitives/`.
- [x] Ubrzati vlastitu implementaciju: bitsliced AES-CTR (Boyar–Peralta
  S-box, ~14× brži u jednom procesu), paralelni AES-GCM po dijelovima,
  potpis istovremeno sa enkripcijom i paralelno traženje prostih brojeva.
- [x] Dodati treću, najbržu verziju: vlastiti C kod (`_cfast.c`) za AES-GCM i
  Montgomery modularno stepenovanje, uz izbor verzije (`backend.py`,
  `DOCCRYPT_BACKEND`) i poređenje sve tri verzije u demu i u
  `tests/speed_comparison.py`. Bez C kompajlera projekat sam koristi čisti
  Python.
- [x] Razmotriti vezivanje metapodataka paketa kao AES-GCM associated data kako
  bi se i oni kriptografski autentikovali.

> [!NOTE]
> **Rezime — kako je urađena kriptografija** (`src/doccrypt/crypto/`)
>
> - **`keys.py`**: generisanje RSA ključeva; podrazumijevana veličina je 3072
>   bita, a ključevi manji od 2048 ili veći od 16384 bita se odbijaju.
>   Ključevi se izvoze i učitavaju kao PEM; privatni ključ (PKCS#8) može biti
>   šifrovan lozinkom. Pri učitavanju se provjerava tip ključa
>   (privatni/javni), da je ključ RSA i da nije preslab.
> - **`signatures.py`**: potpisivanje RSA-PSS sa SHA-256. `verify_signature`
>   vraća `False` za neispravan ili pokvaren potpis; za pogrešnu vrstu ključa
>   baca grešku.
> - **`hybrid.py`**:
>   - *Šifrovanje*: za svaki dokument nov AES-256 ključ i 96-bitni nonce,
>     sadržaj se šifruje AES-GCM-om, originalni bajtovi se potpisuju, a AES
>     ključ se omotava RSA-OAEP/SHA-256.
>   - *Dešifrovanje* ide redom: provjera verzije i strukture paketa (tipovi i
>     dužine polja), odmotavanje AES ključa, provjera GCM taga, pa provjera
>     potpisa. Dokument se vraća tek kad sve provjere prođu.
>   - Verzija paketa i nazivi algoritama ulaze u AES-GCM kao associated data,
>     pa su i oni zaštićeni od izmjene.
> - **`errors.py`**: zajednička hijerarhija grešaka sa baznom klasom
>   `DocCryptError`:
>   - `InvalidKeyError`, `MalformedPackageError` i `UnsupportedVersionError`
>     su ujedno i `ValueError`.
>   - `DecryptionError` pokriva i pogrešnog primaoca i pokvaren tag, sa istom
>     porukom, da napadač ne može saznati koja provjera je pala.
> - **Testovi**: `tests/test_keys.py`, `tests/test_signatures.py`,
>   `tests/test_hybrid.py`, `tests/test_primitives.py` (zvanični test vektori)
>   i `tests/test_reference_compat.py` (poređenje sa bibliotekom). Pokretanje:
>   `pytest`, odnosno `pip install -e ".[dev]"` za novo okruženje.
> - **Poznato ograničenje**: potpis stoji u paketu nešifrovan, kako je u
>   specifikaciji traženo. Zato neko ko ima javni ključ pošiljaoca može
>   provjeriti da li paket sadrži dokument koji već pretpostavlja. Ako je to
>   problem, rješenje je šifrovati i potpis.

> [!IMPORTANT]
> **Kriptografija je prepisana bez kripto biblioteka.** Sve iz rezimea iznad
> sada radi preko vlastite implementacije u `src/doccrypt/crypto/primitives/`
> (AES, GCM, CBC, RSA, OAEP, PSS, ASN.1/DER, PEM, PBES2). Iz standardne
> biblioteke se koriste samo `hashlib` i `os.urandom`. `cryptography` je ostala
> samo u testovima, kao referenca za ispravnost (`test_reference_compat.py`) i
> brzinu (`tests/speed_comparison.py`).
>
> **Ubrzanje:**
> - `primitives/bitslice.py`: bitsliced AES-CTR — svi blokovi se računaju
>   odjednom nad "bit-ravnima" (Python cijeli brojevi), S-box je Boyar–Peralta
>   kolo od 113 operacija. ~14× brže u jednom procesu.
> - `primitives/_pool.py` (standardni `concurrent.futures`): AES-GCM za ulaze
>   od 128 KiB i više po dijelovima na svim jezgrima (GHASH dijelova se spaja
>   preko stepena `H`), potpis u radnom procesu istovremeno sa enkripcijom,
>   prosti brojevi za RSA na svim jezgrima. `DOCCRYPT_WORKERS=1` to isključuje.
> - Rezultat za 1 MiB (10 jezgara): AES-GCM ~1300 ms → ~33 ms, hibridna
>   enkripcija/dekripcija ~1,5 s → ~45–75 ms, RSA-3072 ključ ~2,4 s → ~0,7 s.
>   Naša kriptografija je sada ~18× sporija od OpenSSL-a (bila ~500×).
> - Probano i odbačeno: paralelni CRT za RSA preko procesa (spora
>   "efficiency" jezgra ne daju dobitak) i potpis u pozadinskoj niti (`pow`
>   drži GIL).
> - **C verzija** (`_cfast.c`, opcionalna, gradi se kroz `setup.py`): AES-GCM
>   i Montgomery modexp u C-u, oslobađaju GIL, pa se CRT polovine računaju u
>   dvije niti. 1 MiB: hibridna enkripcija/dekripcija ~12 ms, RSA-3072 ključ
>   ~0,15 s — ~110× brže od osnovne verzije, ~4× sporije od OpenSSL-a.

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
- [ ] *(Opcionalno, ako bude potrebno za velike fajlove)* Uvesti binarni
  format paketa kao verziju 2: kratko JSON zaglavlje sa metapodacima, a iza
  njega sirovi ciphertext bez Base64. Mana: format više nije čitljiv kao tekst.
  Verziju 1 (JSON) zadržati zbog kompatibilnosti.
  **Ažurirano:** dok je kriptografija išla preko biblioteke, Base64 + JSON je
  trajao ~2,5× duže od nje. Otkako je kriptografija vlastita (čisti Python),
  zapis/učitavanje je samo ~0,2% ukupnog vremena (1 MiB: ~7 ms od ~3 s), pa
  binarni format **ne bi primjetno ubrzao** rad. Ima smisla samo ako zatreba
  manji paket (~25% manje). Za brzinu je umjesto toga uvedeno paralelno
  računanje AES-GCM-a i traženja prostih brojeva.

> [!NOTE]
> **Rezime — fajlovi i serijalizacija** (`src/doccrypt/files/`)
>
> - **`serialization.py`**: paket se pretvara u JSON objekat sa poljima
>   `format`, `version`, `algorithms` i Base64 binarnim poljima. Učitavanje je
>   strogo: odbijaju se nedostajuća ili nepoznata polja, drugi format, druga
>   verzija, nepoznati algoritmi, neispravan Base64 i pogrešna dužina
>   nonce-a/taga.
> - **`manager.py`**: svaki upis je atomaran (privremeni fajl, `fsync`, pa
>   premještanje), pa neuspio upis ne ostavlja polovičan fajl. Postojeći fajl
>   se ne prepisuje bez `overwrite=True` (inače `FileExistsError`). Novi
>   fajlovi dobijaju dozvole `0600`. `load_package` odbija fajlove veće od
>   256 MiB, neispravan UTF-8/JSON i duplirane ključeve.
> - Greške: I/O problemi su `OSError`, a neispravni podaci
>   `MalformedPackageError` / `UnsupportedVersionError` (oba su `ValueError`).
> - **Testovi**: `test_serialization.py`, `test_files.py` i
>   `test_integration.py` (slanje/prijem preko fajlova; izmijenjen paket nikad
>   ne proizvodi izlazni dokument).

## 3. Benchmarking i izvještaji

- [ ] Implementirati `measure_phase` u `src/doccrypt/benchmark/runner.py`:
  mjeriti monotono proteklo vrijeme, validirati broj iteracija i sačuvati
  pojedinačne uzorke.
- [ ] Implementirati `benchmark_document` i bilježiti zasebno faze potpisivanja,
  AES enkripcije, RSA omotavanja, RSA odmotavanja, AES dekripcije i provjere
  potpisa.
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
- [ ] Testirati da benchmark bilježi sva očekivana imena faza i da izvještaji
  rade s više veličina ulaznih dokumenata.
- [x] Dodati integracijski test slanja/prijema koji potvrđuje da neispravan paket
  nikad ne proizvodi izlazni dokument.
- [ ] Pokrenuti testove i statičke provjere na podržanoj Python verziji; utvrditi
  konkretne razvojne zavisnosti/komande u `pyproject.toml`.

## 5. Aplikacijski tok i dokumentacija

- [ ] Pretvoriti module u pokretljivu Python aplikaciju, ne samo biblioteku:
  obezbijediti korisnički tok za generisanje/učitavanje ključeva, odabir
  dokumenta, šifrovanje/pakovanje, prijem/dešifrovanje i provjeru potpisa.
- [ ] Odabrati i implementirati korisnički interfejs (CLI kao jednostavan
  početni izbor; GUI ako to traže projektni uslovi) i omogućiti pokretanje
  aplikacije kroz dokumentovanu komandu.
- [ ] U aplikaciji prikazati jasan ishod svake operacije i greške; ne prikazivati
  niti zapisivati privatne ključeve, lozinke ili sadržaj dokumenta.
- [x] Dodati demonstracioni tok koji pokazuje odabranu implementaciju u Pythonu:
  uspješno slanje/prijem, round-trip provjeru i odbijanje izmijenjenog paketa.
  *(Urađeno: `doccrypt-demo` / `src/doccrypt/demo.py` — 9 napada, vremena po
  fazama, izvještaj u `demo-out/results/`.)*
- [ ] Prikazati dobijene benchmark rezultate u aplikaciji ili izvještaju:
  izmjerena vremena po fazama za više veličina ulaznih dokumenata, uz grafikon
  i sažetak podataka.
- [ ] Analizirati rezultate: objasniti mjerne uslove, broj ponavljanja,
  agregaciju uzoraka, uočene razlike i ograničenja; ne predstavljati benchmark
  kao dokaz sigurnosti.
- [ ] Definisati kako se javni ključ pošiljaoca potvrđuje primaocu (npr.
  pouzdan registar ili out-of-band provjera); sam paket ne uspostavlja
  autentičnost ključa.
- [ ] Dokumentovati instalaciju, komande za korištenje, format paketa, upravljanje
  ključevima, očekivane greške i ograničenja sistema.
- [ ] Dodati primjere/fixture fajlove koji ne sadrže stvarne privatne ključeve,
  lozinke ni osjetljive dokumente.
- [ ] Definisati politiku za logove i izvještaje: ne bilježiti sadržaj dokumenata,
  privatne ključeve, lozinke ili nepotrebne identifikatore.
- [ ] Provjeriti da `README.md` i dokumentacija odgovaraju implementaciji nakon
  što se funkcionalnost dovrši.

## Kriteriji spremnosti

- [ ] Svi javni interfejsi imaju implementaciju i dokumentovano ponašanje
  grešaka.
- [ ] Unit i integracijski testovi prolaze, uključujući izmijenjene/nevažeće
  pakete.
- [ ] Uspješan round-trip vrati bajt-po-bajt isti dokument, a neuspješna
  autentikacija nikad ne izloži plaintext.
- [ ] Benchmark prikazuje uzorke po fazi, a grafikon/sažetak se mogu ponovljivo
  generisati.
- [ ] Aplikacija se može pokrenuti po uputama i demonstrirati cijeli tok bez
  ručnog pozivanja internih funkcija.
- [ ] Predaja prikazuje implementaciju i rezultate te ih analizira prema
  ispravnosti algoritma, efikasnosti, kvaliteti koda i kvaliteti prikaza
  (tačnost i vizualizacija).
