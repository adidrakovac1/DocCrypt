# DocCrypt

DocCrypt je aplikacija za sigurno slanje dokumenata
hibridnom enkripcijom, digitalnim potpisom i benchmarkingom. Cilj je izraditi pokretljivu
aplikaciju koja demonstrira cijeli tok šifrovanja, slanja/pakovanja,
dešifrovanja i provjere potpisa, te benchmarking i prikaz dobijenih rezultata.

## Status

| Dio | Stanje |
| --- | --- |
| Kriptografija (`crypto/`) | ✅ Vlastita implementacija (čisti Python, bez kripto biblioteka), testirano |
| Ubrzanje (`crypto/primitives/`) | ✅ Tri verzije: osnovna, bitsliced + paralelno, vlastiti C kod |
| Fajlovi i serijalizacija (`files/`) | ✅ Implementirano i testirano |
| Demo u terminalu (`demo.py`, `doccrypt-demo`) | ✅ Simulacija slanja/prijema, napadi, mjerenje, izvještaj |
| Benchmark i izvještaji (`benchmark/`, `reports/`) | ⏳ Samo interfejsi |
| Aplikacija (puni CLI/GUI) | ⏳ Nije započeto (postoji demo) |

Detaljan spisak preostalog posla je u [`TODO/README.md`](TODO/README.md).

## Instalacija

### Šta je potrebno

- **Python 3.11 ili noviji** (projekat je testiran na Python 3.15).
- **Git** za kloniranje repozitorija.
- Python paketi `matplotlib` i `seaborn`, a za testove `pytest` i
  `cryptography`. Instaliraju se automatski kroz `pip`, kako je opisano ispod.
- **C kompajler (opcionalno)** za najbržu, C verziju kriptografije. Bez njega
  instalacija i dalje uspije (uz upozorenje), a projekat koristi čisti Python:
  - macOS: `xcode-select --install`
  - Debian/Ubuntu: `sudo apt install build-essential python3-dev`
    (Fedora: `sudo dnf install gcc python3-devel`)
  - Windows: [Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/)
    (radno okruženje „Desktop development with C++”)

  Provjera koja je verzija aktivna:
  `python -c "from doccrypt.crypto.primitives import backend; print(backend.current())"`

Sama aplikacija ne koristi nijednu kripto biblioteku. `cryptography` je samo
dev zavisnost, koju testovi koriste kao referencu za poređenje ispravnosti i
brzine.

### macOS

1. Instaliraj [Homebrew](https://brew.sh) ako ga nemaš, pa Python i Git:

   ```bash
   brew install python git
   ```

   Alternativa: instaler sa [python.org](https://www.python.org/downloads/macos/).

2. Kloniraj projekat, napravi virtualno okruženje i instaliraj zavisnosti:

   ```bash
   git clone <url-repozitorija> doccrypt
   cd doccrypt
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e ".[dev]"
   ```

### Linux

1. Instaliraj Python, modul za virtualna okruženja i Git:

   ```bash
   # Debian / Ubuntu
   sudo apt update
   sudo apt install python3 python3-venv python3-pip git

   # Fedora
   sudo dnf install python3 python3-pip git

   # Arch
   sudo pacman -S python python-pip git
   ```

   Provjeri da je verzija 3.11 ili novija: `python3 --version`. Ako je
   starija, instaliraj noviju verziju preko distribucije, `pyenv` ili `uv`.

2. Kloniraj projekat, napravi virtualno okruženje i instaliraj zavisnosti:

   ```bash
   git clone <url-repozitorija> doccrypt
   cd doccrypt
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e ".[dev]"
   ```

### Windows

1. Instaliraj Python sa [python.org](https://www.python.org/downloads/windows/)
   i u instaleru označi **"Add python.exe to PATH"**. Instaliraj i
   [Git for Windows](https://git-scm.com/download/win).

   Alternativa preko `winget` (PowerShell):

   ```powershell
   winget install Python.Python.3.12 Git.Git
   ```

2. Kloniraj projekat, napravi virtualno okruženje i instaliraj zavisnosti
   (PowerShell):

   ```powershell
   git clone <url-repozitorija> doccrypt
   cd doccrypt
   py -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -e ".[dev]"
   ```

   U Command Promptu (`cmd`) aktivacija je `.venv\Scripts\activate.bat`.

   Ako PowerShell odbije pokretanje skripte za aktivaciju, jednom pokreni:

   ```powershell
   Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
   ```

### Alternativa: `uv` (sve platforme)

Ako koristiš [uv](https://docs.astral.sh/uv/), on sam preuzme odgovarajući
Python i napravi okruženje:

```bash
uv venv
uv pip install -e ".[dev]"
```

### Provjera instalacije

Sa aktiviranim virtualnim okruženjem pokreni testove:

```bash
pytest
```

Očekivani ishod je da svi testovi prođu (trenutno 394). Virtualno okruženje se
gasi komandom `deactivate`, a pri svakom novom terminalu ponovo se aktivira
(`source .venv/bin/activate` na macOS/Linuxu, `.venv\Scripts\Activate.ps1` na
Windowsu).

## Demo u terminalu

Simulacija cijelog toka: Alice šalje Bobu dokument od nasumičnih bajtova, Bob ga
prima i provjerava, a zatim se pokušava niz napada (izmjena paketa, pogrešni
ključevi, lažni pošiljalac, nepoznata verzija/algoritam). Svi moraju biti
odbijeni bez izlaznog fajla.

```bash
doccrypt-demo                         # ili: python -m doccrypt.demo
doccrypt-demo --size 1MiB --key-size 4096
doccrypt-demo --workdir drugi-folder  # drugi radni folder (default demo-out)
doccrypt-demo --no-report             # bez zapisa izvještaja
```

Fajlovi simulacije (ključevi, paket, izlaz) idu u `demo-out/`, a svako
pokretanje pravi novi izvještaj `demo-out/results/rezultat-<datum-vrijeme>.txt`
sa veličinom dokumenta, korištenim protokolima (AES-256-GCM, RSA-OAEP-SHA256,
RSA-PSS-SHA256), vremenima i ishodom svakog napada.

Ako je instalirana biblioteka `cryptography` (dev zavisnost), demo isti
protokol izvrši i njome, sa istim ključevima i dokumentom, pa uz naša vremena
prikaže i vremena biblioteke (OpenSSL) i koliko puta je naša implementacija
sporija. Usput provjeri da biblioteka dešifruje i provjerava paket koji je
napravila naša implementacija. Folder `demo-out/` je u
`.gitignore`.

## Korištenje (kriptografski API)

Aplikacija još nema korisnički interfejs, ali je kriptografski dio upotrebljiv
kao Python biblioteka:

```python
from doccrypt.crypto import (
    decrypt_document_hybrid,
    encrypt_document_hybrid,
    export_key_pem,
    generate_rsa_keypair,
    load_key_pem,
)

sender_private, sender_public = generate_rsa_keypair()
recipient_private, recipient_public = generate_rsa_keypair()

# Pošiljalac: potpis + šifrovanje za primaoca
package = encrypt_document_hybrid(b"tajni dokument", recipient_public, sender_private)

# Primalac: dešifrovanje + provjera potpisa
document = decrypt_document_hybrid(package, recipient_private, sender_public)
assert document == b"tajni dokument"

# Čuvanje privatnog ključa zaštićenog lozinkom
pem = export_key_pem(recipient_private, password=b"jaka-lozinka")
same_key = load_key_pem(pem, "private", password=b"jaka-lozinka")
```

## Struktura projekta

```text
doccrypt/
├── pyproject.toml             # zavisnosti, komanda doccrypt-demo, pytest
├── setup.py                   # opcionalna C ekstenzija (_cfast)
├── README.md
├── .gitignore                 # .venv, demo-out/, *.egg-info, keš
├── TODO/
│   └── README.md              # spisak preostalog posla
├── src/
│   └── doccrypt/
│       ├── __init__.py
│       ├── demo.py            # doccrypt-demo: simulacija, napadi, mjerenje
│       ├── crypto/
│       │   ├── __init__.py    # javni API
│       │   ├── errors.py      # hijerarhija grešaka
│       │   ├── keys.py        # generisanje, PEM/PKCS#8/SPKI, PBES2
│       │   ├── models.py      # EncryptedPackage
│       │   ├── hybrid.py      # AES-256-GCM + RSA-OAEP + RSA-PSS
│       │   ├── signatures.py  # RSA-PSS potpis i provjera
│       │   └── primitives/    # vlastita implementacija algoritama
│       │       ├── __init__.py
│       │       ├── aes.py     # AES-128/192/256 (FIPS 197), CTR keystream, CBC
│       │       ├── bitslice.py # bitsliced AES-CTR (Boyar-Peralta S-box), ~14× brži
│       │       ├── _cfast.c   # vlastiti C kod: AES-GCM, Montgomery modexp
│       │       ├── backend.py # izbor verzije: python / bitsliced / c
│       │       ├── gcm.py     # AES-GCM (NIST SP 800-38D), paralelno po dijelovima
│       │       ├── rsa.py     # prosti brojevi (paralelno), RSA, OAEP, PSS (RFC 8017)
│       │       ├── asn1.py    # DER enkoder/dekoder
│       │       ├── pem.py     # PEM (RFC 7468)
│       │       └── _pool.py   # zajednički pool procesa, DOCCRYPT_WORKERS
│       ├── files/
│       │   ├── __init__.py
│       │   ├── manager.py     # atomaran upis, bez prepisivanja
│       │   └── serialization.py  # verzionisan JSON + Base64
│       ├── benchmark/
│       │   ├── __init__.py
│       │   ├── models.py
│       │   └── runner.py
│       └── reports/
│           ├── __init__.py
│           ├── plots.py
│           └── summary.py
└── tests/
    ├── conftest.py            # zajednički ključevi i dokumenti za testove
    ├── test_keys.py
    ├── test_signatures.py
    ├── test_hybrid.py
    ├── test_serialization.py
    ├── test_files.py
    ├── test_integration.py
    ├── test_demo.py
    ├── test_primitives.py       # zvanični test vektori (FIPS, NIST, RFC)
    ├── test_reference_compat.py # poređenje sa bibliotekom `cryptography`
    └── speed_comparison.py      # skripta: brzina naše vs. bibliotečke implementacije
```

Generisano pri radu (u `.gitignore`): `.venv/`, `demo-out/` (fajlovi i
izvještaji dema) i `src/doccrypt.egg-info/` (PKG-INFO, SOURCES.txt; pravi ga
`pip install -e .`).

## Kriptografski profil

Svi algoritmi su implementirani samostalno u `crypto/primitives/`: AES, GCM,
CBC, RSA (generisanje prostih brojeva Miller-Rabin testom, CRT, blinding),
OAEP, PSS, MGF1, ASN.1/DER, PEM i PBES2. Iz standardne biblioteke koriste se
samo `hashlib` (SHA-256 i PBKDF2-HMAC-SHA256) i `os.urandom` (siguran izvor
slučajnih brojeva iz operativnog sistema). Formati ključeva su standardni
(PKCS#8, SubjectPublicKeyInfo, PBES2), pa ih čitaju i OpenSSL i druge
biblioteke.

> [!WARNING]
> Implementacija je pisana radi razumijevanja i ispravnosti, ne radi otpornosti
> na side-channel napade: Python aritmetika i pretrage tabela nisu
> konstantnog vremena (ni C verzija nije pisana konstantnog vremena). Za
> produkciju koristiti provjerenu biblioteku.

### Tri verzije implementacije

Ista kriptografija postoji u tri verzije, koje daju bajt-identične rezultate i
razlikuju se samo po brzini. Bira se varijablom okruženja `DOCCRYPT_BACKEND`,
opcijom `doccrypt-demo --backend ...` ili u kodu sa
`backend.use("...")`. Podrazumijevana je `c` ako je ekstenzija izgrađena,
inače `bitsliced`.

| Verzija | Šta je |
| --- | --- |
| `python` (osnovna) | Prvobitna verzija: AES sa T-tabelama blok po blok, sve u jednom procesu |
| `bitsliced` | Čisti Python: bitsliced AES-CTR, paralelni AES-GCM i traženje prostih brojeva, potpis uporedo sa enkripcijom |
| `c` | Vlastiti C kod (`_cfast.c`) za AES-GCM i modularno stepenovanje (Montgomery, CIOS) za RSA i Miller-Rabin; CRT polovine u dvije niti |

Mjereno za 1 MiB i RSA-3072 na 10 jezgara (`python tests/speed_comparison.py`):

| Operacija | Osnovna | Bitsliced | C | Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| Generisanje RSA ključa | ~2,7–3,8 s | ~0,6–0,8 s | ~0,15 s | ~0,12–0,3 s |
| AES-256-GCM enkripcija | ~1270 ms | ~35 ms | ~6,3 ms | ~0,22 ms |
| RSA-OAEP odmotavanje | ~32 ms | ~32 ms | ~4,5 ms | ~1,8 ms |
| RSA-PSS potpis | ~32 ms | ~32 ms | ~5,2 ms | ~2,5 ms |
| Hibridna enkripcija | ~1310 ms | ~37 ms | ~12 ms | ~2,8 ms |
| Hibridna dekripcija | ~1320 ms | ~66 ms | ~12 ms | ~3,5 ms |

C verzija je ~110× brža od osnovne, a cijela kriptografija je ~4× sporija od
OpenSSL-a (RSA ~2,5×). OpenSSL za AES koristi posebne instrukcije procesora
(AES-NI / ARMv8 Crypto), a mi namjerno računamo algoritam sami.

**Bitsliced AES.** U counter modu AES ne računa blok po blok, nego sve blokove
odjednom: stanje svih blokova se čuva kao 128 "bit-ravni" (Python cijeli broj
po bitu), pa je svaka XOR/AND operacija jedan C poziv nad svim blokovima.
S-box je logičko kolo od 113 operacija (Boyar–Peralta), ShiftRows je samo
preimenovanje, a ulazni brojači se grade aritmetički. Za 1 MiB to je ~14× brže
od klasične implementacije sa tabelama (keystream ~87 ms umjesto ~1230 ms).
Za kratke ulaze (manje od 128 blokova) koristi se klasična implementacija.

**Paralelno računanje.** AES-GCM za dokumente od 128 KiB i više dijeli posao
na sva jezgra procesora (CTR blokovi su nezavisni, a GHASH dijelova se spaja
preko stepena `H`), a prosti brojevi za RSA ključ se traže istovremeno na svim
jezgrima. Potpis se pri enkripciji računa u radnom procesu istovremeno sa
AES-GCM-om. Rezultat je bajt-identičan radu u jednom procesu.

Napredak čisto-Python verzije, za 1 MiB i RSA-3072 na 10 jezgara:

| | Početna vlastita impl. | Bitsliced | Biblioteka (OpenSSL) |
| --- | --- | --- | --- |
| AES-256-GCM, 1 proces | ~1300 ms | ~185 ms | ~0,23 ms |
| AES-256-GCM, paralelno | — | ~33 ms | — |
| Hibridna enkripcija | ~1530 ms | ~45–60 ms | ~2,8 ms |
| Hibridna dekripcija | ~1550 ms | ~65–75 ms | ~3,5 ms |
| RSA-3072 ključ (medijana) | ~2,4 s | ~0,7 s | ~0,15–0,3 s |

Koristi se samo standardni `concurrent.futures`; `DOCCRYPT_WORKERS=1` isključuje paralelni rad, a drugi
broj ograničava broj procesa.

- RSA ključevi su podrazumijevano 3072 bita. Ključevi manji od 2048 bita se
  odbijaju i pri generisanju i pri učitavanju (2048 je dozvoljen radi brzine
  testova; za stvarnu upotrebu koristiti 3072 ili više).
- Dokument se enkriptuje simetrično pomoću AES-256-GCM sa novim ključem i
  96-bitnim nonce-om za svaki dokument; 128-bitni GCM tag služi za provjeru
  integriteta i autentikaciju šifrovanog sadržaja.
- Verzija paketa i nazivi algoritama ulaze u AES-GCM kao associated data, pa
  su i ti metapodaci kriptografski zaštićeni.
- AES ključ se za primaoca enkriptuje pomoću RSA-OAEP sa SHA-256.
- Originalni bajtovi dokumenta se potpisuju RSA-PSS sa SHA-256. Primalac prvo
  dekriptuje i provjeri GCM tag, a zatim provjeri potpis pošiljaoca.
- Privatni ključevi se ne šalju uz paket. PEM izvoz privatnog ključa treba
  zaštititi lozinkom u produkciji; ključevi i lozinke se ne čuvaju u izvještaju.

AES-GCM autentikuje enkriptovani sadržaj, dok digitalni potpis potvrđuje
identitet pošiljaoca i originalne bajtove dokumenta. Paket sam po sebi ne
uspostavlja povjerenje u javni ključ pošiljaoca; primalac mora unaprijed znati
pravi javni ključ.

**Poznato ograničenje:** potpis stoji u paketu nešifrovan. Neko ko ima javni
ključ pošiljaoca može zato provjeriti da li paket sadrži dokument koji već
pretpostavlja. Ako je to problem, rješenje je šifrovati i potpis.

## Interfejsi modula

### `crypto.primitives`

Niski nivo, vlastita implementacija (javni API iz `doccrypt.crypto` ih koristi
interno):

- `aes.AES(key)` — `encrypt_block`, `decrypt_block`, `ctr_keystream`;
  `cbc_encrypt` / `cbc_decrypt` sa PKCS#7.
- `gcm.gcm_encrypt(key, nonce, data, aad, workers=None)` vraća
  `(ciphertext, tag)`; `gcm.gcm_decrypt(...)` provjerava tag i baca
  `AuthenticationError`. `workers=None` bira automatski (sva jezgra za ulaze od
  128 KiB i više), `workers=1` radi u jednom procesu.
  `gcm.gcm_encrypt_overlapped(..., func, *args)` usput izračuna i `func(*args)`
  u radnom procesu (koristi se za potpis).
- `bitslice.ctr_keystream(...)` — bitsliced AES-CTR; `AES.ctr_keystream` ga
  sam koristi od 128 blokova naviše.
- `backend` — `current()`, `available()`, `use(name)` (izbor verzije
  `python` / `bitsliced` / `c`), `powmod(...)`; C funkcije su u `_cfast`
  (`gcm`, `modexp`).
- `rsa.generate_private_key(bits)`, `oaep_encrypt` / `oaep_decrypt`,
  `pss_sign` / `pss_verify`, `is_probable_prime`, `generate_prime`.
- `asn1`, `pem` — DER i PEM za formate ključeva.
- `_pool` — zajednički pool procesa; varijabla okruženja `DOCCRYPT_WORKERS=1`
  isključuje paralelni rad, a drugi broj ograničava broj procesa.

### `crypto.keys`

- `generate_rsa_keypair(key_size=3072)` vraća privatni i javni RSA ključ.
  Odbija veličine van opsega 2048–16384 bita.
- `export_key_pem(key, password=None)` serijalizuje RSA ključ u PEM bajtove
  (privatni kao PKCS#8, javni kao SubjectPublicKeyInfo). Lozinka je dozvoljena
  samo za privatni ključ.
- `load_key_pem(pem_data, key_type, password=None)` učitava PEM ključ
  očekivanog tipa (`"private"` ili `"public"`) i baca `InvalidKeyError` za
  neispravan PEM, pogrešnu ili nedostajuću lozinku, ključ koji nije RSA,
  preslab ključ ili neslaganje tipa.

### `crypto.hybrid` i `crypto.signatures`

- `encrypt_document_hybrid(document, recipient_public_key, sender_private_key)`
  potpisuje izvorni dokument, generiše jednokratni AES ključ i nonce,
  enkriptuje sadržaj AES-GCM-om i omotava AES ključ RSA-OAEP-om primaoca.
- `decrypt_document_hybrid(package, recipient_private_key, sender_public_key)`
  provjerava redom verziju i strukturu paketa, odmotava AES ključ, provjerava
  GCM tag pa potpis. Dokument vraća samo ako sve provjere prođu; u suprotnom
  baca grešku i ne vraća ništa.
- `sign_document(...)` i `verify_signature(...)` izlažu zasebne interfejse za
  potpisivanje i provjeru RSA-PSS potpisa. `verify_signature` vraća `False` za
  neispravan potpis.
- `EncryptedPackage` nosi verziju, RSA-om šifrovani AES ključ, nonce, ciphertext,
  GCM tag i potpis. `ciphertext` i `tag` su odvojeni u transportnom modelu.

### `crypto.errors`

Sve greške nasljeđuju `DocCryptError`, pa se mogu uhvatiti jednom klasom:

| Greška | Kada se javlja | Nasljeđuje i |
| --- | --- | --- |
| `InvalidKeyError` | neispravan, preslab ili pogrešan tip ključa, pogrešna lozinka | `ValueError` |
| `MalformedPackageError` | polja paketa nedostaju, pogrešnog su tipa ili dužine | `ValueError` |
| `UnsupportedVersionError` | nepoznata verzija paketa | `MalformedPackageError` |
| `DecryptionError` | pogrešan primalac ili izmijenjen ciphertext/tag/nonce | — |
| `SignatureVerificationError` | potpis ne odgovara javnom ključu pošiljaoca | — |

`DecryptionError` namjerno ima istu poruku za pogrešnog primaoca i pokvaren
tag, da napadač ne može saznati koja provjera je pala.

### `files`

- `read_document(path)` / `write_document(path, contents, overwrite=False)`
  čitaju i pišu dokument kao bajtove.
- `save_package(path, package, overwrite=False)` / `load_package(path)` čuvaju
  i učitavaju paket kao JSON.
- Svaki upis je atomaran (privremeni fajl pa premještanje), postojeći fajl se
  ne prepisuje bez `overwrite=True`, a novi fajlovi dobijaju dozvole `0600`.
- `serialization.py` pretvara paket u/iz JSON objekta sa poljima `format`,
  `version`, `algorithms` i Base64 binarnim poljima. Nepoznata polja,
  algoritmi i verzije se odbijaju (`MalformedPackageError`,
  `UnsupportedVersionError`).

### `benchmark` i `reports`

`runner.py` definiše mjerenje jedne faze i pokretanje ponovljenog benchmarka.
`BenchmarkResult` čuva veličinu ulaza i uzorke vremena po fazi, umjesto samo
prosjeka. `plots.py` priprema Matplotlib/Seaborn grafikon, a `summary.py`
generiše tekstualni sažetak. Mjerenja treba raditi nad istim ulazom i ključevima
za poredivost, ali ih ne koristiti kao sigurnosni dokaz.

## Testovi

Testovi su u folderu `tests/` i pokreću se komandom `pytest` (sa aktiviranim
virtualnim okruženjem):

- `test_keys.py`: generisanje ključeva, PEM izvoz i učitavanje, sve pogrešne
  kombinacije ključa i lozinke.
- `test_signatures.py`: ispravan potpis, izmijenjen dokument, izmijenjen
  potpis, pogrešan javni ključ.
- `test_hybrid.py`: round-trip za prazan, mali i veći dokument, pogrešan
  primalac, lažni pošiljalac, izmjena svakog polja paketa, nepodržana verzija
  i pogrešne dužine ili tipovi polja.
- `test_serialization.py`: round-trip, neispravan JSON/Base64, nedostajuća i
  nepoznata polja, pogrešni tipovi, nepoznati algoritmi i verzije.
- `test_files.py`: čitanje/pisanje, odbijanje prepisivanja, atomarnost i
  greške upisa.
- `test_integration.py`: slanje i prijem preko fajlova; izmijenjen paket nikad
  ne proizvodi izlazni dokument.
- `test_primitives.py`: zvanični test vektori za AES (FIPS 197) i AES-GCM
  (NIST), Miller-Rabin, OAEP, PSS, DER i PEM.
- `test_reference_compat.py`: naša implementacija daje bajt-identičan AES,
  GCM, CBC i PEM kao biblioteka `cryptography`; ključevi, OAEP i PSS rade u
  oba smjera.

Poređenje brzine sa bibliotekom (nije dio `pytest`-a):

```bash
python tests/speed_comparison.py --size 1MiB --key-size 3072
```

Svako pokretanje, pored ispisa u terminalu, pravi novi izvještaj
`demo-out/results-speed/brzina-<datum-vrijeme>.txt` sa datumom, podacima o
sistemu (OS, broj jezgara, verzija Pythona), veličinom dokumenta i ključa i
cijelom tabelom. `--no-report` to isključuje, a `--workdir` mijenja folder.

## Tok podataka

1. Pošiljalac učita dokument i javni ključ primaoca; koristi svoj privatni ključ
   za potpis.
2. Dokument se potpiše (RSA-PSS/SHA-256), enkriptuje AES-256-GCM-om s
   jednokratnim ključem i nonce-om, a AES ključ se omota javnim ključem
   primaoca (RSA-OAEP/SHA-256).
3. `EncryptedPackage` se serijalizuje u transportni format i šalje; privatni
   ključevi ne putuju s paketom.
4. Primalac dekodira paket, RSA privatnim ključem vraća AES ključ i
   AES-GCM-om dekriptuje/autentikuje sadržaj.
5. Primalac provjerava potpis javnim ključem pošiljaoca. Tek nakon uspješne
   provjere dokument se predaje aplikaciji.
6. Benchmark modul bilježi trajanje svake faze; report modul može prikazati
   uzorke ili agregate na grafikonu i sažetku.

## Aplikacija i prikaz rezultata

Završni projekat treba biti upotrebljiva Python aplikacija, a ne samo skup
izolovanih funkcija. Potrebno je dodati korisnički tok (npr. CLI; GUI se može
izabrati ako to traže projektni uslovi) za odabir dokumenta, šifrovanje za
primaoca, učitavanje/dešifrovanje paketa, provjeru potpisa i pokretanje
benchmarka. Aplikacija treba jasno prikazati uspjeh ili grešku, bez otkrivanja
privatnih ključeva, lozinki ili sadržaja dokumenta u logovima.

Projekat implementira odabrani algoritam/strukturu u Pythonu: hibridni sistem
RSA-OAEP + AES-256-GCM uz RSA-PSS digitalni potpis. Uz funkcionalnu
implementaciju potrebno je demonstrirati tačnost round-tripom i neuspjeh nad
izmijenjenim podacima, prikazati izmjerene rezultate, vizualizovati ih i
analizirati ih. Evaluacija treba obuhvatiti:

- ispravnost algoritma i provjeru integriteta/potpisa;
- efikasnost, kroz ponovljena mjerenja vremena po fazama i veličinama ulaza;
- kvalitet i čitljivost koda;
- tačnost i jasnoću rezultata, grafikona i njihove analize.
