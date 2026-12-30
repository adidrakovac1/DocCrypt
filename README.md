# DocCrypt

DocCrypt je sistem za sigurno slanje dokumenata **hibridnom enkripcijom**
(AES-256-GCM + RSA-OAEP) i **digitalnim potpisom** (RSA-PSS). Sve kriptografske
algoritme smo **implementirali sami**, bez kripto biblioteka: iz standardne
biblioteke koristimo samo `hashlib` (SHA-256, PBKDF2) i `os.urandom` (siguran
izvor slučajnih brojeva iz operativnog sistema).

Ista kriptografija postoji u **tri verzije** — osnovnoj (čisti Python),
bitsliced + paralelnoj (čisti Python) i verziji sa vlastitim C kodom — koje daju
bajt-identične rezultate, a razlikuju se po brzini. Biblioteka `cryptography`
(OpenSSL) služi samo kao referenca u testovima i mjerenjima.

## Status

| Dio | Stanje |
| --- | --- |
| Kriptografija (`crypto/`) | ✅ Vlastita implementacija, tri verzije, testirano |
| Fajlovi i serijalizacija (`files/`) | ✅ Implementirano i testirano |
| Demo u terminalu (`doccrypt-demo`) | ✅ Slanje/prijem, 9 napada, poređenje verzija, izvještaj |
| Testovi (`tests/`) | ✅ 498 testova, svi prolaze |
| Benchmark i izvještaji (`benchmark/`, `reports/`) | ✅ `doccrypt-benchmark`: šest faza i hibrid po veličini, sve verzije + OpenSSL, CSV, izvještaj, grafikoni |
| Desktop aplikacija (`doccrypt-app`) | ✅ Početni prozor, prozori uređaja i napadača (Eve) unutar jedne aplikacije, slanje između računara, provjera otisaka ključeva |
| Pisani rad (`izvjestaj/`) | ✅ Napisan (LaTeX, ACM šablon `acmart`), za pregled autora |

Detaljan spisak urađenog i preostalog posla: [`TODO/README.md`](TODO/README.md).
Pisani rad o implementaciji i rezultatima: [`izvjestaj/AdiDrakovac_RijadOkeric.tex`](izvjestaj/AdiDrakovac_RijadOkeric.tex).

## Brzi početak

```bash
git clone <url-repozitorija> doccrypt && cd doccrypt
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"            # gradi i C verziju ako postoji C kompajler
pytest -q                          # 498 testova
doccrypt-demo                      # slanje/prijem, napadi, poređenje verzija
doccrypt-benchmark                 # brzine po fazama i veličinama -> CSV, izvještaj, grafikoni
doccrypt-app                       # desktop aplikacija, početni prozor (treba Tk, vidi Instalacija)
```

Upute po operativnom sistemu su ispod.

## Instalacija

### Šta je potrebno

- **Python 3.11 ili noviji** (testirano na Python 3.15).
- **Git** za kloniranje repozitorija.
- Python paketi se instaliraju automatski kroz `pip`: `matplotlib` (grafikoni
  benchmarka) i `seaborn` (trenutno se ne koristi), a za razvoj `pytest` i
  `cryptography` (samo kao referenca u testovima i benchmarku — aplikacija je ne
  koristi).
- **C kompajler (opcionalno)** za najbržu, C verziju kriptografije. Bez njega
  instalacija i dalje uspije (uz upozorenje), a projekat koristi čisti Python:
  - macOS: `xcode-select --install`
  - Debian/Ubuntu: `sudo apt install build-essential python3-dev`
    (Fedora: `sudo dnf install gcc python3-devel`)
  - Windows: MSVC iz [Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/)
    (radno okruženje „Desktop development with C++”, sa Windows SDK-om); VS Code
    nije dovoljan jer nema kompajler. Detalji u odjeljku [Windows](#windows-powershell).
- **Tk** za desktop aplikaciju (`tkinter`). Python sa python.org (macOS, Windows)
  ga već ima; inače:
  - macOS (Homebrew): `brew install python-tk@3.15` (verzija kao kod Pythona)
  - Debian/Ubuntu: `sudo apt install python3-tk` (Fedora: `sudo dnf install python3-tkinter`)

  Provjera: `python -c "import tkinter"`. Bez Tk-a sve ostalo radi, samo se
  `doccrypt-app` ne pokreće.

### macOS

```bash
brew install python git            # ili instaler sa python.org
git clone <url-repozitorija> doccrypt
cd doccrypt
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Linux

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install python3 python3-venv python3-pip git
# Fedora:  sudo dnf install python3 python3-pip git
# Arch:    sudo pacman -S python python-pip git

git clone <url-repozitorija> doccrypt
cd doccrypt
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Ako je `python3 --version` stariji od 3.11, instaliraj noviji Python preko
distribucije, `pyenv` ili `uv`.

### Windows (PowerShell)

**1. Python i Git.** Instaliraj Python sa [python.org](https://www.python.org/downloads/windows/)
(označi **„Add python.exe to PATH”**) i [Git for Windows](https://git-scm.com/download/win),
ili preko `winget install Python.Python.3.13 Git.Git`.

**2. C kompajler (opcionalno, za C verziju).** Python na Windowsu je izgrađen sa
MSVC-om, pa i C ekstenzija traži MSVC (MinGW/gcc nije podržan). Ako Visual Studio
nije instaliran, dovoljni su samostalni Build Tools:

```powershell
winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

Ako je Visual Studio već instaliran, u *Visual Studio Installer* → *Modify* dodaj
„Desktop development with C++” (MSVC v143 i Windows 11 SDK). Nakon instalacije
otvori novi terminal.

**3. Projekat.**

```powershell
git clone <url-repozitorija> doccrypt
cd doccrypt
py -0p                              # provjera: koji Python će biti korišten
py -3.13 -m venv .venv
.venv\Scripts\Activate.ps1          # u cmd: .venv\Scripts\activate.bat
pip install -e ".[dev]"
python -c "from doccrypt.crypto.primitives import backend; print(backend.available())"
```

Zadnja komanda treba da ispiše `['python', 'bitsliced', 'c']`. Ako `'c'` nedostaje,
gradnja C verzije nije uspjela, ali instalacija to prijavljuje samo kao upozorenje.
Grešku pokazuje `pip install -e . -v`:

- `Microsoft Visual C++ 14.0 or greater is required`: nema MSVC-a (korak 2) ili
  terminal nije ponovo otvoren nakon instalacije.
- `Cannot open include file: 'Python.h'`, a Python pri pokretanju ispisuje
  `Could not find platform independent libraries <prefix>`: Python instalacija je
  oštećena (npr. `python.exe` i `Lib`/`include` su u različitim folderima). Ponovo
  instaliraj Python sa python.org ili napravi venv preko `uv` (ispod), obriši
  `.venv` i ponovi korak 3.

Ako PowerShell odbije aktivaciju, jednom pokreni
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. Ako se `.venv` ne može
obrisati jer je `python.exe` zauzet, zatvori editor (npr. VS Code) koji ga koristi.

### Alternativa: `uv` (sve platforme)

```bash
uv venv
uv pip install -e ".[dev]"
```

`uv` sam preuzima ispravan Python sa zaglavljima, pa zaobilazi oštećenu sistemsku
instalaciju. Na Windowsu je tada najsigurnije:
`uv venv --python 3.13 --python-preference only-managed .venv`.

### Provjera instalacije

```bash
pytest -q
python -c "from doccrypt.crypto.primitives import backend; print(backend.available(), backend.current())"
```

Svi testovi treba da prođu (498; bez C kompajlera 474 prođe, a 23 testa za C
verziju se preskaču; bez ekrana, npr. na serveru, preskaču se i 5 testova prozora). Druga komanda ispisuje dostupne verzije i aktivnu, npr.
`['python', 'bitsliced', 'c'] c`. Ako se mijenja `_cfast.c`, ponovo pokreni
`pip install -e .`. Na Windowsu se još 2 testa POSIX dozvola fajlova preskaču
(496 prođe sa C kompajlerom, 472 bez njega).

### Pisani rad u PDF (`izvjestaj/`, opcionalno)

Za kod ne treba, samo za prevođenje rada iz LaTeX-a u PDF. Klasa `acmart.cls` i
stil `ACM-Reference-Format.bst` su već u folderu; potrebna je LaTeX distribucija
sa `pdflatex`, `bibtex` i `latexmk`:

- **macOS:** [MacTeX](https://tug.org/mactex/) (~5 GB) ili
  `brew install --cask mactex-no-gui`. Nakon instalacije otvoriti novi terminal
  (komande su u `/Library/TeX/texbin`).
- **Windows:** [MiKTeX](https://miktex.org/download) (pri instalaciji uključiti
  automatsko instaliranje paketa koji nedostaju) i [Strawberry Perl](https://strawberryperl.com/),
  jer je `latexmk` Perl skripta. Alternativa je [TeX Live](https://tug.org/texlive/windows.html),
  koji već ima Perl.
- **Linux:** `sudo apt install texlive-full` ili manje:
  `sudo apt install texlive-latex-extra texlive-fonts-extra texlive-bibtex-extra texlive-lang-european latexmk`
  (Fedora: `sudo dnf install texlive-scheme-full latexmk`).
- **Bez instalacije:** [Overleaf](https://www.overleaf.com), upload cijelog
  foldera `izvjestaj/`.

```bash
cd izvjestaj
latexmk -pdf AdiDrakovac_RijadOkeric.tex   # -> AdiDrakovac_RijadOkeric.pdf
latexmk -c                             # briše pomoćne fajlove
```

Pomoćni fajlovi i PDF nisu u gitu (`izvjestaj/.gitignore`).

## Kako radi (protokol)

```text
Pošiljalac (Alice)                                   Primalac (Bob)
  dokument ──► RSA-PSS potpis (Alice privatni)
  dokument ──► AES-256-GCM (novi ključ K, nonce) ──► ciphertext + tag
  K ─────────► RSA-OAEP (Bob javni) ───────────────► omotani ključ
                         paket (JSON) ──────────────►  1. provjera verzije/strukture
                                                       2. RSA-OAEP odmotaj K
                                                       3. AES-GCM provjeri tag, dešifruj
                                                       4. provjeri potpis (Alice javni)
                                                       → dokument tek ako sve prođe
```

- Za svaki dokument se pravi **novi AES-256 ključ i 96-bitni nonce**; 128-bitni
  GCM tag štiti integritet šifrovanog sadržaja.
- AES ključ se za primaoca omotava **RSA-OAEP/SHA-256**, a originalni bajtovi
  dokumenta se potpisuju **RSA-PSS/SHA-256** (salt 32 B).
- Verzija paketa i nazivi algoritama ulaze u AES-GCM kao **associated data**
  (`doccrypt/v1/AES-256-GCM+RSA-OAEP-SHA256+RSA-PSS-SHA256`), pa su i metapodaci
  zaštićeni.
- Primalac provjerava redom: strukturu i verziju → odmotavanje ključa → GCM tag →
  potpis. **Dokument se vraća tek kad sve provjere prođu.** Pogrešan primalac i
  pokvaren tag daju istu grešku sa istom porukom, da napadač ne može saznati koja
  provjera je pala.
- RSA ključevi su podrazumijevano 3072 bita; ispod 2048 se odbijaju (2048 je
  dozvoljen radi brzine testova). Privatni ključevi ne putuju uz paket, a za
  čuvanje se šifruju lozinkom (PBES2).

### Format paketa

```json
{
  "format": "doccrypt-package",
  "version": 1,
  "algorithms": {"encryption": "AES-256-GCM", "key_wrap": "RSA-OAEP-SHA256",
                 "signature": "RSA-PSS-SHA256"},
  "encrypted_key": "<Base64>", "nonce": "<Base64>", "ciphertext": "<Base64>",
  "tag": "<Base64>", "signature": "<Base64>"
}
```

Učitavanje je strogo: nedostajuća ili nepoznata polja, drugi format, nepoznati
algoritmi, druga verzija, neispravan Base64, pogrešne dužine noncea/taga,
duplirani JSON ključevi i fajlovi veći od 256 MiB se odbijaju.

## Tri verzije implementacije

| | **1. Osnovna** (`python`) | **2. Bitsliced** (`bitsliced`) | **3. C** (`c`) |
| --- | --- | --- | --- |
| Jezik | čisti Python | čisti Python | vlastiti C kod + Python |
| AES | T-tabele, blok po blok | bitsliced: svi blokovi odjednom | T-tabele u C petlji |
| RSA stepenovanje | Pythonov `pow` | Pythonov `pow` | vlastiti Montgomery (C) |
| Paralelizam | ne | AES-GCM po dijelovima, potpis uporedo, prosti brojevi na svim jezgrima | AES-GCM po dijelovima u C nitima, potpis uporedo, CRT polovine u 2 niti, prosti brojevi na svim jezgrima |
| Potreban kompajler | ne | ne | da |
| Podrazumijevana | — | ako C nije izgrađen | ako je C izgrađen |

Verzija se bira varijablom `DOCCRYPT_BACKEND=python|bitsliced|c`, opcijom
`doccrypt-demo --backend …` ili u kodu sa `backend.use("…")`. Sve verzije daju
**bajt-identične** rezultate i paket jedne verzije se dešifruje svakom drugom.

- **Osnovna:** AES (FIPS 197) sa S-boxom koji se računa iz aritmetike GF(2⁸) i
  T-tabelama; GCM sa GHASH tabelama po ključu; RSA preko Pythonovog `pow`.
- **Bitsliced:** stanje svih blokova se čuva kao 128 "bit-ravni" (Python cijeli
  brojevi), pa je svaka XOR/AND operacija jedan C poziv nad svim blokovima.
  S-box je logičko kolo od 132 operacije (Boyar–Peralta), ShiftRows je samo
  preimenovanje, ulazni brojači se grade aritmetički — ~14× brže u jednom
  procesu. Dokumenti od 128 KiB i više se dijele na sva jezgra (GHASH dijelova
  se spaja kao `Y = Y·Hᵐ ⊕ G`, pa je tag identičan), a potpis se računa
  istovremeno sa enkripcijom. `DOCCRYPT_WORKERS=1` isključuje paralelni rad.
- **C:** `primitives/_cfast.c` (samo C standardna biblioteka i Python C API):
  AES-GCM i Montgomery modularno stepenovanje (CIOS, 64-bitne riječi, 5-bitni
  prozor). Funkcije oslobađaju GIL, pa se dvije CRT polovine RSA računaju u
  dvije niti. AES-GCM dijeli dokument na dijelove od 1 MiB koje obrađuje više
  niti u C-u (POSIX niti na macOS-u/Linuxu, Win32 niti na Windowsu; GHASH
  dijelova se spaja kao kod bitsliced verzije), a potpis se za to vrijeme računa
  u drugoj niti. Gradi se automatski sa `pip install -e .`.

### Brzine

#### Mjerni uslovi

| | |
| --- | --- |
| Računar | MacBook Air (Mac16,13) |
| Procesor | Apple M4, 10 jezgara (4 brza + 6 štedljivih) |
| RAM | 16 GB |
| Disk | 256 GB SSD |
| Operativni sistem | macOS 27.2.1 |
| Python | 3.15.2 |
| C kompajler | Apple clang 21.0.0 (`-O3`) |

Izmjereno skriptom [`docs/benchmark/mjerenja.py`](docs/benchmark/mjerenja.py),
koja koristi iste funkcije kao `doccrypt-benchmark` i između mjerenja pravi pauze
za hlađenje (medijana od 5 mjerenja po fazi; osnovna verzija iznad 1 MiB 1
mjerenje, a za 1 GiB nije mjerena jer bi trajala ~12 min). Laptop je bio na
punjaču, bez štednog režima (Low Power Mode), u kojem su vremena oko dva puta
duža; uslovi su u [`docs/benchmark/uslovi.txt`](docs/benchmark/uslovi.txt). Sva mjerenja su u
[`docs/benchmark/samples.csv`](docs/benchmark/samples.csv), a pun izvještaj sa
rasponom p10–p90 u [`docs/benchmark/summary.txt`](docs/benchmark/summary.txt).

#### Hibridna enkripcija i dekripcija po veličini dokumenta

![Hibridna enkripcija i dekripcija po veličini dokumenta, sve verzije](docs/benchmark/hybrid.png)

| Veličina | 1. Osnovna | 2. Bitsliced | 3. C | Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| 1 KiB | 17,7 / 17,3 ms | 17,4 / 17,3 ms | 2,5 / 2,5 ms | 0,96 / 0,92 ms |
| 1 MiB | 685 / 685 ms | 26,5 / 41,8 ms | 3,5 / 5,9 ms | 1,4 / 1,4 ms |
| 10 MiB | 6,73 / 6,74 s | 177 / 184 ms | 7,5 / 11,8 ms | 5,1 / 5,0 ms |
| 100 MiB | 67,5 / 67,5 s | 1,91 / 1,82 s | 57 / 87 ms | 43 / 43 ms |
| 1 GiB | nije mjereno | 27,1 / 29,5 s | 0,61 / 0,91 s | 0,44 / 0,45 s |

Vrijednosti su enkripcija / dekripcija. Biblioteka nema hibridnu funkciju, pa je
njen hibrid zbir AES-GCM + RSA-OAEP + RSA-PSS jedno za drugim.

- **Mali dokumenti (1 KiB):** vrijeme određuje RSA (potpis i odmotavanje ključa),
  pa su osnovna i bitsliced verzija iste (~17 ms), a C je ~7× brži (2,5 ms).
- **Veliki dokumenti:** vrijeme određuju AES-GCM i SHA-256. Hibridna enkripcija
  C verzije je od 100 MiB samo ~1,3–1,4× sporija od biblioteke (57 naspram 43 ms;
  1 GiB 0,61 naspram 0,44 s), jer se potpis računa istovremeno sa šifrovanjem.
  Dekripcija je ~2× sporija (1 GiB 0,91 s), jer se potpis kod nas provjerava tek
  nakon taga, pa SHA-256 ide poslije AES-GCM-a.
- **Bitsliced** je na 1 MiB 16–26× brži od osnovne verzije (dekripcija manje,
  jer potpis ne ide uporedo), ali na 1 GiB ~44× sporiji od C-a (27,1 naspram
  0,61 s). Od 100 MiB do 1 GiB mu AES-GCM raste 12,6× umjesto 10,24×,
  vjerovatno zbog zagrijavanja (nije mjereno).

#### Sve faze po veličini dokumenta

![Vrijeme svake faze po veličini dokumenta, sve verzije](docs/benchmark/phases.png)

- **RSA-OAEP omotavanje i odmotavanje** ne zavise od veličine dokumenta (uvijek
  32 bajta ključa): C ~0,2 / 2,2 ms, Pythonov `pow` ~0,3 / 16 ms.
- **RSA-PSS potpis i provjera** na velikim dokumentima traju isto u svim
  verzijama (1 GiB ~0,32–0,35 s), jer ih određuje SHA-256 iz `hashlib`; RSA dio
  postaje zanemariv.
- **AES-256-GCM** je jedina faza gdje se verzije razlikuju za redove veličine:
  za 1 GiB osnovna ~12 min (procjena), bitsliced 21,4 s, C 0,54 s (~2 GB/s),
  OpenSSL 0,12 s. Preostala razlika C ↔ OpenSSL (~4–5×) dolazi od AES instrukcija
  procesora koje OpenSSL koristi, a mi algoritam namjerno računamo sami.
- Traka p10–p90 je uska osim kod 1 GiB, gdje pojedina mjerenja odskaču (npr.
  AES-GCM dekripcija kod OpenSSL-a 0,12–0,34 s).

#### Operacije za 1 MiB

| Operacija | 1. Osnovna | 2. Bitsliced | 3. C | Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| Generisanje RSA ključa | 1,09 s | 396 ms | 84 ms | 61 ms |
| RSA-PSS potpis | 15,7 ms | 16,1 ms | 2,5 ms | 1,2 ms |
| AES-256-GCM enkripcija | 663 ms | 25,0 ms | 3,3 ms | 0,11 ms |
| RSA-OAEP omotavanje | 0,27 ms | 0,27 ms | 0,19 ms | 0,02 ms |
| RSA-OAEP odmotavanje | 15,7 ms | 16,4 ms | 2,2 ms | 0,9 ms |
| AES-256-GCM dekripcija | 666 ms | 24,7 ms | 3,3 ms | 0,11 ms |
| RSA-PSS provjera | 0,61 ms | 0,61 ms | 0,49 ms | 0,32 ms |
| **Hibridna enkripcija** | **685 ms** | **26,5 ms** | **3,5 ms** | **1,4 ms** |
| **Hibridna dekripcija** | **685 ms** | **41,8 ms** | **5,9 ms** | **1,4 ms** |
| **Ubrzanje vs. osnovna** (enk + dek) | 1× | **~20×** | **~145×** | ~507× |

C verzija je ukupno ~3,5× sporija od OpenSSL-a, a kod RSA ~2,4×. Generisanje
ključa jako varira od pokretanja do pokretanja (zavisi od toga koliko brzo se
nađe prost broj).

#### Poređenje sa literaturom

Naša najbolja verzija (3. C) u odnosu na rezultate iz radova u `literature/`.
Uređaji se razlikuju, pa je poređenje okvirno; mjereno je sa istom veličinom
ključa i dokumenta kao u radu.

**Ahialey et al. 2025** — isti algoritmi i tačna vremena za četiri veličine,
pa je ovo glavno poređenje:

![Hibridna enkripcija i dekripcija: Ahialey et al. 2025 i DocCrypt (3. C) za iste veličine fajlova](docs/benchmark/literatura/literature-ahialey.png)

**Murad i Rahouma 2021** — AES-RSA za 500 MB traje 3,77 / 3,50 s (tabele
ispod slika 2 i 3 u radu). Grafikon prikazuje broj iz teksta, ~8 s za dvostruki AES:

![Enkripcija ~500 MB: Murad i Rahouma 2021 i DocCrypt (3. C)](docs/benchmark/literatura/literature-murad.png)

**Sinha 2026** — kratke poruke sa RSA-2048; rad daje prosjek po operaciji (za
RSA raspon 5–50 ms), a mi medijanu za dokument od 1 KiB. Zbog log skale su
vrijednosti tačke, a ne stupci:

![Kratke poruke, RSA-2048: Sinha 2026 i DocCrypt (3. C) po operacijama](docs/benchmark/literatura/literature-sinha.png)

Svi brojevi zajedno:

| Rad | Postavka u radu | Veličina | Rezultat u radu (enk / dek) | DocCrypt, 3. C (enk / dek) |
| --- | --- | --- | --- | --- |
| Ahialey et al., *Cureus J. Comput. Sci.* 2025, model RSA-AES | RSA-3072 + AES-256-GCM, Python 3.11.4, Intel i7-6600U 2,6 GHz, 8 GB, prosjek 100 mjerenja | 251,29 MB | 0,7052 / 0,7084 s | 0,14 / 0,21 s |
| | | 503,61 MB | 1,7151 / 1,6326 s | 0,28 / 0,42 s |
| | | 751,04 MB | 2,3526 / 2,2315 s | 0,42 / 0,63 s |
| | | 1003,99 MB | 3,4216 / 2,8129 s (~293–357 MB/s) | 0,59 / 0,85 s (~1170–1700 MB/s) |
| Murad i Rahouma, *Procedia Comput. Sci.* 194, 2021, model AES-RSA | AES + RSA (veličina ključa nije navedena), Python 3.9, Intel i7 2,59 GHz, 8 GB, 100 mjerenja | 100–500 MB | 3,768 / 3,502 s za 500 MB; dvostruki AES-RSA ~8 s | 0,28 / 0,42 s za 503,61 MB (RSA-3072, jednostruki AES) |
| Sinha, *TIJER* 13(4), 2026, poruke | RSA-2048 OAEP + AES-256-GCM + RSA-PSS, Flask web aplikacija | kratke poruke | AES ~0,1 ms, RSA 5–50 ms, potpis ~10 ms | 1 KiB, RSA-2048: 0,91 / 0,90 ms ukupno (AES + OAEP + PSS) |

Medijana od 9 mjerenja. Izvještaji i sva mjerenja su u
[`docs/benchmark/literatura/`](docs/benchmark/literatura/).

**Tumačenje:**

- **Ahialey et al. 2025** (najuporedivije): naša C verzija je na sve četiri
  veličine brža, ~5,1–6,1× pri enkripciji i ~3,3–3,9× pri dekripciji. Posao je
  uporediv: njihov model RSA-AES radi hash SHA3-256, RSA omotavanje i AES-GCM, a
  naš SHA-256 sa RSA-PSS potpisom, RSA omotavanje i AES-GCM (jedna RSA operacija
  više). Prednost je manja kod dekripcije jer mi potpis provjeravamo tek nakon
  GCM taga, pa SHA-256 ne ide uporedo sa AES-om.
- **Murad i Rahouma 2021**: sa jednostrukim AES-om 3,77 s naspram 0,28 s za
  ~500 MB (~13,4×). Veličinu ključa i način rada ne navode, pa je ovo samo gruba
  orijentacija.
- **Sinha 2026**: za kratke poruke sa RSA-2048 smo brži u svakoj operaciji: AES
  0,03 naspram ~0,1 ms, RSA privatna operacija 0,8 ms naspram 5–50 ms i potpis
  0,8 naspram ~10 ms; cijeli hibridni korak traje ~0,9 ms.
- **Propusnost** (veličina fajla / vrijeme, MB/s) sažima isto za velike
  fajlove: DocCrypt ~1700–1800 MB/s pri enkripciji i ~1170–1210 MB/s pri
  dekripciji, Ahialey et al. ~290–360 MB/s, Murad i Rahouma ~133 MB/s.
- **Ograničenje:** radovi su mjereni na drugim računarima (npr. Intel
  i7-6600U iz 2015), a mi na Apple M4, pa dio razlike dolazi od procesora, a ne
  od implementacije. Ono što poređenje pokazuje jeste da naša implementacija,
  napisana bez kripto biblioteka, postiže brzinu istog reda veličine ili bolju od
  objavljenih hibridnih sistema u Pythonu.

Komande (veličine iz rada su u bajtovima, jer su u MB, ne MiB):

```bash
# Ahialey et al. i Murad i Rahouma
doccrypt-benchmark --backends c --no-reference --repeat 9 --sizes 251290000,503610000,751040000,1003990000
# Sinha
doccrypt-benchmark --backends c --no-reference --repeat 9 --key-size 2048 --sizes 1KiB
```

Paket veći od 256 MiB demo ne može sačuvati u fajl (limit u `files/manager.py`),
ali benchmark mjeri u memoriji i nema taj limit.

## Demo u terminalu

```bash
doccrypt-demo                              # ili: python -m doccrypt.demo
doccrypt-demo --size 5MiB --key-size 4096  # veći dokument i ključ (default 1MiB, 3072)
doccrypt-demo --backend bitsliced          # glavni tok sa određenom verzijom
doccrypt-demo --no-compare                 # bez poređenja verzija (brže)
doccrypt-demo --workdir drugi-folder       # drugi radni folder (default demo-out)
doccrypt-demo --no-report                  # bez .txt izvještaja
```

Šta demo radi:

1. generiše RSA ključeve za Alice (pošiljalac), Boba (primalac) i Eve (napadač);
   Bobov privatni ključ se čuva šifrovan lozinkom i ponovo učitava;
2. pravi lažni dokument od nasumičnih bajtova;
3. Alice potpisuje, šifruje i čuva paket; Bob ga učitava, dešifruje, provjerava
   potpis i poredi SHA-256 sa originalom;
4. mjeri **sve tri verzije i biblioteku** na istim ključevima i dokumentu i
   provjerava da biblioteka prihvata paket naše implementacije;
5. pokreće **9 napada** — izmijenjen ciphertext, tag, nonce, omotani ključ i
   potpis; nepodržana verzija; nepoznat algoritam; Eve dešifruje Bobov paket;
   Eve se predstavlja kao Alice. Svi moraju biti odbijeni bez izlaznog fajla.

Primjer cijelog ispisa (1 MiB, RSA-3072, sve tri verzije) je u
[`docs/demo/izlaz.txt`](docs/demo/izlaz.txt).

Fajlovi simulacije idu u `demo-out/`, a svako pokretanje pravi izvještaj
`demo-out/results/rezultat-<datum-vrijeme>.txt` (veličina dokumenta, protokoli,
vremena, poređenje verzija, ishod napada). Sadržaj dokumenta, privatni ključevi i
lozinke se nigdje ne ispisuju — samo SHA-256 otisak.

## Desktop aplikacija (`doccrypt-app`)

> Ilustrovano uputstvo (šta radi svaka opcija, sa označenim snimcima ekrana):
> [`docs/app/DocCrypt-uputstvo-aplikacija.pdf`](docs/app/DocCrypt-uputstvo-aplikacija.pdf).

Slanje dokumenata između računara u lokalnoj mreži, sa grafičkim interfejsom
(Tkinter). Sve je jedna aplikacija: `doccrypt-app` otvara **početni prozor**, a
iz njega se otvaraju prozori uređaja (Alice, Bob, …) i, u načinu sa napadačem,
prozor Eve. Prozori su unutar iste aplikacije, ali se ponašaju kao odvojeni
računari (svaki ima svoj ključ, port i folder). Ista aplikacija radi i na više
računara u istoj mreži.

**Početni prozor:**

- **Način rada**: *bez napadača* (samo uređaji) ili *sa napadačem* (dozvoljen i
  prozor Eve). Prelazak na način bez napadača zatvara otvorene prozore Eve.
- **Verzija implementacije** (`python`, `bitsliced`, `c`), jedna za cijelu
  aplikaciju; isti izbor postoji i u svakom prozoru uređaja.
- **Brzi start**: „Alice i Bob“ ili „Alice, Bob i Eve“.
- **Novi prozor**: uloga (uređaj ili Eve), ime, veličina RSA ključa i osnovni
  folder (**Odaberi…**).
  Predloženo ime je prvo slobodno (Alice, Bob, Carol, Dave, pa „Uređaj N“), a
  može se upisati bilo koje, do 64 znaka; dva otvorena prozora ne mogu imati
  isto ime.
- **Otvoreni prozori**: ime, uloga, TCP port i folder; „Prikaži“, „Zatvori“ i
  „Otvori folder“.
- Meni **Prozor** (novi uređaj `Cmd/Ctrl+N`, nova Eve, početni prozor) i meni
  **Pomoć → Komande i opcije** sa spiskom svih komandi.

**Komande** (sve je dostupno i u početnom prozoru; opcije su samo prečica):

```bash
doccrypt-app                         # početni prozor, bez napadača
doccrypt-app --eve                   # način sa napadačem + odmah otvoren prozor Eve
doccrypt-app --name Alice            # odmah otvori uređaj „Alice“
doccrypt-app --name Alice --name Bob # više uređaja odjednom
doccrypt-app --demo                  # odmah otvori Alice i Bob
doccrypt-app --demo --eve            # odmah otvori Alice, Bob i Eve
doccrypt-app --key-size 4096         # RSA ključ za nove prozore (2048–16384, paran)
doccrypt-app --backend python        # verzija implementacije (default: najbrža dostupna)
doccrypt-app --port 47801            # TCP port prvog uređaja (zauzet -> slobodan)
doccrypt-app --data-dir FOLDER       # osnovni folder; svaki prozor koristi FOLDER/<ime>
doccrypt-app --relay HOST:PORT       # adresa relej servera (default 127.0.0.1:47900)
doccrypt-app --relay-server          # odmah pokreni relej server u aplikaciji
doccrypt-relay [--port 47900]        # samo relej server, bez prozora (npr. na serveru)
doccrypt-app -h                      # spisak opcija
python -m doccrypt.app ...           # isto, bez instalirane komande
```

Prvi uređaj dobija port 47801, ostali slobodan port. Uređaj čuva primljene
dokumente u `<folder>/<ime>/primljeno/`, a Eve dešifrovane u
`<folder>/<ime>/ukradeno/`; osnovni folder je `~/DocCrypt` (ili
`DOCCRYPT_APP_DIR`, odnosno `--data-dir`). Folder se bira i u aplikaciji: osnovni
na početnom prozoru (**Folder: Odaberi…**), a za pojedini prozor u meniju
**Folder ▾ → Promijeni folder primljenih…** (Eve: **Folder ukradenih ▾**).
Aplikacija provjerava da se u izabrani folder može pisati.

**Na više računara**: na svakom računaru pokreni `doccrypt-app` i otvori jedan
uređaj (npr. `doccrypt-app --name Bob`), a na računaru napadača
`doccrypt-app --eve`. Uređaji se sami pronađu u lokalnoj mreži.

**Preko interneta (relej server)**: kad uređaji nisu u istoj mreži (npr. kod
kuće i na fakultetu), router ne pušta dolazne veze. Tada se oba uređaja spoje
**prema van** na isti relej server:

1. Na računaru koji oba vide pokreni `doccrypt-relay` (ili na početnom prozoru
   **Pokreni server ovdje**); server sluša na TCP portu 47900.
2. U prozoru uređaja, kartica **Preko servera (relej)**: upiši adresu servera,
   klikni **Nova soba** i javi kod sobe (npr. `47-sunce-most`) drugoj strani.
3. Obje strane kliknu **Spoji preko servera** sa istim kodom; server ih upari.
4. Dalje je sve isto kao u lokalnoj mreži: poređenje otisaka naglas, slanje,
   4 provjere kod primaoca.

Server samo prosljeđuje bajtove: vidi IP adrese, vrijeme i veličine, ali ne i
sadržaj ni ime dokumenta. Izmjenu koju napravi server primalac odbija, isto kao
Evinu (test `test_dishonest_relay_cannot_change_documents`). Zlonamjeran server
bi mogao pokušati zamjenu ključeva; to otkriva poređenje otisaka. Da bi server
bio dostupan sa interneta, treba javni server (npr. besplatni Oracle Cloud
Always Free) ili prosljeđivanje porta na routeru. Soba čeka drugu stranu do 10
minuta (**Otkaži čekanje** prekida ranije).

Ako spajanje javi **timed out**, adresa servera nije dostupna sa tog računara:

- **Promijenjena mreža**: adresa u polju „Server“ je ona iz trenutka pokretanja
  servera. Nakon promjene Wi-Fi mreže klikni **Zaustavi server** pa **Pokreni
  server ovdje** (ili upiši novu adresu iz zaglavlja prozora).
- **Privatna adresa**: adrese `192.168.x.x`, `10.x.x.x` i `172.16–31.x.x`
  dostupne su samo unutar iste mreže. Server na laptopu zato ne vidi računar iz
  druge mreže; treba javni server, prosljeđivanje porta 47900 ili VPN mreža
  (npr. Tailscale, adresa `100.x.y.z`).
- **Firewall**: na računaru sa serverom dozvoli dolazne veze za Python.

**Connection refused** znači da server na toj adresi ne radi ili je port pogrešan.

**Najlakše između različitih mreža: VPN (Tailscale).** Bez servera i bez
izmjena u kodu; besplatno za ličnu, nekomercijalnu upotrebu:

1. Oba računara instaliraju Tailscale (<https://tailscale.com/download>) i
   prijave se. Ti pozoveš druga u svoju mrežu (admin konzola → **Users → Invite
   users**) ili on podijeli svoj računar sa tobom.
2. Svaki računar dobije adresu tipa `100.x.y.z` (piše u Tailscale aplikaciji;
   na macOS-u i `tailscale ip -4`). Računari se tada vide kao da su u istoj mreži.
3. U DocCryptu, kartica **Lokalna mreža**: drugov uređaj se sam pojavi na
   listi. Tailscale ne prenosi UDP broadcast, pa aplikacija objavu šalje
   direktno svakom računaru koji `tailscale status` vodi kao dostupan (lista se
   osvježava svakih 10 s). Ako se ne pojavi, upiši adresu i port iz njegovog
   zaglavlja, npr. `100.101.102.103:47801`, i klikni **Ručno**. Podijeljen
   računar (**Share**) prima veze, ali ih ne može otvoriti prema drugoj strani;
   za oba smjera obojica dijele računar ili su u istoj mreži.
4. Dalje sve isto: otisci naglas, slanje, 4 provjere.

Relej server tu nije potreban. Ako ga ipak koristiš, pokreni ga kod sebe i
drug upiše `100.x.y.z:47900` (tvoju Tailscale adresu).

**Prozor uređaja**: kartice **Lokalna mreža** (lista uređaja u mreži i ručni
unos `IP:port`) i **Preko servera (relej)** (server, kod sobe), otisak
vlastitog i tuđeg ključa, potvrda otisaka, slanje jednog ili više dokumenata,
meni **Ključ** (novi ključ RSA-2048/3072/4096/8192, sačuvaj pod lozinkom,
učitaj), meni **Folder** (otvori ili promijeni folder primljenih) i pomičan box s detaljima paketa (klik na red: vremena po fazama, SHA-256). Oba uređaja su ravnopravna: svaki može slati i primati, i oba
istovremeno.

Tok:

1. **Pronalazak**: svaki uređaj u mreži objavljuje (UDP, port 47800) ime, TCP
   port i otisak ključa. Objava ništa ne dokazuje, jer bilo ko može objaviti
   bilo šta. Adresa se može unijeti i ručno (`IP:port`). Preko Tailscale VPN-a objava se šalje i direktno svakom računaru koji `tailscale status` prikazuje, pa se uređaji pronađu i iz različitih mreža.
2. **Spajanje**: TCP veza (default port 47801). Kad se neko spoji, uređaj pita
   korisnika da **prihvati ili odbije** zahtjev; odbijanje može i **utišati** tu
   adresu na 10 minuta (dalji zahtjevi s nje se tiho odbijaju, a bez odgovora
   zahtjev istekne). Tek po prihvatanju obje strane pošalju svoj javni ključ.
3. **Otisci naglas**: korisnici uporede otiske ključeva (prvih 96 bita SHA-256
   javnog ključa) i potvrde ih. Slanje je dozvoljeno tek kad potvrde **obje**
   strane, a paket stigao prije toga se odbija i ne otvara se. Ovo je način na
   koji aplikacija uspostavlja povjerenje u javni ključ.
4. **Slanje**: isti paket kao u demu (potpis + AES-GCM + RSA-OAEP, format paketa
   nepromijenjen). Ime fajla putuje **unutar** šifrovanog i potpisanog dijela,
   pa ga niko u mreži ne vidi niti može promijeniti.
5. **Prijem**: provjere idu redom iz protokola (struktura → OAEP → GCM tag →
   potpis), a dokument se snima tek kad sve prođe. Aplikacija pamti već
   primljene pakete i ponovljen paket (replay) odbija. Pošiljalac dobija
   potvrdu sa ishodom: primljeno, odbijeno, ponovljeno ili nepotvrđeno.

Ključ se pravi pri pokretanju, a meni **Ključ** ga čuva šifrovanog lozinkom
(PBES2) ili učitava postojeći. Prozor i dnevnik prikazuju samo imena, veličine,
vremena i SHA-256 otiske, nikad ključeve, lozinke ni sadržaj dokumenta.

**Eve** (način sa napadačem) se u mreži objavi pod imenom stvarnog uređaja
(polje „Predstavi se kao“), pa se žrtva spoji na nju, a Eve vezu proslijedi
dalje. U prozoru se bira meta, način napada i da li se paketi zadržavaju, pa se
„Postavi zamku“. Napad radi samo ako se pošiljalac spoji baš na Eve. Natpisi prate izabrano ime napadača (npr. „Šta Dadan vidi“); tabela presretnutih paketa i box „Šta … vidi“ su pomični, a klik na paket otvara njegove detalje (smjer, nonce, SHA-256 šifrata, a u MITM-u i dešifrovano ime, otisak i putanja).

Objava ništa ne dokazuje: kad Eve glumi „Boba“, žrtva vidi **dva** reda „Bob“
sa različitim adresama (pravi i Evin), što odaje napad. Opcija **Sakrij metu**
to sakriva: Eve se objavi sa `instance` id-om stvarnog uređaja i emituje češće,
pa se oba reda spoje u **jedan** koji vodi na Eve (pravog Boba nije moguće
ušutkati, pa je to trka koju Eve skoro uvijek dobije). Žrtva tada vidi samo
jednog „Boba“; istina je i dalje tek otisak koji se uporedi nakon spajanja.

Dva načina:

- **Prisluškivanje i izmjena**: prave ključeve prosljeđuje, pa se otisci
  poklapaju. Vidi samo šifrat, veličinu i nonce. Zadržani paket može
  proslijediti, izmijeniti (šifrat, tag, nonce, omotani ključ, potpis, verziju,
  algoritam), zamijeniti svojim dokumentom, odbaciti ili kasnije ponoviti.
  Primalac svaku izmjenu i ponavljanje odbija; odbačen paket pošiljalac vidi po
  tome što nema potvrde.
- **Zamjena ključeva (MITM)**: objema stranama podmetne svoj ključ. Otisci na
  ekranima se tada ne poklapaju sa onim što druga strana pročita naglas. Ako ih
  korisnici ipak potvrde, Eve dešifruje i čuva svaki dokument i ponovo ga šifruje
  pod svojim potpisom, a da niko ne primijeti. Zato se otisci moraju porediti.

Kod je u `src/doccrypt/app/`: `protocol.py` (okviri: 4 bajta dužine + JSON),
`discovery.py` (UDP objave), `peer.py` (uređaj bez interfejsa), `relay.py`
(relej server), `eve.py`
(napadač bez interfejsa) i `gui.py` (prozori).

## Benchmark (`doccrypt-benchmark`)

```bash
doccrypt-benchmark                                       # 1 KiB, 1 MiB, 10 MiB, 100 MiB; sve verzije + OpenSSL
doccrypt-benchmark --sizes 1KiB,1MiB,10MiB,100MiB,1GiB --keygen   # kao tabele u odjeljku Brzine
doccrypt-benchmark --backends c --sizes 251290000,503610000,751040000,1003990000   # veličine iz rada Ahialey et al.
doccrypt-benchmark --backends c --key-size 2048 --sizes 1KiB --repeat 9           # postavka iz rada Sinha
python -m doccrypt.benchmark --help                      # sve opcije
```

Za svaku veličinu dokumenta i svaku verziju (`--backends`, default sve dostupne)
mjeri, na istim ključevima i istom nasumičnom dokumentu:

| Faza | Šta se mjeri |
| --- | --- |
| `sign` | RSA-PSS potpis (SHA-256 cijelog dokumenta + RSA) |
| `aes_encrypt` | AES-256-GCM enkripcija |
| `rsa_wrap` | RSA-OAEP omotavanje AES ključa |
| `rsa_unwrap` | RSA-OAEP odmotavanje |
| `aes_decrypt` | AES-256-GCM dekripcija sa provjerom taga |
| `verify` | provjera RSA-PSS potpisa |
| `hybrid_encrypt`, `hybrid_decrypt` | cijeli javni API (`encrypt_document_hybrid` / `decrypt_document_hybrid`); enkripcija računa potpis uporedo sa AES-GCM-om, pa je kraća od zbira faza |
| `rsa_keygen` (`--keygen`) | generisanje RSA ključa; ne zavisi od veličine dokumenta |

Biblioteka `cryptography` (OpenSSL) mjeri iste faze kao referenca ako je
instalirana (`pip install -e ".[dev]"`); `--no-reference` je isključuje. Ona nema
hibridnu funkciju, pa je njen hibrid AES-GCM + OAEP + PSS jedno za drugim.
Prije prve faze ista operacija se ponavlja 0,3 s bez bilježenja, da procesor
dostigne punu brzinu. Svaka faza se mjeri `--repeat` puta (default 5); osnovna verzija iznad 1 MiB
jednom, a iznad `--max-python-size` (default 100 MiB) se preskače (oko 0,7 s po
MiB). Veličine se zadaju kao `1KiB`, `10MiB`, `1GiB` ili u bajtovima.

Svako pokretanje pravi novi folder `demo-out/benchmark/<datum-vrijeme>/`
(`--workdir` mijenja `demo-out`):

| Fajl | Sadržaj |
| --- | --- |
| `samples.csv` | svako pojedinačno mjerenje: verzija, ključ, veličina, faza, redni broj, sekunde |
| `summary.txt` | sistem i postavke, pa za svaku veličinu tabela medijana i tabela p10–p90 po fazi i verziji |
| `hybrid.png`  | hibridna enkripcija i dekripcija u odnosu na veličinu dokumenta |
| `phases.png`  | svih šest faza i dva hibrida, jedan panel po fazi |
| `literature-ahialey.png`, `literature-murad.png`, `literature-sinha.png` | samo ako je mjerena postavka iz rada (veličine iz rada Ahialey et al.; za Sinha 1 KiB sa RSA-2048): naša najbolja verzija prema vremenima iz radova |

Grafikoni imaju log skale na obje ose, liniju za medijanu i traku za raspon
p10–p90. Svaka verzija ima svoju boju (paleta provjerena za daltonizam) i svoj
oblik markera, pa se čitaju i u crno-bijeloj štampi; PDF verzija je vektorska,
za pisani izvještaj. Dokument je od nasumičnih bajtova, a ključevi, lozinke i
sadržaj dokumenta se nigdje ne zapisuju.

Iz koda:

```python
from pathlib import Path

from doccrypt.benchmark import run_benchmark
from doccrypt.reports import plot_hybrid_totals, write_benchmark_summary

results = run_benchmark([1024, 1024**2], implementations=["c"], iterations=5)
write_benchmark_summary(results, Path("out/summary.txt"))
plot_hybrid_totals(results, Path("out/hybrid.png"))
```

### Starije skripte za mjerenje

> [!NOTE]
> `tests/speed_comparison.py` i `tests/size_comparison.py` su nastale prije
> benchmark modula i njima su izmjerene prve tabele. I dalje rade i mogu se
> koristiti, ali `doccrypt-benchmark` mjeri sve što i one (plus svaku fazu
> posebno), čuva sva mjerenja i pravi grafikone, pa je on preporučen način.

```bash
python tests/speed_comparison.py --size 1MiB --key-size 3072 --repeat 5
```

Mjeri svaku operaciju za 1 MiB, za sve dostupne verzije i biblioteku, i pravi
izvještaj `demo-out/results-speed/brzina-<datum-vrijeme>.txt`. `--no-report` to
isključuje.

```bash
python tests/size_comparison.py                                   # 1 KiB, 1 MiB, 10 MiB, 100 MiB, 1 GiB
python tests/size_comparison.py --sizes 1KiB,10MiB --repeat 5     # druge veličine i broj ponavljanja
python tests/size_comparison.py --backends bitsliced,c            # samo neke verzije
python tests/size_comparison.py --key-size 2048                   # drugi RSA ključ
```

Za svaku veličinu i verziju (i biblioteku) samo ispisuje medijanu hibridne
enkripcije / dekripcije, AES-GCM-a i RSA-PSS-a; ništa ne čuva. Osnovna verzija se
preskače iznad 100 MiB (`--max-python-size`).

## Korištenje iz koda

```python
from doccrypt.crypto import (
    decrypt_document_hybrid,
    encrypt_document_hybrid,
    export_key_pem,
    generate_rsa_keypair,
    load_key_pem,
)
from doccrypt.files import load_package, save_package

sender_private, sender_public = generate_rsa_keypair()          # RSA-3072
recipient_private, recipient_public = generate_rsa_keypair()

# Pošiljalac: potpis + šifrovanje za primaoca, paket u fajl
package = encrypt_document_hybrid(b"tajni dokument", recipient_public, sender_private)
save_package("paket.json", package)

# Primalac: učitavanje, dešifrovanje + provjera potpisa
document = decrypt_document_hybrid(load_package("paket.json"), recipient_private, sender_public)
assert document == b"tajni dokument"

# Privatni ključ zaštićen lozinkom (PKCS#8 + PBES2)
pem = export_key_pem(recipient_private, password=b"jaka-lozinka")
same_key = load_key_pem(pem, "private", password=b"jaka-lozinka")

# Izbor verzije implementacije
from doccrypt.crypto.primitives import backend
with backend.use("bitsliced"):
    package = encrypt_document_hybrid(b"...", recipient_public, sender_private)
```

> [!NOTE]
> Paralelni dio (generisanje ključa, `bitsliced` verzija) koristi radne procese.
> Na macOS-u i Windowsu svaki radni proces ponovo učitava glavnu skriptu, pa kod
> u vlastitoj skripti stavi pod `if __name__ == "__main__":`. Kod pokrenut sa
> standardnog ulaza (`python - <<EOF`) ne može pokrenuti radne procese: rezultat
> je i dalje tačan (sve se izračuna u jednom procesu), ali se ispišu poruke o
> greškama radnih procesa. `DOCCRYPT_WORKERS=1` potpuno isključuje radne procese.

## Interfejsi modula

### `crypto` — javni API

- `generate_rsa_keypair(key_size=3072)` — par ključeva; odbija veličine van
  2048–16384 bita.
- `export_key_pem(key, password=None)` — privatni ključ kao PKCS#8 (sa lozinkom:
  PBES2 = PBKDF2-HMAC-SHA256, 600 000 iteracija + AES-256-CBC), javni kao
  SubjectPublicKeyInfo. Format je bajt-identičan OpenSSL-ovom.
- `load_key_pem(pem_data, key_type, password=None)` — učitava ključ očekivanog
  tipa (`"private"`/`"public"`), prihvata i PKCS#1; provjerava da je RSA, da nije
  preslab i da su brojevi konzistentni.
- `encrypt_document_hybrid(document, recipient_public_key, sender_private_key)` →
  `EncryptedPackage`.
- `decrypt_document_hybrid(package, recipient_private_key, sender_public_key)` →
  dokument, samo ako sve provjere prođu.
- `sign_document(...)` / `verify_signature(...)` — RSA-PSS; `verify_signature`
  vraća `False` za neispravan potpis.
- `EncryptedPackage` — verzija, omotani AES ključ, nonce, ciphertext, tag i potpis.

### `crypto.primitives` — naši algoritmi

- `aes` — `AES(key)`: `encrypt_block`, `decrypt_block`, `ctr_keystream`;
  `cbc_encrypt` / `cbc_decrypt` (PKCS#7).
- `gcm` — `gcm_encrypt(key, nonce, data, aad, workers=None)` → `(ciphertext, tag)`,
  `gcm_decrypt(...)` (baca `AuthenticationError`); samo 96-bitni nonce.
- `rsa` — `generate_private_key`, `oaep_encrypt` / `oaep_decrypt`, `pss_sign` /
  `pss_verify`, `is_probable_prime`, `generate_prime`.
- `asn1`, `pem` — strogi DER i PEM.
- `bitslice` — bitsliced AES-CTR (verzija 2).
- `_cfast` — C funkcije `gcm` i `modexp` (verzija 3, opcionalno).
- `backend` — `current()`, `available()`, `use(name)`, `powmod(...)`.
- `_pool` — zajednički pool procesa (`DOCCRYPT_WORKERS`).

### `files`

- `read_document(path)` / `write_document(path, contents, overwrite=False)`.
- `save_package(path, package, overwrite=False)` / `load_package(path)`.
- Upis je atomaran (privremeni fajl → `fsync` → premještanje), postojeći fajl se
  ne prepisuje bez `overwrite=True`, novi fajlovi dobijaju dozvole `0600`.

### Greške (`crypto.errors`)

Sve nasljeđuju `DocCryptError`:

| Greška | Kada se javlja | Nasljeđuje i |
| --- | --- | --- |
| `InvalidKeyError` | neispravan, preslab ili pogrešan tip ključa, pogrešna lozinka | `ValueError` |
| `MalformedPackageError` | polja paketa nedostaju, pogrešnog su tipa ili dužine, nepoznat algoritam | `ValueError` |
| `UnsupportedVersionError` | nepoznata verzija paketa | `MalformedPackageError` |
| `DecryptionError` | pogrešan primalac ili izmijenjen ciphertext/tag/nonce (ista poruka) | — |
| `SignatureVerificationError` | potpis ne odgovara javnom ključu pošiljaoca | — |

I/O problemi (nepostojeći fajl, postojeći fajl bez `overwrite`) su `OSError`.

### `benchmark` i `reports`

| Funkcija | Opis |
| --- | --- |
| `benchmark.warm_up(operation, seconds=0.3)` | ponavlja operaciju bez mjerenja, da procesor dostigne punu brzinu prije prve faze |
| `benchmark.measure_phase(phase, operation, iterations=5)` | izvrši operaciju `iterations` puta; vraća zadnji rezultat i `PhaseTiming` sa svim uzorcima (sekunde) |
| `benchmark.benchmark_document(document, recipient_pub, recipient_priv, sender_priv, sender_pub, iterations=5)` | šest faza + dva hibrida sa trenutnom verzijom (`backend.use(...)`); vraća `BenchmarkResult` |
| `benchmark.benchmark_keygen(key_size, iterations=3)` | generisanje RSA ključa |
| `benchmark.run_benchmark(sizes, implementations=None, key_size=3072, iterations=5, include_reference=True, include_keygen=False, max_python_size=100 MiB, progress=None)` | sve veličine × sve verzije (+ OpenSSL), isti ključevi i dokument |
| `benchmark.reference` | iste faze sa bibliotekom `cryptography`, ako je instalirana (`available()`) |
| `reports.write_benchmark_summary(results, path)` | `.csv` → sva mjerenja; ostalo → tekstualni izvještaj (medijana, p10–p90) |
| `reports.plot_hybrid_totals(results, path)`, `reports.plot_benchmark_results(results, path)` | grafikoni (PNG + vektorski PDF) |
| `reports.plot_literature_comparison(results, path)` | stupci: Ahialey et al. 2025 (`reports.AHIALEY_2025`) prema našoj najboljoj verziji, sa ubrzanjem |
| `reports.plot_murad_comparison(results, path)`, `reports.plot_sinha_comparison(results, path)` | Murad i Rahouma 2021 (~8 s za 500 MB) i Sinha 2026 po operaciji (tačke, log skala) prema našoj najboljoj verziji |
| `reports.phase_stats(samples)` | broj, medijana, p10, p90, prosjek, min, max |

`BenchmarkResult` ima `input_size_bytes`, `iterations`, `phase_timings`,
`implementation` (`python`, `bitsliced`, `c` ili `openssl`) i `key_size`.
Pogrešan broj ponavljanja ili prazna lista veličina daju `ValueError`; greške
kriptografije se prosljeđuju.

## Testovi

`pytest -q` — 498 testova:

| Fajl | Šta provjerava |
| --- | --- |
| `test_keys.py` | generisanje, PEM/PKCS#8/PBES2, pogrešne lozinke, slabi i ne-RSA ključevi, PKCS#1 |
| `test_signatures.py` | ispravan i izmijenjen potpis/dokument, pogrešan ključ |
| `test_hybrid.py` | round-trip, izmjena svakog polja, pogrešan primalac/pošiljalac, verzije, dužine |
| `test_primitives.py` | zvanični test vektori (AES FIPS 197, AES-GCM 13–16), S-box kolo na svih 256 ulaza, bitslicing, paralelni GCM, Miller-Rabin, OAEP, PSS, DER, PEM |
| `test_reference_compat.py` | poređenje sa bibliotekom `cryptography`: AES/GCM/CBC/PEM bajt-identični, ključevi/OAEP/PSS u oba smjera |
| `test_backends.py` | sve tri verzije daju isti rezultat; C `modexp` = Python `pow`; višenitni C AES-GCM preko granica dijelova = OpenSSL za 1–8 niti |
| `test_serialization.py`, `test_files.py` | format paketa, strogo učitavanje, atomaran upis, greške upisa |
| `test_integration.py` | slanje/prijem preko fajlova; izmijenjen paket nikad ne proizvodi izlaz |
| `test_demo.py` | demo prolazi, izvještaj, poređenje verzija, svaka verzija posebno, koraci numerisani bez rupa (i sa `--no-compare`) |
| `test_benchmark.py` | mjerenje faza i ponavljanja, sve verzije i referenca, preskakanje osnovne verzije, statistika (medijana, p10, p90), CSV i izvještaj bez sadržaja dokumenta, grafikoni (PNG + PDF) i poređenje sa literaturom, komanda `doccrypt-benchmark` |
| `test_app_gui.py` | početni prozor: prozori unutar aplikacije, način rada (Eve samo sa napadačem), zajednička verzija implementacije, izabrani folder, spajanje preko releja pokrenutog u aplikaciji, opcije komandne linije |
| `test_relay.py` | relej server: kodovi soba, uparivanje i slanje u oba smjera, različite sobe se ne spajaju, isticanje i otkazivanje čekanja, nepošten server koji mijenja pakete (primalac odbija), zauzet port |
| `test_app.py` | aplikacija bez prozora: okviri protokola i neispravne poruke, objave u mreži i preko Tailscalea, slanje u oba smjera istovremeno, dolazni zahtjev se odobrava, odbija, utišava ili istekne, bez potvrde otisaka nema slanja, druga veza dobija „zauzeto“, svaki Evin napad i replay odbijeni, zamjena ključeva vidljiva u otiscima |

## Struktura projekta

```text
doccrypt/
├── pyproject.toml          # zavisnosti, komande doccrypt-demo i doccrypt-benchmark, pytest
├── setup.py                # opcionalna C ekstenzija (_cfast)
├── README.md
├── TODO/
│   └── README.md           # urađeno i preostali posao
├── src/doccrypt/
│   ├── demo.py             # doccrypt-demo
│   ├── crypto/
│   │   ├── hybrid.py       # protokol i redoslijed provjera
│   │   ├── signatures.py   # RSA-PSS
│   │   ├── keys.py         # ključevi, PEM/PKCS#8/SPKI, PBES2
│   │   ├── models.py       # EncryptedPackage
│   │   ├── errors.py       # hijerarhija grešaka
│   │   └── primitives/     # naši algoritmi
│   │       ├── aes.py      # AES-128/192/256, CTR keystream, CBC
│   │       ├── gcm.py      # AES-GCM, paralelno po dijelovima
│   │       ├── rsa.py      # prosti brojevi, RSA, OAEP, PSS
│   │       ├── asn1.py     # DER
│   │       ├── pem.py      # PEM
│   │       ├── bitslice.py # bitsliced AES-CTR (verzija 2)
│   │       ├── _cfast.c    # vlastiti C kod (verzija 3)
│   │       ├── backend.py  # izbor verzije
│   │       └── _pool.py    # pool procesa
│   ├── app/                # desktop aplikacija (doccrypt-app)
│   │   ├── protocol.py     # okviri poruka, otisak ključa
│   │   ├── discovery.py    # UDP objave u lokalnoj mreži i preko Tailscalea
│   │   ├── peer.py         # uređaj: slanje i prijem, bez interfejsa
│   │   ├── relay.py        # relej server (doccrypt-relay): spaja uređaje iz različitih mreža
│   │   ├── eve.py          # napadač između dva uređaja
│   │   └── gui.py          # Tkinter: početni prozor, uređaj, Eve
│   ├── files/
│   │   ├── manager.py      # čitanje i atomaran upis fajlova i paketa
│   │   └── serialization.py # strogi JSON format paketa
│   ├── benchmark/
│   │   ├── runner.py       # measure_phase, benchmark_document, run_benchmark
│   │   ├── reference.py    # iste faze sa bibliotekom cryptography (OpenSSL)
│   │   ├── models.py       # PhaseTiming, BenchmarkResult, imena faza
│   │   ├── cli.py          # doccrypt-benchmark
│   │   └── __main__.py     # python -m doccrypt.benchmark
│   └── reports/
│       ├── summary.py      # statistika, CSV i tekstualni izvještaj
│       ├── plots.py        # grafikoni (PNG + vektorski PDF)
│       └── literature.py   # rezultati iz radova i grafikoni poređenja
├── literature/             # radovi sa kojima poredimo rezultate (Murad i Rahouma, Ahialey et al., Sinha)
├── upustva-za-pisanje/     # upute za laboratorijske vježbe i izvještaj
├── izvjestaj/              # pisani rad (LaTeX, ACM šablon acmart)
│   ├── AdiDrakovac_RijadOkeric.tex # tekst rada
│   ├── literatura.bib      # literatura (BibTeX)
│   ├── slike/              # slike rada; grafikoni.py ih crta iz docs/benchmark/
│   └── acmart.cls, ACM-Reference-Format.bst # klasa i stil citiranja
├── docs/demo/izlaz.txt     # primjer ispisa doccrypt-demo
├── docs/app/DocCrypt-uputstvo-aplikacija.pdf # ilustrovano uputstvo za aplikaciju
├── docs/benchmark/         # rezultati benchmarka na koje se README poziva
│   ├── hybrid.png          # hibridna enkripcija / dekripcija po veličini
│   ├── phases.png          # sve faze po veličini
│   ├── summary.txt         # medijana i p10–p90 po fazi i verziji
│   ├── samples.csv         # sva pojedinačna mjerenja
│   ├── mjerenja.py         # ponavlja sva mjerenja (~30 min, laptop na punjaču)
│   ├── uslovi.txt          # napajanje i režim rada na početku i kraju mjerenja
│   ├── literatura/         # poređenje sa radovima: literature-*.png, izvještaji i mjerenja
│   └── slozenost/          # RSA po veličini ključa i mikromjerenja za analizu složenosti
└── tests/                  # 498 testova
    ├── conftest.py         # zajednički ključevi i dokument
    ├── test_*.py           # po modulu (vidi odjeljak Testovi)
    ├── test_benchmark.py   # benchmark, izvještaji, grafikoni, komanda
    └── speed_comparison.py, size_comparison.py   # starije skripte za mjerenje
```

Ne ide u git (`.gitignore`): `.venv/`, `demo-out/` (fajlovi i izvještaji dema i
mjerenja), `*.egg-info/`, `build/`, izgrađena C ekstenzija (`*.so`, `*.pyd`) i
materijal za prezentaciju (`*.pptx`, `TODO/PREZENTACIJA.md`), te pomoćni fajlovi i PDF prevođenja rada u `izvjestaj/`
(vlastiti `izvjestaj/.gitignore`).

## Sigurnost i ograničenja

> [!WARNING]
> Implementacija je pisana radi razumijevanja, ispravnosti i poređenja brzine,
> **ne za produkciju**: nijedna verzija (ni C) nije pisana da radi u konstantnom
> vremenu, pa je moguć side-channel napad. Za stvarnu upotrebu koristiti
> provjerenu biblioteku.

- Potpis je posebno polje u paketu i nije šifrovan: neko ko ima javni ključ
  pošiljaoca može provjeriti pretpostavku o sadržaju dokumenta. Rješenje bi bilo
  šifrovati i potpis.
- Paket ne uspostavlja povjerenje u javni ključ pošiljaoca — primalac mora
  unaprijed znati pravi ključ (npr. provjerom otiska ključa van sistema). U
  aplikaciji to je poređenje otisaka naglas; ko ga preskoči, izložen je zamjeni
  ključeva (vidi Eve u odjeljku o aplikaciji).
- Aplikacija ne skriva ko s kim komunicira ni veličinu dokumenta, a veza nema
  vlastito šifrovanje (šifrovan je i potpisan samo paket).
- Izvještaji i ispisi ne sadrže ključeve, lozinke ni sadržaj dokumenta.

## Sljedeći koraci

1. ~~**Desktop aplikacija**~~ — urađeno: `doccrypt-app` (vidi
   [Desktop aplikacija](#desktop-aplikacija-doccrypt-app)). Ostaje prikaz
   benchmark rezultata u aplikaciji.
2. **Analiza rezultata** za predaju: ispravnost algoritma, efikasnost po fazama i
   veličinama ulaza, kvalitet koda i jasnoća grafikona. Piše se kao rad u
   `izvjestaj/` (LaTeX, `AdiDrakovac_RijadOkeric.tex`).
