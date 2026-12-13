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
| Testovi (`tests/`) | ✅ 398 testova, svi prolaze |
| Benchmark i izvještaji (`benchmark/`, `reports/`) | ⏳ Sljedeći korak (postoje samo interfejsi) |
| Desktop aplikacija | ⏳ Sljedeći korak |

Detaljan spisak urađenog i preostalog posla: [`TODO/README.md`](TODO/README.md).
Materijal za prezentaciju: [`TODO/PREZENTACIJA.md`](TODO/PREZENTACIJA.md).

## Brzi početak

```bash
git clone <url-repozitorija> doccrypt && cd doccrypt
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"            # gradi i C verziju ako postoji C kompajler
pytest -q                          # 398 testova
doccrypt-demo                      # slanje/prijem, napadi, poređenje verzija
python tests/speed_comparison.py   # brzine po operacijama
python tests/size_comparison.py    # brzine po veličini dokumenta
```

Upute po operativnom sistemu su ispod.

## Instalacija

### Šta je potrebno

- **Python 3.11 ili noviji** (testirano na Python 3.15).
- **Git** za kloniranje repozitorija.
- Python paketi se instaliraju automatski kroz `pip`: `matplotlib` i `seaborn`
  (za buduće grafikone), a za razvoj `pytest` i `cryptography` (samo kao
  referenca u testovima — aplikacija je ne koristi).
- **C kompajler (opcionalno)** za najbržu, C verziju kriptografije. Bez njega
  instalacija i dalje uspije (uz upozorenje), a projekat koristi čisti Python:
  - macOS: `xcode-select --install`
  - Debian/Ubuntu: `sudo apt install build-essential python3-dev`
    (Fedora: `sudo dnf install gcc python3-devel`)
  - Windows: MSVC iz [Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/)
    (radno okruženje „Desktop development with C++”, sa Windows SDK-om); VS Code
    nije dovoljan jer nema kompajler. Detalji u odjeljku [Windows](#windows-powershell).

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

Svi testovi treba da prođu (398; bez C kompajlera 375 prođe, a 23 testa za C
verziju se preskaču). Druga komanda ispisuje dostupne verzije i aktivnu, npr.
`['python', 'bitsliced', 'c'] c`. Ako se mijenja `_cfast.c`, ponovo pokreni
`pip install -e .`. Na Windowsu se još 2 testa POSIX dozvola fajlova preskaču
(396 prođe sa C kompajlerom, 373 bez njega).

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
| Paralelizam | ne | AES-GCM po dijelovima, potpis uporedo, prosti brojevi na svim jezgrima | CRT polovine u 2 niti, prosti brojevi na svim jezgrima |
| Potreban kompajler | ne | ne | da |
| Podrazumijevana | — | ako C nije izgrađen | ako je C izgrađen |

Verzija se bira varijablom `DOCCRYPT_BACKEND=python|bitsliced|c`, opcijom
`doccrypt-demo --backend …` ili u kodu sa `backend.use("…")`. Sve verzije daju
**bajt-identične** rezultate i paket jedne verzije se dešifruje svakom drugom.

- **Osnovna:** AES (FIPS 197) sa S-boxom koji se računa iz aritmetike GF(2⁸) i
  T-tabelama; GCM sa GHASH tabelama po ključu; RSA preko Pythonovog `pow`.
- **Bitsliced:** stanje svih blokova se čuva kao 128 "bit-ravni" (Python cijeli
  brojevi), pa je svaka XOR/AND operacija jedan C poziv nad svim blokovima.
  S-box je logičko kolo od 113 operacija (Boyar–Peralta), ShiftRows je samo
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

#### Uređaji na kojima je mjereno

| | macOS | Windows |
| --- | --- | --- |
| Računar | MacBook Air (Mac16,13) | Dell Vostro 5625 |
| Procesor | Apple M4, 10 jezgara (4 brza + 6 štedljivih) | AMD Ryzen 7 5825U, 8 jezgara / 16 niti, 2,0 GHz (do 4,5 GHz), L3 16 MB |
| RAM | 16 GB | 16 GB DDR4-3200 (2 × 8 GB) |
| Disk | 256 GB SSD | 512 GB NVMe SSD (SK hynix BC711) |
| Grafika | integrisana (M4) | integrisana AMD Radeon (ne koristi se pri mjerenju) |
| Operativni sistem | macOS 27.2.1 | Windows 11 Pro 26H2 (build 26300) |
| Python | 3.15.2 | 3.13.18 |
| C kompajler | Apple clang 21.0.0 (`-O3`) | MSVC 14.44 (`/O2`) |

<!-- PRIVREMENO: ukloniti cijeli ovaj blok kad se macOS ponovo izmjeri. -->
> ⚠️ **PRIVREMENO: macOS čeka ponovno mjerenje.** Kolona „3. C“ u macOS tabelama
> i macOS kolona u [poređenju sa literaturom](#poređenje-sa-literaturom) izmjerene
> su prije višenitnog AES-GCM-a (jedna nit), pa su zastarjele. Windows tabele su
> izmjerene sa trenutnom, višenitnom verzijom.
>
> Na Macu, u folderu projekta:
>
> ```bash
> git pull
> source .venv/bin/activate
> pip install -e ".[dev]"                     # ponovo gradi C verziju (pthread niti)
> pytest -q                                    # očekivano: 398 passed
> python -c "from doccrypt.crypto.primitives import backend; print(backend.available())"
>
> # kolona „3. C“ u tabeli po operacijama (1 MiB)
> python tests/speed_comparison.py --size 1MiB --key-size 3072 --repeat 5
> # kolona „3. C“ u tabelama po veličini (hibrid, AES-GCM, PSS)
> python tests/size_comparison.py --backends c --sizes 1KiB,1MiB,10MiB,100MiB,1024MiB
> # macOS kolona u poređenju sa literaturom
> python tests/size_comparison.py --backends c --sizes 251290000,503610000,751040000,1003990000
> python tests/size_comparison.py --backends c --key-size 2048 --sizes 1KiB --repeat 9
> ```
>
> Nakon upisa rezultata ukloniti ovaj blok i oznaku „jedna nit“ iz naslova
> macOS kolone u poređenju sa literaturom.
<!-- /PRIVREMENO -->

#### macOS

1 MiB, RSA-3072, macOS 27, MacBook (Apple M4, 10 jezgara: 4 brza + 6 štedljivih, 16 GB),
Python 3.15, medijana mjerenja (`python tests/speed_comparison.py`):

| Operacija | 1. Osnovna | 2. Bitsliced | 3. C | Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| Generisanje RSA ključa | ~2,4 s | ~0,7 s | ~0,15 s | ~0,05–0,3 s |
| AES-256-GCM enkripcija | 1318 ms | 33–49 ms | 6,7 ms | 0,29 ms |
| RSA-OAEP odmotavanje | 32 ms | 32 ms | 4,6 ms | 2,0 ms |
| RSA-PSS potpis | 33 ms | 33 ms | 5,4 ms | 2,7 ms |
| RSA-PSS provjera | 1,2 ms | 1,2 ms | 1,0 ms | 0,7 ms |
| Hibridna enkripcija | 1343 ms | 37–45 ms | 12–17 ms | 2,8 ms |
| Hibridna dekripcija | 1316 ms | 66 ms | 12 ms | 3,5 ms |
| **Ubrzanje vs. osnovna** | 1× | **~25×** | **~110×** | ~410× |

C verzija je ukupno ~4× sporija od OpenSSL-a (RSA ~2×). Preostala razlika kod
AES-a dolazi od posebnih instrukcija procesora (AES-NI / ARMv8 Crypto) koje
OpenSSL koristi, a mi algoritam namjerno računamo sami. Generisanje ključa jako
varira od pokretanja do pokretanja (zavisi od toga koliko brzo se nađe prost
broj).

Hibridna enkripcija / dekripcija po veličini dokumenta, RSA-3072
(`python tests/size_comparison.py`, vidi [Mjerenje po veličini dokumenta](#mjerenje-po-veličini-dokumenta)):

| Veličina | 1. Osnovna | 2. Bitsliced | 3. C | Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| 1 KiB | 35 / 35 ms | 35 / 35 ms | 4,9 / 5,0 ms | 1,9 / 1,9 ms |
| 1 MiB | 1343 / 1316 ms | 37–45 / 66 ms | 12–17 / 12 ms | 2,8 / 3,5 ms |
| 10 MiB | 13,4 / 13,3 s | 0,46 / 0,46 s | 74 / 75 ms | 11 / 11 ms |
| 100 MiB | 127 / 128 s | 4,3 / 3,9 s | 0,70 / 0,69 s | 91 / 91 ms |
| 1 GiB | nije mjereno (procjena ~22 min) | 56 / 55 s | 7,2 / 7,1 s | 0,90 / 0,90 s |

Kolona biblioteke je zbir AES-GCM + RSA-OAEP + RSA-PSS (biblioteka nema hibridnu
funkciju). Na 1 KiB vrijeme određuje RSA, a od ~10 MiB naviše AES-GCM; C verzija
je stabilno ~8× sporija od OpenSSL-a na velikim dokumentima (~150 MB/s).

Raspodjela po veličini: od čega se sastoji hibridno vrijeme. Generisanje ključa i
RSA-OAEP ne zavise od veličine dokumenta (OAEP uvijek radi nad 32 bajta ključa).

AES-256-GCM enkripcija / dekripcija:

| Veličina | 1. Osnovna | 2. Bitsliced | 3. C | Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| 1 KiB | 2,7 / 2,7 ms | 2,8 / 2,8 ms | 0,04 / 0,04 ms | < 0,01 ms |
| 1 MiB | 1271 / 1266 ms | 33 / 51 ms | 6,3 / 6,3 ms | 0,22 / 0,22 ms |
| 10 MiB | 12,7 / 12,7 s | 352 / 375 ms | 62 / 62 ms | 2,5 / 2,5 ms |
| 100 MiB | 127 / 127 s | 3,6 / 3,6 s | 0,62 / 0,62 s | 23 / 23 ms |
| 1 GiB | nije mjereno | 41,6 / 41,7 s | 6,4 / 6,4 s | 0,23 / 0,23 s |

RSA-PSS potpis / provjera (SHA-256 cijelog dokumenta + jedna RSA operacija):

| Veličina | 1. Osnovna | 2. Bitsliced | 3. C | Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| 1 KiB | 32 / 0,5 ms | 31 / 0,5 ms | 4,6 / 0,4 ms | 1,8 / 0,04 ms |
| 1 MiB | 33 / 1,2 ms | 32 / 1,2 ms | 5,2 / 1,0 ms | 2,5 / 0,7 ms |
| 10 MiB | 39 / 7,1 ms | 38 / 7,1 ms | 11 / 6,9 ms | 8,4 / 6,6 ms |
| 100 MiB | 97 / 66 ms | 96 / 66 ms | 70 / 66 ms | 67 / 65 ms |
| 1 GiB | nije mjereno | 0,70 / 0,67 s | 0,67 / 0,67 s | 0,67 / 0,67 s |

Na velikim dokumentima potpis traje isto u svim verzijama jer ga određuje SHA-256
(`hashlib`), a RSA operacija postaje zanemariva. Kod C verzije na 1 GiB ~90%
hibridnog vremena odlazi na AES-GCM (6,4 od 7,2 s), a ~10% na SHA-256 za potpis.
Kod OpenSSL-a je obrnuto: SHA-256 (0,67 s) traje duže od samog AES-GCM-a (0,23 s).

#### Windows

1 MiB, RSA-3072, Windows 11 Pro (build 26300), AMD Ryzen 7 5825U (8 jezgara /
16 niti, 15 GB), Python 3.13.18, C verzija kompajlirana sa MSVC 14.44 (`/O2`),
`pytest -q`: 396 prošlo, 2 preskočena (POSIX dozvole fajlova). Medijana mjerenja
(`python tests/speed_comparison.py --size 1MiB --key-size 3072 --repeat 5`):

| Operacija | 1. Osnovna | 2. Bitsliced | 3. C | Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| Generisanje RSA ključa | ~1,1 s | ~0,6 s | ~0,24 s | ~0,11 s |
| AES-256-GCM enkripcija | 1087 ms | 58 ms | 7,4 ms | 0,47 ms |
| RSA-OAEP odmotavanje | 17 ms | 16 ms | 4,3 ms | 1,6 ms |
| RSA-PSS potpis | 17 ms | 17 ms | 4,7 ms | 2,0 ms |
| RSA-PSS provjera | 0,8 ms | 0,8 ms | 0,9 ms | 0,6 ms |
| Hibridna enkripcija | 1099 ms | 56 ms | 9,0 ms | 2,4 ms |
| Hibridna dekripcija | 1110 ms | 67 ms | 11,5 ms | 2,4 ms |
| **Ubrzanje vs. osnovna** | 1× | **~18×** | **~110×** | ~450× |

MSVC nema 128-bitni cijeli tip (`__int128`), pa C verzija na Windowsu za
Montgomery množenje koristi posebnu granu sa `_umul128` / `_addcarry_u64`
(i dalje 64-bitni dijelovi). Na macOS-u i Linuxu se prevodi isti kod kao ranije.
Kao i na macOS-u, C verzija je kod RSA operacija ~2–3× sporija od OpenSSL-a.

Hibridna enkripcija / dekripcija po veličini dokumenta, RSA-3072
(`python tests/size_comparison.py`, medijana od 3 mjerenja; osnovna verzija na
100 MiB i bitsliced na 1 GiB: 1 mjerenje):

| Veličina | 1. Osnovna | 2. Bitsliced | 3. C | Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| 1 KiB | 19 / 20 ms | 20 / 21 ms | 4,9 / 4,6 ms | 1,6 / 1,6 ms |
| 1 MiB | 1136 / 1125 ms | 56 / 74 ms | 6,7 / 11,0 ms | 2,5 / 2,5 ms |
| 10 MiB | 11,5 / 11,1 s | 0,39 / 0,41 s | 14 / 22 ms | 13 / 12 ms |
| 100 MiB | 111 / 113 s | 3,3 / 3,2 s | 107 / 148 ms | 85 / 85 ms |
| 1 GiB | nije mjereno | 41 / 39 s | 1,10 / 1,58 s | 1,07 / 0,92 s |

AES-256-GCM enkripcija / dekripcija:

| Veličina | 1. Osnovna | 2. Bitsliced | 3. C | Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| 1 KiB | 2,4 / 2,4 ms | 2,4 / 2,4 ms | 0,05 / 0,05 ms | < 0,01 ms |
| 1 MiB | 1129 / 1097 ms | 56 / 53 ms | 6,0 / 5,9 ms | 0,37 / 0,38 ms |
| 10 MiB | 13,7 / 12,6 s | 368 / 381 ms | 13 / 13 ms | 4,1 / 4,0 ms |
| 100 MiB | 114 / 111 s | 3,1 / 3,1 s | 97 / 101 ms | 36 / 36 ms |
| 1 GiB | nije mjereno | 38,2 / 38,3 s | 1,04 / 1,02 s | 0,40 / 0,40 s |

RSA-PSS potpis / provjera:

| Veličina | 1. Osnovna | 2. Bitsliced | 3. C | Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| 1 KiB | 17 / 0,3 ms | 18 / 0,3 ms | 4,2 / 0,4 ms | 1,6 / 0,04 ms |
| 1 MiB | 18 / 0,8 ms | 21 / 0,9 ms | 4,5 / 0,8 ms | 2,0 / 0,6 ms |
| 10 MiB | 25 / 5,8 ms | 26 / 5,6 ms | 8,9 / 5,2 ms | 7,2 / 5,5 ms |
| 100 MiB | 70 / 51 ms | 69 / 51 ms | 53 / 49 ms | 50 / 48 ms |
| 1 GiB | nije mjereno | 0,67 / 0,52 s | 0,50 / 0,49 s | 0,51 / 0,52 s |

Višenitni AES-GCM u C-u je na Windowsu (8 jezgara / 16 niti) na velikim
dokumentima ~6,5× brži od jednonitnog (1 GiB: 6,7 → 1,04 s, ~1 GB/s). Hibridna
enkripcija 1 GiB traje 1,10 s, blizu zbira biblioteke (1,07 s), jer se potpis
(SHA-256 + RSA) računa istovremeno sa šifrovanjem. Dekripcija je sporija
(1,58 s) jer se potpis smije provjeriti tek nakon taga, pa SHA-256 ide poslije
AES-GCM-a. Sam AES-GCM je i dalje ~2,7× sporiji od OpenSSL-a, koji koristi
AES-NI instrukcije. Dokumenti do 1 MiB su jedan dio i obrađuju se u jednoj niti.
Bitsliced verzija je na 1 MiB relativno
sporija nego na macOS-u (~16× naspram ~25× brža od osnovne), vjerovatno zbog
skupljeg pokretanja radnih procesa na Windowsu, a na 1 GiB je brža (41 s naspram
56 s).

**Zaključak (macOS i Windows):** rezultati su na oba uređaja usklađeni. Redoslijed
verzija je isti (osnovna < bitsliced < C < OpenSSL), a jednonitna C verzija je
davala skoro ista vremena, ~12 ms za 1 MiB i ~7,2–7,4 s za 1 GiB (~145–150 MB/s).
Razlike su
u čistom Pythonu (osnovna verzija i RSA su brži na Ryzenu) i u OpenSSL-u (AES-GCM
brži na M4, SHA-256 na Ryzenu), pa implementacija ne zavisi od platforme.

#### Poređenje sa literaturom

Naša najbolja verzija (3. C) u odnosu na rezultate iz radova u `literature/`.
Uređaji se razlikuju, pa je poređenje okvirno. Za uporediv rezultat mjeri se sa
istom veličinom ključa i dokumenta kao u radu.

| Rad | Postavka u radu | Veličina | Rezultat u radu (enk / dek) | Naša C verzija, macOS, jedna nit (enk / dek) | Naša C verzija, Windows, više niti (enk / dek) |
| --- | --- | --- | --- | --- | --- |
| Ahialey et al., *Cureus J. Comput. Sci.* 2025, model RSA-AES | RSA-3072 + AES-256-GCM, Python 3.11.4, Intel i7-6600U 2,6 GHz, 8 GB, prosjek 100 mjerenja | 251,29 MB | 0,7052 / 0,7084 s | 1,65 / 1,65 s | 0,28 / 0,37 s |
| | | 503,61 MB | 1,7151 / 1,6326 s | 3,32 / 3,31 s | 0,51 / 0,72 s |
| | | 751,04 MB | 2,3526 / 2,2315 s | 4,95 / 4,93 s | 0,75 / 1,06 s |
| | | 1003,99 MB | 3,4216 / 2,8129 s (~293–357 MB/s) | 6,64 / 6,59 s (~151 MB/s) | 1,03 / 1,45 s (~690–970 MB/s) |
| Murad i Rahouma, *Procedia Comput. Sci.* 194, 2021, model AES-RSA | AES + RSA (veličina ključa nije navedena), Python 3.9, Intel i7 2,59 GHz, 8 GB, 100 mjerenja | 100–500 MB | samo grafici; Double AES-RSA ~8 s za 500 MB | 3,32 s za 503,61 MB (RSA-3072, jednostruki AES) | 0,51 s za 503,61 MB (RSA-3072, jednostruki AES) |
| Sinha, *TIJER* 13(4), 2026, poruke | RSA-2048 OAEP + AES-256-GCM + RSA-PSS, Flask web aplikacija | kratke poruke | AES ~0,1 ms, RSA 5–50 ms, potpis ~10 ms | 1 KiB, RSA-2048: 1,74 / 1,73 ms ukupno (AES + OAEP + PSS) | 1 KiB, RSA-2048: 1,94 / 1,94 ms ukupno (AES + OAEP + PSS) |

macOS mjerenja: Apple M4, RSA-3072 (osim reda Sinha), medijana od 3 mjerenja
(9 za 1 KiB). Windows mjerenja: AMD Ryzen 7 5825U, iste postavke.

Zaključak: kod velikih fajlova višenitna C verzija (Windows) je brža od modela
RSA-AES iz rada Ahialey et al. na svim veličinama: ~2,5–3,4× pri enkripciji i
~1,9–2,3× pri dekripciji. Jednonitna verzija (macOS kolona) bila je ~2× sporija.
Kod kratkih poruka
(Sinha) naš ukupni hibridni korak (~1,7 ms) je ispod njihovih RSA vremena
(5–50 ms) i vremena potpisa (~10 ms).

Komande za kolone „Naša C verzija“ (veličine iz rada su u bajtovima, jer su u MB, ne MiB):

```bash
# Ahialey et al. i Murad i Rahouma
python tests/size_comparison.py --backends c --sizes 251290000,503610000,751040000,1003990000
# Sinha
python tests/size_comparison.py --backends c --key-size 2048 --sizes 1KiB --repeat 9
```

Paket veći od 256 MiB demo ne može sačuvati u fajl (limit u `files/manager.py`),
ali skripte u `tests/` mjere u memoriji i nemaju taj limit.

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

Fajlovi simulacije idu u `demo-out/`, a svako pokretanje pravi izvještaj
`demo-out/results/rezultat-<datum-vrijeme>.txt` (veličina dokumenta, protokoli,
vremena, poređenje verzija, ishod napada). Sadržaj dokumenta, privatni ključevi i
lozinke se nigdje ne ispisuju — samo SHA-256 otisak.

### Poređenje brzine po operacijama

```bash
python tests/speed_comparison.py --size 1MiB --key-size 3072 --repeat 5
```

Mjeri svaku operaciju za sve dostupne verzije i biblioteku i, pored ispisa,
pravi izvještaj `demo-out/results-speed/brzina-<datum-vrijeme>.txt` sa podacima
o sistemu (OS, broj jezgara, verzija Pythona). `--no-report` to isključuje.

### Mjerenje po veličini dokumenta

```bash
python tests/size_comparison.py                                   # 1 KiB, 1 MiB, 10 MiB, 100 MiB, 1 GiB
python tests/size_comparison.py --sizes 1KiB,10MiB --repeat 5     # druge veličine i broj ponavljanja
python tests/size_comparison.py --backends bitsliced,c            # samo neke verzije
python tests/size_comparison.py --key-size 2048                   # drugi RSA ključ
```

Za svaku veličinu i verziju (i biblioteku) ispisuje medijanu hibridne enkripcije /
dekripcije, AES-GCM enkripcije / dekripcije i RSA-PSS potpisa / provjere, što
odgovara tabelama u odjeljku [Brzine](#brzine). Veličine se zadaju kao `1KiB`, `10MiB`
ili u bajtovima (1 GiB = `1024MiB`). Osnovna verzija se preskače iznad 100 MiB
(oko 1,3 s po MiB), što mijenja `--max-python-size`. Cijelo pokretanje sa
podrazumijevanim veličinama traje oko 15–20 minuta i za 1 GiB treba nekoliko GB
slobodne memorije.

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

### `benchmark` i `reports` — još nije implementirano

Postoje samo interfejsi (`runner.py`, `models.py`, `plots.py`, `summary.py`).
Plan je u [`TODO/README.md`](TODO/README.md), kategorija 3.

## Testovi

`pytest -q` — 398 testova:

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
| `test_demo.py` | demo prolazi, izvještaj, poređenje verzija, svaka verzija posebno |

## Struktura projekta

```text
doccrypt/
├── pyproject.toml          # zavisnosti, komanda doccrypt-demo, pytest
├── setup.py                # opcionalna C ekstenzija (_cfast)
├── README.md
├── TODO/
│   ├── README.md           # urađeno i preostali posao
│   └── PREZENTACIJA.md     # materijal za prezentaciju (slajdovi 12–23)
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
│   ├── files/              # manager.py (fajlovi), serialization.py (JSON)
│   ├── benchmark/          # sljedeći korak
│   └── reports/            # sljedeći korak
└── tests/                  # 398 testova + speed_comparison.py, size_comparison.py
```

Ne ide u git (`.gitignore`): `.venv/`, `demo-out/` (fajlovi i izvještaji dema i
mjerenja), `*.egg-info/`, `build/`, izgrađena C ekstenzija (`*.so`, `*.pyd`) i
slajdovi (`*.pptx`).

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
  unaprijed znati pravi ključ (npr. provjerom otiska ključa van sistema).
- Izvještaji i ispisi ne sadrže ključeve, lozinke ni sadržaj dokumenta.

## Sljedeći koraci

1. **Benchmark modul** (`benchmark/`, `reports/`): mjerenje svake faze (potpis,
   AES enkripcija, RSA omotavanje i odmotavanje, AES dekripcija, provjera
   potpisa) za više veličina dokumenata i za sve tri verzije, sa ponovljenim
   uzorcima, agregatima (medijana, percentili), grafikonima i izvještajem.
2. **Desktop aplikacija**: grafički interfejs za generisanje i učitavanje
   ključeva, odabir dokumenta, šifrovanje, prijem i provjeru potpisa, sa jasnim
   prikazom uspjeha ili greške (npr. kod izmijenjenog paketa) i izborom verzije
   implementacije.
3. **Analiza rezultata** za predaju: ispravnost algoritma, efikasnost po fazama i
   veličinama ulaza, kvalitet koda i jasnoća grafikona.
