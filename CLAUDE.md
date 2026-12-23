# DocCrypt: vodič za Claude

Hibridna enkripcija dokumenata (AES-256-GCM + RSA-OAEP) i RSA-PSS potpis, pisano od nule.
Studentski projekat; dokumentacija je na bosanskom (ijekavica), kod, docstringovi i commit
poruke na engleskom. Odgovaraj kratko, na bosanskom.

Čitaj samo fajl koji ti treba za zadatak. Detalji su u `README.md`; preostali posao u `TODO/README.md`;
pisani rad (LaTeX, ACM `acmart`) u `izvjestaj/acmsmall-submission.tex`.

## Komande

```bash
source .venv/bin/activate
pip install -e ".[dev]"            # ponovo nakon izmjene _cfast.c
pytest -q                          # 489 testova, ~25 s
pytest -q tests/test_hybrid.py     # samo jedan modul
doccrypt-demo [--backend python|bitsliced|c] [--no-compare] [--size 5MiB]
doccrypt-benchmark [--sizes 1KiB,1MiB] [--backends c] [--keygen]   # -> demo-out/benchmark/
doccrypt-app [--eve] [--demo] [--name Bob]       # početni prozor; prozori unutar app (treba Tk)
doccrypt-relay [--port 47900]                    # relej server za uređaje iz različitih mreža
python tests/speed_comparison.py   # starije: brzine po operacijama
```

Osvježavanje `src/doccrypt.egg-info/` (PKG-INFO, SOURCES.txt, requires.txt; generisano, nije u gitu):
`uv run --no-project --with setuptools python setup.py egg_info`. Ne uređivati ručno.

## Mapa koda (`src/doccrypt/`)

| Fajl | Sadržaj |
| --- | --- |
| `crypto/__init__.py` | javni API (re-export) |
| `crypto/hybrid.py` | protokol: `encrypt_document_hybrid`, `decrypt_document_hybrid`, AAD, validacija paketa |
| `crypto/signatures.py` | `sign_document`, `verify_signature` (RSA-PSS) |
| `crypto/keys.py` | generisanje ključeva, PEM/PKCS#8/SPKI/PKCS#1, PBES2; granice 2048–16384, default 3072 |
| `crypto/models.py` | `EncryptedPackage`, `PACKAGE_VERSION = 1` |
| `crypto/errors.py` | hijerarhija `DocCryptError` |
| `crypto/primitives/aes.py` | AES (T-tabele), CTR, CBC |
| `crypto/primitives/gcm.py` | AES-GCM, paralelno po dijelovima, `gcm_encrypt_overlapped` (potpis uporedo) |
| `crypto/primitives/bitslice.py` | bitsliced AES-CTR |
| `crypto/primitives/rsa.py` | prosti brojevi, CRT + blinding, OAEP, PSS |
| `crypto/primitives/asn1.py`, `pem.py` | strogi DER i PEM |
| `crypto/primitives/_cfast.c` | C: AES-GCM i Montgomery modexp (opcionalna ekstenzija) |
| `crypto/primitives/backend.py` | izbor verzije: `use()`, `current()`, `available()`, `powmod()` |
| `crypto/primitives/_pool.py` | zajednički pool procesa |
| `files/manager.py` | čitanje i atomaran upis fajlova i paketa (0600, limit 256 MiB) |
| `files/serialization.py` | strogi JSON format paketa (`doccrypt-package`) |
| `app/` | `doccrypt-app`: `protocol.py` (okviri), `discovery.py` (UDP), `peer.py` (uređaj), `relay.py` (relej server), `eve.py` (napadač), `gui.py` (Tkinter: `Home`, `PeerApp`, `EveApp`) |
| `demo.py` | `doccrypt-demo`: tok Alice/Bob/Eve, 9 napada, poređenje, izvještaj |
| `benchmark/` | `runner.py` (faze, `run_benchmark`), `reference.py` (OpenSSL), `cli.py` (`doccrypt-benchmark`) |
| `reports/` | `summary.py` (CSV, izvještaj, statistika), `plots.py` (grafikoni PNG + PDF) |

Testovi u `tests/` prate module (`test_<modul>.py`); fixture-i su u `conftest.py`.
`test_reference_compat.py` poredi sa OpenSSL-om, `test_backends.py` poredi sve tri verzije.

## Pravila koja se ne smiju prekršiti

- Bez kripto biblioteka u `src/crypto`: samo `hashlib` i `os.urandom`. Biblioteka `cryptography`
  služi kao referenca u testovima i mjerenjima.
- Verzije `python`, `bitsliced` i `c` moraju davati bajt-identične rezultate.
  Default je `c` ako je izgrađen, inače `bitsliced` (`DOCCRYPT_BACKEND`, `DOCCRYPT_WORKERS=1`).
- Prijem: struktura/verzija → OAEP → GCM tag → potpis. Dokument se vraća tek kad sve prođe.
- Pogrešan primalac i pokvaren tag daju istu `DecryptionError` poruku. Ne razdvajati ih.
- Promjena formata paketa traži novu `PACKAGE_VERSION` i usklađivanje `hybrid.py`,
  `models.py`, `serialization.py`, testova i README-a.
- Nikad ne ispisivati ključeve, lozinke ni sadržaj dokumenta; samo SHA-256 otisak.
- Kod koji koristi radne procese u skripti ide pod `if __name__ == "__main__":`.

## Poznata ograničenja (namjerna)

- Nije konstantnog vremena, pa nije za produkciju.
- Potpis je posebno polje u paketu i nije šifrovan. Nijedan opis u repozitoriju to ne nalaže
  niti zabranjuje šifrovanje; ne pisati „po specifikaciji“.
- Povjerenje u javni ključ se uspostavlja van paketa (nema certifikata).

## Rad u repozitoriju

- Ciljane izmjene; ne prepisivati cijele fajlove (posebno README).
- Pri izmjeni broja testova ili brojki uskladiti `README.md`, `TODO/README.md`, `TODO/PREZENTACIJA.md`
  i rad u `izvjestaj/`.
- Prezentacija `TODO/DocCrypt_prezentacija.pptx` i lokalni fajlovi iz `.gitignore` ne idu u git
  (ni pomoćni fajlovi i PDF prevođenja u `izvjestaj/`, vidi `izvjestaj/.gitignore`).
- Commit i push samo na zahtjev.
