# DocCrypt — projektni kostur

DocCrypt je početni kostur Python aplikacije za sigurno slanje dokumenata
hibridnom enkripcijom, digitalnim potpisom i benchmarkingom. Funkcije u ovom
projektu namjerno nemaju implementacionu logiku. Cilj je izraditi pokretljivu
aplikaciju koja demonstrira cijeli tok šifrovanja, slanja/pakovanja,
dešifrovanja i provjere potpisa, te benchmarking i prikaz dobijenih rezultata.

## Struktura projekta

```text
doccrypt/
├── pyproject.toml
├── README.md
├── src/
│   └── doccrypt/
│       ├── __init__.py
│       ├── crypto/
│       │   ├── __init__.py
│       │   ├── keys.py
│       │   ├── models.py
│       │   ├── hybrid.py
│       │   └── signatures.py
│       ├── files/
│       │   ├── __init__.py
│       │   ├── manager.py
│       │   └── serialization.py
│       ├── benchmark/
│       │   ├── __init__.py
│       │   ├── models.py
│       │   └── runner.py
│       └── reports/
│           ├── __init__.py
│           ├── plots.py
│           └── summary.py
└── tests/
    └── (testovi za interfejse i kasnije implementacije)
```

## Kriptografski profil

- Generisati RSA ključeve od najmanje 3072 bita.
- Enkriptovati dokument simetrično pomoću AES-256-GCM; GCM tag služi za
  provjeru integriteta i autentikaciju šifrovanog sadržaja.
- Enkriptovati AES ključ za primaoca pomoću RSA-OAEP sa SHA-256.
- Potpisati originalne bajtove dokumenta RSA-PSS sa SHA-256. Primalac prvo
  dekriptuje i provjeri GCM tag, a zatim provjeri potpis pošiljaoca.
- Privatni ključevi se ne šalju uz paket. PEM izvoz privatnog ključa treba
  zaštititi lozinkom u produkciji; ključevi i lozinke se ne čuvaju u izvještaju.

AES-GCM autentikuje enkriptovani sadržaj, dok digitalni potpis potvrđuje
identitet pošiljaoca i originalne bajtove dokumenta. U implementaciji treba
validirati dužinu nonce-a/tag-a, verziju paketa i greške dekodiranja; paket
sam po sebi ne uspostavlja povjerenje u javni ključ pošiljaoca.

## Interfejsi modula

### `crypto.keys`

- `generate_rsa_keypair(key_size=3072)` vraća privatni i javni RSA ključ.
- `export_key_pem(key, password=None)` serijalizuje RSA ključ u PEM bajtove.
  Privatni ključ treba izvoziti šifrovano kada se koristi van testova.
- `load_key_pem(pem_data, key_type, password=None)` učitava PEM ključ
  očekivanog tipa; implementacija treba propagirati greške neispravnog PEM-a,
  pogrešne lozinke ili neslaganja tipa ključa.

### `crypto.hybrid` i `crypto.signatures`

- `encrypt_document_hybrid(...)` potpisuje izvorni dokument, generiše
  jednokratni AES ključ i nonce, enkriptuje sadržaj AES-GCM-om i omotava AES
  ključ RSA-OAEP-om primaoca.
- `decrypt_document_hybrid(...)` vraća dokument samo nakon uspješne
  autentikacije AES-GCM paketa i provjere potpisa pošiljaoca. Neispravan tag ili
  potpis treba tretirati kao neuspjeh, nikada kao uspješnu dekripciju.
- `sign_document(...)` i `verify_signature(...)` izlažu zasebne interfejse za
  potpisivanje i provjeru RSA-PSS potpisa.
- `EncryptedPackage` nosi verziju, RSA-om šifrovani AES ključ, nonce, ciphertext,
  GCM tag i potpis. `ciphertext` i `tag` su odvojeni u transportnom modelu.

### `files`

`manager.py` pruža operacije za čitanje/pisanje dokumenta i čuvanje/učitavanje
paketa. `serialization.py` definiše pretvaranje paketa u/iz JSON objekta;
binarnu vrijednost treba kodirati Base64-om, a fajlovi pisati atomarno gdje je
to potrebno.

### `benchmark` i `reports`

`runner.py` definiše mjerenje jedne faze i pokretanje ponovljenog benchmarka.
`BenchmarkResult` čuva veličinu ulaza i uzorke vremena po fazi, umjesto samo
prosjeka. `plots.py` priprema Matplotlib/Seaborn grafikon, a `summary.py`
generiše tekstualni sažetak. Mjerenja treba raditi nad istim ulazom i ključevima
za poredivost, ali ih ne koristiti kao sigurnosni dokaz.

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
