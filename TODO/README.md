# TODO — preostali poslovi

Ovaj spisak prati razliku između postojećeg projektnog kostura i funkcionalne,
testirane aplikacije. Trenutno su moduli, tipovi i potpisi funkcija definisani,
ali tijela funkcija još nemaju implementacionu logiku.

## 1. Kriptografija

- [ ] Implementirati `generate_rsa_keypair` u `src/doccrypt/crypto/keys.py`:
  generisati RSA privatni/javni ključ i odbiti nesigurne veličine ključa.
- [ ] Implementirati `export_key_pem` i `load_key_pem`:
  podržati javne i privatne PEM ključeve, šifrovanje privatnog ključa lozinkom,
  provjeru tipa ključa i jasne greške za neispravan PEM ili lozinku.
- [ ] Implementirati `sign_document` i `verify_signature` u
  `src/doccrypt/crypto/signatures.py` koristeći RSA-PSS sa SHA-256.
- [ ] Implementirati `encrypt_document_hybrid` u
  `src/doccrypt/crypto/hybrid.py`: generisati svjež AES-256 ključ i nonce,
  šifrovati AES-GCM-om, potpisati originalne bajtove i omotati AES ključ
  RSA-OAEP/SHA-256 algoritmom.
- [ ] Implementirati `decrypt_document_hybrid`: provjeriti verziju i strukturu
  paketa, odmotati AES ključ, autentikovati AES-GCM sadržaj i provjeriti potpis.
  Ne vratiti niti zapisati dokument ako bilo koja provjera ne uspije.
- [ ] Definisati i dosljedno koristiti ponašanje grešaka za nevažeći tag,
  potpis, neispravne ključeve i nepodržanu verziju paketa.
- [ ] Razmotriti vezivanje metapodataka paketa kao AES-GCM associated data kako
  bi se i oni kriptografski autentikovali.

## 2. Fajlovi i serijalizacija

- [ ] Implementirati čitanje i pisanje dokumenta u
  `src/doccrypt/files/manager.py`.
- [ ] Implementirati zapis i učitavanje paketa; koristiti atomarno zapisivanje
  gdje je primjereno i ne prepisivati fajlove bez jasnog ponašanja/odobrenja.
- [ ] Implementirati `package_to_dict` / `package_from_dict` u
  `src/doccrypt/files/serialization.py`, uključujući Base64 kodiranje binarnih
  polja, validaciju tipova/polja i provjeru verzije.
- [ ] Utvrditi transportni format i metapodatke algoritama tako da format bude
  verzionisan i odbija nepoznate algoritme, a ne da ih tiho pretpostavlja.
- [ ] Osigurati da greške pri čitanju, pisanju i dekodiranju budu prijavljene
  pozivaocu; ne vraćati uspješan rezultat za neispravne podatke.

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

- [ ] Dodati `tests/` testove za generisanje, PEM izvoz/učitavanje i nevažeće
  kombinacije ključeva/lozinki.
- [ ] Testirati potpisivanje: uspješan potpis, izmijenjen dokument, izmijenjen
  potpis i pogrešan javni ključ.
- [ ] Testirati hibridni tok: prazan i običan dokument, pogrešan primalac,
  izmijenjen ciphertext/tag/potpis, nevažeći nonce i nepodržana verzija.
- [ ] Testirati serijalizaciju round-tripom i slučajevima neispravnog JSON-a,
  Base64-a, nedostajućih polja i pogrešnih tipova.
- [ ] Testirati upravljanje fajlovima, uključujući nepostojeće putanje i greške
  upisa.
- [ ] Testirati da benchmark bilježi sva očekivana imena faza i da izvještaji
  rade s više veličina ulaznih dokumenata.
- [ ] Dodati integracijski test slanja/prijema koji potvrđuje da neispravan paket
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
- [ ] Dodati demonstracioni tok koji pokazuje odabranu implementaciju u Pythonu:
  uspješno slanje/prijem, round-trip provjeru i odbijanje izmijenjenog paketa.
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
