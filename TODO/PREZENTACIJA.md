# DocCrypt — materijal za prezentaciju na vježbi

Ovaj dokument prati drugi dio prezentacije `TODO/DocCrypt_prezentacija.pptx`
(**slajdovi 12–25**, a slajdovi 26–30 o desktop aplikaciji su dodani nakon toga). Prezentacija nije u gitu (`*.pptx` je u `.gitignore`).

Ukratko: sistem za sigurno slanje dokumenata sa **hibridnom enkripcijom**
(AES-256-GCM + RSA-OAEP) i **digitalnim potpisom** (RSA-PSS). Sve algoritme smo
napisali **sami**, bez kripto biblioteka. Iz standardne biblioteke koristimo samo
`hashlib` (SHA-256 i PBKDF2) i `os.urandom` (siguran izvor slučajnih brojeva iz
operativnog sistema, koji se ne može napraviti čistim kodom).

## Mapa slajdova

| Slajd | Naslov | Sekcija ovog dokumenta |
| --- | --- | --- |
| 12 | Šta smo uradili | [Slajd 12](#slajd-12--šta-smo-uradili) |
| 13 | Protokol: redoslijed provjera kod primaoca | [Slajd 13](#slajd-13--protokol-redoslijed-provjera-kod-primaoca) |
| 14 | AES i AES-GCM | [Slajd 14](#slajd-14--aes-i-aes-gcm) |
| 15 | RSA: prosti brojevi, CRT i blinding | [Slajd 15](#slajd-15--rsa-prosti-brojevi-crt-i-blinding) |
| 16 | Četiri verzije implementacije | [Slajd 16](#slajd-16--četiri-verzije-implementacije) |
| 17 | Verzija 2: bitsliced AES + sva jezgra | [Slajd 17](#slajd-17--verzija-2-bitsliced-aes--sva-jezgra) |
| 18 | Verzija 3: vlastiti C kod | [Slajd 18](#slajd-18--verzija-3-vlastiti-c-kod) |
| 19 | Demo: Alice, Bob i Eve | [Slajd 19](#slajd-19--demo-alice-bob-i-eve) |
| 20 | Demo: cijeli ispis | [Slajd 20](#slajd-20--demo-cijeli-ispis) |
| 21 | Testovi i benchmark | [Slajd 21](#slajd-21--testovi-i-benchmark) |
| 22 | Vrijeme izvršavanja za dokument od 1 MiB | [Slajd 22](#slajd-22--vrijeme-izvršavanja-za-dokument-od-1-mib) |
| 23 | Brzina po veličini dokumenta | [Slajd 23](#slajd-23--brzina-po-veličini-dokumenta) |
| 24 | Poređenje sa literaturom | [Slajd 24](#slajd-24--poređenje-sa-literaturom) |
| 25 | Zaključak | [Slajd 25](#slajd-25--zaključak-i-sljedeći-koraci) |
| 26 | Desktop aplikacija: slanje između dva računara | [Slajd 26](#slajd-26--desktop-aplikacija-slanje-između-dva-računara) |
| 27 | Prijem: jasan ishod za svaki paket | [Slajd 27](#slajd-27--prijem-jasan-ishod-za-svaki-paket) |
| 28 | Eve u mreži: dva načina napada | [Slajd 28](#slajd-28--eve-u-mreži-dva-načina-napada) |
| 29 | Jedna aplikacija, više prozora | [Slajd 29](#slajd-29--jedna-aplikacija-više-prozora) |
| 30 | Aplikacija: pokretanje i testovi | [Slajd 30](#slajd-30--aplikacija-pokretanje-i-testovi) |

Izlaganje dijele Adi (slajdovi 12–18: uvod, protokol, algoritmi, tri verzije) i Rijad
(slajdovi 19–25: demo, testovi i benchmark, rezultati, literatura, zaključak), približno
pola-pola; tekst sa podjelom je u lokalnom `TODO/GOVOR_PREZENTACIJA.txt`.

---

## Slajd 12 — Šta smo uradili

Uvodni slajd drugog dijela:

- sve kriptografske algoritme smo napisali sami, bez kripto biblioteka;
- napravili smo tri verzije iste implementacije, od najjednostavnije do najbrže
  (osnovna, bitsliced, C), i uporedili ih sa bibliotekom `cryptography` (OpenSSL);
- na kraju pokazujemo koliko smo brzine dobili, kako to mjerimo (benchmark) i
  kako se rezultati porede sa radovima iz literature.

---

## Slajd 13 — Protokol: redoslijed provjera kod primaoca

```text
Pošiljalac (Alice)                                   Primalac (Bob)
  dokument ──► RSA-PSS potpis (Alice privatni)
  dokument ──► AES-256-GCM (novi ključ K, nonce) ──► ciphertext + tag
  K ─────────► RSA-OAEP (Bob javni) ───────────────► omotani ključ
                         paket.json  ───────────────►  1. provjera verzije/strukture
                                                       2. RSA-OAEP odmotaj K
                                                       3. AES-GCM provjeri tag, dešifruj
                                                       4. provjeri potpis (Alice javni)
                                                       → dokument tek ako sve prođe
```

**Zašto hibridno:** RSA može šifrovati samo malo podataka (za RSA-3072 i OAEP
najviše 318 bajtova) i spor je, a AES je brz za velike podatke, ali traži da obje
strane znaju isti ključ. Zato AES šifruje dokument, a RSA samo prenosi AES ključ.

**Detalji bitni za sigurnost:**

- Za svaki dokument se pravi **novi AES ključ i novi nonce** (96 bita), pa se par
  (ključ, nonce) nikad ne ponavlja — kod GCM-a bi ponavljanje bilo kobno.
- Verzija paketa i nazivi algoritama ulaze u AES-GCM kao **associated data**
  (`doccrypt/v1/AES-256-GCM+RSA-OAEP-SHA256+RSA-PSS-SHA256`), pa se ni metapodaci
  ne mogu neprimjetno promijeniti.
- Prije kriptografije se provjeravaju **tipovi i dužine polja** (nonce 12 B, tag
  16 B, omotani ključ i potpis tačno veličine modula).
- Pogrešan primalac i pokvaren tag daju **istu grešku sa istom porukom**
  (`DecryptionError`), da napadač ne može saznati koja provjera je pala.

Kod sa slajda (`crypto/hybrid.py`):

```python
_validate_package(package, recipient_private_key, sender_public_key)    # 1.
try:
    aes_key = oaep_decrypt(recipient_private_key, package.encrypted_key)  # 2.
except ValueError:
    raise DecryptionError(_DECRYPTION_FAILED) from None
try:
    document = gcm_decrypt(aes_key, package.nonce, package.ciphertext,
                           package.tag, _associated_data(package.version))  # 3.
except AuthenticationError:
    raise DecryptionError(_DECRYPTION_FAILED) from None
if not verify_signature(document, package.signature, sender_public_key):  # 4.
    raise SignatureVerificationError(...)
return document                                       # tek kad sve prođe
```

---

## Slajd 14 — AES i AES-GCM

### AES (FIPS 197) — `aes.py`

AES-256 radi nad blokom od 16 bajtova (stanje 4×4) kroz 14 rundi; svaka runda je
SubBytes → ShiftRows → MixColumns → AddRoundKey (zadnja bez MixColumns). Napisali
smo AES-128/192/256, raspored ključeva i dekripciju.

**S-box se ne prepisuje, nego računa** iz aritmetike polja GF(2⁸): S(x) je inverz
od x, pa afina transformacija. `p` prolazi kroz sve elemente polja množenjem sa
generatorom 3, a `q` istim redom unazad, pa je uvijek `q = p⁻¹`:

```python
while True:
    p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF   # p *= 3
    q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xFF          # q /= 3
    if q & 0x80:
        q ^= 0x09
    sbox[p] = q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4) ^ 0x63
    if p == 1:
        break
```

**T-tabele:** SubBytes + ShiftRows + MixColumns jedne runde spojeni su u 4 tabele
od 256 32-bitnih riječi (`TE0[a] = (2·S[a], S[a], S[a], 3·S[a])`, ostale su
rotacije), pa je runda 16 pretraga tabela i XOR-ova:

```python
t0 = te0[s0 >> 24] ^ te1[(s1 >> 16) & 255] ^ te2[(s2 >> 8) & 255] ^ te3[s3 & 255] ^ rk[k]
```

### AES-GCM (NIST SP 800-38D) — `gcm.py`

- **Enkripcija = AES u CTR modu:** blok `nonce ‖ brojač` (brojač počinje od 2) se
  šifruje i XOR-uje sa podacima.
- **Autentikacija = GHASH:** polinom nad GF(2¹²⁸) sa ključem `H = AES_K(0¹²⁸)`:
  `Y = ((X₁·H ⊕ X₂)·H ⊕ …)·H`, a tag je `AES_K(J₀) ⊕ Y`.
- Množenje sa **fiksnim** `H` je linearno, pa ga po ključu pretvaramo u 16 tabela
  po 256 vrijednosti. Blok košta 16 pretraga umjesto 128 koraka:

```python
x = (y ^ int.from_bytes(block, "big")).to_bytes(16, "big")
y = t0[x[0]] ^ t1[x[1]] ^ t2[x[2]] ^ ... ^ t15[x[15]]          # y = (y ⊕ X) · H
```

- Tag se poredi bez ranog prekida, i plaintext se ne vraća ako tag ne valja.
- Podržan je samo 96-bitni nonce (preporuka standarda) i najviše 2³²−2 blokova, da
  se brojač nikad ne ponovi.
- Ispravnost potvrđuju zvanični test vektori (FIPS 197, GCM test cases 13–16).

---

## Slajd 15 — RSA: prosti brojevi, CRT i blinding

### Generisanje ključa — `rsa.py`

1. Nasumičan kandidat od `n/2` bita sa **dva gornja bita postavljena** (proizvod
   dva takva prosta broja ima tačno `n` bita) i postavljenim najnižim bitom.
2. **Sito**: NZD sa proizvodom svih prostih brojeva manjih od 20 000 — jedan poziv
   izbaci većinu složenih kandidata.
3. Uslov `gcd(e, p−1) = 1` za `e = 65537`.
4. **Miller-Rabin** sa nasumičnim bazama (broj rundi po FIPS 186-5).
5. Provjere iz FIPS 186-5: `|p − q| > 2^(n/2−100)` i `d > 2^(n/2)`.

### Privatna operacija `m = c^d mod n`

Koriste je i potpis (PSS) i odmotavanje ključa (OAEP):

- **CRT** — dva stepenovanja sa 1536 bita (mod p i mod q) umjesto jednog sa 3072,
  oko 3–4× brže;
- **blinding** — ulaz se pomnoži sa `r^e` za slučajni `r`, a rezultat sa `r⁻¹`, pa
  vrijeme računa ne zavisi direktno od ulaza;
- **provjera rezultata** javnim eksponentom — poznati napad na CRT bi iz jednog
  pogrešnog rezultata otkrio `p`.

```python
blinded = (c * powmod(r, key.e, n)) % n                # blinding sa slučajnim r
m1 = pow(blinded, key.dp, key.p)                       # CRT polovina mod p
m2 = pow(blinded, key.dq, key.q)                       # CRT polovina mod q
h = (key.qinv * (m1 - m2)) % key.p
m = ((m2 + h * key.q) * pow(r, -1, n)) % n             # spoji i ukloni blinding
if powmod(m, key.e, n) != c:
    raise ValueError("RSA private operation failed verification")
```

### OAEP, PSS i formati ključeva (jedna rečenica na slajdu)

- **OAEP** omotava AES ključ: poruka se dopuni (`lHash ‖ 0…0 ‖ 01 ‖ M`) i dvaput
  maskira MGF1-SHA-256 funkcijom sa slučajnim seed-om; sve greške pri dekodiranju
  daju istu poruku (zaštita od Mangerovog napada).
- **PSS** potpisuje: SHA-256 hash dokumenta + slučajni salt od 32 B; provjera je
  stroga.

```python
h = sha256(bytes(8) + sha256(message).digest() + salt).digest()
db = bytes(ps_len) + b"\x01" + salt
em = xor(db, mgf1(h, len(db))) + h + b"\xbc"           # pa s = em^d mod n
```

- **Formati ključeva** (`asn1.py`, `pem.py`, `keys.py`): vlastiti strogi DER i PEM;
  standardni PKCS#8 (privatni), SubjectPublicKeyInfo (javni) i PBES2 za ključ sa
  lozinkom (PBKDF2-HMAC-SHA256 sa 600 000 iteracija + AES-256-CBC). Testovi
  potvrđuju da ih pišemo bajt-identično kao OpenSSL. Pri učitavanju se provjerava
  konzistentnost ključa (`p·q = n`, `e·d ≡ 1`, CRT parametri) i veličina ≥ 2048 bita.

---

## Slajd 16 — Četiri verzije implementacije

| # | Verzija | Ideja |
| --- | --- | --- |
| 0 | **Biblioteka** | Prva verzija, preko biblioteke `cryptography` (OpenSSL). Zamijenjena jer je zadatak bio sve napisati sami; sada je referenca u testovima i mjerenjima. |
| 1 | **Osnovna** (`python`) | Naš kod u čistom Pythonu: T-tabele, blok po blok, jedan proces. Tačna, ali spora (~1,3 s po MiB). |
| 2 | **Bitsliced** | Čisti Python: bitsliced AES + paralelno računanje na svim jezgrima. |
| 3 | **C** | Vlastiti C kod za AES-GCM (u više niti) i modularno stepenovanje. |

**Usko grlo osnovne verzije (1 MiB):** 93% vremena troši AES-CTR (~1,4 s), a
zapis/učitavanje fajla samo ~0,2% — zato smo ubrzavali AES, a ne format paketa
(binarni format ne bi pomogao).

Okvir desno („Tri verzije, isti rezultat“): sve verzije daju **bajt-identične**
rezultate, pa se paket jedne verzije dešifruje svakom drugom; verzija se bira
jednom postavkom, bez izmjene koda (`DOCCRYPT_BACKEND=python|bitsliced|c` ili
`backend.use("…")`); podrazumijevana je C ako je izgrađena, inače bitsliced.

---

## Slajd 17 — Verzija 2: bitsliced AES + sva jezgra

Na slajdu: kartica sa pet tačaka (bit-ravni, S-box kolo, dijelovi na sva jezgra,
spajanje GHASH-a, potpis uporedo), kod jedne runde i tri broja: **~14×**
(bitslicing u jednom procesu), **33 ms** (AES-GCM za 1 MiB na svim jezgrima,
osnovna 1,27 s) i **256/256** (ulaza S-box kola provjereno).

### Bitsliced AES

**Problem:** u Pythonu svaka pretraga tabele i svaki XOR prolazi kroz interpreter,
a AES-256 ih ima ~224 po bloku. **Rješenje:** računati **sve blokove odjednom**.

- Stanje `n` blokova se čuva kao **128 bit-ravni**. Ravan `(bajt, bit)` je jedan
  Python cijeli broj od `n` bita, čiji je bit `k` taj bit u bloku `k`. Za 1 MiB je
  `n = 65 536`, pa je svaka ravan broj od 8 KiB.
- XOR/AND nad ravnima je **jedan C poziv nad svim blokovima**.
- **SubBytes = logičko kolo od 113 operacija** (Boyar–Peralta: 32 AND, 81 XOR/XNOR),
  provjereno na svih 256 ulaza. Prvi prototip (inverz kao x²⁵⁴) imao je ~900
  operacija i bio ~5× brži od T-tabela; kolo je dalo ~14×.
- **ShiftRows** je samo preimenovanje ravni; **MixColumns** su XOR-ovi (množenje sa
  2 je pomak ravni uz XOR najvišeg bita u bitove 1, 3 i 4); **AddRoundKey** XOR-uje
  ravan sa "sve jedinice" gdje je bit ključa 1.

```python
state = _counter_planes(prefix, ctr0, count, ones)   # ulaz: brojači, bez petlje po blokovima
_add_round_key(state, round_keys[0], ones)
for key in round_keys[1:-1]:
    state = _mix_columns(_sub_shift(state, ones))     # S-box kolo nad svim blokovima
    _add_round_key(state, key, ones)
state = _sub_shift(state, ones)
_add_round_key(state, round_keys[-1], ones)
return _planes_to_bytes(state, count)                 # nazad u bajtove
```

**Ulaz bez petlje po blokovima:** bitovi noncea su isti za sve blokove (ravan je 0
ili "sve jedinice"), a bit `t` brojača je periodičan uzorak (2ᵗ nula, 2ᵗ jedinica…),
pa ga gradimo množenjem sa "repunit" brojem:

```python
offset = ctr0 % period                                  # period = 2^(t+1)
repunit = ((1 << (reps * period)) - 1) // ((1 << period) - 1)
plane = ((((1 << half) - 1) << half) * repunit >> offset) & ones
```

**Izlaz:** ravni se vraćaju u bajtove C-brzim operacijama nad stringovima
(`format`, obrtanje, `bytes.translate`). Ispod 128 blokova (2 KiB) koriste se
T-tabele, a veliki ulazi se dijele na segmente od 65 536 blokova.

**Rezultat:** AES-CTR za 1 MiB ~87 ms umjesto ~1230 ms — **~14× u jednom procesu**.

### Paralelno računanje na svim jezgrima

- **CTR blokovi su nezavisni**, pa se dokument od 128 KiB i više dijeli na dijelove
  (najmanje 32 KiB) koje istovremeno računaju sva jezgra
  (`concurrent.futures.ProcessPoolExecutor`, pool se pravi jednom).
- **GHASH je sekvencijalan**, ali se dijelovi spajaju algebarski: ako dio od `m`
  blokova, računat od nule, daje `G`, onda je **`Y = Y · Hᵐ ⊕ G`**, pa je tag
  identičan kao u jednom procesu:

```python
jobs = [(sign_document, (document, sender_key))] + [
    (_process_chunk, chunk) for chunk in chunks]       # potpis ide prvi
futures = _pool.submit_jobs(jobs)
outputs = _pool.collect(futures)

y = _ghash(tables, 0, aad)
for chunk, (_, partial) in zip(chunks, results):
    y = _gf_mult(y, _gf_pow(h, blocks(chunk))) ^ partial    # Y · H^m ⊕ G
y = _ghash(tables, y, lengths)
```

- **Potpis istovremeno sa enkripcijom** (poseban zadatak): hibridna enkripcija
  ~75 → ~45–60 ms.
- **Prosti brojevi za RSA** se traže na svim jezgrima: RSA-3072 ključ ~0,7 s umjesto
  ~1,2–2,4 s u osnovnoj verziji (generisanje ključa jako varira).
- Bez mogućnosti pokretanja procesa sve radi u jednom procesu;
  `DOCCRYPT_WORKERS=1` isključuje paralelni rad.

**Probano i odbačeno (izmjereno):**

- *paralelni CRT preko procesa* — procesor ima 4 brza i 6 štedljivih jezgara, a
  polovina računa na štedljivom jezgru traje duže od cijelog računa u glavnom procesu;
- *potpis u pozadinskoj niti* — Pythonov `pow` drži GIL ~15 ms i blokira i nit koja
  šalje posao radnicima.

**Rezultat:** AES-GCM za 1 MiB ~33 ms (bilo ~1300 ms u osnovnoj verziji).

---

## Slajd 18 — Verzija 3: vlastiti C kod

Opcionalna Python ekstenzija `_cfast.c` (gradi se sa `pip install -e .` preko
`setup.py`; bez C kompajlera projekat koristi čisti Python). Samo C standardna
biblioteka i Python C API.

**AES-GCM u C-u:** iste T-tabele i GHASH tabele kao u Pythonu, u C petlji. Dokument
se dijeli na dijelove od 1 MiB; svaka nit (POSIX niti na macOS-u/Linuxu, Win32 niti
na Windowsu) radi CTR i GHASH svog dijela u jednom prolazu:

```c
for (Py_ssize_t i = 0; i < len; i += 16) {
    ctr += 1;                                  /* inc32 */
    PUTU32(cb + 12, ctr);
    aes_encrypt(rk, rounds, cb, ks);           /* keystream blok */
    for (Py_ssize_t k = 0; k < n; k++) o[i + k] = in[i + k] ^ ks[k];
}
```

GHASH dijelova se zatim spaja istom formulom kao u bitsliced verziji, pa tag ne
zavisi od broja niti:

```c
/* Continuing GHASH from state y over m blocks gives y * H^m xor G. */
for (Py_ssize_t c = 0; c < nchunks; c++) {
    y = gf_mult(y, hm);          /* hm = H^m za dio c */
    y.hi ^= partials[c].hi;
    y.lo ^= partials[c].lo;
}
```

Za to vrijeme se potpis računa u drugoj niti (C oslobađa GIL), pa hibridna
enkripcija traje skoro koliko i sam AES-GCM.

**Montgomery modularno stepenovanje** (zamjenjuje Pythonov `pow` za RSA i
Miller-Rabin):

- broj se drži u "Montgomery obliku" `a·R mod m` (`R = 2^(64·broj_riječi)`), pa se
  množenje po modulu radi **bez dijeljenja** — dijeljenje sa `R` je pomak za jednu
  64-bitnu riječ;
- **CIOS**: množenje i redukcija se prepliću riječ po riječ; `q` se bira tako da
  donja riječ postane 0 (`minv = −m⁻¹ mod 2⁶⁴`, Newtonova iteracija);
- **5-bitni prozor**: 32 unaprijed izračunata stepena baze, pa na 5 bita
  eksponenta ide 5 kvadriranja i najviše jedno množenje;
- 64-bitne riječi (`unsigned __int128` na GCC/Clang; na MSVC-u `_umul128` /
  `_addcarry_u64`, jer nema 128-bitnog tipa).

```c
for (i = 0; i < n; i++) {
    for (j = 0; j < n; j++) {                  /* t += a · b[i] */
        c += (dlimb_t)a[j] * b[i] + t[j];
        t[j] = (limb_t)c;  c >>= 64;
    }
    q = t[0] * minv;                           /* donja riječ → 0 */
    for (j = 1; j < n; j++) {                  /* t = (t + q · m) / 2^64 */
        c += (dlimb_t)q * m[j] + t[j];
        t[j - 1] = (limb_t)c;  c >>= 64;
    }
}
/* na kraju: ako je t ≥ m, oduzmi m jednom */
```

**GIL:** C funkcije oslobađaju GIL (`Py_BEGIN_ALLOW_THREADS`), pa dvije CRT
polovine idu u dvije niti istovremeno — ovdje je to uspjelo:

```python
pending = _crt_thread().submit(backend.c_powmod, blinded, key.dp, key.p)
m2 = backend.c_powmod(blinded, key.dq, key.q)
m1 = pending.result()
```

**Rezultati sa slajda** (benchmark): AES-GCM 1 MiB **7,6 ms**; 1536-bitno
stepenovanje **2,6 ms** (Python `pow`: 14,7 ms); hibridna enkripcija/dekripcija
1 MiB **7/12 ms**; AES-GCM za 1 GiB **1,14 s** (bilo 6,4 s u jednoj niti). RSA-3072
ključ ~0,15 s (nije na slajdu). C verzija ne koristi radne procese nego niti u C-u.

---

## Slajd 19 — Demo: Alice, Bob i Eve

Tok dema i glavni rezultati. Lijevo četiri koraka:

1. **Ključevi** — Alice, Bob i Eve; Bobov privatni ključ čuva se pod lozinkom.
2. **Alice šalje** — potpis + AES-GCM + RSA-OAEP → `paket.json`.
3. **Bob prima** — 4 provjere, SHA-256 primljenog dokumenta identičan originalu.
4. **Eve napada** — 9 izmijenjenih i lažnih paketa, svi odbijeni.

Desno tri broja: **~27 ms** (slanje + prijem dokumenta od 1 MiB, 10,7 + 15,9 ms),
**4 / 4** (provjere prođu, SHA-256 primljenog = originalu) i **9 / 9** (napada
odbijeno, bez izlaznog fajla), uz napomenu da je cijeli ispis na sljedećem slajdu.

---

## Slajd 20 — Demo: cijeli ispis

Cijeli ispis `doccrypt-demo` (1 MiB, RSA-3072, sa poređenjem verzija) u tri stupca, sa
bojama kao u terminalu: koraci 1–4 lijevo, poređenje verzija i prvi napadi u sredini,
ostali napadi, vremena, tabela poređenja i rezultat desno. Sadržaj je isti kao u
`docs/demo/izlaz.txt`; samo su sažeti razmaci za poravnanje, duge poruke grešaka su
prelomljene, a tabela poređenja je podijeljena na dva uža dijela.

---

## Slajd 21 — Testovi i benchmark

Na slajdu: tri kartice — **Fajlovi** (strogo provjeren JSON, nepoznato polje,
algoritam ili verzija → greška, atomaran upis i dozvole 0600, postojeći fajl se ne
prepisuje), **Testovi** (test vektori, bajt-identično sa OpenSSL-om, sve 3 verzije
isti rezultat, benchmark i grafikoni) i **Benchmark** (6 faza + cijeli hibrid,
3 verzije + OpenSSL na istim ključevima, 1 KiB – 1 GiB, medijana i p10–p90,
izvještaj i grafikoni) — i tri broja: **437** testova, **3 = 3** (verzije daju
bajt-identičan rezultat), **6 + 2** faze + cijela enkripcija i dekripcija.

### Fajlovi, demo i testovi (detalji za pitanja)

**Fajlovi (`files/`):**

- paket je **verzionisan JSON** sa Base64 poljima; učitavanje je strogo
  (nepoznata polja, algoritmi, verzije, neispravan Base64, pogrešne dužine,
  duplirani JSON ključevi i fajlovi > 256 MiB se odbijaju):

```json
{ "format": "doccrypt-package", "version": 1,
  "algorithms": {"encryption": "AES-256-GCM", "key_wrap": "RSA-OAEP-SHA256",
                 "signature": "RSA-PSS-SHA256"},
  "encrypted_key": "...", "nonce": "...", "ciphertext": "...", "tag": "...", "signature": "..." }
```

- **atomaran upis** (privremeni fajl → `fsync` → premještanje), bez prepisivanja
  postojećeg fajla bez `overwrite=True` (hard link koji ne prepisuje), dozvole `0600`.

**Demo (`doccrypt-demo`):** Alice šalje Bobu dokument preko fajlova, Bob ga prima i
provjerava, zatim **9 napada** — izmijenjen ciphertext, tag, nonce, omotani ključ,
potpis; nepodržana verzija; nepoznat algoritam; Eve dešifruje Bobov paket; Eve se
predstavlja kao Alice. **Svi odbijeni, bez izlaznog fajla.** Demo poredi i sve
verzije sa bibliotekom i pravi izvještaj u `demo-out/results/`.

**Testovi (437, `pytest`):**

- zvanični test vektori (AES FIPS 197 za sve veličine ključa, AES-GCM 13–16);
- S-box kolo na svih 256 ulaza; bitsliced = blok po blok; paralelni GCM = jedan proces;
- sve tri verzije daju isti rezultat; C stepenovanje = Python `pow`; višenitni C
  AES-GCM = OpenSSL za 1, 2, 3 i 8 niti;
- poređenje sa bibliotekom: AES/GCM/CBC/PEM bajt-identični, a ključevi, OAEP i PSS
  rade u oba smjera;
- ključevi, potpisi, hibridni tok, serijalizacija, fajlovi, integracija i demo.

### Benchmark (detalji za pitanja)

- **Šta mjeri:** 6 faza (potpis, AES enkripcija, omotavanje, odmotavanje, AES
  dekripcija, provjera), cijelu hibridnu enkripciju i dekripciju, i generisanje
  RSA ključa.
- **Kako:** sve 3 verzije + OpenSSL na istim ključevima i istom dokumentu;
  veličine po izboru (1 KiB – 1 GiB); svako mjerenje se čuva, a izvještava se
  medijana i raspon p10–p90.
- **Šta pravi:** sva pojedinačna mjerenja, izvještaj (medijana i p10–p90),
  grafikone za izvještaj i poređenje sa radovima.

Ključevi i sadržaj dokumenta se nigdje ne zapisuju. Na slajdu nema komandi; one su
u README-u (odjeljak Benchmark).

---

## Slajd 22 — Vrijeme izvršavanja za dokument od 1 MiB

Izmjereno sa `doccrypt-benchmark --sizes 1KiB,1MiB,10MiB,100MiB,1GiB --keygen
--repeat 3`, MacBook Air (Apple M4, 10 jezgara), Python 3.15, medijana.

**Graf (stupci, linearna skala u ms):** ukupno vrijeme enkripcije + dekripcije za
1 MiB i RSA-3072. Stupac osnovne verzije je namjerno skraćen (oznaka prekida), da bi se
ostali vidjeli; desno je tekst koji objašnjava šta je mjereno i svaku verziju:

| Verzija | Enkripcija + dekripcija | Ubrzanje vs. osnovna |
| --- | --- | --- |
| Osnovna | ~2600 ms | 1× |
| Bitsliced (+ paralelno) | ~118 ms | **~22×** |
| C | ~19 ms | **~137×** |
| Biblioteka (OpenSSL) | ~5,5 ms | ~480× |

Naš C kod je ~3,5× sporiji od OpenSSL-a (RSA ~2,5×); razlika je uglavnom AES, jer
OpenSSL koristi posebne instrukcije procesora (to piše i u tekstu na slajdu).

**Tabela po operacijama** (nije na slajdu, za pitanja), 1 MiB, RSA-3072:

| Operacija | 1. Osnovna | 2. Bitsliced | 3. C | 0. Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| Generisanje RSA ključa | 1,18 s | 0,66 s | **0,15 s** | 0,08 s |
| AES-256-GCM enkripcija | 1,27 s | 33,5 ms | **7,6 ms** | 0,24 ms |
| RSA-OAEP odmotavanje | 31,4 ms | 31,3 ms | **4,6 ms** | 1,8 ms |
| RSA-PSS potpis | 32,6 ms | 36,4 ms | **6,0 ms** | 2,6 ms |
| RSA-PSS provjera | 1,2 ms | 1,2 ms | **1,0 ms** | 0,7 ms |
| **Hibridna enkripcija** | **1,30 s** | **37,4 ms** | **7,0 ms** | **2,7 ms** |
| **Hibridna dekripcija** | **1,30 s** | **81,0 ms** | **12,0 ms** | **2,7 ms** |

- Bitslicing ubrzava samo AES; RSA je isti u obje Python verzije (obje koriste
  Pythonov `pow`). C verzija ubrzava oboje.
- Najveća preostala razlika je kod AES-a: OpenSSL koristi posebne AES instrukcije
  procesora (AES-NI / ARMv8 Crypto), a mi algoritam namjerno računamo sami.
- Generisanje ključa jako varira (zavisi od toga koliko brzo se nađe prost broj).

---

## Slajd 23 — Brzina po veličini dokumenta

Na slajdu je grafikon `docs/benchmark/hybrid.png`: hibridna enkripcija (lijevo) i
dekripcija (desno) za 1 KiB – 1 GiB, sve tri verzije i OpenSSL, obje ose
logaritamske. Brojke (enkripcija / dekripcija, RSA-3072):

| Veličina | 1. Osnovna | 2. Bitsliced | 3. C | 0. Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| 1 KiB | 35 / 35 ms | 35 / 35 ms | 5,0 / 5,0 ms | 1,9 / 1,9 ms |
| 1 MiB | 1,30 / 1,30 s | 37 / 81 ms | 7,0 / 12,0 ms | 2,7 / 2,7 ms |
| 10 MiB | 13,0 / 13,0 s | 415 / 425 ms | 16 / 22 ms | 11 / 11 ms |
| 100 MiB | 126 / 127 s | 3,8 / 3,7 s | 88 / 150 ms | 91 / 90 ms |
| 1 GiB | nije mjereno | 47,8 / 44,0 s | 1,20 / 1,49 s | 0,90 / 0,90 s |

Poruka: na 1 KiB vrijeme određuje RSA, a od ~10 MiB AES-GCM i SHA-256. Na velikim
dokumentima C linija skoro dodiruje biblioteku (100 MiB: 88 naspram 91 ms), jer je
AES-GCM višenitni (1 GiB: 6,4 → 1,14 s) i potpis se računa uporedo sa šifrovanjem.
Dekripcija je sporija jer se potpis smije provjeriti tek nakon taga. Osnovna verzija
za 1 GiB nije mjerena (~22 min).

---

## Slajd 24 — Poređenje sa literaturom

Naša C verzija prema radovima sa slajda 6 (različiti, stariji računari, pa je
poređenje okvirno). Graf: hibridna enkripcija u sekundama za veličine iz rada
Ahialey et al. (medijana od 9 mjerenja):

| Veličina | Ahialey et al. 2025 (enk / dek) | DocCrypt, 3. C (enk / dek) |
| --- | --- | --- |
| 251,29 MB | 0,7052 / 0,7084 s | 0,26 / 0,37 s |
| 503,61 MB | 1,7151 / 1,6326 s | 0,59 / 0,71 s |
| 751,04 MB | 2,3526 / 2,2315 s | 0,88 / 1,17 s |
| 1003,99 MB | 3,4216 / 2,8129 s | 1,14 / 1,40 s |

Velike brojke na slajdu:

- **2,7–3,0×** — brža enkripcija od Ahialey et al. (isti algoritmi; oni SHA3-256 +
  RSA + AES-GCM, mi SHA-256 sa RSA potpisom + RSA + AES-GCM); dekripcija 1,9–2,3×;
- **0,59 s** — 503,61 MB (~14× brže); Murad i Rahouma navode ~8 s za 500 MB
  (dvostruki AES, jedini broj u tekstu);
- **~1,7 ms** — 1 KiB sa RSA-2048, cijeli hibrid; Sinha navodi RSA 5–50 ms i potpis
  ~10 ms.

Dio razlike dolazi od procesora, pa poređenje pokazuje da je naša implementacija
bez kripto biblioteka brza koliko i objavljeni sistemi ili brža, a ne da je njihov
kod lošiji. Grafikoni sa sva tri poređenja su u README-u (`docs/benchmark/literatura/`).

---

## Slajd 25 — Zaključak i sljedeći koraci

**Četiri zaključka:**

1. **Tačno** — zvanični test vektori (FIPS 197, GCM) i bajt-identično sa OpenSSL-om;
   437 testova, svih 9 napada odbijeno bez izlaznog fajla.
2. **Mjeriti prvo** — prije optimizacije: AES-CTR 93% vremena, fajlovi 0,2% →
   ubrzavali smo AES. Benchmark mjeri 6 faza za 1 KiB do 1 GiB.
3. **Bitslicing** — čisti Python, svi blokovi odjednom + sva jezgra: 1 MiB za 118 ms
   umjesto 2,6 s (~22×), bez ijedne linije C-a.
4. **Vlastiti C** — 1 MiB za 19 ms (~137×), ~3,5× od OpenSSL-a; 1 GiB za 1,2 s,
   2,7–3,0× brže od Ahialey et al.

**Ograničenja:**

- kod nije pisan da radi u konstantnom vremenu (moguć side-channel napad), pa nije
  za produkciju;
- potpis je posebno polje u paketu i nije šifrovan, pa se može provjeriti
  pretpostavka o sadržaju dokumenta;
- povjerenje u javni ključ pošiljaoca mora se uspostaviti van paketa.

**Sljedeći koraci:**

- **Desktop aplikacija**: grafički interfejs u kom ćemo pokazati stvarno slanje i
  prijem dokumenta — generisanje i učitavanje ključeva, odabir fajla, šifrovanje,
  prijem, provjeru potpisa i jasan prikaz greške kod izmijenjenog paketa.

---

## Slajd 26 — Desktop aplikacija: slanje između dva računara

Lijevo četiri koraka, desno snimak Alicinog prozora (`doccrypt-app`):

1. **Pronalazak u mreži** — UDP objava: ime, port i otisak ključa; objava ništa
   ne dokazuje, jer svako može objaviti bilo šta. Preko Tailscalea (`100.x`)
   objava ide direktno, pa se uređaji vide i iz različitih mreža.
2. **Spajanje** — TCP veza; primalac prihvati, odbije ili utiša zahtjev, pa
   obje strane pošalju svoj javni ključ.
3. **Otisci naglas** — korisnici uporede otiske ključeva (96 bita SHA-256);
   slanje je dozvoljeno tek kad potvrde obje strane.
4. **Slanje i prijem** — isti paket kao u demu; ime fajla je unutar šifrovanog i
   potpisanog dijela.

Na snimku: otisci potvrđeni, `ugovor.pdf` primljen i provjeren, dva paketa koja
je Eve izmijenila su odbijena.

---

## Slajd 27 — Prijem: jasan ishod za svaki paket

Lijevo snimak Bobovog prozora, desno pet mogućih ishoda:

- **✓ Primljeno i provjereno** — 4 provjere prošle, dokument sačuvan, pošiljalac
  dobija potvrdu.
- **✗ Izmijenjen paket** — ista poruka za izmijenjen paket i pogrešan ključ.
- **✗ Pogrešan potpis** — potpis nije važeći za ključ pošiljaoca.
- **✗ Ponovljen paket (replay)** — aplikacija pamti već primljene pakete.
- **Otisci nisu potvrđeni** — paket se odbija i ne otvara se.

U prozoru i dnevniku nema ključeva, lozinki ni sadržaja, samo imena, veličine,
vremena i SHA-256 otisci.

---

## Slajd 28 — Eve u mreži: dva načina napada

Lijevo dva načina, desno snimak Evinog prozora (`doccrypt-app --eve`):

- **Prisluškivanje i izmjena** — Eve se predstavi kao „Bob“ i prosljeđuje prave
  ključeve; vidi samo šifrat, veličinu i nonce; 8 izmjena paketa (šifrat, tag,
  nonce, omotani ključ, potpis, verzija, algoritam, lažni dokument) + replay →
  sve odbijeno. Odbačen paket pošiljalac vidi po tome što nema potvrde.
- **Zamjena ključeva (MITM)** — Eve podmetne svoj javni ključ objema stranama;
  otisci na ekranu se ne poklapaju sa onim što druga strana pročita naglas; ako
  ih korisnici ipak potvrde, Eve čita svaki dokument.

Prozor prati izabrano ime napadača, a klik na presretnuti paket pokazuje njegove
detalje. Poruka slajda: povjerenje u javni ključ uspostavlja poređenje otisaka.

---

## Slajd 29 — Jedna aplikacija, više prozora

Lijevo snimak početnog prozora (Alice, Bob i Eve otvoreni), desno tri kartice:

- **Način rada** — bez napadača: samo uređaji; sa napadačem: dozvoljen i prozor
  Eve (`--eve`).
- **Prozori unutar aplikacije** — brzi start: Alice i Bob, ili Alice, Bob i Eve;
  novi prozor: uloga, ime, RSA ključ; svaki prozor ima svoj ključ, port i folder.
- **Na više računara** — svaki računar pokrene `doccrypt-app`; uređaji se sami
  pronađu u lokalnoj mreži i preko Tailscalea, inače ručni unos `IP:port`.

Ispod: sve komande i opcije su i u aplikaciji (meni Pomoć → Komande i opcije).

---

## Slajd 30 — Aplikacija: pokretanje i testovi

Gore tri broja: **498** testova, svi prolaze (437 + 61 za aplikaciju), **9 / 9**
Evinih izmjena i replay napada odbijeno, **3** uloge (u jednoj aplikaciji ili na
više računara). Dole lijevo komande, desno šta pokrivaju testovi:

```bash
doccrypt-app               # početni prozor
doccrypt-app --eve         # sa napadačem
doccrypt-app --demo --eve  # Alice, Bob i Eve
doccrypt-app --name Bob    # odmah uređaj Bob
--backend python|bitsliced|c    --key-size 3072    --port 47801
--data-dir FOLDER          # FOLDER/<ime>
```

Testovi (`tests/test_app.py`, `tests/test_app_gui.py`): okviri protokola i
odbijanje neispravnih poruka, slanje u oba smjera istovremeno, bez potvrde
otisaka nema slanja ni otvaranja, dolazni zahtjev se odobrava/odbija/utišava,
svaka Evina izmjena i replay odbijeni, zamjena ključeva vidljiva u otiscima,
prozori unutar aplikacije, način rada i opcije.

Snimci ekrana na slajdovima 26–28 su iz pokretanja tri prozora na jednom računaru
(Alice → Eve → Bob, RSA-2048), a na slajdu 29 iz početnog prozora.

---

## Dodatak: kako pokrenuti za vrijeme prezentacije

```bash
source .venv/bin/activate
doccrypt-demo                                        # cijeli tok + poređenje verzija
DOCCRYPT_BACKEND=python doccrypt-demo --no-compare   # samo osnovna verzija
doccrypt-benchmark --sizes 1KiB,1MiB --backends c   # brzi benchmark (~ pola minute)
pytest -q                                            # 498 testova
doccrypt-app --demo --eve                            # aplikacija: Alice, Bob i Eve odmah otvoreni
```

Struktura kriptografskog dijela:

```text
src/doccrypt/crypto/
├── hybrid.py, signatures.py, keys.py, errors.py
└── primitives/
    ├── aes.py, gcm.py, rsa.py, asn1.py, pem.py   # naši algoritmi
    ├── bitslice.py                               # verzija 2
    ├── _cfast.c                                  # verzija 3 (C)
    ├── backend.py                                # izbor verzije
    └── _pool.py                                  # paralelni rad
```
