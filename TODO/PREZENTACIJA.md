# DocCrypt — materijal za prezentaciju na vježbi

Ovaj dokument prati drugi dio prezentacije `TODO/DocCrypt_prezentacija.pptx`
(**slajdovi 12–25**). Prezentacija nije u gitu (`*.pptx` je u `.gitignore`).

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
| 17 | Verzija 2: bitsliced AES | [Slajd 17](#slajd-17--verzija-2-bitsliced-aes) |
| 18 | Paralelno računanje na svim jezgrima | [Slajd 18](#slajd-18--paralelno-računanje-na-svim-jezgrima) |
| 19 | Verzija 3: vlastiti C kod | [Slajd 19](#slajd-19--verzija-3-vlastiti-c-kod) |
| 20 | Fajlovi, demo i testovi | [Slajd 20](#slajd-20--fajlovi-demo-i-testovi) |
| 21–22 | Poređenje brzina (graf i tabela) | [Slajdovi 21–22](#slajdovi-2122--poređenje-brzina) |
| 23 | Brzina po veličini dokumenta — macOS i Windows | [Slajd 23](#slajd-23--brzina-po-veličini-dokumenta--macos-i-windows) |
| 24 | Poređenje sa literaturom | [Slajd 24](#slajd-24--poređenje-sa-literaturom) |
| 25 | Zaključak | [Slajd 25](#slajd-25--zaključak-i-sljedeći-koraci) |

---

## Slajd 12 — Šta smo uradili

Uvodni slajd drugog dijela:

- sve kriptografske algoritme smo napisali sami, bez kripto biblioteka;
- napravili smo tri verzije iste implementacije, od najjednostavnije do najbrže
  (osnovna, bitsliced, C), i uporedili ih sa bibliotekom `cryptography` (OpenSSL);
- na kraju pokazujemo koliko smo brzine dobili, na dva računara (macOS i
  Windows), i poredimo rezultate sa radovima iz literature.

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

Verzija se bira sa `DOCCRYPT_BACKEND=python|bitsliced|c` (ili
`doccrypt-demo --backend …`, `backend.use("…")`). Sve verzije daju
**bajt-identične** rezultate, a paket jedne verzije se dešifruje svakom drugom.

---

## Slajd 17 — Verzija 2: bitsliced AES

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

---

## Slajd 18 — Paralelno računanje na svim jezgrima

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
- **Prosti brojevi za RSA** se traže na svim jezgrima: RSA-3072 ključ ~2,4 s → ~0,7 s.
- Bez mogućnosti pokretanja procesa sve radi u jednom procesu;
  `DOCCRYPT_WORKERS=1` isključuje paralelni rad.

**Probano i odbačeno (izmjereno):**

- *paralelni CRT preko procesa* — procesor ima 4 brza i 6 štedljivih jezgara, a
  polovina računa na štedljivom jezgru traje duže od cijelog računa u glavnom procesu;
- *potpis u pozadinskoj niti* — Pythonov `pow` drži GIL ~15 ms i blokira i nit koja
  šalje posao radnicima.

**Rezultat:** AES-GCM za 1 MiB ~33 ms (bilo ~1300 ms u osnovnoj verziji).

---

## Slajd 19 — Verzija 3: vlastiti C kod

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

**Rezultati sa slajda:** AES-GCM 1 MiB **6,5 ms**; 1536-bitno stepenovanje
**2,6 ms** (Python `pow`: 14,7 ms); hibridna enkripcija/dekripcija 1 MiB **8/12 ms**;
AES-GCM za 1 GiB **1,18 s** (bilo 6,4 s u jednoj niti, M4). RSA-3072 ključ ~0,14 s
(nije na slajdu). C verzija ne koristi radne procese nego niti u C-u.

---

## Slajd 20 — Fajlovi, demo i testovi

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

**Testovi (435, `pytest`):**

- zvanični test vektori (AES FIPS 197 za sve veličine ključa, AES-GCM 13–16);
- S-box kolo na svih 256 ulaza; bitsliced = blok po blok; paralelni GCM = jedan proces;
- sve tri verzije daju isti rezultat; C stepenovanje = Python `pow`; višenitni C
  AES-GCM = OpenSSL za 1, 2, 3 i 8 niti;
- poređenje sa bibliotekom: AES/GCM/CBC/PEM bajt-identični, a ključevi, OAEP i PSS
  rade u oba smjera;
- ključevi, potpisi, hibridni tok, serijalizacija, fajlovi, integracija i demo.

Komande sa slajda:

```bash
doccrypt-demo                     # cijeli tok, 9 napada, poređenje verzija
python tests/speed_comparison.py  # brzine po operacijama -> demo-out/results-speed/
python tests/size_comparison.py   # 1 KiB – 1 GiB: hibrid, AES-GCM, PSS
pytest -q                         # 435 testova
```

---

## Slajdovi 21–22 — Poređenje brzina

**Slajd 21 (graf, log skala):** ukupno vrijeme enkripcije + dekripcije za 1 MiB i
RSA-3072:

| Verzija | Enkripcija + dekripcija | Ubrzanje vs. osnovna |
| --- | --- | --- |
| Osnovna | ~2659 ms | 1× |
| Bitsliced (+ paralelno) | ~103 ms | **~25×** |
| C | ~20 ms | **~130×** |
| Biblioteka (OpenSSL) | ~6,3 ms | ~410× |

Naš C kod je ~3× sporiji od OpenSSL-a (RSA samo ~2×).

**Slajd 22 (tabela po operacijama)** — 1 MiB, RSA-3072, MacBook Air (Apple M4,
10 jezgara: 4 brza + 6 štedljivih), Python 3.15, medijana mjerenja:

| Operacija | 1. Osnovna | 2. Bitsliced | 3. C | 0. Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| Generisanje RSA ključa | ~2,4 s | ~0,7 s | **~0,14 s** | ~0,05–0,3 s |
| AES-256-GCM enkripcija | 1318 ms | 33–49 ms | **6,5 ms** | 0,29 ms |
| RSA-OAEP odmotavanje | 32 ms | 32 ms | **4,5 ms** | 2,0 ms |
| RSA-PSS potpis | 33 ms | 33 ms | **5,1 ms** | 2,7 ms |
| RSA-PSS provjera | 1,2 ms | 1,2 ms | **1,0 ms** | 0,7 ms |
| **Hibridna enkripcija** | **1343 ms** | **37–45 ms** | **8,1 ms** | **2,8 ms** |
| **Hibridna dekripcija** | **1316 ms** | **66 ms** | **12,0 ms** | **3,5 ms** |

- Bitslicing ubrzava samo AES; RSA je isti u obje Python verzije (obje koriste
  Pythonov `pow`). C verzija ubrzava oboje.
- Najveća preostala razlika je kod AES-a: OpenSSL koristi posebne AES instrukcije
  procesora (AES-NI / ARMv8 Crypto), a mi algoritam namjerno računamo sami.
- Generisanje ključa jako varira (zavisi od toga koliko brzo se nađe prost broj).

Brojke se mogu ponoviti sa `python tests/speed_comparison.py`.

---

## Slajd 23 — Brzina po veličini dokumenta — macOS i Windows

Hibridna enkripcija / dekripcija, RSA-3072 (`python tests/size_comparison.py`).
macOS: MacBook Air, Apple M4 (10 jezgara); Windows: AMD Ryzen 7 5825U (8 jezgara /
16 niti):

| Veličina | 2. Bitsliced (macOS) | 3. C — macOS | 3. C — Windows | 0. Biblioteka (macOS) |
| --- | --- | --- | --- | --- |
| 1 KiB | 35 / 35 ms | 5,0 / 5,0 ms | 4,9 / 4,6 ms | 1,9 / 1,9 ms |
| 1 MiB | 37–45 / 66 ms | 7,0 / 11,9 ms | 6,7 / 11,0 ms | 2,8 / 3,5 ms |
| 10 MiB | 0,46 / 0,46 s | 14 / 19 ms | 14 / 22 ms | 11 / 11 ms |
| 100 MiB | 4,3 / 3,9 s | 93 / 146 ms | 107 / 148 ms | 91 / 91 ms |
| 1 GiB | 56 / 55 s | 1,29 / 1,54 s | 1,10 / 1,58 s | 0,90 / 0,90 s |

Velike brojke na slajdu:

- **6,4 → 1,18 s** — AES-GCM za 1 GiB na M4, jedna nit → više niti (~5,4×);
- **1,29 / 1,54 s** — hibrid 1 GiB, macOS;
- **1,10 / 1,58 s** — hibrid 1 GiB, Windows.

Poruka: na 1 KiB vrijeme određuje RSA, a od ~10 MiB AES-GCM. C verzija daje skoro
ista vremena na oba računara. Enkripcija je blizu biblioteke jer se potpis računa
istovremeno sa šifrovanjem; dekripcija je sporija jer se potpis smije provjeriti tek
nakon taga. Osnovna verzija za 1 GiB nije mjerena (procjena ~22 min).

---

## Slajd 24 — Poređenje sa literaturom

Naša C verzija prema radovima sa slajda 6 (različiti uređaji, pa je poređenje
okvirno). Graf: hibridna enkripcija u sekundama za veličine iz rada Ahialey et al.

| Veličina | Ahialey et al. 2025 (enk / dek) | DocCrypt C — macOS | DocCrypt C — Windows |
| --- | --- | --- | --- |
| 251,29 MB | 0,7052 / 0,7084 s | 0,30 / 0,43 s | 0,28 / 0,37 s |
| 503,61 MB | 1,7151 / 1,6326 s | 0,56 / 0,75 s | 0,51 / 0,72 s |
| 751,04 MB | 2,3526 / 2,2315 s | 0,92 / 1,07 s | 0,75 / 1,06 s |
| 1003,99 MB | 3,4216 / 2,8129 s | 1,19 / 1,40 s | 1,03 / 1,45 s |

Velike brojke na slajdu:

- **2,3–3,4×** — brža enkripcija od Ahialey et al. (isti algoritmi: RSA-3072 +
  AES-256-GCM); dekripcija ~1,6–2,3×;
- **0,56 s** — 503,61 MB na macOS-u; Murad i Rahouma navode ~8 s za 500 MB
  (dvostruki AES, samo grafici);
- **~1,7 ms** — 1 KiB sa RSA-2048, cijeli hibrid; Sinha navodi RSA 5–50 ms i potpis
  ~10 ms.

Komande: `python tests/size_comparison.py --backends c --sizes
251290000,503610000,751040000,1003990000` i `--key-size 2048 --sizes 1KiB`.

---

## Slajd 25 — Zaključak i sljedeći koraci

**Četiri zaključka:**

1. **Tačno** — potvrđeno test vektorima i poređenjem sa OpenSSL-om; 435 testova, svih
   9 napada odbijeno.
2. **Prvo mjeriti** — AES-CTR je 93% vremena; binarni format (0,2%) je odbačen.
3. **Bitslicing** — svi blokovi odjednom + sva jezgra: ~25× bez ijedne linije C-a.
4. **Vlastiti C** — ~130× od osnovne verzije, ~3× od OpenSSL-a (RSA ~2×); sa
   višenitnim AES-GCM-om 1 GiB za ~1,3 s, brže od rezultata iz literature.

**Ograničenja:**

- kod nije pisan da radi u konstantnom vremenu (moguć side-channel napad), pa nije
  za produkciju;
- potpis je posebno polje u paketu i nije šifrovan, pa se može provjeriti
  pretpostavka o sadržaju dokumenta;
- povjerenje u javni ključ pošiljaoca mora se uspostaviti van paketa.

**Sljedeći koraci:**

- **Benchmark modul** (`benchmark/`, `reports/`): mjerenje svake faze (potpis, AES,
  omotavanje, odmotavanje, dešifrovanje, provjera) za više veličina dokumenata, sa
  ponovljenim uzorcima, grafikonima i izvještajem.
- **Desktop aplikacija**: grafički interfejs u kom ćemo pokazati stvarno slanje i
  prijem dokumenta — generisanje i učitavanje ključeva, odabir fajla, šifrovanje,
  prijem, provjeru potpisa i jasan prikaz greške kod izmijenjenog paketa.

---

## Dodatak: kako pokrenuti za vrijeme prezentacije

```bash
source .venv/bin/activate
doccrypt-demo                                        # cijeli tok + poređenje verzija
DOCCRYPT_BACKEND=python doccrypt-demo --no-compare   # samo osnovna verzija
python tests/speed_comparison.py                     # tabela brzina po operacijama
python tests/size_comparison.py                      # brzine po veličini dokumenta
pytest -q                                            # 435 testova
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
