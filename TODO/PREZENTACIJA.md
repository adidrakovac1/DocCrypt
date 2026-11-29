# DocCrypt — materijal za prezentaciju na vježbi

Sistem za sigurno slanje dokumenata: **hibridna enkripcija** (AES-256-GCM +
RSA-OAEP) uz **digitalni potpis** (RSA-PSS). Svi algoritmi su implementirani
**samostalno**, bez kripto biblioteka (iz standardne biblioteke koristimo samo
`hashlib` za SHA-256/PBKDF2 i `os.urandom` za slučajne brojeve).

**Plan izlaganja:** protokol → kripto algoritmi → ubrzanja (bitslicing,
paralelizam, C) → fajlovi → demo i testovi → poređenje brzina.

---

## 1. Protokol (šta se dešava sa dokumentom)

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

Verzija paketa i nazivi algoritama ulaze u AES-GCM kao *associated data*, pa
su i metapodaci zaštićeni. Dekripcija (`crypto/hybrid.py`) vraća dokument tek
nakon svih provjera:

```python
aes_key = oaep_decrypt(recipient_private_key, package.encrypted_key)    # 2.
document = gcm_decrypt(aes_key, package.nonce, package.ciphertext,
                       package.tag, _associated_data(package.version))  # 3.
if not verify_signature(document, package.signature, sender_public_key):  # 4.
    raise SignatureVerificationError(...)
return document
```

---

## 2. Kripto algoritmi (`src/doccrypt/crypto/primitives/`)

### 2.1 AES (FIPS 197) — `aes.py`

- **S-box se ne prepisuje, nego računa**: inverz u GF(2⁸) + afina transformacija.
  `p` prolazi kroz sve elemente množenjem sa generatorom 3, a `q` ide unazad,
  pa je `q = p⁻¹`:

```python
p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF   # p *= 3
q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xFF          # q /= 3
if q & 0x80: q ^= 0x09
sbox[p] = q ^ rotl8(q,1) ^ rotl8(q,2) ^ rotl8(q,3) ^ rotl8(q,4) ^ 0x63
```

- **T-tabele**: SubBytes + ShiftRows + MixColumns jedne runde spojeni su u 4
  tabele od 256 riječi, pa je runda 16 pretraga i XOR-ova:

```python
t0 = te0[s0 >> 24] ^ te1[(s1 >> 16) & 255] ^ te2[(s2 >> 8) & 255] ^ te3[s3 & 255] ^ rk[k]
```

- Dekripcija (samo za šifrovane privatne ključeve, CBC) je klasična inverzna šifra.

### 2.2 AES-GCM (NIST SP 800-38D) — `gcm.py`

- Enkripcija = AES u **CTR** modu; autentikacija = **GHASH**, polinom nad
  GF(2¹²⁸) sa ključem `H = AES_K(0)`.
- Množenje sa fiksnim `H` je linearno, pa ga po ključu pretvaramo u 16 tabela
  (po jedna za svaki bajt bloka). Blok košta 16 pretraga umjesto 128 koraka:

```python
x = (y ^ int.from_bytes(block, "big")).to_bytes(16, "big")
y = t0[x[0]] ^ t1[x[1]] ^ ... ^ t15[x[15]]          # y = (y ⊕ X) · H
```

- Tag se poredi bez ranog prekida, a plaintext se ne vraća ako tag ne valja.

### 2.3 RSA (RFC 8017) — `rsa.py`

- **Prosti brojevi**: nasumičan kandidat sa dva gornja bita postavljena → sito
  (NZD sa proizvodom prostih < 20000) → **Miller-Rabin** sa nasumičnim bazama.
- **Privatna operacija**: CRT (dva stepenovanja sa pola veličine) + *blinding*
  (zaštita od jednostavnih vremenskih napada) + provjera rezultata javnim
  eksponentom (zaštita od grešaka):

```python
blinded = (c * powmod(r, key.e, n)) % n                # blinding sa slučajnim r
m1 = pow(blinded, key.dp, key.p)                       # CRT polovina mod p
m2 = pow(blinded, key.dq, key.q)                       # CRT polovina mod q
h = (key.qinv * (m1 - m2)) % key.p
m = ((m2 + h * key.q) * pow(r, -1, n)) % n             # spoji i ukloni blinding
if powmod(m, key.e, n) != c: raise ValueError(...)     # provjera
```

- **OAEP** (omotavanje AES ključa) i **PSS** (potpis) sa SHA-256 i MGF1.
  PSS kodiranje prije RSA operacije:

```python
h = sha256(bytes(8) + sha256(message).digest() + salt).digest()
db = bytes(ps_len) + b"\x01" + salt
em = xor(db, mgf1(h, len(db))) + h + b"\xbc"
```

### 2.4 Formati ključeva — `asn1.py`, `pem.py`, `keys.py`

- Vlastiti strogi **DER** enkoder/dekoder (odbija nekanonske dužine, višak
  bajtova…) i **PEM**.
- Standardni formati: **PKCS#8** (privatni), **SubjectPublicKeyInfo** (javni),
  **PBES2** za ključ zaštićen lozinkom (PBKDF2-HMAC-SHA256, 600 000 iteracija
  + AES-256-CBC). Ključevi su bajt-identični onima iz OpenSSL-a, pa ih čitaju
  i druge biblioteke.

---

## 3. Ubrzanja — četiri verzije

| # | Verzija | Ideja |
| --- | --- | --- |
| 0 | **Prva verzija (biblioteka)** | Isti protokol preko biblioteke `cryptography` (OpenSSL). Zamijenjena jer je zadatak bio implementirati sve sami; sada služi samo kao referenca u testovima. |
| 1 | **Osnovna** (`python`) | Naša implementacija u čistom Pythonu: T-tabele, blok po blok, jedan proces. Tačna, ali spora (~1,3 s po MiB). |
| 2 | **Bitsliced** | Čisti Python: bitsliced AES + paralelno računanje na svim jezgrima. |
| 3 | **C** | Vlastiti C kod za AES-GCM i modularno stepenovanje. |

Verzija se bira sa `DOCCRYPT_BACKEND=python|bitsliced|c` (`backend.py`); sve
daju **bajt-identične** rezultate.

### 3.1 Bitsliced AES — `bitslice.py`

Problem osnovne verzije: Python troši vrijeme na svaku pretragu tabele.
Rješenje: računati **sve blokove odjednom**.

- Stanje `n` blokova = **128 "bit-ravni"**. Ravan `(bajt, bit)` je jedan Python
  cijeli broj od `n` bita, gdje je bit `k` taj bit u bloku `k`.
- Svaka XOR/AND operacija nad ravni je **jedan C poziv nad svim blokovima**.
- **S-box = logičko kolo od 113 operacija** (Boyar–Peralta), provjereno na svih
  256 ulaza; ShiftRows je samo preimenovanje ravni; MixColumns su XOR-ovi.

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

- Ulazne ravni se grade aritmetički: bit `t` brojača je periodičan uzorak,
  pa ga pravimo množenjem sa "repunit" brojem umjesto petljom po blokovima.
- Izlaz se transponuje C-brzim operacijama nad stringovima (`format`, `translate`).
- Rezultat: **~14× brže** od T-tabela u jednom procesu (1 MiB: ~87 ms umjesto ~1230 ms).

### 3.2 Paralelizam (bitsliced verzija) — `gcm.py`, `_pool.py`

- CTR blokovi su nezavisni → dokument se dijeli na dijelove koje računaju sva
  jezgra (`concurrent.futures`).
- GHASH je sekvencijalan, ali se dijelovi spajaju algebarski
  (`Y = Y_prethodni · H^m ⊕ G_dio`), pa je tag identičan:

```python
# pojednostavljeno iz gcm._run
for chunk, (_, partial) in zip(chunks, results):
    y = _gf_mult(y, _gf_pow(h, blocks_in(chunk))) ^ partial
```

- Potpis se računa u radnom procesu **istovremeno** sa AES-GCM-om, a prosti
  brojevi za RSA se traže na svim jezgrima.
- Probano i odbačeno uz mjerenje: paralelni CRT preko procesa i potpis u
  pozadinskoj niti — Pythonov `pow` drži GIL ~15 ms, pa nema dobitka.

### 3.3 Vlastiti C kod — `_cfast.c`

Opcionalna Python ekstenzija (gradi se sa `pip install -e .`; bez kompajlera
projekat koristi čisti Python). Samo C standardna biblioteka i Python C API.

- **AES-GCM**: iste T-tabele i GHASH tabele kao u Pythonu, ali u C petlji:

```c
for (Py_ssize_t i = 0; i < len; i += 16) {
    ctr += 1;                          /* inc32 */
    PUTU32(cb + 12, ctr);
    aes_encrypt(rk, rounds, cb, ks);   /* keystream blok */
    for (k = 0; k < n; k++) o[i + k] = in[i + k] ^ ks[k];
}
```

- **Montgomery modularno stepenovanje** (CIOS, 64-bitni limbovi, 5-bitni
  prozor) za RSA i Miller-Rabin — zamjenjuje Pythonov `pow` (~5,6× brže za
  1536-bitne brojeve). Srce je Montgomery množenje bez dijeljenja:

```c
for (i = 0; i < n; i++) {
    for (j = 0; j < n; j++) { c += (dlimb_t)a[j] * b[i] + t[j]; t[j] = (limb_t)c; c >>= LIMB_BITS; }
    ...
    limb_t q = t[0] * minv;            /* izbor q tako da je donji limb 0 */
    for (j = 1; j < n; j++) { c += (dlimb_t)q * m[j] + t[j]; t[j-1] = (limb_t)c; c >>= LIMB_BITS; }
    ...                                 /* pomak za jedan limb = dijeljenje sa R */
}
```

- Obje funkcije **oslobađaju GIL** (`Py_BEGIN_ALLOW_THREADS`), pa se dvije CRT
  polovine RSA računaju u dvije niti istovremeno:

```python
pending = _crt_thread().submit(backend.c_powmod, blinded, key.dp, key.p)
m2 = backend.c_powmod(blinded, key.dq, key.q)
m1 = pending.result()
```

---

## 4. Fajlovi i serijalizacija (`src/doccrypt/files/`) — kratko

- Paket je **verzionisan JSON** sa Base64 poljima; učitavanje je strogo
  (nepoznata polja, algoritmi, verzije i neispravan Base64 se odbijaju):

```json
{ "format": "doccrypt-package", "version": 1,
  "algorithms": {"encryption": "AES-256-GCM", "key_wrap": "RSA-OAEP-SHA256",
                 "signature": "RSA-PSS-SHA256"},
  "encrypted_key": "...", "nonce": "...", "ciphertext": "...", "tag": "...", "signature": "..." }
```

- **Atomaran upis** (privremeni fajl → `fsync` → premještanje), bez prepisivanja
  postojećeg fajla bez `overwrite=True`, dozvole `0600` (pojednostavljeno):

```python
fd, tmp = tempfile.mkstemp(dir=path.parent)
os.write(...); os.fsync(fd)
os.replace(tmp, path) if overwrite else _move_no_clobber(tmp, path)
```

- Binarni format je razmatran, ali zapis/učitavanje je samo ~0,2% vremena.

---

## 5. Demo i testovi

- **`doccrypt-demo`**: Alice šalje Bobu dokument preko fajlova, Bob ga prima i
  provjerava, zatim **9 napada** (izmjena ciphertexta, taga, noncea, ključa,
  potpisa; nepoznata verzija/algoritam; pogrešan primalac; lažni pošiljalac) —
  svi odbijeni bez izlaznog fajla. Poredi sve verzije i pravi izvještaj u
  `demo-out/results/`.
- **394 testa** (`pytest`):
  - zvanični test vektori: AES (FIPS 197), AES-GCM (test cases 13–16);
  - S-box kolo na svih 256 ulaza; bitsliced = blok po blok;
  - sve tri verzije daju isti rezultat; C modexp = Python `pow`;
  - **poređenje sa bibliotekom**: naš AES/GCM/PEM je bajt-identičan, a
    ključevi, OAEP i PSS rade u oba smjera (biblioteka prihvata naše i obrnuto).
- **`python tests/speed_comparison.py`** → izvještaj u `demo-out/results-speed/`.

---

## 6. Poređenje brzina — sve 4 verzije

Dokument **1 MiB**, **RSA-3072**, MacBook sa 10 jezgara (4 brza + 6 štedljivih),
Python 3.15, medijana mjerenja (`tests/speed_comparison.py` i demo):

| Operacija | 1. Osnovna | 2. Bitsliced | 3. C | 0. Biblioteka (OpenSSL) |
| --- | --- | --- | --- | --- |
| Generisanje RSA ključa | ~2,4 s | ~0,7 s | **~0,15 s** | ~0,05–0,3 s |
| AES-256-GCM enkripcija | 1318 ms | 33–49 ms | **6,7 ms** | 0,29 ms |
| RSA-OAEP odmotavanje | 32 ms | 32 ms | **4,6 ms** | 2,0 ms |
| RSA-PSS potpis | 33 ms | 33 ms | **5,4 ms** | 2,7 ms |
| RSA-PSS provjera | 1,2 ms | 1,2 ms | **1,0 ms** | 0,7 ms |
| **Hibridna enkripcija** | **1343 ms** | **37–45 ms** | **12–17 ms** | **2,8 ms** |
| **Hibridna dekripcija** | **1316 ms** | **66 ms** | **12 ms** | **3,5 ms** |
| Ubrzanje vs. osnovna (kriptografija ukupno) | 1× | ~25× | **~110×** | ~410× |

**Zaključci za izlaganje:**

1. Prvi korak (osnovna verzija) je dao tačnu implementaciju, ali ~400–500× sporiju od OpenSSL-a.
2. **Bitslicing** je promijenio način računanja (svi blokovi odjednom) i, uz
   paralelizam, dao ~25× — i dalje bez ijedne linije C-a.
3. **Vlastiti C kod** je doveo kriptografiju na ~4× od OpenSSL-a; RSA je samo
   ~2× sporiji, generisanje ključa je u istom rangu.
4. Preostala razlika kod AES-a dolazi od posebnih AES instrukcija procesora
   (AES-NI / ARMv8 Crypto) koje OpenSSL koristi, a mi namjerno ne.

**Ograničenja:** nijedna verzija nije pisana konstantnog vremena (moguć
side-channel napad), pa implementacija nije za produkciju; potpis u paketu
nije šifrovan (po specifikaciji), pa se može provjeriti pretpostavka o
sadržaju dokumenta.
