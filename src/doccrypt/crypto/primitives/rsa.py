"""RSA from scratch: key generation, RSAES-OAEP and RSASSA-PSS (RFC 8017).

Both padding schemes use SHA-256 (from ``hashlib``) and MGF1-SHA-256. PSS uses
a 32-byte salt. Private-key operations use the Chinese Remainder Theorem for
speed, multiplicative blinding against simple timing attacks, and a check of
the result with the public exponent against fault attacks.
"""

from __future__ import annotations

import hashlib
import math
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from doccrypt.crypto.primitives import _pool, backend
from doccrypt.crypto.primitives.backend import powmod

HASH_LEN = 32  # SHA-256
PSS_SALT_LEN = HASH_LEN
PUBLIC_EXPONENT = 65537


@dataclass(frozen=True, slots=True)
class RSAPublicKey:
    n: int
    e: int

    @property
    def key_size(self) -> int:
        return self.n.bit_length()


@dataclass(frozen=True, slots=True, repr=False)
class RSAPrivateKey:
    """RSA private key in PKCS#1 form (with CRT parameters)."""

    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int

    @property
    def key_size(self) -> int:
        return self.n.bit_length()

    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(self.n, self.e)

    def __repr__(self) -> str:  # never print secret values
        return f"RSAPrivateKey(key_size={self.key_size})"


# --- Random numbers and primes ---------------------------------------------------


def _random_below(limit: int) -> int:
    """Uniform integer in [0, limit) from the OS random source."""
    nbytes = (limit.bit_length() + 7) // 8 + 8
    while True:
        # Rejection sampling avoids modulo bias.
        candidate = int.from_bytes(os.urandom(nbytes), "big")
        bound = (1 << (nbytes * 8)) - (1 << (nbytes * 8)) % limit
        if candidate < bound:
            return candidate % limit


def _small_primes(limit: int) -> list[int]:
    sieve = bytearray([1]) * limit
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(limit**0.5) + 1):
        if sieve[i]:
            sieve[i * i :: i] = bytearray(len(sieve[i * i :: i]))
    return [i for i, is_prime in enumerate(sieve) if is_prime]


_SMALL_PRIMES = _small_primes(20000)
_SMALL_PRIMES_PRODUCT = math.prod(_SMALL_PRIMES)


def is_probable_prime(n: int, rounds: int = 40, backend_name: str | None = None) -> bool:
    """Trial division by small primes, then Miller-Rabin with random bases."""
    if n < 2:
        return False
    if n < _SMALL_PRIMES[-1]:
        return n in _SMALL_PRIMES_SET
    if math.gcd(n, _SMALL_PRIMES_PRODUCT) != 1:
        return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = 2 + _random_below(n - 3)
        x = powmod(a, d, n, backend_name)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


_SMALL_PRIMES_SET = frozenset(_SMALL_PRIMES)


def _miller_rabin_rounds(bits: int) -> int:
    # FIPS 186-5, Table B.1 (error probability <= 2^-100 for these sizes).
    if bits >= 1536:
        return 4
    if bits >= 1024:
        return 5
    if bits >= 512:
        return 8
    return 40


def generate_prime(bits: int, e: int = PUBLIC_EXPONENT) -> int:
    """Random ``bits``-bit prime p with the two top bits set and gcd(e, p-1)=1.

    Setting the two top bits guarantees that the product of two such primes
    has exactly ``2 * bits`` bits.
    """
    if bits < 16:
        raise ValueError("prime size too small")
    top = 0b11 << (bits - 2)
    nbytes = (bits + 7) // 8
    rounds = _miller_rabin_rounds(bits)
    while True:
        candidate = int.from_bytes(os.urandom(nbytes), "big") >> (8 * nbytes - bits)
        candidate |= top | 1
        if math.gcd(candidate, _SMALL_PRIMES_PRODUCT) != 1:
            continue
        if math.gcd(e, candidate - 1) != 1:
            continue
        if is_probable_prime(candidate, rounds):
            return candidate


#: Candidates each worker tests per round of the parallel prime search.
_PRIME_BATCH = 200


def _prime_batch(bits: int, e: int, tries: int, backend_name: str | None = None) -> list[int]:
    """Test ``tries`` random candidates; return every prime found."""
    top = 0b11 << (bits - 2)
    nbytes = (bits + 7) // 8
    rounds = _miller_rabin_rounds(bits)
    found = []
    for _ in range(tries):
        candidate = (int.from_bytes(os.urandom(nbytes), "big") >> (8 * nbytes - bits)) | top | 1
        if (math.gcd(candidate, _SMALL_PRIMES_PRODUCT) == 1
                and math.gcd(e, candidate - 1) == 1
                and is_probable_prime(candidate, rounds, backend_name)):
            found.append(candidate)
    return found


def _generate_primes(bits: int, count: int, e: int) -> list[int]:
    """``count`` independent random primes, searched on all CPU cores if possible.

    Each worker tests its own fresh random candidates, so the primes are as
    random as in the single-process search; only the wall-clock time changes.
    """
    primes: list[int] = []
    workers = _pool.max_workers()
    name = backend.current()
    while len(primes) < count:
        batches = None
        # The original "python" backend searches in one process.
        if bits >= 512 and name != "python" and _pool.is_available():
            batches = _pool.run_parallel(
                _prime_batch, [bits] * workers, [e] * workers,
                [_PRIME_BATCH] * workers, [name] * workers,
            )
        if batches is None:  # single process
            primes.append(generate_prime(bits, e))
            continue
        for batch in batches:
            primes.extend(batch)
    return primes[:count]


def generate_private_key(bits: int, e: int = PUBLIC_EXPONENT) -> RSAPrivateKey:
    """Generate an RSA key with a modulus of exactly ``bits`` bits.

    No minimum is enforced here; policy (e.g. >= 2048 bits) belongs to the
    caller.
    """
    if bits < 64 or bits % 2:
        raise ValueError("RSA modulus size must be an even number >= 64")
    half = bits // 2
    while True:
        p, q = _generate_primes(half, 2, e)
        # FIPS 186-5: |p - q| > 2^(nlen/2 - 100) so that n cannot be factored
        # by searching near sqrt(n).
        if abs(p - q) <= 1 << max(half - 100, 0):
            continue
        if p < q:
            p, q = q, p
        n = p * q
        lam = math.lcm(p - 1, q - 1)
        d = pow(e, -1, lam)
        if d <= 1 << half:  # FIPS 186-5: d must not be small
            continue
        return RSAPrivateKey(
            n=n, e=e, d=d, p=p, q=q,
            dp=d % (p - 1), dq=d % (q - 1), qinv=pow(q, -1, p),
        )


def check_private_key(key: RSAPrivateKey) -> None:
    """Verify that the key's numbers are mutually consistent.

    Raises:
        ValueError: If any relation between the parameters does not hold.
    """
    n, e, d, p, q = key.n, key.e, key.d, key.p, key.q
    if p * q != n or p < 3 or q < 3:
        raise ValueError("p * q does not equal n")
    if e < 3 or e % 2 == 0:
        raise ValueError("invalid public exponent")
    if (e * d) % math.lcm(p - 1, q - 1) != 1:
        raise ValueError("d is not the inverse of e")
    if key.dp != d % (p - 1) or key.dq != d % (q - 1):
        raise ValueError("inconsistent CRT exponents")
    if (key.qinv * q) % p != 1:
        raise ValueError("inconsistent CRT coefficient")


def check_public_key(key: RSAPublicKey) -> None:
    if key.n < 3 or key.n % 2 == 0:
        raise ValueError("invalid modulus")
    if not 3 <= key.e < key.n or key.e % 2 == 0:
        raise ValueError("invalid public exponent")


# --- Raw RSA ---------------------------------------------------------------------


_crt_executor: ThreadPoolExecutor | None = None


def _crt_thread() -> ThreadPoolExecutor:
    global _crt_executor
    if _crt_executor is None:
        _crt_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="doccrypt-crt")
    return _crt_executor


def _private_op(key: RSAPrivateKey, c: int) -> int:
    """m = c^d mod n using CRT, blinding and a public-exponent check."""
    n = key.n
    if not 0 <= c < n:
        raise ValueError("input out of range")
    while True:
        r = 2 + _random_below(n - 3)
        if math.gcd(r, n) == 1:
            break
    blinded = (c * powmod(r, key.e, n)) % n
    if backend.current() == "c":
        # The C modexp releases the GIL, so the two CRT halves can run in two
        # threads at the same time.
        pending = _crt_thread().submit(backend.c_powmod, blinded, key.dp, key.p)
        m2 = backend.c_powmod(blinded, key.dq, key.q)
        m1 = pending.result()
    else:
        m1 = pow(blinded, key.dp, key.p)
        m2 = pow(blinded, key.dq, key.q)
    h = (key.qinv * (m1 - m2)) % key.p
    m = ((m2 + h * key.q) * pow(r, -1, n)) % n
    if powmod(m, key.e, n) != c:
        raise ValueError("RSA private operation failed verification")
    return m


def _byte_len(n: int) -> int:
    return (n.bit_length() + 7) // 8


def _xor(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def mgf1(seed: bytes, length: int) -> bytes:
    """Mask generation function MGF1 with SHA-256 (RFC 8017, B.2.1)."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:length])


# --- RSAES-OAEP (RFC 8017, section 7.1) ------------------------------------------


def oaep_encrypt(key: RSAPublicKey, message: bytes, label: bytes = b"") -> bytes:
    k = _byte_len(key.n)
    if len(message) > k - 2 * HASH_LEN - 2:
        raise ValueError("message too long for RSA-OAEP")
    l_hash = hashlib.sha256(label).digest()
    ps = bytes(k - len(message) - 2 * HASH_LEN - 2)
    db = l_hash + ps + b"\x01" + message
    seed = os.urandom(HASH_LEN)
    masked_db = _xor(db, mgf1(seed, k - HASH_LEN - 1))
    masked_seed = _xor(seed, mgf1(masked_db, HASH_LEN))
    em = b"\x00" + masked_seed + masked_db
    c = powmod(int.from_bytes(em, "big"), key.e, key.n)
    return c.to_bytes(k, "big")


def oaep_decrypt(key: RSAPrivateKey, ciphertext: bytes, label: bytes = b"") -> bytes:
    """Raises ``ValueError("decryption error")`` for every kind of failure."""
    k = _byte_len(key.n)
    error = ValueError("decryption error")
    if len(ciphertext) != k or k < 2 * HASH_LEN + 2:
        raise error
    c = int.from_bytes(ciphertext, "big")
    if c >= key.n:
        raise error
    em = _private_op(key, c).to_bytes(k, "big")

    l_hash = hashlib.sha256(label).digest()
    y, masked_seed, masked_db = em[0], em[1 : 1 + HASH_LEN], em[1 + HASH_LEN :]
    seed = _xor(masked_seed, mgf1(masked_db, HASH_LEN))
    db = _xor(masked_db, mgf1(seed, k - HASH_LEN - 1))

    # Check everything before deciding, so all failures look the same.
    bad = y
    for a, b in zip(db[:HASH_LEN], l_hash):
        bad |= a ^ b
    separator = -1
    for i in range(HASH_LEN, len(db)):
        if separator < 0:
            if db[i] == 0x01:
                separator = i
            elif db[i] != 0x00:
                bad |= 1
    if bad or separator < 0:
        raise error
    return db[separator + 1 :]


# --- RSASSA-PSS (RFC 8017, section 8.1 and 9.1) ----------------------------------


def pss_sign(key: RSAPrivateKey, message: bytes) -> bytes:
    mod_bits = key.n.bit_length()
    em_bits = mod_bits - 1
    em_len = (em_bits + 7) // 8
    if em_len < HASH_LEN + PSS_SALT_LEN + 2:
        raise ValueError("RSA key too small for PSS with SHA-256")
    m_hash = hashlib.sha256(message).digest()
    salt = os.urandom(PSS_SALT_LEN)
    h = hashlib.sha256(bytes(8) + m_hash + salt).digest()
    db = bytes(em_len - PSS_SALT_LEN - HASH_LEN - 2) + b"\x01" + salt
    masked_db = bytearray(_xor(db, mgf1(h, em_len - HASH_LEN - 1)))
    masked_db[0] &= 0xFF >> (8 * em_len - em_bits)
    em = bytes(masked_db) + h + b"\xbc"
    s = _private_op(key, int.from_bytes(em, "big"))
    return s.to_bytes(_byte_len(key.n), "big")


def pss_verify(key: RSAPublicKey, message: bytes, signature: bytes) -> bool:
    k = _byte_len(key.n)
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= key.n:
        return False
    m = powmod(s, key.e, key.n)
    em_bits = key.n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    if m.bit_length() > em_bits or em_len < HASH_LEN + PSS_SALT_LEN + 2:
        return False
    em = m.to_bytes(em_len, "big")
    if em[-1] != 0xBC:
        return False
    masked_db, h = em[: em_len - HASH_LEN - 1], em[em_len - HASH_LEN - 1 : -1]
    unused_bits_mask = (0xFF << (8 - (8 * em_len - em_bits))) & 0xFF
    if masked_db[0] & unused_bits_mask:
        return False
    db = bytearray(_xor(masked_db, mgf1(h, em_len - HASH_LEN - 1)))
    db[0] &= 0xFF >> (8 * em_len - em_bits)
    ps_len = em_len - HASH_LEN - PSS_SALT_LEN - 2
    if any(db[:ps_len]) or db[ps_len] != 0x01:
        return False
    salt = bytes(db[-PSS_SALT_LEN:])
    m_hash = hashlib.sha256(message).digest()
    return hashlib.sha256(bytes(8) + m_hash + salt).digest() == h
