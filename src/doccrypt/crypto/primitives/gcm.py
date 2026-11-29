"""AES-GCM authenticated encryption (NIST SP 800-38D), implemented from scratch.

* Encryption is AES in counter mode starting from ``inc32(J0)``.
* Authentication is GHASH, a polynomial MAC over GF(2^128) with hash key
  ``H = AES_K(0^128)``, masked with ``AES_K(J0)``.

GHASH multiplication by the fixed ``H`` is linear, so it is precomputed per key
into 16 tables of 256 entries (one per input byte position). Each block then
costs 16 lookups and XORs instead of a 128-step bit loop.

Only 96-bit nonces are supported, which is what the package format uses and
what SP 800-38D recommends.
"""

from __future__ import annotations

from doccrypt.crypto.primitives.aes import AES

NONCE_SIZE = 12
TAG_SIZE = 16

# Reduction constant for x^128 + x^7 + x^2 + x + 1 in GCM's reflected bit order.
_R = 0xE1 << 120
_M128 = (1 << 128) - 1


class AuthenticationError(ValueError):
    """The GCM tag did not match: data, nonce, AAD or key are wrong."""


def _ghash_tables(h: int) -> list[list[int]]:
    """Tables T[i][b] = (byte b placed at byte position i) * H in GF(2^128)."""
    # basis[j] = H * x^j, where bit j (MSB-first) of a block stands for x^j.
    basis = []
    v = h
    for _ in range(128):
        basis.append(v)
        v = (v >> 1) ^ _R if v & 1 else v >> 1
    tables = []
    for i in range(16):
        table = [0] * 256
        for b in range(1, 256):
            low = b & -b
            table[b] = table[b ^ low] ^ basis[8 * i + 7 - (low.bit_length() - 1)]
        tables.append(table)
    return tables


class _GHash:
    def __init__(self, h: int) -> None:
        self._t = _ghash_tables(h)
        self._y = 0

    def update(self, data: bytes) -> None:
        """Absorb ``data`` zero-padded to a multiple of 16 bytes."""
        (t0, t1, t2, t3, t4, t5, t6, t7,
         t8, t9, t10, t11, t12, t13, t14, t15) = self._t
        y = self._y
        if len(data) % 16:
            data = data + bytes(16 - len(data) % 16)
        mv = memoryview(data)
        for i in range(0, len(data), 16):
            x = (y ^ int.from_bytes(mv[i : i + 16], "big")).to_bytes(16, "big")
            y = (t0[x[0]] ^ t1[x[1]] ^ t2[x[2]] ^ t3[x[3]]
                 ^ t4[x[4]] ^ t5[x[5]] ^ t6[x[6]] ^ t7[x[7]]
                 ^ t8[x[8]] ^ t9[x[9]] ^ t10[x[10]] ^ t11[x[11]]
                 ^ t12[x[12]] ^ t13[x[13]] ^ t14[x[14]] ^ t15[x[15]])
        self._y = y

    def digest(self) -> int:
        return self._y


def _ctr_xor(cipher: AES, counter_block: int, data: bytes) -> bytes:
    """XOR ``data`` with the AES-CTR keystream starting at ``counter_block``."""
    if not data:
        return b""
    prefix = counter_block & ~0xFFFFFFFF & _M128
    ctr = counter_block & 0xFFFFFFFF
    encrypt = cipher.encrypt_int
    blocks = (len(data) + 15) // 16
    keystream = b"".join(
        encrypt(prefix | ((ctr + i) & 0xFFFFFFFF)).to_bytes(16, "big")
        for i in range(blocks)
    )[: len(data)]
    mixed = int.from_bytes(data, "big") ^ int.from_bytes(keystream, "big")
    return mixed.to_bytes(len(data), "big")


def _tag(cipher: AES, h: int, j0: int, aad: bytes, ciphertext: bytes) -> bytes:
    ghash = _GHash(h)
    ghash.update(aad)
    ghash.update(ciphertext)
    ghash.update((len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big"))
    return (cipher.encrypt_int(j0) ^ ghash.digest()).to_bytes(16, "big")


def _setup(key: bytes, nonce: bytes) -> tuple[AES, int, int]:
    if len(nonce) != NONCE_SIZE:
        raise ValueError("GCM nonce must be 12 bytes")
    cipher = AES(key)
    h = cipher.encrypt_int(0)
    j0 = (int.from_bytes(nonce, "big") << 32) | 1
    return cipher, h, j0


def _equal(a: bytes, b: bytes) -> bool:
    """Compare without stopping at the first differing byte."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """Encrypt and authenticate. Returns ``(ciphertext, tag)``."""
    cipher, h, j0 = _setup(key, nonce)
    ciphertext = _ctr_xor(cipher, j0 + 1, plaintext)
    return ciphertext, _tag(cipher, h, j0, aad, ciphertext)


def gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    """Verify the tag first, then decrypt.

    Raises:
        AuthenticationError: If the tag does not match. No plaintext is
            produced in that case.
    """
    cipher, h, j0 = _setup(key, nonce)
    if len(tag) != TAG_SIZE or not _equal(_tag(cipher, h, j0, aad, ciphertext), tag):
        raise AuthenticationError("GCM authentication failed")
    return _ctr_xor(cipher, j0 + 1, ciphertext)
