"""AES block cipher (FIPS 197) and CBC mode, implemented from scratch.

Encryption uses the classic "T-table" formulation: SubBytes, ShiftRows and
MixColumns of one round are merged into four 256-entry lookup tables of 32-bit
words, so a round is 16 lookups and XORs. All tables, including the S-box, are
computed at import time from the AES field arithmetic rather than hard-coded.

Decryption (only needed for CBC, i.e. password-protected private keys) uses the
straightforward byte-oriented inverse cipher, which is slower but simple.
"""

from __future__ import annotations

from doccrypt.crypto.primitives.bitslice import ctr_keystream as _bitsliced_keystream

_M32 = 0xFFFFFFFF


# --- GF(2^8) arithmetic and table generation -----------------------------------


def _xtime(a: int) -> int:
    """Multiply by x (i.e. 2) in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1."""
    a <<= 1
    return a ^ 0x11B if a & 0x100 else a


def _gmul(a: int, b: int) -> int:
    """Multiply two elements of GF(2^8)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _rotl8(x: int, shift: int) -> int:
    return ((x << shift) | (x >> (8 - shift))) & 0xFF


def _build_sbox() -> tuple[list[int], list[int]]:
    """S-box = affine transform of the multiplicative inverse in GF(2^8).

    ``p`` walks through all non-zero field elements by repeated multiplication
    by the generator 3 while ``q`` walks the same sequence in reverse (division
    by 3), so ``q`` is always the inverse of ``p``.
    """
    sbox = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        affine = q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4)
        sbox[p] = affine ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    inv = [0] * 256
    for i, s in enumerate(sbox):
        inv[s] = i
    return sbox, inv


SBOX, INV_SBOX = _build_sbox()


def _ror32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _M32


# Te0[a] is the MixColumns column produced by byte ``a`` in row 0: (2s, s, s, 3s).
_TE0 = [
    (_xtime(s) << 24) | (s << 16) | (s << 8) | (_xtime(s) ^ s)
    for s in SBOX
]
_TE1 = [_ror32(w, 8) for w in _TE0]
_TE2 = [_ror32(w, 16) for w in _TE0]
_TE3 = [_ror32(w, 24) for w in _TE0]

_MUL9 = [_gmul(a, 9) for a in range(256)]
_MUL11 = [_gmul(a, 11) for a in range(256)]
_MUL13 = [_gmul(a, 13) for a in range(256)]
_MUL14 = [_gmul(a, 14) for a in range(256)]

_ROUNDS = {16: 10, 24: 12, 32: 14}

#: From this many blocks on, counter mode uses the bitsliced implementation.
BITSLICE_MIN_BLOCKS = 128


# --- Key schedule ------------------------------------------------------------


def _expand_key(key: bytes) -> list[int]:
    """Return the round-key words w[0 .. 4*(Nr+1)-1] (FIPS 197, section 5.2)."""
    nk = len(key) // 4
    rounds = _ROUNDS[len(key)]
    words = [int.from_bytes(key[4 * i : 4 * i + 4], "big") for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        temp = words[i - 1]
        if i % nk == 0:
            temp = ((temp << 8) & _M32) | (temp >> 24)  # RotWord
            temp = _sub_word(temp) ^ (rcon << 24)
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            temp = _sub_word(temp)
        words.append(words[i - nk] ^ temp)
    return words


def _sub_word(w: int) -> int:
    return (
        (SBOX[w >> 24] << 24)
        | (SBOX[(w >> 16) & 0xFF] << 16)
        | (SBOX[(w >> 8) & 0xFF] << 8)
        | SBOX[w & 0xFF]
    )


# --- Cipher ------------------------------------------------------------------


class AES:
    """AES-128/192/256 block cipher for a single key."""

    block_size = 16

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) not in _ROUNDS:
            raise ValueError("AES key must be 16, 24 or 32 bytes")
        self.rounds = _ROUNDS[len(key)]
        self._rk = _expand_key(bytes(key))
        self._round_key_bytes = [
            b"".join(w.to_bytes(4, "big") for w in self._rk[4 * r : 4 * r + 4])
            for r in range(self.rounds + 1)
        ]

    def encrypt_int(self, block: int) -> int:
        """Encrypt one 128-bit block given and returned as an integer."""
        rk = self._rk
        te0, te1, te2, te3, sbox = _TE0, _TE1, _TE2, _TE3, SBOX
        s0 = (block >> 96) ^ rk[0]
        s1 = ((block >> 64) & _M32) ^ rk[1]
        s2 = ((block >> 32) & _M32) ^ rk[2]
        s3 = (block & _M32) ^ rk[3]
        k = 4
        for _ in range(self.rounds - 1):
            t0 = te0[s0 >> 24] ^ te1[(s1 >> 16) & 255] ^ te2[(s2 >> 8) & 255] ^ te3[s3 & 255] ^ rk[k]
            t1 = te0[s1 >> 24] ^ te1[(s2 >> 16) & 255] ^ te2[(s3 >> 8) & 255] ^ te3[s0 & 255] ^ rk[k + 1]
            t2 = te0[s2 >> 24] ^ te1[(s3 >> 16) & 255] ^ te2[(s0 >> 8) & 255] ^ te3[s1 & 255] ^ rk[k + 2]
            t3 = te0[s3 >> 24] ^ te1[(s0 >> 16) & 255] ^ te2[(s1 >> 8) & 255] ^ te3[s2 & 255] ^ rk[k + 3]
            s0, s1, s2, s3 = t0, t1, t2, t3
            k += 4
        # Final round: SubBytes + ShiftRows + AddRoundKey (no MixColumns).
        c0 = ((sbox[s0 >> 24] << 24) | (sbox[(s1 >> 16) & 255] << 16)
              | (sbox[(s2 >> 8) & 255] << 8) | sbox[s3 & 255]) ^ rk[k]
        c1 = ((sbox[s1 >> 24] << 24) | (sbox[(s2 >> 16) & 255] << 16)
              | (sbox[(s3 >> 8) & 255] << 8) | sbox[s0 & 255]) ^ rk[k + 1]
        c2 = ((sbox[s2 >> 24] << 24) | (sbox[(s3 >> 16) & 255] << 16)
              | (sbox[(s0 >> 8) & 255] << 8) | sbox[s1 & 255]) ^ rk[k + 2]
        c3 = ((sbox[s3 >> 24] << 24) | (sbox[(s0 >> 16) & 255] << 16)
              | (sbox[(s1 >> 8) & 255] << 8) | sbox[s2 & 255]) ^ rk[k + 3]
        return (c0 << 96) | (c1 << 64) | (c2 << 32) | c3

    def ctr_keystream(
        self, prefix: int, first_counter: int, nblocks: int, *, bitsliced: bool = True
    ) -> bytes:
        """Keystream for counter blocks ``prefix | ctr`` (32-bit counter).

        Same result as calling :meth:`encrypt_int` per block, but faster. From
        :data:`BITSLICE_MIN_BLOCKS` blocks on it uses the bitsliced
        implementation (:mod:`.bitslice`, ~14x faster for 1 MiB). Shorter
        inputs use T-tables, with 12 of the 16 first-round lookups done once
        (they are identical for every counter block). ``bitsliced=False``
        forces the T-table path (the original "python" backend).
        """
        if bitsliced and nblocks >= BITSLICE_MIN_BLOCKS:
            return _bitsliced_keystream(self._round_key_bytes, prefix, first_counter, nblocks)
        te0, te1, te2, te3, sb = _TE0, _TE1, _TE2, _TE3, SBOX
        rk, rounds = self._rk, self.rounds
        middle = [tuple(rk[4 * r : 4 * r + 4]) for r in range(2, rounds)]
        f0, f1, f2, f3 = rk[4 * rounds : 4 * rounds + 4]
        s0 = ((prefix >> 96) & _M32) ^ rk[0]
        s1 = ((prefix >> 64) & _M32) ^ rk[1]
        s2 = ((prefix >> 32) & _M32) ^ rk[2]
        c0 = te0[s0 >> 24] ^ te1[(s1 >> 16) & 255] ^ te2[(s2 >> 8) & 255] ^ rk[4]
        c1 = te0[s1 >> 24] ^ te1[(s2 >> 16) & 255] ^ te3[s0 & 255] ^ rk[5]
        c2 = te0[s2 >> 24] ^ te2[(s0 >> 8) & 255] ^ te3[s1 & 255] ^ rk[6]
        c3 = te1[(s0 >> 16) & 255] ^ te2[(s1 >> 8) & 255] ^ te3[s2 & 255] ^ rk[7]
        r3 = rk[3]
        out = []
        append = out.append
        for ctr in range(first_counter, first_counter + nblocks):
            s3 = (ctr & _M32) ^ r3
            a0 = c0 ^ te3[s3 & 255]
            a1 = c1 ^ te2[(s3 >> 8) & 255]
            a2 = c2 ^ te1[(s3 >> 16) & 255]
            a3 = c3 ^ te0[s3 >> 24]
            for k0, k1, k2, k3 in middle:
                a0, a1, a2, a3 = (
                    te0[a0 >> 24] ^ te1[(a1 >> 16) & 255] ^ te2[(a2 >> 8) & 255] ^ te3[a3 & 255] ^ k0,
                    te0[a1 >> 24] ^ te1[(a2 >> 16) & 255] ^ te2[(a3 >> 8) & 255] ^ te3[a0 & 255] ^ k1,
                    te0[a2 >> 24] ^ te1[(a3 >> 16) & 255] ^ te2[(a0 >> 8) & 255] ^ te3[a1 & 255] ^ k2,
                    te0[a3 >> 24] ^ te1[(a0 >> 16) & 255] ^ te2[(a1 >> 8) & 255] ^ te3[a2 & 255] ^ k3,
                )
            append(bytes((
                sb[a0 >> 24] ^ (f0 >> 24), sb[(a1 >> 16) & 255] ^ ((f0 >> 16) & 255),
                sb[(a2 >> 8) & 255] ^ ((f0 >> 8) & 255), sb[a3 & 255] ^ (f0 & 255),
                sb[a1 >> 24] ^ (f1 >> 24), sb[(a2 >> 16) & 255] ^ ((f1 >> 16) & 255),
                sb[(a3 >> 8) & 255] ^ ((f1 >> 8) & 255), sb[a0 & 255] ^ (f1 & 255),
                sb[a2 >> 24] ^ (f2 >> 24), sb[(a3 >> 16) & 255] ^ ((f2 >> 16) & 255),
                sb[(a0 >> 8) & 255] ^ ((f2 >> 8) & 255), sb[a1 & 255] ^ (f2 & 255),
                sb[a3 >> 24] ^ (f3 >> 24), sb[(a0 >> 16) & 255] ^ ((f3 >> 16) & 255),
                sb[(a1 >> 8) & 255] ^ ((f3 >> 8) & 255), sb[a2 & 255] ^ (f3 & 255),
            )))
        return b"".join(out)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        return self.encrypt_int(int.from_bytes(block, "big")).to_bytes(16, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        """Inverse cipher (FIPS 197, section 5.3), byte-oriented."""
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        rks = self._round_key_bytes
        # State is column-major: state[r + 4c] is row r, column c.
        state = [b ^ k for b, k in zip(block, rks[self.rounds])]
        for r in range(self.rounds - 1, -1, -1):
            # InvShiftRows + InvSubBytes
            state = [INV_SBOX[state[(i % 4) + 4 * (((i // 4) - (i % 4)) % 4)]] for i in range(16)]
            # AddRoundKey
            state = [b ^ k for b, k in zip(state, rks[r])]
            if r == 0:
                break
            # InvMixColumns
            mixed = []
            for c in range(4):
                a0, a1, a2, a3 = state[4 * c : 4 * c + 4]
                mixed += [
                    _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3],
                    _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3],
                    _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3],
                    _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3],
                ]
            state = mixed
        return bytes(state)


# --- CBC mode with PKCS#7 padding (used for encrypted private keys) -----------


def cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("CBC IV must be 16 bytes")
    cipher = AES(key)
    pad = 16 - len(plaintext) % 16
    data = plaintext + bytes([pad]) * pad
    prev = int.from_bytes(iv, "big")
    out = []
    for i in range(0, len(data), 16):
        prev = cipher.encrypt_int(int.from_bytes(data[i : i + 16], "big") ^ prev)
        out.append(prev.to_bytes(16, "big"))
    return b"".join(out)


def cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt and strip PKCS#7 padding. Raises ``ValueError`` on bad padding."""
    if len(iv) != 16:
        raise ValueError("CBC IV must be 16 bytes")
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("CBC ciphertext length must be a positive multiple of 16")
    cipher = AES(key)
    prev = iv
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i : i + 16]
        out += bytes(a ^ b for a, b in zip(cipher.decrypt_block(block), prev))
        prev = block
    pad = out[-1]
    if not 1 <= pad <= 16 or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("invalid CBC padding")
    return bytes(out[:-pad])
