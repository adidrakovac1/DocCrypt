"""Bitsliced AES in counter mode, using Python integers as wide bit-vectors.

The usual implementation (:mod:`.aes`) encrypts one block at a time and spends
most of its time on Python-level table lookups. Bitslicing turns this around:

* The AES state of ``n`` blocks is stored as 128 *bit-planes*. Plane
  ``(byte, bit)`` is an ``n``-bit integer whose bit ``k`` is that bit of that
  byte in block ``k``.
* Every AES step is then a fixed sequence of XOR/AND operations on planes. Each
  such operation is a single Python integer operation that processes all ``n``
  blocks at once in C.
* SubBytes uses the 113-gate S-box circuit of Boyar and Peralta ("A depth-16
  circuit for the AES S-box", 2011); ShiftRows is only a renaming of planes;
  MixColumns and AddRoundKey are XORs.

In counter mode the inputs are ``prefix || counter`` blocks, so the input
planes are built arithmetically (constant bits, and periodic patterns for the
counter bits) without touching individual blocks. Only the output needs to be
transposed back to bytes, which is done with C-level string operations.

For 1 MiB this is about 14x faster than the table-based implementation in a
single process. For a few blocks the fixed cost (about 1 ms) dominates, so
:meth:`AES.ctr_keystream` only uses it for longer inputs.
"""

from __future__ import annotations

#: Blocks processed per bitsliced call; bounds memory to ~128 planes of 128 KiB.
SEGMENT_BLOCKS = 1 << 16

_TO_BITS = [bytes.maketrans(b"01", bytes([0, 1 << b])) for b in range(8)]


def _sbox(x: list[int], ones: int) -> list[int]:
    """Boyar-Peralta S-box circuit. ``x[i]`` is bit ``i`` (LSB first)."""
    U0, U1, U2, U3, U4, U5, U6, U7 = x[7], x[6], x[5], x[4], x[3], x[2], x[1], x[0]
    # Top linear transformation
    T1 = U0 ^ U3; T2 = U0 ^ U5; T3 = U0 ^ U6; T4 = U3 ^ U5; T5 = U4 ^ U6  # noqa: E702
    T6 = T1 ^ T5; T7 = U1 ^ U2; T8 = U7 ^ T6; T9 = U7 ^ T7; T10 = T6 ^ T7  # noqa: E702
    T11 = U1 ^ U5; T12 = U2 ^ U5; T13 = T3 ^ T4; T14 = T6 ^ T11; T15 = T5 ^ T11  # noqa: E702
    T16 = T5 ^ T12; T17 = T9 ^ T16; T18 = U3 ^ U7; T19 = T7 ^ T18; T20 = T1 ^ T19  # noqa: E702
    T21 = U6 ^ U7; T22 = T7 ^ T21; T23 = T2 ^ T22; T24 = T2 ^ T10; T25 = T20 ^ T17  # noqa: E702
    T26 = T3 ^ T16; T27 = T1 ^ T12  # noqa: E702
    # Shared non-linear middle part (inversion in GF(2^4)-based tower field)
    M1 = T13 & T6; M2 = T23 & T8; M3 = T14 ^ M1; M4 = T19 & U7; M5 = M4 ^ M1  # noqa: E702
    M6 = T3 & T16; M7 = T22 & T9; M8 = T26 ^ M6; M9 = T20 & T17; M10 = M9 ^ M6  # noqa: E702
    M11 = T1 & T15; M12 = T4 & T27; M13 = M12 ^ M11; M14 = T2 & T10; M15 = M14 ^ M11  # noqa: E702
    M16 = M3 ^ M2; M17 = M5 ^ T24; M18 = M8 ^ M7; M19 = M10 ^ M15; M20 = M16 ^ M13  # noqa: E702
    M21 = M17 ^ M15; M22 = M18 ^ M13; M23 = M19 ^ T25; M24 = M22 ^ M23; M25 = M22 & M20  # noqa: E702
    M26 = M21 ^ M25; M27 = M20 ^ M21; M28 = M23 ^ M25; M29 = M28 & M27; M30 = M26 & M24  # noqa: E702
    M31 = M20 & M23; M32 = M27 & M31; M33 = M27 ^ M25; M34 = M21 & M22; M35 = M24 & M34  # noqa: E702
    M36 = M24 ^ M25; M37 = M21 ^ M29; M38 = M32 ^ M33; M39 = M23 ^ M30; M40 = M35 ^ M36  # noqa: E702
    M41 = M38 ^ M40; M42 = M37 ^ M39; M43 = M37 ^ M38; M44 = M39 ^ M40; M45 = M42 ^ M41  # noqa: E702
    M46 = M44 & T6; M47 = M40 & T8; M48 = M39 & U7; M49 = M43 & T16; M50 = M38 & T9  # noqa: E702
    M51 = M37 & T17; M52 = M42 & T15; M53 = M45 & T27; M54 = M41 & T10; M55 = M44 & T13  # noqa: E702
    M56 = M40 & T23; M57 = M39 & T19; M58 = M43 & T3; M59 = M38 & T22; M60 = M37 & T20  # noqa: E702
    M61 = M42 & T1; M62 = M45 & T4; M63 = M41 & T2  # noqa: E702
    # Bottom linear transformation
    L0 = M61 ^ M62; L1 = M50 ^ M56; L2 = M46 ^ M48; L3 = M47 ^ M55; L4 = M54 ^ M58  # noqa: E702
    L5 = M49 ^ M61; L6 = M62 ^ L5; L7 = M46 ^ L3; L8 = M51 ^ M59; L9 = M52 ^ M53  # noqa: E702
    L10 = M53 ^ L4; L11 = M60 ^ L2; L12 = M48 ^ M51; L13 = M50 ^ L0; L14 = M52 ^ M61  # noqa: E702
    L15 = M55 ^ L1; L16 = M56 ^ L0; L17 = M57 ^ L1; L18 = M58 ^ L8; L19 = M63 ^ L4  # noqa: E702
    L20 = L0 ^ L1; L21 = L1 ^ L7; L22 = L3 ^ L12; L23 = L18 ^ L2; L24 = L15 ^ L9  # noqa: E702
    L25 = L6 ^ L10; L26 = L7 ^ L9; L27 = L8 ^ L10; L28 = L11 ^ L14; L29 = L11 ^ L17  # noqa: E702
    S0 = L6 ^ L24; S1 = L16 ^ L26 ^ ones; S2 = L19 ^ L28 ^ ones; S3 = L6 ^ L21  # noqa: E702
    S4 = L20 ^ L22; S5 = L25 ^ L29; S6 = L13 ^ L27 ^ ones; S7 = L6 ^ L23 ^ ones  # noqa: E702
    return [S7, S6, S5, S4, S3, S2, S1, S0]


def _sub_shift(state: list[list[int]], ones: int) -> list[list[int]]:
    """SubBytes followed by ShiftRows (state byte index = 4*column + row)."""
    sub = [_sbox(planes, ones) for planes in state]
    return [sub[4 * ((i // 4 + i % 4) % 4) + i % 4] for i in range(16)]


def _mix_columns(state: list[list[int]]) -> list[list[int]]:
    out: list[list[int]] = [[]] * 16
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c : 4 * c + 4]
        total = [a0[i] ^ a1[i] ^ a2[i] ^ a3[i] for i in range(8)]
        for r, (cur, nxt) in enumerate(((a0, a1), (a1, a2), (a2, a3), (a3, a0))):
            # out_r = a_r ^ (a0^a1^a2^a3) ^ 2*(a_r ^ a_{r+1})
            d = [cur[i] ^ nxt[i] for i in range(8)]
            h = d[7]
            twice = (h, d[0] ^ h, d[1], d[2] ^ h, d[3] ^ h, d[4], d[5], d[6])
            out[4 * c + r] = [cur[i] ^ total[i] ^ twice[i] for i in range(8)]
    return out


def _add_round_key(state: list[list[int]], key: bytes, ones: int) -> None:
    for n in range(16):
        kb = key[n]
        if kb:
            planes = state[n]
            for b in range(8):
                if (kb >> b) & 1:
                    planes[b] ^= ones


def _counter_planes(prefix: int, ctr0: int, n: int, ones: int) -> list[list[int]]:
    """Planes for blocks ``prefix | (ctr0 + k)``, k < n, without 32-bit wrap."""
    state = [[0] * 8 for _ in range(16)]
    for byte in range(12):
        value = (prefix >> (8 * (15 - byte))) & 0xFF
        for b in range(8):
            if (value >> b) & 1:
                state[byte][b] = ones
    for t in range(32):
        half, period = 1 << t, 1 << (t + 1)
        if period <= 2 * n:
            # Bit t of (ctr0 + k) repeats with period 2^(t+1): build the
            # repeating pattern long enough, then shift by the start offset.
            offset = ctr0 % period
            reps = -(-(n + offset) // period)
            repunit = ((1 << (reps * period)) - 1) // ((1 << period) - 1)
            plane = ((((1 << half) - 1) << half) * repunit >> offset) & ones
        else:
            # Bit t changes at most once inside the range.
            flip_at = ((((ctr0 >> t) + 1) << t) - ctr0)  # first k where it flips
            low = ones if flip_at >= n else (1 << flip_at) - 1
            plane = low if (ctr0 >> t) & 1 else ones ^ low
        state[15 - t // 8][t % 8] = plane
    return state


def _planes_to_bytes(state: list[list[int]], n: int) -> bytes:
    """Transpose planes back to ``n`` consecutive 16-byte blocks."""
    out = bytearray(16 * n)
    width = f"0{n}b"
    for byte in range(16):
        column = 0
        for b in range(8):
            # format() gives the bits MSB-first (block n-1 first); reverse it
            # and map '0'/'1' to 0/(1<<b) so 8 planes can be OR-ed together.
            bits = format(state[byte][b], width).encode("ascii")[::-1].translate(_TO_BITS[b])
            column |= int.from_bytes(bits, "big")
        out[byte::16] = column.to_bytes(n, "big")
    return bytes(out)


def ctr_keystream(round_keys: list[bytes], prefix: int, ctr0: int, n: int) -> bytes:
    """AES-CTR keystream for ``n`` blocks starting at counter ``ctr0``.

    ``round_keys`` are the 16-byte round keys (Nr + 1 of them); ``prefix`` is
    the 96-bit nonce shifted left by 32. The 32-bit counter wraps like
    ``inc32`` in NIST SP 800-38D.
    """
    out = []
    ctr0 &= 0xFFFFFFFF
    while n > 0:
        count = min(n, SEGMENT_BLOCKS, (1 << 32) - ctr0)  # split at the wrap
        ones = (1 << count) - 1
        state = _counter_planes(prefix, ctr0, count, ones)
        _add_round_key(state, round_keys[0], ones)
        for key in round_keys[1:-1]:
            state = _mix_columns(_sub_shift(state, ones))
            _add_round_key(state, key, ones)
        state = _sub_shift(state, ones)
        _add_round_key(state, round_keys[-1], ones)
        out.append(_planes_to_bytes(state, count))
        n -= count
        ctr0 = (ctr0 + count) & 0xFFFFFFFF
    return b"".join(out)
