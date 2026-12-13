"""AES-GCM authenticated encryption (NIST SP 800-38D), implemented from scratch.

* Encryption is AES in counter mode starting from ``inc32(J0)``.
* Authentication is GHASH, a polynomial MAC over GF(2^128) with hash key
  ``H = AES_K(0^128)``, masked with ``AES_K(J0)``.

GHASH multiplication by the fixed ``H`` is linear, so it is precomputed per key
into 16 tables of 256 entries (one per input byte position). Each block then
costs 16 lookups and XORs instead of a 128-step bit loop.

Parallelism: counter-mode blocks are independent, and GHASH over consecutive
chunks can be combined as ``Y = Y_prev * H^m  xor  G_chunk`` (``m`` = blocks in
the chunk). Large inputs are therefore split into chunks that are processed on
all CPU cores with :mod:`concurrent.futures`; the results are identical to the
single-process computation. The AES key is sent to the worker processes of this
program only (through a local pipe), never written anywhere.

Only 96-bit nonces are supported, which is what the package format uses and
what SP 800-38D recommends.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

from doccrypt.crypto.primitives import _pool, backend
from doccrypt.crypto.primitives.aes import AES

NONCE_SIZE = 12
TAG_SIZE = 16

#: SP 800-38D limit: 2^32 - 2 blocks, so the 32-bit counter never repeats.
MAX_DATA_BYTES = (2**32 - 2) * 16
#: Inputs smaller than this are processed in a single process.
PARALLEL_MIN_BYTES = 128 * 1024
#: Each worker gets at least this much data, so startup cost pays off.
MIN_CHUNK_BYTES = 32 * 1024

# Reduction constant for x^128 + x^7 + x^2 + x + 1 in GCM's reflected bit order.
_R = 0xE1 << 120


class AuthenticationError(ValueError):
    """The GCM tag did not match: data, nonce, AAD or key are wrong."""


# --- GF(2^128) arithmetic ----------------------------------------------------------


def _gf_mult(x: int, y: int) -> int:
    """Generic GF(2^128) multiplication (SP 800-38D, Algorithm 1)."""
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ _R if v & 1 else v >> 1
    return z


def _gf_pow(h: int, exponent: int) -> int:
    result, base = 1 << 127, h  # 1 << 127 is the field's multiplicative identity
    while exponent:
        if exponent & 1:
            result = _gf_mult(result, base)
        base = _gf_mult(base, base)
        exponent >>= 1
    return result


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


def _ghash(tables: list[list[int]], y: int, data: bytes) -> int:
    """Continue GHASH from state ``y`` over ``data`` zero-padded to 16 bytes."""
    (t0, t1, t2, t3, t4, t5, t6, t7,
     t8, t9, t10, t11, t12, t13, t14, t15) = tables
    if len(data) % 16:
        data = data + bytes(16 - len(data) % 16)
    mv = memoryview(data)
    for i in range(0, len(data), 16):
        x = (y ^ int.from_bytes(mv[i : i + 16], "big")).to_bytes(16, "big")
        y = (t0[x[0]] ^ t1[x[1]] ^ t2[x[2]] ^ t3[x[3]]
             ^ t4[x[4]] ^ t5[x[5]] ^ t6[x[6]] ^ t7[x[7]]
             ^ t8[x[8]] ^ t9[x[9]] ^ t10[x[10]] ^ t11[x[11]]
             ^ t12[x[12]] ^ t13[x[13]] ^ t14[x[14]] ^ t15[x[15]])
    return y


# --- Chunk processing (runs in this process or in a worker) ------------------------


def _xor(data: bytes, keystream: bytes) -> bytes:
    mixed = int.from_bytes(data, "big") ^ int.from_bytes(keystream, "big")
    return mixed.to_bytes(len(data), "big")


def _process_chunk(
    key: bytes, prefix: int, first_counter: int, data: bytes, encrypting: bool,
    bitsliced: bool = True,
) -> tuple[bytes, int]:
    """CTR-transform one chunk and GHASH its ciphertext (starting from 0).

    Returns ``(output, ghash_partial)``.
    """
    cipher = AES(key)
    keystream = cipher.ctr_keystream(
        prefix, first_counter, (len(data) + 15) // 16, bitsliced=bitsliced
    )
    output = _xor(data, keystream[: len(data)]) if data else b""
    ciphertext = output if encrypting else data
    tables = _ghash_tables(cipher.encrypt_int(0))
    return output, _ghash(tables, 0, ciphertext)


def _worker_count(nbytes: int, workers: int | None) -> int:
    if workers is None:
        if nbytes < PARALLEL_MIN_BYTES or not _pool.is_available():
            return 1
        workers = _pool.max_workers()
    return max(1, min(workers, nbytes // MIN_CHUNK_BYTES or 1))


def _run_c(
    cipher: AES,
    nonce: bytes,
    data: bytes,
    aad: bytes,
    encrypting: bool,
    workers: int | None,
    side_task: tuple[Callable[..., Any], tuple[Any, ...]] | None,
) -> tuple[bytes, bytes, Any]:
    """C backend: native threads instead of worker processes.

    The C code releases the GIL, so for large inputs the side task (signing:
    SHA-256 in ``hashlib`` and modexp in C, which release it too) runs in this
    thread while another thread runs AES-GCM.
    """
    if workers is None:
        threads = 1 if len(data) < PARALLEL_MIN_BYTES else _pool.max_workers()
    else:
        threads = max(1, workers)
    round_keys = cipher._round_key_bytes
    if side_task is None or threads == 1:
        output, tag = backend.c_gcm(round_keys, nonce, data, aad, encrypting, threads)
        extra = side_task[0](*side_task[1]) if side_task is not None else None
        return output, tag, extra

    if threads > 2:
        threads -= 1  # leave one core for the side task
    box: dict[str, Any] = {}

    def encrypt() -> None:
        try:
            box["result"] = backend.c_gcm(round_keys, nonce, data, aad, encrypting, threads)
        except BaseException as exc:  # re-raised below in the calling thread
            box["error"] = exc

    worker = threading.Thread(target=encrypt, name="doccrypt-gcm")
    worker.start()
    try:
        extra = side_task[0](*side_task[1])
    finally:
        worker.join()
    if "error" in box:
        raise box["error"]
    output, tag = box["result"]
    return output, tag, extra


def _run(
    key: bytes,
    nonce: bytes,
    data: bytes,
    aad: bytes,
    encrypting: bool,
    workers: int | None,
    side_task: tuple[Callable[..., Any], tuple[Any, ...]] | None = None,
) -> tuple[bytes, bytes, Any]:
    """CTR + GHASH over ``data``; returns ``(output, tag, side_task_result)``.

    ``side_task = (func, args)`` is independent work (such as signing). When
    the chunks run in worker processes, it runs as one more worker task, so it
    overlaps with the encryption. (Running it in this process would not
    overlap: big-integer ``pow`` holds the GIL, which also stalls the thread
    that feeds tasks to the workers.)
    """
    if len(nonce) != NONCE_SIZE:
        raise ValueError("GCM nonce must be 12 bytes")
    if len(data) > MAX_DATA_BYTES:
        raise ValueError("GCM input too long (limit is about 64 GiB)")
    cipher = AES(key)
    name = backend.current()
    if name == "c":
        return _run_c(cipher, nonce, data, aad, encrypting, workers, side_task)

    h = cipher.encrypt_int(0)
    j0 = (int.from_bytes(nonce, "big") << 32) | 1
    prefix = j0 & ~0xFFFFFFFF

    bitsliced = name == "bitsliced"
    # The original "python" backend works block by block in one process.
    nworkers = _worker_count(len(data), workers) if bitsliced else 1
    if side_task is not None and nworkers > 2:
        nworkers -= 1  # leave one worker for the side task
    total_blocks = (len(data) + 15) // 16
    per_chunk = max(1, -(-total_blocks // nworkers))  # ceil, at least 1
    chunks = [
        (key, prefix, 2 + i, data[16 * i : 16 * (i + per_chunk)], encrypting, bitsliced)
        for i in range(0, max(total_blocks, 1), per_chunk)
    ]

    # The side task goes first: it is the longest single job, so it should
    # start as early as possible.
    jobs = ([side_task] if side_task is not None else []) + [
        (_process_chunk, chunk) for chunk in chunks
    ]
    futures = _pool.submit_jobs(jobs) if len(chunks) > 1 else None
    outputs = _pool.collect(futures) if futures is not None else None
    if outputs is None:  # single process
        outputs = [func(*args) for func, args in jobs]
    extra = outputs[0] if side_task is not None else None
    results = outputs[1:] if side_task is not None else outputs

    tables = _ghash_tables(h)
    y = _ghash(tables, 0, aad)
    for (_, _, _, chunk, _, _), (_, partial) in zip(chunks, results):
        blocks = (len(chunk) + 15) // 16
        if blocks:
            y = _gf_mult(y, _gf_pow(h, blocks)) ^ partial
    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(data) * 8).to_bytes(8, "big")
    y = _ghash(tables, y, lengths)
    tag = (cipher.encrypt_int(j0) ^ y).to_bytes(16, "big")
    return b"".join(out for out, _ in results), tag, extra


def _equal(a: bytes, b: bytes) -> bool:
    """Compare without stopping at the first differing byte."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def gcm_encrypt(
    key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"", *, workers: int | None = None
) -> tuple[bytes, bytes]:
    """Encrypt and authenticate. Returns ``(ciphertext, tag)``.

    Args:
        workers: Number of processes to use (threads for the ``c``
            backend). ``None`` picks automatically (all CPU cores, capped by
            ``DOCCRYPT_WORKERS``, for inputs of at least 128 KiB); ``1``
            forces a single process.
    """
    ciphertext, tag, _ = _run(key, nonce, plaintext, aad, True, workers)
    return ciphertext, tag


def gcm_encrypt_overlapped(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes,
    side_func: Callable[..., Any],
    *side_args: Any,
) -> tuple[bytes, bytes, Any]:
    """Like :func:`gcm_encrypt`, but also computes ``side_func(*side_args)``.

    For large inputs it runs in a worker process at the same time as the
    encryption; otherwise in this process. ``side_func`` and its arguments
    must be picklable. Returns ``(ciphertext, tag, side_func(*side_args))``.
    """
    return _run(key, nonce, plaintext, aad, True, None, (side_func, side_args))


def gcm_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    aad: bytes = b"",
    *,
    workers: int | None = None,
) -> bytes:
    """Verify the tag and decrypt.

    The candidate plaintext is computed together with the tag (in parallel for
    large inputs) but is discarded, never returned, unless the tag matches.

    Raises:
        AuthenticationError: If the tag does not match.
    """
    if len(tag) != TAG_SIZE:
        raise AuthenticationError("GCM authentication failed")
    plaintext, expected, _ = _run(key, nonce, ciphertext, aad, False, workers)
    if not _equal(expected, tag):
        del plaintext
        raise AuthenticationError("GCM authentication failed")
    return plaintext
