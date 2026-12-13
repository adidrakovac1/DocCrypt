"""Choice between the three implementations ("backends") of the hot spots.

=============  ==============================================================
``python``     Original pure-Python version: AES with T-tables block by
               block, everything in one process.
``bitsliced``  Pure Python, faster: bitsliced AES-CTR, AES-GCM and the RSA
               prime search on all CPU cores, signing overlapped with
               encryption.
``c``          Our own C code (``_cfast.c``) for AES-GCM and for modular
               exponentiation (RSA, Miller-Rabin). Needs the compiled
               extension; prime search still uses all cores.
=============  ==============================================================

All three produce byte-identical results; only the speed differs. The default
is ``c`` if the extension is built, otherwise ``bitsliced``. Override with the
``DOCCRYPT_BACKEND`` environment variable or :func:`use`.
"""

from __future__ import annotations

import os
from collections.abc import Generator
from contextlib import contextmanager

try:  # the compiled extension is optional
    from doccrypt.crypto.primitives import _cfast
except ImportError:  # pragma: no cover - depends on the build environment
    _cfast = None

NAMES = ("python", "bitsliced", "c")
DESCRIPTIONS = {
    "python": "osnovna (čisti Python, T-tabele, 1 proces)",
    "bitsliced": "bitsliced + paralelno (čisti Python)",
    "c": "vlastiti C kod (AES-GCM, Montgomery modexp)",
}

_override: str | None = None


def c_available() -> bool:
    return _cfast is not None


def available() -> list[str]:
    return [name for name in NAMES if name != "c" or c_available()]


def _check(name: str) -> str:
    if name not in NAMES:
        raise ValueError(f"unknown backend {name!r}; choose one of {', '.join(NAMES)}")
    if name == "c" and not c_available():
        raise RuntimeError(
            "the C backend is not built (needs a C compiler; reinstall with "
            "`pip install -e .`), use 'bitsliced' or 'python'"
        )
    return name


def current() -> str:
    """Backend in effect: :func:`use` override, then ``DOCCRYPT_BACKEND``, then default."""
    if _override is not None:
        return _override
    env = os.environ.get("DOCCRYPT_BACKEND")
    if env:
        return _check(env.strip().lower())
    return "c" if c_available() else "bitsliced"


@contextmanager
def use(name: str) -> Generator[None, None, None]:
    """Temporarily select a backend in this process (worker processes get the
    name passed explicitly by the code that starts them)."""
    global _override
    previous = _override
    _override = _check(name)
    try:
        yield
    finally:
        _override = previous


# --- Thin wrappers around the C functions ----------------------------------------


def c_gcm(round_keys: list[bytes], nonce: bytes, data: bytes, aad: bytes,
          encrypt: bool, threads: int = 1) -> tuple[bytes, bytes]:
    """AES-CTR + GHASH in C; ``round_keys`` are the 16-byte AES round keys.

    ``threads`` native threads process 1 MiB chunks in parallel; the result
    does not depend on the number of threads.
    """
    return _cfast.gcm(
        b"".join(round_keys), len(round_keys) - 1, nonce, data, aad, encrypt, threads
    )


def c_powmod(base: int, exponent: int, modulus: int) -> int:
    """``pow(base, exponent, modulus)`` via Montgomery in C (odd modulus)."""
    limb = _cfast.LIMB_BYTES
    limbs = -(-modulus.bit_length() // (8 * limb))
    size = limbs * limb
    shift = 8 * size  # R = 2^shift
    base_mont = ((base % modulus) << shift) % modulus
    one_mont = (1 << shift) % modulus
    exp_bytes = exponent.to_bytes(max(1, (exponent.bit_length() + 7) // 8), "big")
    out = _cfast.modexp(
        base_mont.to_bytes(size, "little"),
        exp_bytes,
        modulus.to_bytes(size, "little"),
        one_mont.to_bytes(size, "little"),
        limbs,
    )
    return int.from_bytes(out, "little")


def powmod(base: int, exponent: int, modulus: int, name: str | None = None) -> int:
    """Modular exponentiation with the selected backend.

    The C path is used for large odd moduli (all RSA and Miller-Rabin cases);
    everything else uses Python's built-in ``pow``.
    """
    if (name or current()) == "c" and modulus & 1 and modulus.bit_length() > 128 and exponent > 0:
        return c_powmod(base, exponent, modulus)
    return pow(base, exponent, modulus)
