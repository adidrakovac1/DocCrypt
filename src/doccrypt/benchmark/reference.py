"""Reference measurements with the `cryptography` library (OpenSSL).

The library is **not** a dependency of DocCrypt: it is only a yardstick for
speed (and, in the tests, for correctness). It is installed with
``pip install -e ".[dev]"``; without it :func:`available` is ``False`` and the
benchmark simply leaves the reference out.

The library has no hybrid function, so ``hybrid_encrypt`` is AES-GCM + RSA-OAEP
wrap + RSA-PSS sign one after another, and ``hybrid_decrypt`` is unwrap +
AES-GCM decrypt + verify.
"""

from __future__ import annotations

import os
from typing import Any

from doccrypt.benchmark.models import KEYGEN_PHASE, REFERENCE, BenchmarkResult
from doccrypt.benchmark.runner import measure_phase, warm_up
from doccrypt.crypto.keys import export_key_pem
from doccrypt.crypto.primitives.rsa import PUBLIC_EXPONENT, RSAPrivateKey


def available() -> bool:
    """Return ``True`` if the `cryptography` library can be imported."""
    try:
        import cryptography.hazmat.primitives.ciphers.aead  # noqa: F401
    except ImportError:
        return False
    return True


def _lib() -> dict[str, Any]:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return {
        "hashes": hashes,
        "serialization": serialization,
        "rsa": rsa,
        "AESGCM": AESGCM,
        "oaep": padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(),
                             label=None),
        "pss": padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
    }


def _load(lib: dict[str, Any], key: RSAPrivateKey) -> Any:
    return lib["serialization"].load_pem_private_key(export_key_pem(key), password=None)


def benchmark_document(
    document: bytes,
    recipient_private_key: RSAPrivateKey,
    sender_private_key: RSAPrivateKey,
    *,
    iterations: int = 5,
) -> BenchmarkResult:
    """Measure the same phases as :func:`doccrypt.benchmark.benchmark_document`
    with the reference library, on the same keys."""
    lib = _lib()
    sha256, oaep, pss, aesgcm = lib["hashes"].SHA256(), lib["oaep"], lib["pss"], lib["AESGCM"]
    recipient = _load(lib, recipient_private_key)
    sender = _load(lib, sender_private_key)
    recipient_pub, sender_pub = recipient.public_key(), sender.public_key()
    key, nonce = os.urandom(32), os.urandom(12)
    warm_up(lambda: sender.sign(document, pss, sha256))

    signature, sign = measure_phase(
        "sign", lambda: sender.sign(document, pss, sha256), iterations=iterations)
    sealed, aes_enc = measure_phase(
        "aes_encrypt", lambda: aesgcm(key).encrypt(nonce, document, None), iterations=iterations)
    wrapped, wrap = measure_phase(
        "rsa_wrap", lambda: recipient_pub.encrypt(key, oaep), iterations=iterations)
    unwrapped, unwrap = measure_phase(
        "rsa_unwrap", lambda: recipient.decrypt(wrapped, oaep), iterations=iterations)
    _, aes_dec = measure_phase(
        "aes_decrypt", lambda: aesgcm(unwrapped).decrypt(nonce, sealed, None),
        iterations=iterations)
    _, verify = measure_phase(
        "verify", lambda: sender_pub.verify(signature, document, pss, sha256),
        iterations=iterations)

    def hybrid_encrypt() -> None:
        aesgcm(key).encrypt(nonce, document, None)
        recipient_pub.encrypt(key, oaep)
        sender.sign(document, pss, sha256)

    def hybrid_decrypt() -> None:
        plain = aesgcm(recipient.decrypt(wrapped, oaep)).decrypt(nonce, sealed, None)
        sender_pub.verify(signature, plain, pss, sha256)

    _, enc = measure_phase("hybrid_encrypt", hybrid_encrypt, iterations=iterations)
    _, dec = measure_phase("hybrid_decrypt", hybrid_decrypt, iterations=iterations)
    del sealed
    return BenchmarkResult(
        input_size_bytes=len(document),
        iterations=iterations,
        phase_timings=(sign, aes_enc, wrap, unwrap, aes_dec, verify, enc, dec),
        implementation=REFERENCE,
        key_size=recipient_private_key.n.bit_length(),
    )


def benchmark_keygen(key_size: int, *, iterations: int = 3) -> BenchmarkResult:
    """Measure RSA key generation with the reference library."""
    rsa = _lib()["rsa"]
    _, timing = measure_phase(
        KEYGEN_PHASE,
        lambda: rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=key_size),
        iterations=iterations)
    return BenchmarkResult(0, iterations, (timing,), REFERENCE, key_size)
