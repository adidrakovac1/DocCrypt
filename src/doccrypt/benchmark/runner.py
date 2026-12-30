"""Benchmark execution: per-phase timing of the signed hybrid workflow."""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Sequence
from typing import TypeVar

from doccrypt.benchmark.models import KEYGEN_PHASE, REFERENCE, BenchmarkResult, PhaseTiming
from doccrypt.crypto.hybrid import decrypt_document_hybrid, encrypt_document_hybrid
from doccrypt.crypto.keys import generate_rsa_keypair
from doccrypt.crypto.primitives import backend
from doccrypt.crypto.primitives import rsa as our_rsa
from doccrypt.crypto.primitives.gcm import gcm_decrypt, gcm_encrypt
from doccrypt.crypto.primitives.rsa import RSAPrivateKey, RSAPublicKey
from doccrypt.crypto.signatures import sign_document, verify_signature

T = TypeVar("T")

#: The original ``python`` version needs ~1,3 s per MiB; above this size it is
#: measured once per phase instead of ``iterations`` times.
SLOW_SINGLE_SAMPLE_BYTES = 1024 * 1024

ProgressCallback = Callable[[BenchmarkResult], None]


def _check_iterations(iterations: int) -> None:
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
        raise ValueError("iterations must be a positive integer")


def measure_phase(
    phase: str,
    operation: Callable[[], T],
    *,
    iterations: int = 5,
) -> tuple[T, PhaseTiming]:
    """Run an operation repeatedly and collect elapsed wall-clock samples.

    Args:
        phase: Stable label for the operation, used in reports and plots.
        operation: Zero-argument callable that performs one measured phase.
        iterations: Number of timed repetitions; must be a positive integer.

    Returns:
        The final operation result and its per-iteration timing samples.

    Raises:
        ValueError: If ``iterations`` is not positive.
        Exception: Exceptions raised by ``operation`` are propagated.
    """
    _check_iterations(iterations)
    samples: list[float] = []
    result: T
    for _ in range(iterations):
        start = time.perf_counter()
        result = operation()
        samples.append(time.perf_counter() - start)
    return result, PhaseTiming(phase, tuple(samples))


def warm_up(operation: Callable[[], object], seconds: float = 0.3) -> None:
    """Repeat an operation, untimed, for at least ``seconds``.

    An idle processor needs a moment to reach full speed. Without this the
    phase that happens to be measured first looks slower than it is.
    """
    end = time.perf_counter() + seconds
    while True:
        operation()
        if time.perf_counter() >= end:
            return


def benchmark_document(
    document: bytes,
    recipient_public_key: RSAPublicKey,
    recipient_private_key: RSAPrivateKey,
    sender_private_key: RSAPrivateKey,
    sender_public_key: RSAPublicKey,
    *,
    iterations: int = 5,
    include_totals: bool = True,
) -> BenchmarkResult:
    """Measure the major phases of a signed hybrid-encryption workflow.

    Uses the currently selected backend (see
    :func:`doccrypt.crypto.primitives.backend.use`).

    Args:
        document: Fixed input document used for each iteration.
        recipient_public_key: Public key used for RSA-OAEP key wrapping.
        recipient_private_key: Private key used for AES-key unwrapping.
        sender_private_key: Private key used for document signing.
        sender_public_key: Public key used for signature verification.
        iterations: Number of samples to collect for each phase.
        include_totals: Also measure end-to-end ``hybrid_encrypt`` and
            ``hybrid_decrypt`` (the public API, with signing overlapped).

    Returns:
        Result containing input size and per-phase timing samples for
        signing, AES encryption, RSA wrapping, RSA unwrapping, AES decryption
        and signature verification (plus the two totals).

    Raises:
        ValueError: If ``iterations`` is not positive.
        Exception: Cryptographic or operation errors are propagated.
    """
    _check_iterations(iterations)
    key, nonce = os.urandom(32), os.urandom(12)
    warm_up(lambda: sign_document(document, sender_private_key))

    signature, sign = measure_phase(
        "sign", lambda: sign_document(document, sender_private_key), iterations=iterations)
    (ciphertext, tag), aes_enc = measure_phase(
        "aes_encrypt", lambda: gcm_encrypt(key, nonce, document), iterations=iterations)
    wrapped, wrap = measure_phase(
        "rsa_wrap", lambda: our_rsa.oaep_encrypt(recipient_public_key, key), iterations=iterations)
    unwrapped, unwrap = measure_phase(
        "rsa_unwrap", lambda: our_rsa.oaep_decrypt(recipient_private_key, wrapped),
        iterations=iterations)
    plaintext, aes_dec = measure_phase(
        "aes_decrypt", lambda: gcm_decrypt(unwrapped, nonce, ciphertext, tag),
        iterations=iterations)
    valid, verify = measure_phase(
        "verify", lambda: verify_signature(plaintext, signature, sender_public_key),
        iterations=iterations)
    if unwrapped != key or plaintext != document or not valid:
        raise RuntimeError("benchmark round trip did not reproduce the document")
    del ciphertext, plaintext
    timings = [sign, aes_enc, wrap, unwrap, aes_dec, verify]

    if include_totals:
        package, enc = measure_phase(
            "hybrid_encrypt",
            lambda: encrypt_document_hybrid(document, recipient_public_key, sender_private_key),
            iterations=iterations)
        _, dec = measure_phase(
            "hybrid_decrypt",
            lambda: decrypt_document_hybrid(package, recipient_private_key, sender_public_key),
            iterations=iterations)
        timings += [enc, dec]

    return BenchmarkResult(
        input_size_bytes=len(document),
        iterations=iterations,
        phase_timings=tuple(timings),
        implementation=backend.current(),
        key_size=recipient_public_key.n.bit_length(),
    )


def benchmark_keygen(key_size: int, *, iterations: int = 3) -> BenchmarkResult:
    """Measure RSA key generation with the current backend (size-independent)."""
    _, timing = measure_phase(
        KEYGEN_PHASE, lambda: generate_rsa_keypair(key_size), iterations=iterations)
    return BenchmarkResult(0, iterations, (timing,), backend.current(), key_size)


def iterations_for(implementation: str, size: int, iterations: int) -> int:
    """Number of samples for one run: the slow original version gets one sample
    above :data:`SLOW_SINGLE_SAMPLE_BYTES`."""
    if implementation == "python" and size > SLOW_SINGLE_SAMPLE_BYTES:
        return 1
    return iterations


def run_benchmark(
    sizes: Sequence[int],
    *,
    implementations: Sequence[str] | None = None,
    key_size: int = 3072,
    iterations: int = 5,
    include_reference: bool = True,
    include_keygen: bool = False,
    max_python_size: int | None = 100 * 1024 * 1024,
    progress: ProgressCallback | None = None,
) -> list[BenchmarkResult]:
    """Benchmark every implementation for every document size.

    The same keys and, per size, the same random document are used for every
    implementation, so the results are directly comparable.

    Args:
        sizes: Document sizes in bytes.
        implementations: Backends to measure (default: all available).
        key_size: RSA modulus size in bits for both key pairs.
        iterations: Samples per phase (the ``python`` version gets one sample
            for documents above 1 MiB).
        include_reference: Also measure the `cryptography` library (OpenSSL),
            if it is installed.
        include_keygen: Also measure RSA key generation per implementation.
        max_python_size: Skip the ``python`` version above this size
            (``None``: never skip).
        progress: Called with each result as soon as it is ready.

    Returns:
        All results, in measurement order.

    Raises:
        ValueError: For an empty size list, a negative size, an unknown
            implementation or a non-positive ``iterations``.
    """
    from doccrypt.benchmark import reference

    _check_iterations(iterations)
    if not sizes or any(size < 0 for size in sizes):
        raise ValueError("sizes must be a non-empty list of non-negative sizes")
    names = list(implementations) if implementations is not None else backend.available()
    for name in names:
        if name not in backend.available():
            raise ValueError(f"implementation {name!r} is not available")
    use_reference = include_reference and reference.available()

    results: list[BenchmarkResult] = []

    def record(result: BenchmarkResult) -> None:
        results.append(result)
        if progress is not None:
            progress(result)

    sender_priv, sender_pub = generate_rsa_keypair(key_size)
    recipient_priv, recipient_pub = generate_rsa_keypair(key_size)

    if include_keygen:
        for name in names:
            with backend.use(name):
                record(benchmark_keygen(key_size, iterations=iterations))
        if use_reference:
            record(reference.benchmark_keygen(key_size, iterations=iterations))

    for size in sizes:
        document = os.urandom(size)
        for name in names:
            if name == "python" and max_python_size is not None and size > max_python_size:
                continue
            with backend.use(name):
                record(benchmark_document(
                    document, recipient_pub, recipient_priv, sender_priv, sender_pub,
                    iterations=iterations_for(name, size, iterations)))
        if use_reference:
            record(reference.benchmark_document(
                document, recipient_priv, sender_priv, iterations=iterations))
        del document
    return results


__all__ = [
    "REFERENCE",
    "benchmark_document",
    "benchmark_keygen",
    "iterations_for",
    "measure_phase",
    "run_benchmark",
    "warm_up",
]
