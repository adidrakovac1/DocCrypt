"""Benchmark execution interfaces."""

from __future__ import annotations

from collections.abc import Callable
from typing import TypeVar

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from doccrypt.benchmark.models import BenchmarkResult, PhaseTiming

T = TypeVar("T")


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
        Exception: Exceptions raised by ``operation`` should be propagated.
    """
    pass


def benchmark_document(
    document: bytes,
    recipient_public_key: RSAPublicKey,
    recipient_private_key: RSAPrivateKey,
    sender_private_key: RSAPrivateKey,
    sender_public_key: RSAPublicKey,
    *,
    iterations: int = 5,
) -> BenchmarkResult:
    """Measure the major phases of a signed hybrid-encryption workflow.

    Args:
        document: Fixed input document used for each iteration.
        recipient_public_key: Public key used for RSA-OAEP key wrapping.
        recipient_private_key: Private key used for AES-key unwrapping.
        sender_private_key: Private key used for document signing.
        sender_public_key: Public key used for signature verification.
        iterations: Number of samples to collect for each phase.

    Returns:
        Result containing input size and per-phase timing samples. The intended
        phases are signing, AES encryption, RSA wrapping, RSA unwrapping, AES
        decryption, and signature verification.

    Raises:
        ValueError: If ``iterations`` is not positive.
        Exception: Cryptographic or operation errors should be propagated.
    """
    pass

