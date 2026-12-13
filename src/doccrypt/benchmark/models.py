"""Structured benchmark result models."""

from __future__ import annotations

from dataclasses import dataclass

#: Phases of the signed hybrid workflow, in protocol order.
WORKFLOW_PHASES = (
    "sign",
    "aes_encrypt",
    "rsa_wrap",
    "rsa_unwrap",
    "aes_decrypt",
    "verify",
)
#: End-to-end totals. ``hybrid_encrypt`` overlaps signing with AES-GCM where
#: the version supports it, so it can be shorter than the sum of its phases.
TOTAL_PHASES = ("hybrid_encrypt", "hybrid_decrypt")
#: RSA key generation; does not depend on the document size.
KEYGEN_PHASE = "rsa_keygen"

PHASE_LABELS = {
    "sign": "RSA-PSS potpis",
    "aes_encrypt": "AES-256-GCM enkripcija",
    "rsa_wrap": "RSA-OAEP omotavanje",
    "rsa_unwrap": "RSA-OAEP odmotavanje",
    "aes_decrypt": "AES-256-GCM dekripcija",
    "verify": "RSA-PSS provjera",
    "hybrid_encrypt": "Hibridna enkripcija",
    "hybrid_decrypt": "Hibridna dekripcija",
    KEYGEN_PHASE: "Generisanje RSA ključa",
}

#: Implementation names: our three backends plus the reference library.
REFERENCE = "openssl"
IMPLEMENTATION_LABELS = {
    "python": "1. Osnovna",
    "bitsliced": "2. Bitsliced",
    "c": "3. C",
    REFERENCE: "Biblioteka (OpenSSL)",
}


@dataclass(frozen=True, slots=True)
class PhaseTiming:
    """Timing samples recorded for one named operation.

    Attributes:
        phase: Stable phase identifier, such as ``"aes_encrypt"``.
        samples_seconds: One elapsed-time sample per completed iteration.
    """

    phase: str
    samples_seconds: tuple[float, ...]


@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    """Benchmark measurements for a document workflow.

    Attributes:
        input_size_bytes: Size of the source document in bytes. ``0`` for a
            size-independent measurement (RSA key generation).
        iterations: Number of repetitions per measured phase.
        phase_timings: Per-phase samples, preserving data for statistical
            analysis and plotting.
        implementation: ``"python"``, ``"bitsliced"``, ``"c"`` or
            ``"openssl"`` (reference library); empty if not recorded.
        key_size: RSA modulus size in bits; ``0`` if not recorded.
    """

    input_size_bytes: int
    iterations: int
    phase_timings: tuple[PhaseTiming, ...]
    implementation: str = ""
    key_size: int = 0

    def timing(self, phase: str) -> PhaseTiming | None:
        """Return the samples of ``phase``, or ``None`` if it was not measured."""
        for timing in self.phase_timings:
            if timing.phase == phase:
                return timing
        return None
