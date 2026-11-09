"""Structured benchmark result models."""

from __future__ import annotations

from dataclasses import dataclass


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
        input_size_bytes: Size of the source document in bytes.
        iterations: Number of repetitions per measured phase.
        phase_timings: Per-phase samples, preserving data for statistical
            analysis and plotting.
    """

    input_size_bytes: int
    iterations: int
    phase_timings: tuple[PhaseTiming, ...]

