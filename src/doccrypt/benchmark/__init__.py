"""Benchmarking of the signed hybrid workflow, phase by phase.

Run from the command line with ``doccrypt-benchmark`` (or
``python -m doccrypt.benchmark``); see :mod:`doccrypt.benchmark.cli`.
"""

from doccrypt.benchmark.models import (
    IMPLEMENTATION_LABELS,
    KEYGEN_PHASE,
    PHASE_LABELS,
    REFERENCE,
    TOTAL_PHASES,
    WORKFLOW_PHASES,
    BenchmarkResult,
    PhaseTiming,
)
from doccrypt.benchmark.runner import (
    benchmark_document,
    benchmark_keygen,
    measure_phase,
    run_benchmark,
)

__all__ = [
    "IMPLEMENTATION_LABELS",
    "KEYGEN_PHASE",
    "PHASE_LABELS",
    "REFERENCE",
    "TOTAL_PHASES",
    "WORKFLOW_PHASES",
    "BenchmarkResult",
    "PhaseTiming",
    "benchmark_document",
    "benchmark_keygen",
    "measure_phase",
    "run_benchmark",
]
