"""Benchmarking interfaces for cryptographic workflow measurements."""

from doccrypt.benchmark.models import BenchmarkResult, PhaseTiming
from doccrypt.benchmark.runner import benchmark_document, measure_phase

__all__ = ["BenchmarkResult", "PhaseTiming", "benchmark_document", "measure_phase"]

