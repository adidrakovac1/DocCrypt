"""Text summary interfaces for benchmark result sets."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from doccrypt.benchmark.models import BenchmarkResult


def write_benchmark_summary(
    results: Sequence[BenchmarkResult],
    output_path: Path,
) -> Path:
    """Write a human-readable summary of benchmark samples and aggregates.

    Args:
        results: Benchmark runs to summarize by input size and phase.
        output_path: Destination path for the text or CSV summary.

    Returns:
        Path to the generated report.

    Raises:
        ValueError: If there are no results to summarize.
        OSError: If the report cannot be written.
    """
    pass

