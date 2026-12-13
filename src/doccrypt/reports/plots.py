"""Plotting interfaces for benchmark results."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from doccrypt.benchmark.models import BenchmarkResult


def plot_benchmark_results(
    results: Sequence[BenchmarkResult],
    output_path: Path,
) -> Path:
    """Plot timing samples by cryptographic phase and input document size.

    Args:
        results: Benchmark runs to compare; each phase retains its raw samples.
        output_path: Destination image path, for example a PNG file.

    Returns:
        Path to the generated plot.

    Raises:
        ValueError: If there are no results or the result set cannot be plotted.
        OSError: If the output image cannot be written.
    """
    pass

