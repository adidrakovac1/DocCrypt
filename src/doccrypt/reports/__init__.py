"""Benchmark reporting and visualization."""

from doccrypt.reports.literature import (
    AHIALEY_2025,
    plot_literature_comparison,
    plot_murad_comparison,
    plot_sinha_comparison,
)
from doccrypt.reports.plots import plot_benchmark_results, plot_hybrid_totals
from doccrypt.reports.summary import (
    PhaseStats,
    phase_stats,
    samples_csv,
    summary_text,
    write_benchmark_summary,
)

__all__ = [
    "AHIALEY_2025",
    "PhaseStats",
    "phase_stats",
    "plot_benchmark_results",
    "plot_hybrid_totals",
    "plot_literature_comparison",
    "plot_murad_comparison",
    "plot_sinha_comparison",
    "samples_csv",
    "summary_text",
    "write_benchmark_summary",
]
