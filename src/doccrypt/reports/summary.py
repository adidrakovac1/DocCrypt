"""Text and CSV summaries of benchmark result sets."""

from __future__ import annotations

import csv
import io
import statistics
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from doccrypt.benchmark.models import (
    IMPLEMENTATION_LABELS,
    KEYGEN_PHASE,
    PHASE_LABELS,
    TOTAL_PHASES,
    WORKFLOW_PHASES,
    BenchmarkResult,
)

PHASE_ORDER = (*WORKFLOW_PHASES, *TOTAL_PHASES)
CSV_HEADER = ("implementation", "key_size", "input_size_bytes", "phase", "sample", "seconds")


@dataclass(frozen=True, slots=True)
class PhaseStats:
    """Aggregates of one phase's samples, in seconds."""

    count: int
    median: float
    p10: float
    p90: float
    mean: float
    minimum: float
    maximum: float


def phase_stats(samples: Sequence[float]) -> PhaseStats:
    """Median, 10th/90th percentile (linear interpolation), mean, min and max.

    Raises:
        ValueError: If there are no samples.
    """
    if not samples:
        raise ValueError("no samples")
    ordered = sorted(samples)

    def percentile(q: float) -> float:
        pos = (len(ordered) - 1) * q
        low = int(pos)
        high = min(low + 1, len(ordered) - 1)
        return ordered[low] + (ordered[high] - ordered[low]) * (pos - low)

    return PhaseStats(
        count=len(ordered),
        median=statistics.median(ordered),
        p10=percentile(0.10),
        p90=percentile(0.90),
        mean=statistics.fmean(ordered),
        minimum=ordered[0],
        maximum=ordered[-1],
    )


def format_seconds(seconds: float) -> str:
    """Human-readable duration with a decimal comma: ``4,2 µs``, ``0,37 ms``,
    ``12,0 ms``, ``1,29 s``."""
    ms = seconds * 1000
    if ms >= 1000:
        text = f"{seconds:.2f} s"
    elif ms >= 10:
        text = f"{ms:.1f} ms"
    elif ms >= 0.1:
        text = f"{ms:.2f} ms"
    else:
        text = f"{ms * 1000:.1f} µs"
    return text.replace(".", ",")


def format_size(size: int) -> str:
    """``1 KiB``, ``10 MiB``, ``1 GiB``; other sizes from 1 MB up in decimal
    megabytes (``251,29 MB``, as in the literature), else in bytes."""
    for unit, factor in (("GiB", 1024**3), ("MiB", 1024**2), ("KiB", 1024)):
        if size >= factor and size % factor == 0:
            return f"{size // factor} {unit}"
    if size >= 1_000_000:
        return f"{size / 1_000_000:.2f} MB".replace(".", ",")
    return f"{size} B"


def samples_csv(results: Sequence[BenchmarkResult]) -> str:
    """Every raw sample, one row each (the input for any further analysis)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_HEADER)
    for result in results:
        for timing in result.phase_timings:
            for i, seconds in enumerate(timing.samples_seconds, 1):
                writer.writerow((result.implementation, result.key_size,
                                 result.input_size_bytes, timing.phase, i, repr(seconds)))
    return buffer.getvalue()


def _implementations(results: Sequence[BenchmarkResult]) -> list[str]:
    seen: list[str] = []
    for result in results:
        if result.implementation not in seen:
            seen.append(result.implementation)
    order = list(IMPLEMENTATION_LABELS)
    return sorted(seen, key=lambda name: order.index(name) if name in order else len(order))


def summary_text(results: Sequence[BenchmarkResult], *, header: Sequence[str] = ()) -> str:
    """Tables of medians per size (phases × implementations), then p10–p90."""
    names = _implementations(results)
    labels = [IMPLEMENTATION_LABELS.get(name, name or "?") for name in names]
    width = max(14, *(len(label) + 2 for label in labels))
    lines = list(header)
    if header:
        lines.append("")
    lines.append("Za svaku veličinu: prva tabela je medijana, druga raspon p10–p90 (n = broj mjerenja).")

    cell = max(width, 24)

    def table(title: str, size_results: list[BenchmarkResult], phases: Sequence[str]) -> None:
        by_name = {r.implementation: r for r in size_results}
        counts = ", ".join(f"{IMPLEMENTATION_LABELS.get(n, n)} n={by_name[n].iterations}"
                           for n in names if n in by_name)
        for kind, col in (("medijana", width), ("p10–p90", cell)):
            lines.append("")
            lines.append(f"{title} — {kind}" + (f" ({counts})" if kind == "medijana" else ""))
            head = f"{'Faza':<26}" + "".join(f"{label:>{col}}" for label in labels)
            lines.append(head)
            lines.append("-" * len(head))
            for phase in phases:
                row = f"{PHASE_LABELS.get(phase, phase):<26}"
                present = False
                for name in names:
                    timing = by_name[name].timing(phase) if name in by_name else None
                    if timing is None:
                        row += f"{'—':>{col}}"
                        continue
                    present = True
                    stats = phase_stats(timing.samples_seconds)
                    value = (format_seconds(stats.median) if kind == "medijana" else
                             f"{format_seconds(stats.p10)} – {format_seconds(stats.p90)}")
                    row += f"{value:>{col}}"
                if present:
                    lines.append(row)

    keygen = [r for r in results if r.timing(KEYGEN_PHASE) is not None]
    if keygen:
        table(f"Generisanje ključa (RSA-{keygen[0].key_size}, ne zavisi od veličine dokumenta)",
              keygen, (KEYGEN_PHASE,))
    sizes = sorted({r.input_size_bytes for r in results if r.timing(KEYGEN_PHASE) is None})
    for size in sizes:
        size_results = [r for r in results
                        if r.input_size_bytes == size and r.timing(KEYGEN_PHASE) is None]
        table(f"Dokument {format_size(size)} ({size} B), RSA-{size_results[0].key_size}",
              size_results, PHASE_ORDER)
    return "\n".join(lines) + "\n"


def write_benchmark_summary(
    results: Sequence[BenchmarkResult],
    output_path: Path,
    *,
    header: Sequence[str] = (),
) -> Path:
    """Write a human-readable summary of benchmark samples and aggregates.

    Args:
        results: Benchmark runs to summarize by input size and phase.
        output_path: Destination path. ``.csv`` writes every raw sample
            (columns ``implementation, key_size, input_size_bytes, phase,
            sample, seconds``); any other suffix writes the text report with
            medians and the p10–p90 range per phase and implementation.
        header: Optional lines placed at the top of the text report.

    Returns:
        Path to the generated report.

    Raises:
        ValueError: If there are no results to summarize.
        OSError: If the report cannot be written.
    """
    if not results:
        raise ValueError("no benchmark results to summarize")
    path = Path(output_path)
    text = samples_csv(results) if path.suffix.lower() == ".csv" else summary_text(
        results, header=header)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path
