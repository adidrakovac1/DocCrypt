"""Plots of benchmark results (matplotlib, rendered without a display)."""

from __future__ import annotations

import math

from collections.abc import Sequence
from pathlib import Path

from doccrypt.benchmark.models import (
    IMPLEMENTATION_LABELS,
    KEYGEN_PHASE,
    PHASE_LABELS,
    TOTAL_PHASES,
    WORKFLOW_PHASES,
    BenchmarkResult,
)
from doccrypt.reports.summary import format_size, phase_stats

# Categorical slots 1-4 of the dataviz reference palette, in fixed order (checked
# for colour-blind separation). Contrast on white is below 3:1, so every series
# also has its own marker shape and a legend, and the summary report is the table.
COLORS = {"python": "#257DE0", "bitsliced": "#F47230", "c": "#00B894", "openssl": "#F2A600"}
MARKERS = {"python": "o", "bitsliced": "s", "c": "D", "openssl": "^"}
INK, MUTED, GRID = "#1F2A37", "#5B6B7B", "#E3E8EE"


def _style_axes(ax, sizes: Sequence[int]) -> None:
    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    ax.grid(True, which="major", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    from matplotlib.ticker import FuncFormatter, LogLocator, NullLocator

    ax.tick_params(colors=MUTED, labelsize=8)
    ax.set_xticks(list(sizes))
    ax.set_xticklabels([format_size(s) for s in sizes])
    ax.xaxis.set_minor_locator(NullLocator())
    low, high = ax.get_ylim()
    decades = math.log10(high / low) if low > 0 else 99
    subs = (1.0, 2.0, 5.0) if decades <= 3 else (1.0,)  # sparser ticks over many decades
    ax.yaxis.set_major_locator(LogLocator(base=10, subs=subs))
    ax.yaxis.set_minor_locator(NullLocator())
    ax.yaxis.set_major_formatter(FuncFormatter(_ms_label))


def _ms_label(value: float, _pos: object = None) -> str:
    """Tick label in ms with a decimal comma: ``0,01``, ``2``, ``500``, ``20 000``."""
    if value >= 1000:
        return f"{value:,.0f}".replace(",", " ")
    return f"{value:g}".replace(".", ",")


def _series(data: Sequence[BenchmarkResult], name: str, phase: str):
    points = []
    for r in data:
        timing = r.timing(phase)
        if r.implementation == name and timing is not None:
            stats = phase_stats(timing.samples_seconds)
            points.append((r.input_size_bytes, stats.median * 1000,
                           stats.p10 * 1000, stats.p90 * 1000))
    points.sort()
    return points


def _draw(ax, data, names, phase, *, labels: list | None = None) -> bool:
    """Draw one line per implementation; collect end points for direct labels."""
    drawn = False
    for name in names:
        points = _series(data, name, phase)
        if not points:
            continue
        xs, med, lo, hi = zip(*points)
        color = COLORS.get(name, MUTED)
        ax.plot(xs, med, marker=MARKERS.get(name, "o"), markersize=6, linewidth=2,
                color=color, markeredgecolor="white", markeredgewidth=1,
                label=IMPLEMENTATION_LABELS.get(name, name))
        if len(xs) > 1:
            ax.fill_between(xs, lo, hi, color=color, alpha=0.15, linewidth=0)
        if labels is not None:
            labels.append((IMPLEMENTATION_LABELS.get(name, name), xs[-1], med[-1]))
        drawn = True
    return drawn


def _place_labels(ax, labels: list, min_gap_px: float = 13.0) -> None:
    """Direct labels at the line ends, nudged apart vertically so they never overlap."""
    if not labels:
        return
    trans = ax.transData
    points = sorted(((trans.transform((x, y))[1], text, x, y) for text, x, y in labels))
    placed: list[float] = []
    for py, text, x, y in points:
        target = py if not placed else max(py, placed[-1] + min_gap_px)
        placed.append(target)
        ax.annotate(text, (x, y), xytext=(7, target - py), textcoords="offset points",
                    va="center", fontsize=9, color=INK)


def _prepare(results: Sequence[BenchmarkResult]):
    data = [r for r in results if r.timing(KEYGEN_PHASE) is None and r.input_size_bytes > 0]
    if not data:
        raise ValueError("no benchmark results with a positive document size to plot")
    names = [n for n in IMPLEMENTATION_LABELS if any(r.implementation == n for r in data)]
    names += sorted({r.implementation for r in data} - set(names))
    sizes = sorted({r.input_size_bytes for r in data})
    return data, names, sizes


def _pyplot():
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    return plt


def _save(plt, fig, output_path: Path) -> Path:
    """Save the figure; the file type follows the suffix (``.png``, ``.pdf``,
    ``.svg``). A PNG also gets a vector ``.pdf`` twin for print and reports."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fig.savefig(path, dpi=150, facecolor="white")
        if path.suffix.lower() == ".png":
            fig.savefig(path.with_suffix(".pdf"), facecolor="white")
    finally:
        plt.close(fig)
    return path


def plot_benchmark_results(
    results: Sequence[BenchmarkResult],
    output_path: Path,
) -> Path:
    """Plot timing samples by cryptographic phase and input document size.

    One panel per phase (the six workflow phases and the two hybrid totals);
    x is the document size and y the median time, both on a log scale, one
    line per implementation, with the p10–p90 range as a shaded band. Results
    of RSA key generation (size-independent) are not plotted.

    Args:
        results: Benchmark runs to compare; each phase retains its raw samples.
        output_path: Destination image path, for example a PNG file.

    Returns:
        Path to the generated plot.

    Raises:
        ValueError: If there are no results or the result set cannot be plotted.
        OSError: If the output image cannot be written.
    """
    data, names, sizes = _prepare(results)
    plt = _pyplot()
    fig, axes = plt.subplots(2, 4, figsize=(16, 7.5), sharex=True, constrained_layout=True)
    plotted = False
    for ax, phase in zip(axes.flat, [*WORKFLOW_PHASES, *TOTAL_PHASES]):
        plotted |= _draw(ax, data, names, phase)
        ax.set_title(PHASE_LABELS.get(phase, phase), fontsize=11, color=INK, loc="left")
        _style_axes(ax, sizes)
    if not plotted:
        plt.close(fig)
        raise ValueError("benchmark results contain no plottable phases")
    for ax in axes[:, 0]:
        ax.set_ylabel("ms (log skala)", color=MUTED)
    handles, labels = axes.flat[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="outside lower center", ncol=len(labels), frameon=False)
    fig.suptitle(f"Vrijeme po fazi i veličini dokumenta, RSA-{data[0].key_size} "
                 "(linija = medijana, traka = p10–p90; manje je bolje)", color=INK)
    return _save(plt, fig, output_path)


def plot_hybrid_totals(
    results: Sequence[BenchmarkResult],
    output_path: Path,
) -> Path:
    """Plot end-to-end hybrid encryption and decryption against document size.

    Two panels (encryption, decryption), one line per implementation with a
    direct label at its last point, log scales on both axes. This is the
    headline chart; :func:`plot_benchmark_results` shows every phase.

    Raises:
        ValueError: If the results contain no hybrid totals.
        OSError: If the output image cannot be written.
    """
    data, names, sizes = _prepare(results)
    plt = _pyplot()
    fig, axes = plt.subplots(1, 2, figsize=(13, 5.2), sharey=True, constrained_layout=True)
    plotted = False
    for ax, phase in zip(axes, TOTAL_PHASES):
        end_points: list = []
        plotted |= _draw(ax, data, names, phase, labels=end_points)
        ax.set_title(PHASE_LABELS[phase], fontsize=12, color=INK, loc="left")
        _style_axes(ax, sizes)
        ax.set_xlim(right=max(sizes) * 6)  # room for the direct labels
        fig.canvas.draw()  # fix the layout before converting to pixels
        _place_labels(ax, end_points)
        ax.set_xlabel("veličina dokumenta", color=MUTED)
    if not plotted:
        plt.close(fig)
        raise ValueError("benchmark results contain no hybrid totals")
    axes[0].set_ylabel("ms (log skala)", color=MUTED)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="outside lower center", ncol=len(labels), frameon=False)
    fig.suptitle(f"Hibridna enkripcija i dekripcija, RSA-{data[0].key_size} "
                 "(medijana, traka = p10–p90; manje je bolje)", color=INK)
    return _save(plt, fig, output_path)
