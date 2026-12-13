"""Published results we compare against, and the comparison plot.

One plot per paper in ``literature/``:

* Ahialey et al. (2025): same algorithms (RSA-3072 + AES-256-GCM) and exact
  times for four file sizes -> grouped bars per size, the main comparison.
* Murad & Rahouma (2021): results only as graphs; the one number given in the
  text is ~8 s for a 500 MB file with double AES + RSA -> two bars.
* Sinha (2026): short messages with RSA-2048; average times per operation
  (AES ~0.1 ms, RSA 5-50 ms, signature ~10 ms) -> operation by operation.

All three are rough comparisons: the papers were measured on other computers.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from doccrypt.benchmark.models import IMPLEMENTATION_LABELS, BenchmarkResult
from doccrypt.reports.summary import format_size, phase_stats

#: Ahialey E., Turkson R. E., Yussif A. et al., "Hybrid Encryption Models for
#: Optimal Balance of Security, Scalability, and Computational Efficiency in
#: Cloud Computing", Cureus J. Comput. Sci. 2 (2025), Table 1 (RSA-AES model):
#: file size in bytes -> (average encryption s, average decryption s).
#: Python 3.11.4, Intel Core i7-6600U 2.60 GHz, 8 GB RAM, 100 iterations.
AHIALEY_2025: dict[int, tuple[float, float]] = {
    251_290_000: (0.7052, 0.7084),
    503_610_000: (1.7151, 1.6326),
    751_040_000: (2.3526, 2.2315),
    1_003_990_000: (3.4216, 2.8129),
}
AHIALEY_LABEL = "Ahialey et al. 2025 (RSA-AES)"

#: Murad S. H., Rahouma K. H., "Implementation and Performance Analysis of
#: Hybrid Cryptographic Schemes applied in Cloud Computing Environment",
#: Procedia Computer Science 194 (2021): double AES + RSA takes "approximately
#: 8 s to encrypt 500MB file" (Python 3.9, Intel i7 2.59 GHz, 8 GB RAM).
MURAD_2021_ENCRYPT_500MB_S = 8.0
MURAD_SIZE = 503_610_000  # our closest measured size (from Ahialey et al.)

#: Sinha M., "Design and Implementation of a Hybrid Cryptography Based Secure
#: Messaging System ...", TIJER 13(4) (2026), abstract: average timings for
#: short messages with RSA-2048, AES-256-GCM and RSA-PSS, in milliseconds.
SINHA_2026_MS = {"aes": (0.1, 0.1), "rsa": (5.0, 50.0), "sign": (10.0, 10.0)}
SINHA_SIZE, SINHA_KEY = 1024, 2048

PAPER_COLOR = "#6A4CE2"  # violet: checked against the C colour for CVD separation
OURS_COLOR = "#00B894"   # the C version's colour in every other chart


def _ours(results: Sequence[BenchmarkResult]) -> tuple[str, dict[int, tuple[float, float]]]:
    """Medians of the best measured implementation at the paper's sizes."""
    for name in ("c", "bitsliced", "python"):
        points: dict[int, tuple[float, float]] = {}
        for r in results:
            enc, dec = r.timing("hybrid_encrypt"), r.timing("hybrid_decrypt")
            if r.implementation == name and r.input_size_bytes in AHIALEY_2025 and enc and dec:
                points[r.input_size_bytes] = (phase_stats(enc.samples_seconds).median,
                                              phase_stats(dec.samples_seconds).median)
        if points:
            return name, points
    return "", {}


def has_literature_sizes(results: Sequence[BenchmarkResult]) -> bool:
    """``True`` if the results contain hybrid timings at the paper's sizes."""
    return bool(_ours(results)[1])


def plot_literature_comparison(
    results: Sequence[BenchmarkResult],
    output_path: Path,
) -> Path:
    """Grouped bars: Ahialey et al. (2025) against our best implementation.

    Two panels (hybrid encryption, decryption); for every file size of the
    paper one bar for the paper and one for DocCrypt, each with its value, and
    the speed-up above the pair.

    Raises:
        ValueError: If the results contain none of the paper's file sizes.
        OSError: If the output image cannot be written.
    """
    from doccrypt.reports.plots import INK, MUTED, _pyplot, _save

    name, ours = _ours(results)
    if not ours:
        raise ValueError("no hybrid results at the file sizes of Ahialey et al. (2025)")
    sizes = sorted(ours)
    ours_label = f"DocCrypt ({IMPLEMENTATION_LABELS.get(name, name)})"

    plt = _pyplot()
    fig, axes = plt.subplots(1, 2, figsize=(13, 5.2), sharey=True, constrained_layout=True)
    width = 0.36
    for col, (ax, title) in enumerate(zip(axes, ("Hibridna enkripcija", "Hibridna dekripcija"))):
        xs = range(len(sizes))
        paper = [AHIALEY_2025[s][col] for s in sizes]
        mine = [ours[s][col] for s in sizes]
        bars_p = ax.bar([x - width / 2 - 0.01 for x in xs], paper, width, color=PAPER_COLOR,
                        label=AHIALEY_LABEL)
        bars_o = ax.bar([x + width / 2 + 0.01 for x in xs], mine, width, color=OURS_COLOR,
                        label=ours_label)
        for bars in (bars_p, bars_o):
            ax.bar_label(bars, labels=[f"{b.get_height():.2f}".replace(".", ",") for b in bars],
                         padding=3, fontsize=8, color=INK)
        for x, p, m in zip(xs, paper, mine):
            ax.annotate(f"{p / m:.1f}× brže".replace(".", ","), (x, max(p, m)),
                        xytext=(0, 18), textcoords="offset points", ha="center",
                        fontsize=9, fontweight="bold", color=INK)
        ax.set_xticks(list(xs))
        ax.set_xticklabels([format_size(s) for s in sizes])
        ax.set_title(title, fontsize=12, color=INK, loc="left")
        ax.set_xlabel("veličina fajla (kao u radu)", color=MUTED)
        ax.grid(True, axis="y", color="#E3E8EE", linewidth=0.8)
        ax.set_axisbelow(True)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            ax.spines[side].set_color("#E3E8EE")
        ax.tick_params(colors=MUTED, labelsize=9)
    top = max(max(AHIALEY_2025[s]) for s in sizes)
    axes[0].set_ylim(0, top * 1.25)
    axes[0].set_ylabel("sekunde (manje je bolje)", color=MUTED)
    axes[0].yaxis.set_major_formatter(lambda v, _pos: f"{v:g}".replace(".", ","))
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="outside lower center", ncol=2, frameon=False)
    fig.suptitle("Poređenje sa literaturom: RSA-3072 + AES-256-GCM "
                 "(različiti računari, okvirno poređenje)", color=INK)
    return _save(plt, fig, output_path)


def _style(ax, *, grid_axis: str) -> None:
    from doccrypt.reports.plots import GRID, MUTED

    ax.grid(True, axis=grid_axis, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=MUTED, labelsize=9)


def _median(result: BenchmarkResult, phase: str) -> float | None:
    timing = result.timing(phase)
    return phase_stats(timing.samples_seconds).median if timing else None


def _best(results: Sequence[BenchmarkResult], size: int, key_size: int | None = None):
    for name in ("c", "bitsliced", "python"):
        for r in results:
            if (r.implementation == name and r.input_size_bytes == size
                    and (key_size is None or r.key_size == key_size)
                    and r.timing("hybrid_encrypt") is not None):
                return r
    return None


def has_murad_size(results: Sequence[BenchmarkResult]) -> bool:
    return _best(results, MURAD_SIZE) is not None


def has_sinha_setup(results: Sequence[BenchmarkResult]) -> bool:
    return _best(results, SINHA_SIZE, SINHA_KEY) is not None


def plot_murad_comparison(results: Sequence[BenchmarkResult], output_path: Path) -> Path:
    """Two bars: ~8 s (Murad & Rahouma, double AES, 500 MB) against our hybrid
    encryption of 503.61 MB.

    Raises:
        ValueError: If the results do not contain the 503.61 MB measurement.
    """
    from doccrypt.reports.plots import INK, MUTED, _pyplot, _save

    ours = _best(results, MURAD_SIZE)
    if ours is None:
        raise ValueError("no hybrid result for 503.61 MB")
    mine = _median(ours, "hybrid_encrypt")
    plt = _pyplot()
    fig, ax = plt.subplots(figsize=(8, 4.2), constrained_layout=True)
    labels = ["Murad i Rahouma 2021\n(dvostruki AES + RSA, 500 MB)",
              f"DocCrypt ({IMPLEMENTATION_LABELS.get(ours.implementation, ours.implementation)})"
              f"\n(AES-256-GCM + RSA-{ours.key_size}, {format_size(MURAD_SIZE)})"]
    values = [MURAD_2021_ENCRYPT_500MB_S, mine]
    bars = ax.barh([1, 0], values, height=0.55, color=[PAPER_COLOR, OURS_COLOR])
    ax.bar_label(bars, labels=["~8 s (iz teksta rada)", f"{mine:.2f} s".replace(".", ",")],
                 padding=5, fontsize=10, color=INK)
    ax.set_yticks([1, 0])
    ax.set_yticklabels(labels, fontsize=9, color=INK)
    ax.set_xlim(0, MURAD_2021_ENCRYPT_500MB_S * 1.45)
    ax.set_xlabel("enkripcija, sekunde (manje je bolje)", color=MUTED)
    _style(ax, grid_axis="x")
    ax.set_title(f"Enkripcija ~500 MB: DocCrypt ~{MURAD_2021_ENCRYPT_500MB_S / mine:.0f}× brži\n"
                 "različiti računari i postavka (dvostruki AES), okvirno",
                 color=INK, fontsize=11, loc="left")
    return _save(plt, fig, output_path)


def plot_sinha_comparison(results: Sequence[BenchmarkResult], output_path: Path) -> Path:
    """Operation by operation for short messages with RSA-2048: the averages
    from Sinha (2026) against our medians for a 1 KiB document (log scale).

    RSA: the paper gives a range (5-50 ms) for "RSA operations"; we show our
    private-key operation (RSA-OAEP unwrap), the slower of the two.

    Raises:
        ValueError: If the results do not contain 1 KiB with RSA-2048.
    """
    from doccrypt.reports.plots import INK, MUTED, _ms_label, _pyplot, _save

    ours = _best(results, SINHA_SIZE, SINHA_KEY)
    if ours is None:
        raise ValueError("no hybrid result for 1 KiB with RSA-2048")
    rows = [("AES-256-GCM", "aes", "aes_encrypt"),
            ("RSA (privatna operacija)", "rsa", "rsa_unwrap"),
            ("RSA-PSS potpis", "sign", "sign")]
    plt = _pyplot()
    fig, ax = plt.subplots(figsize=(9, 4.4), constrained_layout=True)
    h = 0.34
    gap = 0.02
    for i, (label, key, phase) in enumerate(rows):
        y = len(rows) - 1 - i
        lo, hi = SINHA_2026_MS[key]
        mine = _median(ours, phase) * 1000
        # A range (5-50 ms) is drawn from its lower to its upper end.
        ax.barh(y + h / 2 + gap, hi - lo if lo != hi else hi, left=lo if lo != hi else 0,
                height=h, color=PAPER_COLOR, label="Sinha 2026" if i == 0 else None)
        paper_text = f"{lo:g}–{hi:g} ms (raspon)" if lo != hi else f"~{hi:g} ms"
        ax.text(hi * 1.08, y + h / 2 + gap, paper_text.replace(".", ","), va="center",
                fontsize=9, color=INK)
        ax.barh(y - h / 2 - gap, mine, height=h, color=OURS_COLOR,
                label=(f"DocCrypt ({IMPLEMENTATION_LABELS.get(ours.implementation, ours.implementation)})"
                       if i == 0 else None))
        ax.text(mine * 1.08, y - h / 2 - gap, f"{mine:.2g} ms".replace(".", ","), va="center",
                fontsize=9, color=INK)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([r[0] for r in reversed(rows)], fontsize=10, color=INK)
    ax.set_xscale("log")
    ax.set_xlim(0.02, 200)
    ax.xaxis.set_major_formatter(_ms_label)
    ax.set_xlabel("ms, log skala (manje je bolje)", color=MUTED)
    _style(ax, grid_axis="x")
    ax.legend(loc="lower right", frameon=False, fontsize=9)
    ax.set_title("Kratke poruke, RSA-2048: Sinha 2026 (prosjek iz rada) i DocCrypt (1 KiB, "
                 "medijana)\nrazličiti računari, okvirno", color=INK, fontsize=11, loc="left")
    return _save(plt, fig, output_path)
