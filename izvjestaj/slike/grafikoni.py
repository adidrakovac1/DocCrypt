"""Figures for the paper, drawn from the measurements in docs/benchmark/.

Run from anywhere: python izvjestaj/slike/grafikoni.py
"""

from __future__ import annotations

import csv
import math
from collections import defaultdict
from pathlib import Path
from statistics import median, quantiles

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter, NullLocator

from doccrypt.reports.literature import AHIALEY_2025, OURS_COLOR, PAPER_COLOR
from doccrypt.reports.plots import COLORS, GRID, INK, MARKERS, MUTED

HERE = Path(__file__).resolve().parent
DATA = HERE.parent.parent / "docs" / "benchmark"
LABELS = {"python": "osnovna", "bitsliced": "bitsliced", "c": "C", "openssl": "OpenSSL"}
SIZES = {1024: "1 KiB", 1024**2: "1 MiB", 10 * 1024**2: "10 MiB",
         100 * 1024**2: "100 MiB", 1024**3: "1 GiB"}

plt.rcParams.update({
    "font.size": 7.5, "axes.titlesize": 8, "axes.labelsize": 7.5, "xtick.labelsize": 6.5,
    "ytick.labelsize": 6.5, "legend.fontsize": 7.5, "pdf.fonttype": 42, "text.color": INK,
    "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": MUTED,
})


def load(path: Path) -> dict[tuple[str, int, int, str], list[float]]:
    """(implementation, key size, bytes, phase) -> samples in milliseconds."""
    data = defaultdict(list)
    with path.open() as fh:
        for r in csv.DictReader(fh):
            key = (r["implementation"], int(r["key_size"]), int(r["input_size_bytes"]), r["phase"])
            data[key].append(float(r["seconds"]) * 1000)
    return data


def style(ax) -> None:
    ax.grid(True, which="major", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)


def number(v: float, _=None) -> str:
    return f"{v:,.0f}".replace(",", " ") if v >= 1 else f"{v:g}".replace(".", ",")


def log_axes(ax, ticks: dict[int, str]) -> None:
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xticks(list(ticks), list(ticks.values()))
    ax.xaxis.set_minor_locator(NullLocator())
    ax.yaxis.set_minor_locator(NullLocator())
    ax.yaxis.set_major_formatter(FuncFormatter(number))


def phase_line(ax, data, impl: str, phase: str) -> None:
    pts = sorted((k[2], v) for k, v in data.items() if k[0] == impl and k[3] == phase)
    xs = [x for x, _ in pts]
    lo, hi = zip(*[(q[0], q[-1]) if len(v) > 1 else (v[0], v[0])
                   for _, v in pts for q in [quantiles(v, n=10, method="inclusive") if len(v) > 1 else v]])
    ax.fill_between(xs, lo, hi, color=COLORS[impl], alpha=0.15, linewidth=0)
    ax.plot(xs, [median(v) for _, v in pts], color=COLORS[impl], marker=MARKERS[impl],
            markersize=4, linewidth=1.4, markeredgecolor="white", markeredgewidth=0.5,
            label=LABELS[impl])


def legend(fig, ax) -> None:
    handles, labels = ax.get_legend_handles_labels()
    fig.legend(handles, labels, loc="outside lower center", ncols=4, frameon=False)


def hybrid(data) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(5.5, 2.5), sharey=True, layout="constrained")
    for ax, phase, title in zip(axes, ("hybrid_encrypt", "hybrid_decrypt"),
                                ("Hibridna enkripcija", "Hibridna dekripcija")):
        for impl in LABELS:
            phase_line(ax, data, impl, phase)
        style(ax)
        log_axes(ax, {k: "" if v == "10 MiB" else v for k, v in SIZES.items()})
        ax.set_title(title, loc="left")
        ax.set_xlabel("veličina dokumenta")
    axes[0].set_ylabel("vrijeme [ms]")
    legend(fig, axes[0])
    fig.savefig(HERE / "hibrid.pdf")
    fig.savefig(HERE / "hibrid.png", dpi=200)


def phases(data) -> None:
    names = {"sign": "RSA-PSS potpis", "aes_encrypt": "AES-GCM enkripcija",
             "rsa_wrap": "RSA-OAEP omotavanje", "verify": "RSA-PSS provjera",
             "aes_decrypt": "AES-GCM dekripcija", "rsa_unwrap": "RSA-OAEP odmotavanje"}
    fig, axes = plt.subplots(2, 3, figsize=(5.5, 4.3), sharex=True, sharey=True, layout="constrained")
    for ax, (phase, title) in zip(axes.flat, names.items()):
        for impl in LABELS:
            phase_line(ax, data, impl, phase)
        style(ax)
        log_axes(ax, {k: v for k, v in SIZES.items() if v in ("1 KiB", "1 MiB", "1 GiB")})
        ax.set_title(title, loc="left")
    for ax in axes[:, 0]:
        ax.set_ylabel("vrijeme [ms]")
    for ax in axes[1]:
        ax.set_xlabel("veličina dokumenta")
    legend(fig, axes[0, 0])
    fig.savefig(HERE / "faze.pdf")
    fig.savefig(HERE / "faze.png", dpi=200)


def rsa_scaling() -> None:
    keys = (2048, 3072, 4096, 8192)
    data = {}
    for k in keys:
        data.update(load(DATA / "slozenost" / f"samples-rsa-{k}.csv"))
    fig, axes = plt.subplots(1, 2, figsize=(5.5, 2.4), layout="constrained")
    for ax, phase, title, power in (
            (axes[0], "rsa_unwrap", "Privatna operacija (odmotavanje)", 3),
            (axes[1], "rsa_wrap", "Javna operacija (omotavanje)", 2)):
        for impl in ("python", "c"):
            ys = [median(data[impl, k, 1024, phase]) for k in keys]
            slope = math.log(ys[-1] / ys[0]) / math.log(keys[-1] / keys[0])
            print(phase, impl, [round(y, 3) for y in ys], "exponent", round(slope, 2))
            ax.plot(keys, ys, color=COLORS[impl], marker=MARKERS[impl], markersize=4.5,
                    linewidth=1.4, markeredgecolor="white", markeredgewidth=0.5, label=LABELS[impl])
            ref = [ys[0] * (k / keys[0]) ** power for k in keys]
            ax.plot(keys, ref, color=MUTED, linewidth=0.8, linestyle=(0, (4, 3)), zorder=1,
                    label=r"nagib $k^3$ (lijevo), $k^2$ (desno)" if impl == "c" else None)
        style(ax)
        log_axes(ax, {k: str(k) for k in keys})
        ax.set_title(title, loc="left")
        ax.set_xlabel("veličina modula $k$ [bita]")
    axes[1].set_yticks([0.2, 0.5, 1, 2, 4])
    axes[0].set_ylabel("vrijeme [ms]")
    legend(fig, axes[0])
    fig.savefig(HERE / "slozenost-rsa.pdf")
    fig.savefig(HERE / "slozenost-rsa.png", dpi=200)


def literature() -> None:
    data = load(DATA / "literatura" / "samples-ahialey.csv")
    sizes = sorted(AHIALEY_2025)
    fig, axes = plt.subplots(1, 2, figsize=(5.5, 1.8), sharey=True, layout="constrained")
    for col, (ax, phase, title) in enumerate(zip(axes, ("hybrid_encrypt", "hybrid_decrypt"),
                                                 ("Hibridna enkripcija", "Hibridna dekripcija"))):
        paper = [AHIALEY_2025[s][col] for s in sizes]
        ours = [median(data["c", 3072, s, phase]) / 1000 for s in sizes]
        print(phase, [round(p / o, 2) for p, o in zip(paper, ours)])
        for off, ys, color, label in ((-0.2, paper, PAPER_COLOR, "Ahialey et al. (RSA-AES)"),
                                      (0.2, ours, OURS_COLOR, "DocCrypt (C)")):
            bars = ax.bar([i + off for i in range(4)], ys, 0.37, color=color, label=label)
            ax.bar_label(bars, [f"{y:.2f}".replace(".", ",") for y in ys], fontsize=6.5, padding=1.5)
        style(ax)
        ax.grid(False, axis="x")
        ax.set_xticks(range(4), [f"{s / 1e6:.0f}" for s in sizes])
        ax.set_title(title, loc="left")
        ax.set_xlabel("veličina podataka [MB]")
    axes[0].set_ylabel("vrijeme [s]")
    axes[0].yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g}".replace(".", ",")))
    legend(fig, axes[0])
    fig.savefig(HERE / "literatura.pdf")
    fig.savefig(HERE / "literatura.png", dpi=200)


if __name__ == "__main__":
    measurements = load(DATA / "samples.csv")
    hybrid(measurements)
    phases(measurements)
    rsa_scaling()
    literature()
