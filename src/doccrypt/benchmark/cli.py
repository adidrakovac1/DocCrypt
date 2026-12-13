"""``doccrypt-benchmark``: measure every phase for several document sizes.

Run with::

    doccrypt-benchmark [--sizes 1KiB,1MiB,10MiB,100MiB] [--backends python,bitsliced,c]
                       [--key-size 3072] [--repeat 5] [--keygen] [--no-reference]
                       [--max-python-size 100MiB] [--workdir demo-out] [--no-plot]

Every run writes a new folder ``<workdir>/benchmark/<date-time>/`` with

* ``samples.csv``   every raw sample (implementation, key size, size, phase, seconds),
* ``summary.txt``   medians and the p10–p90 range per size, phase and implementation,
* ``hybrid.png``    hybrid encryption / decryption against document size,
* ``phases.png``    all six phases and the two totals, one panel each
  (both plots also as vector ``.pdf`` for the written report),
* ``literature-ahialey.png`` and ``literature-murad.png`` (503.61 MB) when
  the file sizes of Ahialey et al. were measured,
  ``literature-sinha.png`` when 1 KiB with RSA-2048 was measured: our best
  version against the published times.

Documents are random bytes; keys, passwords and document contents are never
written anywhere.
"""

from __future__ import annotations

import argparse
import os
import platform
from datetime import datetime
from pathlib import Path

from doccrypt.benchmark import reference
from doccrypt.benchmark.models import (
    IMPLEMENTATION_LABELS,
    KEYGEN_PHASE,
    PHASE_LABELS,
    BenchmarkResult,
)
from doccrypt.benchmark.runner import run_benchmark
from doccrypt.crypto.primitives import backend
from doccrypt.demo import DEFAULT_WORKDIR, parse_size
from doccrypt.reports.literature import (
    has_literature_sizes,
    has_murad_size,
    has_sinha_setup,
    plot_literature_comparison,
    plot_murad_comparison,
    plot_sinha_comparison,
)
from doccrypt.reports.plots import plot_benchmark_results, plot_hybrid_totals
from doccrypt.reports.summary import format_seconds, format_size, write_benchmark_summary

DEFAULT_SIZES = "1KiB,1MiB,10MiB,100MiB"


def _parse_sizes(text: str) -> list[int]:
    try:
        return [parse_size(part) for part in text.split(",") if part.strip()]
    except argparse.ArgumentTypeError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _free_folder(base: Path, started: datetime) -> Path:
    stamp = f"{started:%Y-%m-%d_%H-%M-%S}"
    for n in range(1, 1000):
        folder = base / (stamp if n == 1 else f"{stamp}-{n}")
        try:
            folder.mkdir(parents=True)
            return folder
        except FileExistsError:
            continue
    raise FileExistsError(f"could not pick a free benchmark folder in {base}")


def _progress(result: BenchmarkResult) -> None:
    label = IMPLEMENTATION_LABELS.get(result.implementation, result.implementation)
    if result.timing(KEYGEN_PHASE) is not None:
        timing = result.timing(KEYGEN_PHASE)
        print(f"  {label:<22} {PHASE_LABELS[KEYGEN_PHASE]}: "
              f"{format_seconds(sorted(timing.samples_seconds)[len(timing.samples_seconds) // 2])}",
              flush=True)
        return
    parts = []
    for phase in ("hybrid_encrypt", "hybrid_decrypt"):
        timing = result.timing(phase)
        if timing is not None:
            samples = sorted(timing.samples_seconds)
            parts.append(format_seconds(samples[len(samples) // 2]))
    print(f"  {format_size(result.input_size_bytes):>10}  {label:<22} "
          f"hibrid enk / dek: {' / '.join(parts)}  (n={result.iterations})", flush=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="doccrypt-benchmark",
        description="Mjerenje svake faze hibridnog toka za više veličina dokumenta.")
    parser.add_argument("--sizes", type=_parse_sizes, default=_parse_sizes(DEFAULT_SIZES),
                        help=f"veličine, odvojene zarezom (default {DEFAULT_SIZES}; "
                             "1 GiB = 1GiB ili 1024MiB, ili broj bajtova)")
    parser.add_argument("--backends", default=",".join(backend.available()),
                        help="verzije, odvojene zarezom (default: sve dostupne)")
    parser.add_argument("--key-size", type=int, default=3072, help="RSA ključ u bitima")
    parser.add_argument("--repeat", type=int, default=5,
                        help="broj mjerenja po fazi (osnovna verzija iznad 1 MiB: 1)")
    parser.add_argument("--keygen", action="store_true",
                        help="izmjeri i generisanje RSA ključa za svaku verziju")
    parser.add_argument("--no-reference", action="store_true",
                        help="bez biblioteke `cryptography` (OpenSSL) kao reference")
    parser.add_argument("--max-python-size", type=parse_size, default=parse_size("100MiB"),
                        help="osnovna verzija se preskače iznad ove veličine (default 100MiB)")
    parser.add_argument("--workdir", type=Path, default=Path(DEFAULT_WORKDIR),
                        help=f"rezultati idu u <workdir>/benchmark/ (default {DEFAULT_WORKDIR})")
    parser.add_argument("--no-plot", action="store_true", help="bez grafikona")
    return parser


def run(args: argparse.Namespace) -> Path:
    """Run the benchmark described by ``args`` and return the output folder."""
    names = [n.strip() for n in args.backends.split(",") if n.strip()]
    unknown = [n for n in names if n not in backend.NAMES]
    if unknown:
        raise SystemExit(f"nepoznata verzija: {', '.join(unknown)}")
    missing = [n for n in names if n not in backend.available()]
    names = [n for n in names if n in backend.available()]
    if not names:
        raise SystemExit("nijedna od traženih verzija nije dostupna")

    started = datetime.now()
    header = [
        "DocCrypt benchmark: hibridni tok po fazama",
        f"Datum i vrijeme: {started:%Y-%m-%d %H:%M:%S}",
        f"Sistem: {platform.system()} {platform.release()} ({platform.machine()}), "
        f"{os.cpu_count()} jezgara, Python {platform.python_version()}",
        f"RSA-{args.key_size}, {args.repeat} mjerenja po fazi "
        "(osnovna verzija iznad 1 MiB: 1 mjerenje)",
        "Verzije: " + ", ".join(f"{IMPLEMENTATION_LABELS[n]} ({backend.DESCRIPTIONS[n]})"
                                for n in names),
    ]
    if missing:
        header.append("Nije dostupno (C verzija nije izgrađena): " + ", ".join(missing))
    if args.no_reference:
        header.append("Biblioteka (OpenSSL): isključena (--no-reference)")
    elif reference.available():
        header.append("Biblioteka (OpenSSL): referenca; hibrid = AES-GCM + OAEP + PSS redom")
    else:
        header.append("Biblioteka (OpenSSL): nije instalirana (pip install -e \".[dev]\")")
    for line in header:
        print(line, flush=True)
    print(flush=True)

    results = run_benchmark(
        args.sizes,
        implementations=names,
        key_size=args.key_size,
        iterations=args.repeat,
        include_reference=not args.no_reference,
        include_keygen=args.keygen,
        max_python_size=args.max_python_size,
        progress=_progress,
    )

    folder = _free_folder(args.workdir / "benchmark", started)
    write_benchmark_summary(results, folder / "samples.csv")
    write_benchmark_summary(results, folder / "summary.txt", header=header)
    if not args.no_plot and any(r.input_size_bytes > 0 for r in results):
        plot_hybrid_totals(results, folder / "hybrid.png")
        plot_benchmark_results(results, folder / "phases.png")
        if has_literature_sizes(results):
            plot_literature_comparison(results, folder / "literature-ahialey.png")
        if has_murad_size(results):
            plot_murad_comparison(results, folder / "literature-murad.png")
        if has_sinha_setup(results):
            plot_sinha_comparison(results, folder / "literature-sinha.png")
    print(f"\nRezultati sačuvani u: {folder.resolve()}")
    return folder


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    if args.repeat < 1:
        raise SystemExit("--repeat mora biti pozitivan broj")
    run(args)


if __name__ == "__main__":
    main()
