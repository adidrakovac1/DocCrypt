"""Repeat every measurement used in the paper (about 20 minutes on an Apple M4).

Same phases as ``doccrypt-benchmark``, with two differences: the fast versions
are measured before the slow ones for each size, and the machine rests before
each block, because a laptop without a fan slows down after minutes of load.
The power mode is written to ``uslovi.txt`` (macOS only).

Run on mains power with nothing else open: python docs/benchmark/mjerenja.py
"""

import os
import platform
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from doccrypt.benchmark import reference
from doccrypt.benchmark.cli import _progress
from doccrypt.benchmark.models import IMPLEMENTATION_LABELS
from doccrypt.benchmark.runner import benchmark_document, benchmark_keygen, iterations_for
from doccrypt.crypto.keys import generate_rsa_keypair
from doccrypt.crypto.primitives import backend
from doccrypt.reports.literature import (
    plot_literature_comparison,
    plot_murad_comparison,
    plot_sinha_comparison,
)
from doccrypt.reports.plots import plot_benchmark_results, plot_hybrid_totals
from doccrypt.reports.summary import write_benchmark_summary

HERE = Path(__file__).resolve().parent
MIB = 1024 * 1024
ORDER = ("c", "openssl", "python", "bitsliced")


def power() -> str:
    out = ""
    for args in (["-g", "batt"], ["-g"], ["-g", "therm"]):
        try:
            text = subprocess.run(["pmset", *args], capture_output=True, text=True).stdout
        except OSError:
            return "nepoznato\n"
        out += "".join(line.strip() + "\n" for line in text.splitlines()
                       if "drawing" in line or "lowpowermode" in line or "warning" in line)
    return out


def header(bits: int, repeat: int) -> list[str]:
    return [
        "DocCrypt benchmark: hibridni tok po fazama (docs/benchmark/mjerenja.py)",
        f"Datum i vrijeme: {datetime.now():%Y-%m-%d %H:%M:%S}",
        f"Sistem: {platform.system()} {platform.release()} ({platform.machine()}), "
        f"{os.cpu_count()} jezgara, Python {platform.python_version()}",
        f"RSA-{bits}, {repeat} mjerenja po fazi (osnovna verzija iznad 1 MiB: 1 mjerenje)",
        "Biblioteka (OpenSSL): hibrid = AES-GCM + OAEP + PSS redom",
    ]


def measure(bits: int, sizes, names, repeat: int, *, keygen: bool = False, rest: float = 5):
    """Same keys for all versions, same random document per size."""
    s_priv, s_pub = generate_rsa_keypair(bits)
    r_priv, r_pub = generate_rsa_keypair(bits)
    results = []

    def record(result) -> None:
        results.append(result)
        _progress(result)

    if keygen:
        for name in names:
            if name == "openssl":
                record(reference.benchmark_keygen(bits, iterations=repeat))
            else:
                with backend.use(name):
                    record(benchmark_keygen(bits, iterations=repeat))
    for size in sizes:
        document = os.urandom(size)
        for name in names:
            if name == "python" and size > 100 * MIB:
                continue
            time.sleep(rest if size <= MIB else 60 if name == "c" else 20)
            if name == "openssl":
                record(reference.benchmark_document(document, r_priv, s_priv, iterations=repeat))
            else:
                with backend.use(name):
                    record(benchmark_document(document, r_pub, r_priv, s_priv, s_pub,
                                              iterations=iterations_for(name, size, repeat)))
    order = list(IMPLEMENTATION_LABELS)
    results.sort(key=lambda r: (r.input_size_bytes, order.index(r.implementation)))
    return results


def save(results, folder: Path, suffix: str, bits: int, repeat: int, text: bool = True) -> None:
    write_benchmark_summary(results, folder / f"samples{suffix}.csv")
    if text:
        write_benchmark_summary(results, folder / f"summary{suffix}.txt",
                                header=header(bits, repeat))


def main() -> None:
    log = f"Pocetak: {datetime.now():%Y-%m-%d %H:%M:%S}\n{power()}"
    print(log, flush=True)
    lit, comp = HERE / "literatura", HERE / "slozenost"

    results = measure(3072, (1024, MIB, 10 * MIB, 100 * MIB, 1024 * MIB), ORDER, 5, keygen=True)
    save(results, HERE, "", 3072, 5)
    plot_hybrid_totals(results, HERE / "hybrid.png")
    plot_benchmark_results(results, HERE / "phases.png")

    results = measure(3072, (251_290_000, 503_610_000, 751_040_000, 1_003_990_000), ("c",), 9)
    save(results, lit, "-ahialey", 3072, 9)
    plot_literature_comparison(results, lit / "literature-ahialey.png")
    plot_murad_comparison(results, lit / "literature-murad.png")

    results = measure(2048, (1024,), ("c",), 9)
    save(results, lit, "-sinha", 2048, 9)
    plot_sinha_comparison(results, lit / "literature-sinha.png")

    for bits in (2048, 3072, 4096, 8192):
        save(measure(bits, (1024,), ("python", "c"), 9), comp, f"-rsa-{bits}", bits, 9, text=False)

    with open(comp / "mikro.txt", "w") as fh:
        subprocess.run([sys.executable, str(comp / "mikro.py"), str(comp / "samples-mikro.csv")],
                       stdout=fh, check=True)
    log += f"Kraj: {datetime.now():%Y-%m-%d %H:%M:%S}\n{power()}"
    (HERE / "uslovi.txt").write_text(log, encoding="utf-8")
    print(log)


if __name__ == "__main__":
    main()
