"""Microbenchmarks behind the complexity section of the paper.

CRT versus a full-size exponentiation, the public exponent, and how the time of
the bitsliced version splits into AES-CTR and GHASH (one process, 1 MiB).

Run: python docs/benchmark/slozenost/mikro.py [samples.csv]
"""

import csv
import os
import sys
import time
from statistics import median

os.environ["DOCCRYPT_WORKERS"] = "1"

from doccrypt.crypto.primitives import backend, rsa  # noqa: E402
from doccrypt.crypto.primitives.aes import AES  # noqa: E402
from doccrypt.crypto.primitives.gcm import _ghash, _ghash_tables  # noqa: E402


SAMPLES: list[tuple[str, int, float]] = []


def ms(name: str, func, repeat: int) -> float:
    func()  # untimed
    times = []
    for _ in range(repeat):
        start = time.perf_counter()
        func()
        times.append(time.perf_counter() - start)
    SAMPLES.extend((name, i, t) for i, t in enumerate(times, 1))
    return median(times) * 1000


def main() -> None:
    key = rsa.generate_private_key(3072)
    x = int.from_bytes(os.urandom(380), "big")
    y = x % key.p
    print("RSA-3072, medijana u ms (30 mjerenja)")
    for name, f in (("C", backend.c_powmod), ("Python pow", pow)):
        full = ms(f"{name} c^d mod n", lambda: f(x, key.d, key.n), 30)
        half = ms(f"{name} CRT polovina", lambda: f(y, key.dp, key.p), 30)
        print(f"{name}: c^d mod n {full:.2f}; jedna CRT polovina {half:.2f}; "
              f"omjer {full / half:.2f}; javni eksponent {ms(f'{name} javni eksponent', lambda: f(x, key.e, key.n), 30):.3f}")
    data, cipher = os.urandom(1 << 20), AES(os.urandom(32))
    tables = _ghash_tables(cipher.encrypt_int(0))
    print("1 MiB, jedan proces, medijana u ms (9 mjerenja)")
    print(f"AES-CTR T-tabele {ms('AES-CTR T-tabele', lambda: cipher.ctr_keystream(0, 2, 65536, bitsliced=False), 9):.1f}; "
          f"AES-CTR bitsliced {ms('AES-CTR bitsliced', lambda: cipher.ctr_keystream(0, 2, 65536), 9):.1f}; "
          f"GHASH {ms('GHASH', lambda: _ghash(tables, 0, data), 9):.1f}; "
          f"GHASH tabele {ms('GHASH tabele', lambda: _ghash_tables(cipher.encrypt_int(0)), 9):.2f}")
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(("operation", "sample", "seconds"))
            writer.writerows(SAMPLES)


if __name__ == "__main__":
    main()
