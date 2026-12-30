"""Time RSA-2048 unwrapping (C) as a function of time since the CPU was idle."""
import os
import sys
import time
from statistics import median

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from redoslijed import backend, operations  # noqa: E402

EDGES = (0, 5, 10, 20, 40, 80, 160, 300, 600)  # ms since the start of work


def main() -> None:
    bins = {edge: [] for edge in EDGES[:-1]}
    with backend.use("c"):
        unwrap = operations(1024, 2048)["rsa_unwrap"]
        for _ in range(15):
            time.sleep(1)
            begin = time.perf_counter()
            while (start := time.perf_counter()) - begin < EDGES[-1] / 1e3:
                unwrap()
                elapsed = time.perf_counter() - start
                edge = max(e for e in bins if e <= (start - begin) * 1e3)
                bins[edge].append(elapsed * 1e3)
    print("RSA-2048 odmotavanje, C; 15 nizova, prije svakog 1 s mirovanja")
    for low, high in zip(EDGES, EDGES[1:]):
        print(f"{low:4d}-{high:<4d} ms: medijana {median(bins[low]):.2f} ms (n={len(bins[low])})")


if __name__ == "__main__":
    main()
