"""Compare the speed of our three implementations with `cryptography`.

Run with::

    python tests/speed_comparison.py [--size 1MiB] [--key-size 3072] [--repeat 5]
                                     [--workdir demo-out] [--no-report]

Besides printing the table, every run writes it to a new text file
``<workdir>/results-speed/brzina-<date-time>.txt``.

Versions (see ``doccrypt.crypto.primitives.backend``): ``python`` (original
pure Python), ``bitsliced`` (pure Python, bitsliced + parallel), ``c`` (our own
C code, if built), and the `cryptography` library (OpenSSL) as reference.

Not collected by pytest (the file name does not start with ``test_``).
"""

from __future__ import annotations

import argparse
import os
import platform
import statistics
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa as ref_rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from doccrypt.crypto import decrypt_document_hybrid, encrypt_document_hybrid, export_key_pem
from doccrypt.crypto.primitives import backend
from doccrypt.crypto.primitives import rsa as our_rsa
from doccrypt.crypto.primitives.gcm import gcm_decrypt, gcm_encrypt
from doccrypt.demo import DEFAULT_WORKDIR, human, parse_size
from doccrypt.files import write_document

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
LABELS = {"python": "Osnovna", "bitsliced": "Bitsliced", "c": "C"}


def median_ms(func: Callable[[], object], repeat: int) -> float:
    samples = []
    for _ in range(repeat):
        start = time.perf_counter()
        func()
        samples.append((time.perf_counter() - start) * 1000)
    return statistics.median(samples)


def save_report(directory: Path, started: datetime, lines: list[str]) -> Path:
    """Write the lines to a new file; never overwrite an earlier report."""
    directory.mkdir(parents=True, exist_ok=True)
    data = ("\n".join(lines) + "\n").encode("utf-8")
    base = f"brzina-{started:%Y%m%d-%H%M%S}"
    for n in range(1, 1000):
        path = directory / (f"{base}.txt" if n == 1 else f"{base}-{n}.txt")
        try:
            write_document(path, data)
            return path
        except FileExistsError:
            continue
    raise FileExistsError(f"could not pick a free report name in {directory}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--size", type=parse_size, default=parse_size("1MiB"))
    parser.add_argument("--key-size", type=int, default=3072)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--workdir", type=Path, default=Path(DEFAULT_WORKDIR),
                        help=f"izvještaj ide u <workdir>/results-speed (default {DEFAULT_WORKDIR})")
    parser.add_argument("--no-report", action="store_true", help="ne zapisuj .txt izvještaj")
    args = parser.parse_args()
    n, bits, size = args.repeat, args.key_size, args.size
    names = backend.available()
    started = datetime.now()
    lines: list[str] = []

    def out(text: str = "") -> None:
        print(text, flush=True)
        lines.append(text)

    out("Poređenje: tri verzije naše implementacije vs. `cryptography` (OpenSSL)")
    out(f"Datum i vrijeme: {started:%Y-%m-%d %H:%M:%S}")
    out(f"Sistem: {platform.system()} {platform.release()} ({platform.machine()}), "
        f"{os.cpu_count()} jezgara, Python {platform.python_version()}")
    out(f"Dokument {human(size)} ({size} B), RSA-{bits}, medijana od {n} ponavljanja "
        f"(osnovna verzija: 1 ponavljanje za sporije operacije)")
    out()
    out("Verzije:")
    for name in names:
        out(f"  {LABELS[name]:<10} {backend.DESCRIPTIONS[name]}")
    if "c" not in names:
        out("  (C verzija nije izgrađena — potreban je C kompajler)")
    out("  Biblioteka `cryptography` (OpenSSL) — referenca")
    out()

    ours = our_rsa.generate_private_key(bits)
    pub = ours.public_key()
    ref = serialization.load_pem_private_key(export_key_pem(ours), password=None)
    ref_pub = ref.public_key()
    doc = os.urandom(size)
    key, nonce = os.urandom(32), os.urandom(12)
    ct, tag = gcm_encrypt(key, nonce, doc)  # also starts the worker pool
    wrapped = our_rsa.oaep_encrypt(pub, key)
    sig = our_rsa.pss_sign(ours, doc)
    package = encrypt_document_hybrid(doc, pub, ours)

    operations: list[tuple[str, Callable[[], object], Callable[[], object], bool]] = [
        ("Generisanje RSA ključa", lambda: our_rsa.generate_private_key(bits),
         lambda: ref_rsa.generate_private_key(public_exponent=65537, key_size=bits), True),
        ("AES-256-GCM enkripcija", lambda: gcm_encrypt(key, nonce, doc),
         lambda: AESGCM(key).encrypt(nonce, doc, None), True),
        ("AES-256-GCM dekripcija", lambda: gcm_decrypt(key, nonce, ct, tag),
         lambda: AESGCM(key).decrypt(nonce, ct + tag, None), True),
        ("RSA-OAEP omotavanje", lambda: our_rsa.oaep_encrypt(pub, key),
         lambda: ref_pub.encrypt(key, OAEP), False),
        ("RSA-OAEP odmotavanje", lambda: our_rsa.oaep_decrypt(ours, wrapped),
         lambda: ref.decrypt(wrapped, OAEP), False),
        ("RSA-PSS potpis", lambda: our_rsa.pss_sign(ours, doc),
         lambda: ref.sign(doc, PSS, hashes.SHA256()), False),
        ("RSA-PSS provjera", lambda: our_rsa.pss_verify(pub, doc, sig),
         lambda: ref_pub.verify(sig, doc, PSS, hashes.SHA256()), False),
        ("Hibridna enkripcija", lambda: encrypt_document_hybrid(doc, pub, ours), None, True),
        ("Hibridna dekripcija", lambda: decrypt_document_hybrid(package, ours, pub), None, True),
    ]

    header = f"{'Operacija':<26}" + "".join(f"{LABELS[x]:>13}" for x in names) + f"{'Biblioteka':>13}"
    out(header)
    out("-" * len(header))
    for label, ours_fn, ref_fn, slow in operations:
        row = f"{label:<26}"
        for name in names:
            with backend.use(name):
                reps = 1 if (name == "python" and slow) else n
                row += f"{median_ms(ours_fn, reps):10.2f} ms"
        row += f"{median_ms(ref_fn, n):10.3f} ms" if ref_fn else f"{'—':>13}"
        out(row)

    if not args.no_report:
        path = save_report(args.workdir / "results-speed", started, lines)
        print(f"\nIzvještaj sačuvan: {path.resolve()}")


if __name__ == "__main__":
    main()
