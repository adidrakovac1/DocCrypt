"""Measure hybrid, AES-GCM and RSA-PSS times for several document sizes.

Run with::

    python tests/size_comparison.py [--sizes 1KiB,1MiB,10MiB,100MiB,1024MiB]
                                    [--backends python,bitsliced,c] [--key-size 3072]
                                    [--repeat 3] [--max-python-size 100MiB]

For every size and every available version (plus the `cryptography` library as
reference) it prints the median time of: hybrid encryption / decryption, AES-GCM
encryption / decryption and RSA-PSS signing / verification. The library has no
hybrid function, so its hybrid time is AES-GCM + RSA-OAEP + RSA-PSS.

The original ``python`` version needs ~1,3 s per MiB, so by default it is skipped
for sizes above ``--max-python-size``. Everything is measured in memory.

Not collected by pytest (the file name does not start with ``test_``).
"""

from __future__ import annotations

import argparse
import os
import platform
import statistics
import time
from collections.abc import Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from doccrypt.crypto import decrypt_document_hybrid, encrypt_document_hybrid, export_key_pem
from doccrypt.crypto.primitives import backend
from doccrypt.crypto.primitives import rsa as our_rsa
from doccrypt.crypto.primitives.gcm import gcm_decrypt, gcm_encrypt
from doccrypt.demo import human, parse_size

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def median_ms(func: Callable[[], object], repeat: int) -> float:
    samples = []
    for _ in range(repeat):
        start = time.perf_counter()
        func()
        samples.append((time.perf_counter() - start) * 1000)
    return statistics.median(samples)


def row(name: str, times: list[float]) -> str:
    cells = "".join(f"{t:12.2f} ms" for t in times)
    return f"  {name:<10}{cells}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sizes", default="1KiB,1MiB,10MiB,100MiB,1024MiB")
    parser.add_argument("--backends", default=",".join(backend.available()))
    parser.add_argument("--key-size", type=int, default=3072)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--max-python-size", type=parse_size, default=parse_size("100MiB"))
    args = parser.parse_args()
    sizes = [parse_size(s) for s in args.sizes.split(",")]
    names = [n for n in args.backends.split(",") if n in backend.available()]

    print(f"Sistem: {platform.system()} {platform.release()} ({platform.machine()}), "
          f"{os.cpu_count()} jezgara, Python {platform.python_version()}")
    print(f"RSA-{args.key_size}, medijana od {args.repeat} ponavljanja", flush=True)

    priv = our_rsa.generate_private_key(args.key_size)
    pub = priv.public_key()
    ref = serialization.load_pem_private_key(export_key_pem(priv), password=None)
    ref_pub = ref.public_key()
    key, nonce = os.urandom(32), os.urandom(12)

    header = ["hibrid enk", "hibrid dek", "GCM enk", "GCM dek", "PSS potpis", "PSS provjera"]
    for size in sizes:
        doc = os.urandom(size)
        print(f"\n{human(size)} ({size} B)")
        print(f"  {'':<10}" + "".join(f"{h:>15}" for h in header), flush=True)
        for name in names:
            if name == "python" and size > args.max_python_size:
                print(f"  {name:<10}  preskočeno (> {human(args.max_python_size)})", flush=True)
                continue
            n = args.repeat
            with backend.use(name):
                package = encrypt_document_hybrid(doc, pub, priv)
                ct, tag = gcm_encrypt(key, nonce, doc)
                sig = our_rsa.pss_sign(priv, doc)
                times = [
                    median_ms(lambda: encrypt_document_hybrid(doc, pub, priv), n),
                    median_ms(lambda: decrypt_document_hybrid(package, priv, pub), n),
                    median_ms(lambda: gcm_encrypt(key, nonce, doc), n),
                    median_ms(lambda: gcm_decrypt(key, nonce, ct, tag), n),
                    median_ms(lambda: our_rsa.pss_sign(priv, doc), n),
                    median_ms(lambda: our_rsa.pss_verify(pub, doc, sig), n),
                ]
                del package, ct
            print(row(name, times), flush=True)

        n = args.repeat
        ct = AESGCM(key).encrypt(nonce, doc, None)
        wrapped = ref_pub.encrypt(key, OAEP)
        sig = ref.sign(doc, PSS, hashes.SHA256())

        def lib_encrypt() -> None:
            AESGCM(key).encrypt(nonce, doc, None)
            ref_pub.encrypt(key, OAEP)
            ref.sign(doc, PSS, hashes.SHA256())

        def lib_decrypt() -> None:
            AESGCM(ref.decrypt(wrapped, OAEP)).decrypt(nonce, ct, None)
            ref_pub.verify(sig, doc, PSS, hashes.SHA256())

        times = [
            median_ms(lib_encrypt, n),
            median_ms(lib_decrypt, n),
            median_ms(lambda: AESGCM(key).encrypt(nonce, doc, None), n),
            median_ms(lambda: AESGCM(key).decrypt(nonce, ct, None), n),
            median_ms(lambda: ref.sign(doc, PSS, hashes.SHA256()), n),
            median_ms(lambda: ref_pub.verify(sig, doc, PSS, hashes.SHA256()), n),
        ]
        del ct, doc
        print(row("OpenSSL", times), flush=True)


if __name__ == "__main__":
    main()
