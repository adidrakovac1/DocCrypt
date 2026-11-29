"""Compare the speed of our pure-Python implementation with `cryptography`.

Run with::

    python tests/speed_comparison.py [--size 1MiB] [--key-size 3072] [--repeat 5]

Not collected by pytest (the file name does not start with ``test_``).
"""

from __future__ import annotations

import argparse
import os
import statistics
import time
from collections.abc import Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa as ref_rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from doccrypt.crypto import export_key_pem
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--size", type=parse_size, default=parse_size("1MiB"))
    parser.add_argument("--key-size", type=int, default=3072)
    parser.add_argument("--repeat", type=int, default=5)
    args = parser.parse_args()
    n, bits, size = args.repeat, args.key_size, args.size

    print("Poređenje: naša implementacija vs. `cryptography` (OpenSSL)")
    print(f"Dokument {human(size)}, RSA-{bits}, medijana od {n} ponavljanja\n")

    ours = our_rsa.generate_private_key(bits)
    ours_pub = ours.public_key()
    ref = serialization.load_pem_private_key(export_key_pem(ours), password=None)
    ref_pub = ref.public_key()

    doc = os.urandom(size)
    key, nonce = os.urandom(32), os.urandom(12)
    ct, tag = gcm_encrypt(key, nonce, doc)  # also starts the worker pool
    cores = os.cpu_count() or 1
    wrapped = oaep_ct = our_rsa.oaep_encrypt(ours_pub, key)
    sig = our_rsa.pss_sign(ours, doc)

    rows = [
        ("Generisanje RSA ključa",
         lambda: our_rsa.generate_private_key(bits),
         lambda: ref_rsa.generate_private_key(public_exponent=65537, key_size=bits),
         max(1, n // 2)),
        ("AES-256-GCM enkr. (1 proces)",
         lambda: gcm_encrypt(key, nonce, doc, workers=1),
         lambda: AESGCM(key).encrypt(nonce, doc, None), n),
        (f"AES-256-GCM enkr. ({cores} jezgara)",
         lambda: gcm_encrypt(key, nonce, doc),
         lambda: AESGCM(key).encrypt(nonce, doc, None), n),
        ("AES-256-GCM dekr. (1 proces)",
         lambda: gcm_decrypt(key, nonce, ct, tag, workers=1),
         lambda: AESGCM(key).decrypt(nonce, ct + tag, None), n),
        (f"AES-256-GCM dekr. ({cores} jezgara)",
         lambda: gcm_decrypt(key, nonce, ct, tag),
         lambda: AESGCM(key).decrypt(nonce, ct + tag, None), n),
        ("RSA-OAEP omotavanje ključa",
         lambda: our_rsa.oaep_encrypt(ours_pub, key),
         lambda: ref_pub.encrypt(key, OAEP), n),
        ("RSA-OAEP odmotavanje ključa",
         lambda: our_rsa.oaep_decrypt(ours, oaep_ct),
         lambda: ref.decrypt(wrapped, OAEP), n),
        ("RSA-PSS potpis",
         lambda: our_rsa.pss_sign(ours, doc),
         lambda: ref.sign(doc, PSS, hashes.SHA256()), n),
        ("RSA-PSS provjera potpisa",
         lambda: our_rsa.pss_verify(ours_pub, doc, sig),
         lambda: ref_pub.verify(sig, doc, PSS, hashes.SHA256()), n),
    ]

    print(f"{'Operacija':<32} {'Naša (ms)':>12} {'Biblioteka (ms)':>16} {'Odnos':>9}")
    print("-" * 72)
    for label, our_fn, ref_fn, reps in rows:
        our_ms = median_ms(our_fn, reps)
        ref_ms = median_ms(ref_fn, reps)
        ratio = our_ms / ref_ms if ref_ms > 0 else float("inf")
        print(f"{label:<32} {our_ms:12.2f} {ref_ms:16.3f} {ratio:8.0f}×")


if __name__ == "__main__":
    main()
