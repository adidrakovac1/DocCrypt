"""Does the order of measurement explain why phases and totals disagree?

The benchmark measures all samples of one phase, then all samples of the next.
This script measures the C version in both ways: in that order ("blokovi") and
with all phases and totals interleaved in random order after a warm-up
("izmijesano"). It also times AES-GCM and signing inside the hybrid encryption.

Run: python docs/benchmark/slozenost/redoslijed.py [output.csv]
"""

import csv
import os
import random
import sys
import time
from statistics import median

from doccrypt.crypto import hybrid
from doccrypt.crypto.primitives import backend, rsa
from doccrypt.crypto.primitives.gcm import gcm_decrypt, gcm_encrypt
from doccrypt.crypto.signatures import sign_document, verify_signature

ROUNDS = 5
SAMPLES = 9


def timed(func) -> float:
    start = time.perf_counter()
    func()
    return time.perf_counter() - start


def operations(size: int, bits: int) -> dict:
    priv, pub = rsa.generate_private_key(bits), None
    pub = priv.public_key() if callable(getattr(priv, "public_key", None)) else priv.public
    doc, key, nonce = os.urandom(size), os.urandom(32), os.urandom(12)
    sig = sign_document(doc, priv)
    ct, tag = gcm_encrypt(key, nonce, doc)
    wrapped = rsa.oaep_encrypt(pub, key)
    package = hybrid.encrypt_document_hybrid(doc, pub, priv)
    return {
        "sign": lambda: sign_document(doc, priv),
        "aes_encrypt": lambda: gcm_encrypt(key, nonce, doc),
        "rsa_wrap": lambda: rsa.oaep_encrypt(pub, key),
        "rsa_unwrap": lambda: rsa.oaep_decrypt(priv, wrapped),
        "aes_decrypt": lambda: gcm_decrypt(key, nonce, ct, tag),
        "verify": lambda: verify_signature(doc, sig, pub),
        "hybrid_encrypt": lambda: hybrid.encrypt_document_hybrid(doc, pub, priv),
        "hybrid_decrypt": lambda: hybrid.decrypt_document_hybrid(package, priv, pub),
    }


def inside_hybrid(run, samples: int) -> dict:
    """AES-GCM and signing timed inside encrypt_document_hybrid."""
    out = {"aes_u_hibridu": [], "potpis_u_hibridu": []}
    real_gcm, real_sign = backend.c_gcm, hybrid.sign_document

    def wrap(func, name):
        def inner(*args):
            start = time.perf_counter()
            try:
                return func(*args)
            finally:
                out[name].append(time.perf_counter() - start)
        return inner

    backend.c_gcm = wrap(real_gcm, "aes_u_hibridu")
    hybrid.sign_document = wrap(real_sign, "potpis_u_hibridu")
    try:
        for _ in range(samples):
            run()
    finally:
        backend.c_gcm, hybrid.sign_document = real_gcm, real_sign
    return out


def main() -> None:
    rows = []
    with backend.use("c"):
        for size, bits in ((1024, 2048), (1 << 20, 3072)):
            ops = operations(size, bits)
            result = {}
            for r in range(ROUNDS):
                time.sleep(1)  # idle, as before a fresh benchmark run
                for name, func in ops.items():
                    result.setdefault(("blokovi", name), []).extend(
                        timed(func) for _ in range(SAMPLES))
            for func in list(ops.values()) * 5:
                func()
            order = list(ops) * (ROUNDS * SAMPLES)
            random.shuffle(order)
            for name in order:
                result.setdefault(("izmijesano", name), []).append(timed(ops[name]))
            for name, v in inside_hybrid(ops["hybrid_encrypt"], ROUNDS * SAMPLES).items():
                result["unutar", name] = v
            print(f"{size} B, RSA-{bits}: medijana [ms]")
            for (mode, name), v in result.items():
                print(f"  {mode:<11}{name:<18}{median(v) * 1e3:8.3f}  (n={len(v)})")
                rows += [("c", bits, size, mode, name, i, s) for i, s in enumerate(v, 1)]
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(("implementation", "key_size", "input_size_bytes", "order", "phase",
                        "sample", "seconds"))
            w.writerows(rows)


if __name__ == "__main__":
    main()
