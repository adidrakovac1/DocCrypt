"""Terminal simulation of the full send/receive flow.

Run with::

    python -m doccrypt.demo [--size 256KiB] [--key-size 3072] [--workdir demo-out]

Alice (sender) signs and encrypts a generated document for Bob (recipient)
through files on disk. Bob receives and verifies it. Then a series of attacks
(tampering, wrong keys, impostor sender, unknown version) shows that every bad
package is rejected and never produces an output document.

Document contents, private keys, and passwords are never printed; documents
are identified by their SHA-256 fingerprint only. Every run writes a text
report to ``<workdir>/results/``.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from doccrypt.crypto import (
    DocCryptError,
    decrypt_document_hybrid,
    encrypt_document_hybrid,
    export_key_pem,
    generate_rsa_keypair,
    load_key_pem,
)
from doccrypt.files import load_package, read_document, save_package, write_document
from doccrypt.files.serialization import ALGORITHMS

DEFAULT_WORKDIR = "demo-out"

_USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def ok(text: str) -> None:
    print(f"  {_c('32', '✓')} {text}")


def fail(text: str) -> None:
    print(f"  {_c('31', '✗')} {text}")


def info(text: str) -> None:
    print(f"    {_c('2', text)}")


def step(title: str) -> None:
    print(f"\n{_c('1;36', '▸ ' + title)}")


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def human(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    raise AssertionError


def parse_size(text: str) -> int:
    match = re.fullmatch(r"\s*(\d+)\s*(b|kib|kb|k|mib|mb|m)?\s*", text.lower())
    if not match:
        raise argparse.ArgumentTypeError(f"invalid size: {text!r}")
    number, unit = int(match[1]), match[2] or "b"
    factor = {"b": 1, "k": 1024, "kb": 1024, "kib": 1024,
              "m": 1024**2, "mb": 1024**2, "mib": 1024**2}[unit]
    return number * factor


def timed(func: Callable[[], object]) -> tuple[object, float]:
    start = time.perf_counter()
    result = func()
    return result, (time.perf_counter() - start) * 1000


def receive(package_path: Path, output: Path, recipient_private, sender_public) -> bytes:
    """Bob's side: write the document only if every check passes."""
    package = load_package(package_path)
    document = decrypt_document_hybrid(package, recipient_private, sender_public)
    write_document(output, document)
    return document


def write_report(
    results_dir: Path,
    started: datetime,
    document: bytes,
    key_size: int,
    timings: dict[str, float],
    throughput: float,
    attacks: list[tuple[str, str]],
    all_rejected: bool,
) -> Path:
    """Write one run's results as a new text file and return its path."""
    results_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        "DocCrypt — rezultat demo simulacije",
        "=" * 40,
        f"Datum i vrijeme:      {started:%Y-%m-%d %H:%M:%S}",
        "",
        "Dokument",
        f"  Veličina:           {human(len(document))} ({len(document)} B)",
        f"  SHA-256:            {hashlib.sha256(document).hexdigest()}",
        "",
        "Protokoli",
        f"  Enkripcija sadržaja: {ALGORITHMS['encryption']} (96-bitni nonce, 128-bitni tag)",
        f"  Razmjena ključa:     {ALGORITHMS['key_wrap']} (RSA-{key_size})",
        f"  Digitalni potpis:    {ALGORITHMS['signature']} (RSA-{key_size})",
        "  Format paketa:       JSON + Base64, verzija 1",
        "  Implementacija:      vlastita, čisti Python (bez kripto biblioteka)",
        "",
        "Vremena",
        *(f"  {label:<30} {value:9.2f} ms" for label, value in timings.items()),
        f"  {'Propusnost (slanje + prijem)':<30} {throughput:9.1f} MiB/s",
        "",
        "Napadi",
        *(f"  [{'ODBIJEN' if err else 'PRIHVAĆEN'}] {name}" + (f" — {err}" if err else "")
          for name, err in attacks),
        "",
        "Ishod: " + ("ispravan paket prihvaćen, svi napadi odbijeni"
                     if all_rejected else "NEKI NAPAD NIJE ODBIJEN"),
        "",
    ]
    data = "\n".join(lines).encode("utf-8")
    base = f"rezultat-{started:%Y%m%d-%H%M%S}"
    for n in range(1, 1000):
        path = results_dir / (f"{base}.txt" if n == 1 else f"{base}-{n}.txt")
        try:
            write_document(path, data)
            return path
        except FileExistsError:
            continue
    raise FileExistsError(f"could not pick a free report name in {results_dir}")


def run(size: int, key_size: int, workdir: Path, save_report: bool = True) -> int:
    started = datetime.now()
    alice_dir, bob_dir, eve_dir = (workdir / n for n in ("alice", "bob", "eve"))
    for d in (alice_dir, bob_dir, eve_dir):
        d.mkdir(parents=True, exist_ok=True)
    password = os.urandom(16).hex().encode()

    # 1. Keys ---------------------------------------------------------------
    step(f"1. Generisanje RSA-{key_size} ključeva")
    (alice_priv, alice_pub), ms = timed(lambda: generate_rsa_keypair(key_size))
    ok(f"Alice (pošiljalac)   {ms:7.0f} ms")
    (bob_priv, bob_pub), ms = timed(lambda: generate_rsa_keypair(key_size))
    ok(f"Bob (primalac)       {ms:7.0f} ms")
    (eve_priv, _), ms = timed(lambda: generate_rsa_keypair(key_size))
    ok(f"Eve (napadač)        {ms:7.0f} ms")

    (alice_dir / "alice_public.pem").write_bytes(export_key_pem(alice_pub))
    (bob_dir / "bob_public.pem").write_bytes(export_key_pem(bob_pub))
    (bob_dir / "bob_private.pem").write_bytes(export_key_pem(bob_priv, password))
    bob_priv = load_key_pem(
        (bob_dir / "bob_private.pem").read_bytes(), "private", password
    )
    ok("Bobov privatni ključ sačuvan šifrovan lozinkom i ponovo učitan")

    # 2. Document -------------------------------------------------------------
    step("2. Lažni dokument")
    source = alice_dir / "dokument.bin"
    write_document(source, os.urandom(size), overwrite=True)
    document = read_document(source)
    ok(f"{source.name}: {human(len(document))}, SHA-256 {fingerprint(document)}…")

    # 3. Send -----------------------------------------------------------------
    step("3. Alice potpisuje, šifruje i šalje paket Bobu")
    package, enc_ms = timed(
        lambda: encrypt_document_hybrid(document, bob_pub, alice_priv)
    )
    ok(f"Enkripcija (potpis + AES-GCM + RSA-OAEP)   {enc_ms:8.2f} ms")
    package_path = bob_dir / "paket.json"
    _, save_ms = timed(lambda: save_package(package_path, package, overwrite=True))
    ok(f"Zapis paketa (Base64 + JSON + disk)        {save_ms:8.2f} ms")
    ok(f"Ukupno slanje                              {enc_ms + save_ms:8.2f} ms")
    info(f"{package_path.name}: {human(package_path.stat().st_size)}")
    info(f"wrapped key {len(package.encrypted_key)} B, nonce {len(package.nonce)} B, "
         f"tag {len(package.tag)} B, potpis {len(package.signature)} B")

    # 4. Receive --------------------------------------------------------------
    step("4. Bob prima i provjerava paket")
    output = bob_dir / "primljeno.bin"
    loaded, load_ms = timed(lambda: load_package(package_path))
    ok(f"Učitavanje paketa (disk + JSON + Base64)   {load_ms:8.2f} ms")
    received, dec_ms = timed(
        lambda: decrypt_document_hybrid(loaded, bob_priv, alice_pub)
    )
    ok(f"Dekripcija (RSA-OAEP + AES-GCM + potpis)   {dec_ms:8.2f} ms")
    _, write_ms = timed(lambda: write_document(output, received, overwrite=True))
    ok(f"Zapis dokumenta                            {write_ms:8.2f} ms")
    ok(f"Ukupno prijem                              {load_ms + dec_ms + write_ms:8.2f} ms")
    timings = {
        "Enkripcija": enc_ms,
        "Dekripcija": dec_ms,
        "Kriptografija ukupno": enc_ms + dec_ms,
        "Fajlovi (zapis + učitavanje)": save_ms + load_ms + write_ms,
        "Slanje + prijem ukupno": enc_ms + save_ms + load_ms + dec_ms + write_ms,
    }
    if received == document and read_document(output) == document:
        ok(f"{output.name}: SHA-256 {fingerprint(received)}… identičan originalu")
    else:
        fail("primljeni dokument se razlikuje od originala")
        return 1

    # 5. Attacks --------------------------------------------------------------
    step("5. Napadi — svaki mora biti odbijen bez izlaznog fajla")
    original = json.loads(package_path.read_text("utf-8"))

    def mutate_field(field: str) -> Callable[[dict], None]:
        def apply(data: dict) -> None:
            raw = bytearray(base64.b64decode(data[field]))
            raw[len(raw) // 2] ^= 0x01
            data[field] = base64.b64encode(bytes(raw)).decode()
        return apply

    def set_key(key: str, value) -> Callable[[dict], None]:
        return lambda data: data.__setitem__(key, value)

    forged = encrypt_document_hybrid(document, bob_pub, eve_priv)
    forged_path = eve_dir / "lazni_paket.json"
    save_package(forged_path, forged, overwrite=True)

    scenarios: list[tuple[str, Path, Callable[[dict], None] | None, object, object]] = [
        ("Izmijenjen ciphertext", package_path, mutate_field("ciphertext"), bob_priv, alice_pub),
        ("Izmijenjen GCM tag", package_path, mutate_field("tag"), bob_priv, alice_pub),
        ("Izmijenjen nonce", package_path, mutate_field("nonce"), bob_priv, alice_pub),
        ("Izmijenjen omotani AES ključ", package_path, mutate_field("encrypted_key"), bob_priv, alice_pub),
        ("Izmijenjen potpis", package_path, mutate_field("signature"), bob_priv, alice_pub),
        ("Nepodržana verzija paketa", package_path, set_key("version", 2), bob_priv, alice_pub),
        ("Nepoznat algoritam", package_path,
         set_key("algorithms", {**original["algorithms"], "encryption": "AES-128-CBC"}),
         bob_priv, alice_pub),
        ("Eve pokušava dešifrovati Bobov paket", package_path, None, eve_priv, alice_pub),
        ("Eve šalje paket lažno se predstavljajući kao Alice", forged_path, None, bob_priv, alice_pub),
    ]

    all_rejected = True
    attacks: list[tuple[str, str]] = []
    for name, path, mutation, recipient_key, sender_key in scenarios:
        target = path
        if mutation is not None:
            data = json.loads(json.dumps(original))
            mutation(data)
            target = eve_dir / "izmijenjen_paket.json"
            target.write_text(json.dumps(data), "utf-8")
        out = eve_dir / "izlaz.bin"
        out.unlink(missing_ok=True)
        try:
            receive(target, out, recipient_key, sender_key)
        except DocCryptError as exc:
            if out.exists():
                fail(f"{name}: odbijeno, ali izlazni fajl postoji!")
                all_rejected = False
                attacks.append((name, ""))
            else:
                ok(f"{name}")
                info(f"{type(exc).__name__}: {exc}")
                attacks.append((name, type(exc).__name__))
        else:
            fail(f"{name}: paket je PRIHVAĆEN")
            all_rejected = False
            attacks.append((name, ""))

    step(f"Vremena za dokument od {human(len(document))}")
    for label, value in timings.items():
        print(f"    {label:<30} {value:8.2f} ms")
    total_ms = timings["Slanje + prijem ukupno"]
    throughput = len(document) / 1024**2 / (total_ms / 1000) if total_ms > 0 else 0.0
    print(f"    {'Propusnost (slanje + prijem)':<30} {throughput:8.1f} MiB/s")

    if save_report:
        report = write_report(workdir / "results", started, document, key_size,
                              timings, throughput, attacks, all_rejected)
        info(f"Izvještaj sačuvan: {report.resolve()}")

    step("Rezultat")
    if all_rejected:
        ok("Ispravan paket prihvaćen, svi napadi odbijeni.")
        return 0
    fail("Neki napad nije odbijen.")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m doccrypt.demo",
        description="Simulacija slanja i prijema šifrovanog dokumenta.",
    )
    parser.add_argument("--size", type=parse_size, default=parse_size("256KiB"),
                        help="veličina lažnog dokumenta, npr. 500, 64KiB, 1MiB (default 256KiB)")
    parser.add_argument("--key-size", type=int, default=3072,
                        help="veličina RSA ključa u bitima (default 3072)")
    parser.add_argument("--workdir", type=Path, default=Path(DEFAULT_WORKDIR),
                        help=f"folder za fajlove simulacije i izvještaje (default {DEFAULT_WORKDIR})")
    parser.add_argument("--no-report", action="store_true",
                        help="ne zapisuj izvještaj u <workdir>/results")
    args = parser.parse_args(argv)

    print(_c("1", "DocCrypt — simulacija slanja dokumenta"))
    try:
        code = run(args.size, args.key_size, args.workdir, not args.no_report)
    except (DocCryptError, OSError) as exc:
        fail(f"Greška: {type(exc).__name__}: {exc}")
        return 1
    print(f"\nFajlovi simulacije su u: {args.workdir.resolve()}")
    return code


if __name__ == "__main__":
    sys.exit(main())
