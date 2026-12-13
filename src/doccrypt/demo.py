"""Terminal simulation of the full send/receive flow.

Run with::

    python -m doccrypt.demo [--size 1MiB] [--key-size 3072] [--workdir demo-out]

Alice (sender) signs and encrypts a generated document for Bob (recipient)
through files on disk. Bob receives and verifies it. Then a series of attacks
(tampering, wrong keys, impostor sender, unknown version) shows that every bad
package is rejected and never produces an output document. If the
`cryptography` library is installed, the same protocol is also timed with it
(OpenSSL) for comparison, and the library must accept our package.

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
from doccrypt.crypto.hybrid import _associated_data
from doccrypt.crypto.primitives import backend as crypto_backend
from doccrypt.crypto.models import PACKAGE_VERSION, EncryptedPackage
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
    match = re.fullmatch(r"\s*(\d+)\s*(b|kib|kb|k|mib|mb|m|gib|gb|g)?\s*", text.lower())
    if not match:
        raise argparse.ArgumentTypeError(f"invalid size: {text!r}")
    number, unit = int(match[1]), match[2] or "b"
    factor = {"b": 1, "k": 1024, "kb": 1024, "kib": 1024,
              "m": 1024**2, "mb": 1024**2, "mib": 1024**2,
              "g": 1024**3, "gb": 1024**3, "gib": 1024**3}[unit]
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


def reference_comparison(
    document: bytes, key_size: int, sender_priv, recipient_priv, package: EncryptedPackage
) -> dict[str, object] | None:
    """Run the same protocol with the `cryptography` library (OpenSSL).

    Uses the same keys (converted through PEM) and the same document, so the
    times are directly comparable. Also checks interoperability: the library
    must decrypt and verify the package produced by our own implementation.
    Returns ``None`` if the library is not installed (it is a dev dependency).
    """
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.asymmetric import rsa as ref_rsa
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        return None

    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    aad = _associated_data(PACKAGE_VERSION)
    sender = serialization.load_pem_private_key(export_key_pem(sender_priv), password=None)
    recipient = serialization.load_pem_private_key(export_key_pem(recipient_priv), password=None)

    def encrypt():
        signature = sender.sign(document, pss, hashes.SHA256())
        aes_key, nonce = AESGCM.generate_key(256), os.urandom(12)
        sealed = AESGCM(aes_key).encrypt(nonce, document, aad)
        return recipient.public_key().encrypt(aes_key, oaep), nonce, sealed, signature

    def decrypt(wrapped, nonce, sealed, signature):
        aes_key = recipient.decrypt(wrapped, oaep)
        plain = AESGCM(aes_key).decrypt(nonce, sealed, aad)
        sender.public_key().verify(signature, plain, pss, hashes.SHA256())  # raises if bad
        return plain

    encrypt()  # warm-up (first call initialises OpenSSL internals)
    parts, enc_ms = timed(encrypt)
    plain, dec_ms = timed(lambda: decrypt(*parts))
    _, keygen_ms = timed(lambda: ref_rsa.generate_private_key(public_exponent=65537, key_size=key_size))
    try:
        ours_ok = decrypt(package.encrypted_key, package.nonce,
                          package.ciphertext + package.tag, package.signature) == document
    except Exception:  # noqa: BLE001 - any failure means "not interoperable"
        ours_ok = False
    return {
        "Enkripcija": enc_ms,
        "Dekripcija": dec_ms,
        "Kriptografija ukupno": enc_ms + dec_ms,
        "keygen_ms": keygen_ms,
        "round_trip_ok": plain == document,
        "decrypts_our_package": ours_ok,
    }


CRYPTO_PHASES = ("Enkripcija", "Dekripcija", "Kriptografija ukupno")
VERSION_LABELS = {"python": "Osnovna", "bitsliced": "Bitsliced", "c": "C"}


def compare_backends(
    document: bytes, sender_priv, recipient_priv
) -> dict[str, dict[str, float]]:
    """Encrypt and decrypt the same document with every available backend.

    Each version must round-trip the document; the times are measured on the
    same keys and data so they can be compared directly.
    """
    sender_pub, recipient_pub = sender_priv.public_key(), recipient_priv.public_key()
    results: dict[str, dict[str, float]] = {}
    for name in crypto_backend.available():
        with crypto_backend.use(name):
            if name != "python":  # warm-up (the python version is too slow to repeat)
                encrypt_document_hybrid(document[:4096], recipient_pub, sender_priv)
            package, enc_ms = timed(
                lambda: encrypt_document_hybrid(document, recipient_pub, sender_priv)
            )
            plain, dec_ms = timed(
                lambda: decrypt_document_hybrid(package, recipient_priv, sender_pub)
            )
        if plain != document:
            raise AssertionError(f"backend {name} did not round-trip the document")
        results[name] = {"Enkripcija": enc_ms, "Dekripcija": dec_ms,
                         "Kriptografija ukupno": enc_ms + dec_ms}
    return results


def comparison_rows(
    versions: dict[str, dict[str, float]], reference: dict[str, object] | None
) -> list[str]:
    """Table: one column per version of our implementation, plus the library."""
    names = list(versions)
    header = f"{'Faza':<22}" + "".join(f"{VERSION_LABELS[n]:>13}" for n in names)
    header += f"{'Biblioteka':>13}" if reference else ""
    rows = [header]
    for phase in CRYPTO_PHASES:
        row = f"{phase:<22}" + "".join(f"{versions[n][phase]:10.2f} ms" for n in names)
        if reference:
            row += f"{reference[phase]:10.3f} ms"
        rows.append(row)
    if len(names) > 1 and "python" in versions:
        base = versions["python"]["Kriptografija ukupno"]
        row = f"{'Ubrzanje vs. osnovna':<22}" + "".join(
            f"{base / versions[n]['Kriptografija ukupno']:12.1f}×" for n in names)
        if reference:
            row += f"{base / reference['Kriptografija ukupno']:12.0f}×"
        rows.append(row)
    return rows


def flow_rows(timings: dict[str, float]) -> list[str]:
    return [f"{label:<30} {value:9.2f} ms" for label, value in timings.items()]


def write_report(
    results_dir: Path,
    started: datetime,
    document: bytes,
    key_size: int,
    timings: dict[str, float],
    throughput: float,
    attacks: list[tuple[str, str]],
    all_rejected: bool,
    reference: dict[str, object] | None = None,
    versions: dict[str, dict[str, float]] | None = None,
    backend_name: str = "c",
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
        f"  Implementacija:      vlastita (bez kripto biblioteka), verzija '{backend_name}'"
        f" — {crypto_backend.DESCRIPTIONS[backend_name]}",
        "",
        f"Vremena toka slanja i prijema (verzija '{backend_name}')",
        *(f"  {row}" for row in flow_rows(timings)),
        f"  {'Propusnost (slanje + prijem)':<30} {throughput:9.1f} MiB/s",
        "",
        *(
            ["Poređenje tri verzije naše implementacije i biblioteke `cryptography` (OpenSSL)",
             *(f"  {row}" for row in comparison_rows(versions, reference)),
             *(f"  {VERSION_LABELS[n]}: {crypto_backend.DESCRIPTIONS[n]}" for n in versions),
             ""]
            if versions else []
        ),
        *(
            [
                "Biblioteka `cryptography`",
                f"  Generisanje RSA-{key_size} ključa:    {reference['keygen_ms']:.0f} ms",
                "  Biblioteka dešifruje i provjerava naš paket: "
                + ("DA" if reference["decrypts_our_package"] else "NE"),
                "",
            ]
            if reference
            else ["Biblioteka `cryptography` nije instalirana — poređenje preskočeno.", ""]
        ),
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


def run(
    size: int,
    key_size: int,
    workdir: Path,
    save_report: bool = True,
    backend_name: str | None = None,
    compare: bool = True,
) -> int:
    backend_name = backend_name or crypto_backend.current()
    with crypto_backend.use(backend_name):
        return _run(size, key_size, workdir, save_report, backend_name, compare)


def _run(
    size: int, key_size: int, workdir: Path, save_report: bool, backend_name: str, compare: bool
) -> int:
    started = datetime.now()
    alice_dir, bob_dir, eve_dir = (workdir / n for n in ("alice", "bob", "eve"))
    for d in (alice_dir, bob_dir, eve_dir):
        d.mkdir(parents=True, exist_ok=True)
    password = os.urandom(16).hex().encode()
    numbers = iter(range(1, 100))  # steps are numbered as they run (comparison is optional)

    def numbered(title: str) -> None:
        step(f"{next(numbers)}. {title}")

    # Keys -------------------------------------------------------------------
    numbered(f"Generisanje RSA-{key_size} ključeva")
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

    # Document ----------------------------------------------------------------
    numbered("Lažni dokument")
    source = alice_dir / "dokument.bin"
    write_document(source, os.urandom(size), overwrite=True)
    document = read_document(source)
    ok(f"{source.name}: {human(len(document))}, SHA-256 {fingerprint(document)}…")

    # Send --------------------------------------------------------------------
    numbered("Alice potpisuje, šifruje i šalje paket Bobu")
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

    # Receive -----------------------------------------------------------------
    numbered("Bob prima i provjerava paket")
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

    # Comparison of the versions (optional) ----------------------------------
    versions: dict[str, dict[str, float]] = {}
    reference = None
    if compare:
        numbered("Poređenje: tri verzije naše implementacije i biblioteka")
        versions = compare_backends(document, alice_priv, bob_priv)
        for name, phases in versions.items():
            ok(f"{VERSION_LABELS[name]:<10} enkripcija {phases['Enkripcija']:9.2f} ms, "
               f"dekripcija {phases['Dekripcija']:9.2f} ms")
            info(crypto_backend.DESCRIPTIONS[name])
        missing = [n for n in crypto_backend.NAMES if n not in versions]
        if missing:
            info(f"Nedostupno: {', '.join(missing)} (C ekstenzija nije izgrađena)")
        reference = reference_comparison(document, key_size, alice_priv, bob_priv, loaded)
        if reference is None:
            info("Biblioteka nije instalirana (pip install -e \".[dev]\") — preskočeno.")
        else:
            ok(f"Biblioteka enkripcija {reference['Enkripcija']:9.3f} ms, "
               f"dekripcija {reference['Dekripcija']:9.3f} ms, "
               f"RSA-{key_size} ključ {reference['keygen_ms']:.0f} ms")
            if reference["decrypts_our_package"]:
                ok("Biblioteka dešifruje i provjerava paket naše implementacije")
            else:
                fail("Biblioteka NE može dešifrovati naš paket")

    # Attacks ----------------------------------------------------------------
    numbered("Napadi — svaki mora biti odbijen bez izlaznog fajla")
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

    step(f"Vremena za dokument od {human(len(document))} (verzija '{backend_name}')")
    for row in flow_rows(timings):
        print(f"    {row}")
    total_ms = timings["Slanje + prijem ukupno"]
    throughput = len(document) / 1024**2 / (total_ms / 1000) if total_ms > 0 else 0.0
    print(f"    {'Propusnost (slanje + prijem)':<30} {throughput:8.1f} MiB/s")

    if versions:
        step("Poređenje verzija (ista kriptografija, isti ključevi i dokument)")
        for row in comparison_rows(versions, reference):
            print(f"    {row}")

    if save_report:
        report = write_report(workdir / "results", started, document, key_size,
                              timings, throughput, attacks, all_rejected, reference,
                              versions, backend_name)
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
    parser.add_argument("--size", type=parse_size, default=parse_size("1MiB"),
                        help="veličina lažnog dokumenta, npr. 500, 64KiB, 5MiB (default 1MiB)")
    parser.add_argument("--key-size", type=int, default=3072,
                        help="veličina RSA ključa u bitima (default 3072)")
    parser.add_argument("--workdir", type=Path, default=Path(DEFAULT_WORKDIR),
                        help=f"folder za fajlove simulacije i izvještaje (default {DEFAULT_WORKDIR})")
    parser.add_argument("--backend", choices=crypto_backend.NAMES,
                        help="verzija implementacije za glavni tok (default: najbrža dostupna)")
    parser.add_argument("--no-compare", action="store_true",
                        help="preskoči poređenje tri verzije i biblioteke")
    parser.add_argument("--no-report", action="store_true",
                        help="ne zapisuj izvještaj u <workdir>/results")
    args = parser.parse_args(argv)

    print(_c("1", "DocCrypt — simulacija slanja dokumenta"))
    try:
        code = run(args.size, args.key_size, args.workdir, not args.no_report,
                   args.backend, not args.no_compare)
    except (DocCryptError, OSError) as exc:
        fail(f"Greška: {type(exc).__name__}: {exc}")
        return 1
    print(f"\nFajlovi simulacije su u: {args.workdir.resolve()}")
    return code


if __name__ == "__main__":
    sys.exit(main())
