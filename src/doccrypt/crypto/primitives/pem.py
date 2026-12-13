"""PEM armor (RFC 7468): Base64-encoded DER between BEGIN/END lines."""

from __future__ import annotations

import base64
import binascii


class PEMError(ValueError):
    """Data is not a single well-formed PEM block."""


def encode(label: str, der: bytes) -> bytes:
    body = base64.b64encode(der).decode("ascii")
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return (
        f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"
    ).encode("ascii")


def decode(data: bytes) -> tuple[str, bytes]:
    """Return ``(label, der)`` for a single PEM block."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise PEMError("PEM data must be ASCII") from exc
    lines = [line.strip() for line in text.strip().splitlines()]
    if len(lines) < 2:
        raise PEMError("PEM data is too short")
    begin, end = lines[0], lines[-1]
    if not (begin.startswith("-----BEGIN ") and begin.endswith("-----")):
        raise PEMError("missing BEGIN line")
    if not (end.startswith("-----END ") and end.endswith("-----")):
        raise PEMError("missing END line")
    label = begin[len("-----BEGIN ") : -5]
    if end[len("-----END ") : -5] != label:
        raise PEMError("BEGIN and END labels differ")
    body = "".join(lines[1:-1])
    if any(":" in line for line in lines[1:-1]):
        raise PEMError("PEM headers (legacy encryption) are not supported")
    try:
        der = base64.b64decode(body, validate=True)
    except binascii.Error as exc:
        raise PEMError("invalid Base64 in PEM body") from exc
    if not der:
        raise PEMError("empty PEM body")
    return label, der
