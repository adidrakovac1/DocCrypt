"""Wire protocol of the desktop application.

Every message is a frame: a 4-byte big-endian length followed by that many
bytes of UTF-8 JSON (an object with a ``type`` field). Messages:

``hello``     ``name``, ``public_key`` (PEM), ``protocol``. Both sides send it
              right after the TCP connection opens.
``verified``  This side compared the key fingerprints out loud and confirmed
              them. Only informative: each side decides for itself.
``document``  ``id`` (32 hex digits) and ``package`` (the strict
              ``doccrypt-package`` object from :mod:`doccrypt.files.serialization`).
``receipt``   ``id``, ``status`` (one of :data:`RECEIPT_STATUSES`), ``reason``.
``busy``      The other side already has a connection.
``declined``  The other side declined (or silenced) this connection request.

Through a relay server (:mod:`doccrypt.app.relay`) a device first sends
``join`` (``room``, ``protocol``); the server answers ``waiting`` (``room``)
until the other device joins the same room, then ``paired`` (``first``: who
joined first). From then on the server only passes bytes along, and the two
devices speak the messages above as on the local network.

The file name travels inside the encrypted and signed document (see
:func:`pack_document`), so an eavesdropper does not see it and an attacker
cannot change it. The package format itself is unchanged.
"""

from __future__ import annotations

import hashlib
import json
import socket
import struct
from typing import Any

from doccrypt.crypto.keys import export_key_pem
from doccrypt.crypto.primitives import pem
from doccrypt.crypto.primitives.rsa import RSAPublicKey

PROTOCOL = "doccrypt-app/1"
DEFAULT_PORT = 47801
DEFAULT_RELAY_PORT = 47900

#: Largest document the application sends (the package is ~4/3 of it as JSON).
MAX_DOCUMENT_SIZE = 128 * 1024 * 1024
MAX_FRAME = 200 * 1024 * 1024
MAX_NAME = 64

RECEIPT_STATUSES = ("accepted", "rejected", "replay", "unverified")

_ENVELOPE_MAGIC = b"DCAPP1"
_HEADER = struct.Struct(">I")


class ProtocolError(ValueError):
    """A peer sent something that is not a valid message."""


# --- Frames --------------------------------------------------------------------


def send_message(sock: socket.socket, message: dict[str, Any]) -> None:
    data = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_FRAME:
        raise ProtocolError("message too large")
    sock.sendall(_HEADER.pack(len(data)) + data)


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    chunks = []
    while n:
        chunk = sock.recv(min(n, 1 << 20))
        if not chunk:
            return None
        chunks.append(chunk)
        n -= len(chunk)
    return b"".join(chunks)


def recv_message(sock: socket.socket) -> dict[str, Any] | None:
    """Next message, or ``None`` when the connection closed cleanly."""
    header = _recv_exact(sock, _HEADER.size)
    if header is None:
        return None
    (length,) = _HEADER.unpack(header)
    if length > MAX_FRAME:
        raise ProtocolError(f"frame of {length} bytes exceeds the limit")
    data = _recv_exact(sock, length)
    if data is None:
        raise ProtocolError("connection closed in the middle of a frame")
    return parse_message(data)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError(f"duplicate key '{key}'")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ProtocolError(f"invalid JSON constant {name}")


_FIELDS: dict[str, dict[str, type]] = {
    "hello": {"name": str, "public_key": str, "protocol": str},
    "verified": {},
    "document": {"id": str, "package": dict},
    "receipt": {"id": str, "status": str, "reason": str},
    "busy": {},
    "declined": {},
    # Relay server only (before the two devices are paired).
    "join": {"room": str, "protocol": str},
    "waiting": {"room": str},
    "paired": {"first": bool},
}
RELAY_TYPES = frozenset({"join", "waiting", "paired"})


def parse_message(data: bytes) -> dict[str, Any]:
    """Decode and strictly validate one frame's JSON."""
    try:
        message = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"not valid JSON: {exc}") from exc
    if not isinstance(message, dict) or message.get("type") not in _FIELDS:
        raise ProtocolError("unknown message type")
    fields = _FIELDS[message["type"]]
    if set(message) != {"type", *fields}:
        raise ProtocolError(f"wrong fields for '{message['type']}'")
    for name, kind in fields.items():
        if not isinstance(message[name], kind):
            raise ProtocolError(f"field '{name}' has the wrong type")
    if "id" in message and not _is_id(message["id"]):
        raise ProtocolError("invalid message id")
    if message["type"] == "hello":
        if message["protocol"] != PROTOCOL:
            raise ProtocolError(f"unsupported protocol {message['protocol']!r}")
        if not 0 < len(message["name"]) <= MAX_NAME:
            raise ProtocolError("invalid device name")
    if message["type"] in ("join", "waiting") and not valid_room(message["room"]):
        raise ProtocolError("invalid room code")
    if message["type"] == "join" and message["protocol"] != PROTOCOL:
        raise ProtocolError(f"unsupported protocol {message['protocol']!r}")
    if message["type"] == "receipt":
        if message["status"] not in RECEIPT_STATUSES or len(message["reason"]) > 300:
            raise ProtocolError("invalid receipt")
    return message


def _is_id(value: str) -> bool:
    return len(value) == 32 and all(c in "0123456789abcdef" for c in value)


# --- Messages ------------------------------------------------------------------


def hello(name: str, public_key: RSAPublicKey) -> dict[str, Any]:
    return {
        "type": "hello",
        "name": name,
        "public_key": export_key_pem(public_key).decode("ascii"),
        "protocol": PROTOCOL,
    }


def receipt(message_id: str, status: str, reason: str = "") -> dict[str, Any]:
    return {"type": "receipt", "id": message_id, "status": status, "reason": reason}


# --- Fingerprints and document envelope ----------------------------------------


def fingerprint(public_key: RSAPublicKey) -> str:
    """Short SHA-256 fingerprint of the key (SubjectPublicKeyInfo DER), to be
    compared out loud: six groups of four hex digits (96 bits)."""
    _, der = pem.decode(export_key_pem(public_key))
    digest = hashlib.sha256(der).hexdigest()[:24].upper()
    return " ".join(digest[i:i + 4] for i in range(0, 24, 4))


def pack_document(filename: str, contents: bytes) -> bytes:
    """Bytes that are signed and encrypted: magic, name length, name, contents."""
    name = safe_filename(filename).encode("utf-8")
    return _ENVELOPE_MAGIC + struct.pack(">H", len(name)) + name + contents


def unpack_document(data: bytes) -> tuple[str, bytes]:
    start = len(_ENVELOPE_MAGIC) + 2
    if len(data) < start or not data.startswith(_ENVELOPE_MAGIC):
        raise ProtocolError("document envelope is missing")
    (length,) = struct.unpack(">H", data[len(_ENVELOPE_MAGIC):start])
    if len(data) < start + length:
        raise ProtocolError("document envelope is truncated")
    try:
        name = data[start:start + length].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError("file name is not valid UTF-8") from exc
    return safe_filename(name), data[start + length:]


def safe_filename(name: str) -> str:
    """Last path component only, without control characters; never empty."""
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(c for c in name if c.isprintable()).strip()[:120]
    if name in ("", ".", ".."):
        return "dokument.bin"
    return name


def clean_name(name: str) -> str:
    """Device name: printable characters only, at most :data:`MAX_NAME`."""
    name = "".join(c for c in name if c.isprintable()).strip()[:MAX_NAME]
    return name or "DocCrypt"


# --- Relay room codes ----------------------------------------------------------

_ROOM_WORDS = (
    "sunce", "most", "rijeka", "grad", "lipa", "vjetar", "kamen", "jezero", "planina",
    "more", "oblak", "polje", "suma", "zvijezda", "brod", "kuca", "cvijet", "snijeg",
    "kisa", "luka", "staza", "toranj", "vrt", "zora", "noc", "dolina", "otok", "izvor",
)
ROOM_MIN, ROOM_MAX = 4, 64


def new_room_code() -> str:
    """A code that two people can read to each other, e.g. ``47-sunce-most``."""
    import secrets

    words = [secrets.choice(_ROOM_WORDS) for _ in range(2)]
    return f"{secrets.randbelow(90) + 10}-{words[0]}-{words[1]}"


def clean_room(code: str) -> str:
    """Normalised room code: lower case, no surrounding or doubled spaces."""
    return " ".join(code.split()).lower()


def valid_room(code: str) -> bool:
    return (ROOM_MIN <= len(code) <= ROOM_MAX and code == clean_room(code)
            and all(c.isprintable() for c in code))


def parse_address(text: str, default_port: int) -> tuple[str, int]:
    """``host`` or ``host:port`` -> (host, port); raises ValueError."""
    text = text.strip()
    host, sep, port = text.rpartition(":")
    if not sep:
        host, port = text, str(default_port)
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError("adresa servera mora biti oblika host ili host:port")
    return host, int(port)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
