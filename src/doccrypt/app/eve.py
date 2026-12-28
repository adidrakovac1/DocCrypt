"""Eve: an attacker who sits between two devices (no user interface).

Eve announces herself on the network under the name of a real device. A
victim who connects to her is connected on to the real device, and every
message passes through Eve. Two modes:

``relay``       Keys are passed on unchanged, so the fingerprints match and
                the users confirm them. Eve sees only ciphertext. She can hold
                each package and then forward it, change a field, replace it
                with her own, drop it or later replay it; every change is
                rejected by the receiver.
``substitute``  Eve replaces both public keys with her own (a classic
                man-in-the-middle). The fingerprints on the two screens then
                do not match what the other side reads out loud. If the users
                confirm them anyway, Eve decrypts every document, saves it and
                re-encrypts it for the real receiver under her own signature,
                and nobody notices.

Events (``on_event(kind, **data)``, from background threads): ``keys``,
``connected``, ``hello``, ``verified``, ``intercepted``, ``decrypted``,
``action``, ``receipt``, ``disconnected``, ``error``.
"""

from __future__ import annotations

import base64
import copy
import socket
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from doccrypt.crypto import (
    DocCryptError,
    InvalidKeyError,
    decrypt_document_hybrid,
    encrypt_document_hybrid,
    generate_rsa_keypair,
    load_key_pem,
)
from doccrypt.crypto.keys import export_key_pem
from doccrypt.crypto.primitives.rsa import RSAPrivateKey, RSAPublicKey
from doccrypt.files.manager import write_document
from doccrypt.files.serialization import package_from_dict, package_to_dict

from doccrypt.app import protocol
from doccrypt.app.peer import Connection, listen, open_connection
from doccrypt.app.protocol import ProtocolError

MODES = ("relay", "substitute")

#: Attacks on a held package: name -> description shown to the user.
ACTIONS = {
    "forward": "Proslijedi",
    "ciphertext": "Izmijeni šifrat",
    "tag": "Izmijeni GCM tag",
    "nonce": "Izmijeni nonce",
    "encrypted_key": "Izmijeni omotani AES ključ",
    "signature": "Izmijeni potpis",
    "version": "Verzija paketa 2",
    "algorithm": "Nepoznat algoritam",
    "forge": "Zamijeni Evinim dokumentom",
    "drop": "Odbaci",
    "replay": "Ponovi (replay)",
}
_FLIP_FIELDS = ("ciphertext", "tag", "nonce", "encrypted_key", "signature")

FORGED_NAME = "uplatnica.txt"
FORGED_TEXT = "Hitno uplatite 5.000 KM na račun koji je poslala Eve.\n".encode()


@dataclass
class Side:
    conn: Connection
    name: str = "?"
    key: RSAPublicKey | None = None


@dataclass
class Intercepted:
    id: str
    source: str  # "a" or "b"
    package: dict[str, Any]
    size: int
    pending: bool = True
    sent_package: dict[str, Any] | None = None
    filename: str | None = None
    plaintext: bytes | None = field(default=None, repr=False)
    action: str | None = None


class Interceptor:
    """Eve's relay between a victim (side ``a``) and a target (side ``b``)."""

    def __init__(
        self,
        data_dir: Path,
        on_event: Callable[..., None],
        *,
        port: int = 0,
        host: str = "0.0.0.0",
        private_key: RSAPrivateKey | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        #: Where decrypted documents are saved (key substitution mode); can be changed.
        self.stolen_dir = self.data_dir / "ukradeno"
        self._emit = on_event
        self._host = host
        self._requested_port = port
        self.port = 0
        self.private_key = private_key
        self.public_key = private_key.public_key() if private_key else None
        self.target: tuple[str, int] | None = None
        self.mode = "relay"
        self.hold = True
        self.sides: dict[str, Side] = {}
        self.items: dict[str, Intercepted] = {}
        self._injected: dict[str, str] = {}
        self._lock = threading.Lock()
        self._server: socket.socket | None = None

    @property
    def fingerprint(self) -> str:
        return protocol.fingerprint(self.public_key) if self.public_key else ""

    def generate_keys(self, bits: int = 3072) -> None:
        self.private_key, self.public_key = generate_rsa_keypair(bits)
        self._emit("keys", fingerprint=self.fingerprint, bits=bits)

    def configure(self, host: str, port: int, mode: str = "relay", hold: bool = True) -> None:
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}")
        self.target = (host, port)
        self.mode = mode
        self.hold = hold

    # --- Connections -----------------------------------------------------------

    def start(self) -> int:
        self._server = listen(self._host, self._requested_port)
        self.port = self._server.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()
        return self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.close()
        self.disconnect()

    def disconnect(self) -> None:
        for side in list(self.sides.values()):
            side.conn.close()

    @property
    def active(self) -> bool:
        return bool(self.sides)

    def _accept_loop(self) -> None:
        assert self._server is not None
        while True:
            try:
                sock, address = self._server.accept()
            except OSError:
                return
            threading.Thread(target=self._bridge, args=(Connection(sock, address),),
                             daemon=True).start()

    def _bridge(self, victim: Connection) -> None:
        with self._lock:
            busy = self.active or self.target is None or self.private_key is None
            if not busy:
                self.sides = {"a": Side(victim)}
        if busy:
            _send_quietly(victim, {"type": "busy"})
            victim.close()
            return
        try:
            target = open_connection(*self.target)
        except OSError as exc:
            self._emit("error", text=f"Eve se ne može spojiti na metu: {exc}")
            _send_quietly(victim, {"type": "busy"})
            victim.close()
            self.sides = {}
            return
        self.sides["b"] = Side(target)
        self.items = {}
        self._injected = {}
        self._emit("connected", victim=victim.label, target=target.label, mode=self.mode)
        threads = [threading.Thread(target=self._pump, args=(src, dst), daemon=True)
                   for src, dst in (("a", "b"), ("b", "a"))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.sides = {}
        self._emit("disconnected")

    def _pump(self, src: str, dst: str) -> None:
        sides = self.sides
        try:
            while True:
                message = sides[src].conn.recv()
                if message is None:
                    break
                self._handle(src, dst, message)
        except (ProtocolError, OSError):
            pass
        for side in sides.values():
            side.conn.close()

    def _send(self, dst: str, message: dict[str, Any]) -> None:
        side = self.sides.get(dst)
        if side is not None:
            _send_quietly(side.conn, message)

    def name(self, side: str) -> str:
        current = self.sides.get(side)
        if current is None:
            return "?"
        if current.name and current.name != "?":
            return current.name
        return f"{current.conn.address[0]}:{current.conn.address[1]}"

    # --- What passes through ---------------------------------------------------

    def _handle(self, src: str, dst: str, message: dict[str, Any]) -> None:
        kind = message["type"]
        side = self.sides[src]
        if kind == "hello":
            try:
                side.key = load_key_pem(message["public_key"].encode("ascii"), "public")
            except (InvalidKeyError, UnicodeEncodeError):
                side.conn.close()
                return
            side.name = message["name"]
            real = protocol.fingerprint(side.key)
            if self.mode == "substitute":
                message = {**message,
                           "public_key": export_key_pem(self.public_key).decode("ascii")}
            self._emit("hello", side=src, name=side.name, real_fingerprint=real,
                       forwarded_fingerprint=(self.fingerprint if self.mode == "substitute"
                                              else real))
            self._send(dst, message)
        elif kind == "verified":
            self._emit("verified", side=src, name=side.name, mode=self.mode)
            self._send(dst, message)
        elif kind == "receipt":
            injected = self._injected.pop(message["id"], None)
            item = self.items.get(message["id"])
            self._emit("receipt", id=message["id"], status=message["status"],
                       reason=message["reason"], by=side.name,
                       action=injected or (item.action if item else None))
            if injected is None:
                self._send(dst, message)
        elif kind == "document":
            self._intercept(src, message)
        else:
            self._send(dst, message)

    def _intercept(self, src: str, message: dict[str, Any]) -> None:
        package = message["package"]
        try:
            size = len(base64.b64decode(package.get("ciphertext", ""), validate=True))
        except (ValueError, TypeError):
            size = 0
        item = Intercepted(message["id"], src, copy.deepcopy(package), size=size)
        self.items[item.id] = item
        self._emit("intercepted", id=item.id, source=self.name(src),
                   target=self.name(_other(src)), size=item.size,
                   nonce=package.get("nonce", ""),
                   ciphertext_sha256=protocol.sha256_hex(str(package.get("ciphertext", "")).encode()),
                   held=self.hold)
        if self.mode == "substitute":
            self._decrypt(item)
        if not self.hold:
            self.act(item.id, "forward")

    def _decrypt(self, item: Intercepted) -> None:
        """Substitute mode: the package was encrypted for Eve's key."""
        sender = self.sides[item.source].key
        try:
            package = package_from_dict(item.package)
            plain = decrypt_document_hybrid(package, self.private_key, sender)
            filename, contents = protocol.unpack_document(plain)
        except (DocCryptError, ValueError) as exc:
            self._emit("error", text=f"Eve nije dešifrovala paket: {type(exc).__name__}")
            return
        item.plaintext, item.filename = plain, filename
        path = self._save(filename, contents)
        self._emit("decrypted", id=item.id, filename=filename, size=len(contents),
                   sha256=protocol.sha256_hex(contents), path=str(path),
                   source=self.name(item.source))

    def _save(self, filename: str, contents: bytes) -> Path | None:
        folder = self.stolen_dir
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = folder / f"{time.strftime('%H%M%S')}-{filename}"
        try:
            write_document(path, contents, overwrite=True)
        except OSError:
            return None
        return path

    # --- Attacks ---------------------------------------------------------------

    def _outgoing(self, item: Intercepted) -> dict[str, Any]:
        """The package as it would be forwarded faithfully: unchanged, or in
        substitute mode re-encrypted for the real receiver and signed by Eve."""
        if self.mode == "substitute" and item.plaintext is not None:
            receiver = self.sides[_other(item.source)].key
            package = encrypt_document_hybrid(item.plaintext, receiver, self.private_key)
            return package_to_dict(package)
        return copy.deepcopy(item.package)

    def act(self, item_id: str, action: str) -> str:
        """Apply an attack (see :data:`ACTIONS`) to a package; returns a summary."""
        if action not in ACTIONS:
            raise ValueError(f"unknown action {action!r}")
        item = self.items.get(item_id)
        if item is None:
            raise ValueError("nepoznat paket")
        dst = _other(item.source)
        if action == "replay":
            if item.sent_package is None:
                raise ValueError("paket još nije proslijeđen, nema šta ponoviti")
            new_id = _new_id()
            self._injected[new_id] = "ponovljen (replay)"
            self._send(dst, {"type": "document", "id": new_id, "package": item.sent_package})
            return self._done(item, action, new_id)
        if not item.pending:
            raise ValueError("paket je već obrađen")
        item.pending = False
        if action == "drop":
            return self._done(item, action)
        if action == "forge":
            receiver = self.sides[dst].key
            forged = encrypt_document_hybrid(protocol.pack_document(FORGED_NAME, FORGED_TEXT),
                                             receiver, self.private_key)
            package = package_to_dict(forged)
        else:
            package = self._outgoing(item)
            if action in _FLIP_FIELDS:
                raw = bytearray(base64.b64decode(package[action]))
                raw[len(raw) // 2] ^= 0x01
                package[action] = base64.b64encode(bytes(raw)).decode("ascii")
            elif action == "version":
                package["version"] = 2
            elif action == "algorithm":
                package["algorithms"] = {**package["algorithms"], "encryption": "AES-128-CBC"}
        item.sent_package = package
        self._send(dst, {"type": "document", "id": item.id, "package": package})
        return self._done(item, action)

    def _done(self, item: Intercepted, action: str, new_id: str | None = None) -> str:
        summary = f"{ACTIONS[action]}: {self.name(item.source)} → {self.name(_other(item.source))}"
        if action != "replay":
            item.action = ACTIONS[action]
        self._emit("action", id=item.id, action=action, summary=summary, new_id=new_id)
        return summary


def _other(side: str) -> str:
    return "b" if side == "a" else "a"


def _new_id() -> str:
    return uuid.uuid4().hex


def _send_quietly(conn: Connection, message: dict[str, Any]) -> None:
    try:
        conn.send(message)
    except OSError:
        pass
