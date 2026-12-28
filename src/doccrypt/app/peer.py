"""A device that sends and receives documents (no user interface).

Both sides are equal: either one may send at any time, also both at once.
A connection becomes usable only after the user has compared the key
fingerprints out loud and confirmed them (:meth:`Peer.confirm`). Before that
nothing is sent, and a received document is refused without being opened.

Receiving follows the protocol order (structure and version -> OAEP -> GCM tag
-> signature, :func:`decrypt_document_hybrid`); after that the application
refuses a package it has already accepted once (a replay), so the same
package cannot be delivered twice.

Events are reported through ``on_event(kind, **data)``, called from
background threads. Kinds: ``keys``, ``connection_request``,
``request_expired``, ``connected``, ``peer_verified``, ``disconnected``,
``sent``, ``send_failed``, ``receipt``, ``received``, ``rejected``, ``error``.

When ``approve_incoming`` is set, an incoming connection is held until the user
answers it (:meth:`Peer.answer_request`); the user may also silence further
requests from that address for a while. They carry names, sizes, SHA-256 fingerprints and
timings, never keys or document contents.
"""

from __future__ import annotations

import hashlib
import os
import socket
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from doccrypt.crypto import (
    DecryptionError,
    EncryptedPackage,
    InvalidKeyError,
    MalformedPackageError,
    SignatureVerificationError,
    decrypt_document_hybrid,
    encrypt_document_hybrid,
    generate_rsa_keypair,
    load_key_pem,
)
from doccrypt.crypto.primitives import backend
from doccrypt.crypto.primitives.rsa import RSAPrivateKey, RSAPublicKey
from doccrypt.files.manager import write_document
from doccrypt.files.serialization import package_from_dict, package_to_dict

from doccrypt.app import protocol
from doccrypt.app.protocol import ProtocolError

EventHandler = Callable[..., None]

#: An unanswered connection request is declined automatically after this long.
REQUEST_TIMEOUT = 45.0

REASONS = {
    "unverified": "otisci ključeva još nisu potvrđeni; paket nije otvaran",
    "malformed": "paket nije ispravnog oblika",
    "decryption": "paket nije moguće dešifrovati ni provjeriti (izmijenjen ili nije za ovaj ključ)",
    "signature": "potpis nije važeći za ključ pošiljaoca",
    "replay": "isti paket je već primljen (ponovljeno slanje)",
    "save": "dokument je ispravan, ali ga nije moguće sačuvati",
}


def package_id(package: EncryptedPackage) -> str:
    """Identity of a package for replay detection (nonce, wrapped key, tag)."""
    return hashlib.sha256(package.nonce + package.encrypted_key + package.tag).hexdigest()


def ms_since(start: float) -> float:
    return (time.perf_counter() - start) * 1000


class SeenPackages:
    """Identities of accepted packages, kept in a file across restarts."""

    def __init__(self, path: Path | None) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._ids: set[str] = set()
        if path is not None and path.exists():
            self._ids = {line.strip() for line in path.read_text("ascii").splitlines()
                         if line.strip()}

    def __contains__(self, pid: str) -> bool:
        with self._lock:
            return pid in self._ids

    def add(self, pid: str) -> None:
        with self._lock:
            self._ids.add(pid)
            if self._path is not None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with open(self._path, "a", encoding="ascii") as f:
                    f.write(pid + "\n")


class Connection:
    """A TCP connection carrying framed messages; sending is thread-safe."""

    def __init__(self, sock: socket.socket, address: tuple[str, int], via: str = "") -> None:
        sock.settimeout(None)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock = sock
        self.address = address
        #: Room code when the connection goes through a relay server.
        self.via = via
        self._send_lock = threading.Lock()
        self.closed = False

    @property
    def label(self) -> str:
        if self.via:
            return f"relej {self.address[0]}:{self.address[1]}, soba {self.via}"
        return f"{self.address[0]}:{self.address[1]}"

    def send(self, message: dict[str, Any]) -> None:
        with self._send_lock:
            protocol.send_message(self.sock, message)

    def recv(self) -> dict[str, Any] | None:
        return protocol.recv_message(self.sock)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


def open_connection(host: str, port: int, timeout: float = 5.0) -> Connection:
    sock = socket.create_connection((host, port), timeout=timeout)
    return Connection(sock, (host, port))


def listen(host: str, port: int) -> socket.socket:
    """Listening socket on ``port``, or on any free port if it is taken."""
    for candidate in (port, 0) if port else (0,):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.bind((host, candidate))
        except OSError:
            server.close()
            if candidate == 0:
                raise
            continue
        server.listen(4)
        return server
    raise OSError("no free port")  # pragma: no cover


@dataclass
class _PendingRequest:
    """An incoming connection waiting for the user to accept or decline it."""
    id: str
    conn: Connection
    host: str
    created_at: float
    timer: threading.Timer | None = None


@dataclass
class Session:
    conn: Connection
    outgoing: bool
    peer_name: str = ""
    peer_key: RSAPublicKey | None = None
    peer_fingerprint: str = ""
    verified_local: bool = False
    verified_remote: bool = False
    pending: dict[str, dict[str, Any]] = field(default_factory=dict)


class Peer:
    """A sender and receiver of documents."""

    def __init__(
        self,
        name: str,
        data_dir: Path,
        on_event: EventHandler,
        *,
        port: int = protocol.DEFAULT_PORT,
        host: str = "0.0.0.0",
        private_key: RSAPrivateKey | None = None,
        approve_incoming: bool = False,
    ) -> None:
        self.name = protocol.clean_name(name)
        self.data_dir = Path(data_dir)
        #: Where accepted documents are saved; can be changed while running.
        self.received_dir = self.data_dir / "primljeno"
        self._emit = on_event
        self._host = host
        self._requested_port = port
        self.port = 0
        self.private_key: RSAPrivateKey | None = None
        self.public_key: RSAPublicKey | None = None
        self.session: Session | None = None
        #: Hold each incoming connection for the user's decision.
        self._approve_incoming = approve_incoming
        self._pending_request: _PendingRequest | None = None
        #: Address -> monotonic time until which its requests are declined silently.
        self._muted: dict[str, float] = {}
        self._lock = threading.Lock()
        self._seen = SeenPackages(self.data_dir / "primljeni-paketi.txt")
        self._receiver = ThreadPoolExecutor(max_workers=1, thread_name_prefix="receive")
        self._server: socket.socket | None = None
        self._relay_wait: socket.socket | None = None
        if private_key is not None:
            self.set_keys(private_key)

    # --- Keys ------------------------------------------------------------------

    @property
    def fingerprint(self) -> str:
        return protocol.fingerprint(self.public_key) if self.public_key else ""

    def set_keys(self, private_key: RSAPrivateKey) -> None:
        with self._lock:
            if self.session is not None:
                raise RuntimeError("ključ se ne može mijenjati dok postoji veza")
            self.private_key = private_key
            self.public_key = private_key.public_key()
        self._emit("keys", fingerprint=self.fingerprint, bits=private_key.key_size)

    def generate_keys(self, bits: int = 3072) -> float:
        start = time.perf_counter()
        private_key, _ = generate_rsa_keypair(bits)
        self.set_keys(private_key)
        return ms_since(start)

    # --- Connections -----------------------------------------------------------

    def start(self) -> int:
        self._server = listen(self._host, self._requested_port)
        self.port = self._server.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()
        return self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.close()
        self.cancel_relay()
        self._drop_pending()
        self.disconnect()
        self._receiver.shutdown(wait=False)

    def _accept_loop(self) -> None:
        assert self._server is not None
        while True:
            try:
                sock, address = self._server.accept()
            except OSError:
                return
            self._incoming(Connection(sock, address))

    def _incoming(self, conn: Connection) -> None:
        """Handle a new incoming connection: gate it when asked, else attach."""
        host = conn.address[0]
        now = time.monotonic()
        busy = False
        with self._lock:
            muted = self._muted.get(host, 0.0) > now
            if not muted and self._approve_incoming:
                busy = (self.session is not None or self.private_key is None
                        or self._pending_request is not None)
                if not busy:
                    request = _PendingRequest(uuid.uuid4().hex, conn, host, now)
                    self._pending_request = request
        if muted:
            self._decline(conn)
            return
        if not self._approve_incoming:
            self._attach(conn, outgoing=False)
            return
        if busy:
            self._decline(conn)
            return
        request.timer = threading.Timer(REQUEST_TIMEOUT, self._expire_request, args=(request.id,))
        request.timer.daemon = True
        request.timer.start()
        self._emit("connection_request", id=request.id, address=conn.label, host=host)

    def answer_request(self, request_id: str, accept: bool, mute_minutes: float = 0.0) -> bool:
        """Accept or decline a pending request; optionally silence the address."""
        with self._lock:
            request = self._pending_request
            if request is None or request.id != request_id:
                return False
            self._pending_request = None
            if not accept and mute_minutes > 0:
                self._muted[request.host] = time.monotonic() + mute_minutes * 60
        if request.timer is not None:
            request.timer.cancel()
        if accept:
            self._attach(request.conn, outgoing=False)
        else:
            self._decline(request.conn)
        return True

    def _expire_request(self, request_id: str) -> None:
        with self._lock:
            request = self._pending_request
            if request is None or request.id != request_id:
                return
            self._pending_request = None
        self._decline(request.conn)
        self._emit("request_expired", id=request_id, host=request.host)

    def _drop_pending(self) -> None:
        with self._lock:
            request, self._pending_request = self._pending_request, None
        if request is not None:
            if request.timer is not None:
                request.timer.cancel()
            request.conn.close()

    def _decline(self, conn: Connection) -> None:
        try:
            conn.send({"type": "declined"})
        except OSError:
            pass
        conn.close()

    def connect(self, host: str, port: int) -> None:
        if self.private_key is None:
            raise RuntimeError("ključ još nije spreman")
        if self.session is not None:
            raise RuntimeError("veza već postoji; prvo je prekinite")
        conn = open_connection(host, port)
        if not self._attach(conn, outgoing=True):
            raise RuntimeError("veza već postoji")

    def connect_relay(self, host: str, port: int, room: str, timeout: float = 5.0) -> None:
        """Meet the other device in ``room`` on a relay server; blocks until paired.

        Everything after pairing is the same protocol as on the local network:
        the server only passes the (encrypted, signed) messages along.
        """
        if self.private_key is None:
            raise RuntimeError("ključ još nije spreman")
        room = protocol.clean_room(room)
        if not protocol.valid_room(room):
            raise ValueError(f"kod sobe mora imati {protocol.ROOM_MIN}–{protocol.ROOM_MAX} znakova")
        with self._lock:
            if self.session is not None or self._relay_wait is not None:
                raise RuntimeError("veza već postoji; prvo je prekinite")
            sock = socket.create_connection((host, port), timeout=timeout)
            self._relay_wait = sock
        try:
            sock.settimeout(timeout)
            protocol.send_message(sock, {"type": "join", "room": room, "protocol": protocol.PROTOCOL})
            sock.settimeout(None)  # waiting for the other device may take a while
            while True:
                message = protocol.recv_message(sock)
                if message is None:
                    raise OSError("server je zatvorio vezu (soba je istekla ili je čekanje otkazano)")
                kind = message["type"]
                if kind == "waiting":
                    self._emit("relay_waiting", room=room, server=f"{host}:{port}")
                elif kind == "paired":
                    first = message["first"]
                    break
                elif kind == "busy":
                    raise RuntimeError("server je pun; pokušajte kasnije")
                else:
                    raise ProtocolError(f"unexpected '{kind}' from the relay")
        except BaseException:
            with self._lock:
                cancelled = self._relay_wait is not sock
                self._relay_wait = None
            sock.close()
            if cancelled:
                raise RuntimeError("čekanje je otkazano") from None
            raise
        with self._lock:
            self._relay_wait = None
        if not self._attach(Connection(sock, (host, port), via=room), outgoing=not first):
            raise RuntimeError("veza već postoji")

    def cancel_relay(self) -> None:
        """Stop waiting in a relay room."""
        with self._lock:
            sock, self._relay_wait = self._relay_wait, None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

    @property
    def relay_waiting(self) -> bool:
        return self._relay_wait is not None

    def _attach(self, conn: Connection, outgoing: bool) -> bool:
        with self._lock:
            busy = self.session is not None or self.private_key is None
            if not busy:
                self.session = Session(conn, outgoing)
                session = self.session
        if busy:
            try:
                conn.send({"type": "busy"})
            except OSError:
                pass
            conn.close()
            return False
        try:
            conn.send(protocol.hello(self.name, self.public_key))
        except OSError as exc:
            self._end(session, f"slanje nije uspjelo: {exc}")
            return True
        threading.Thread(target=self._read_loop, args=(session,), daemon=True).start()
        return True

    def disconnect(self) -> None:
        session = self.session
        if session is not None:
            self._end(session, "veza prekinuta")

    def _end(self, session: Session, reason: str) -> None:
        with self._lock:
            if self.session is not session:
                return
            self.session = None
        session.conn.close()
        self._emit("disconnected", reason=reason, name=session.peer_name)

    def confirm(self) -> None:
        """The user compared the fingerprints and they match."""
        session = self._require_session()
        session.verified_local = True
        try:
            session.conn.send({"type": "verified"})
        except OSError as exc:
            self._end(session, f"slanje nije uspjelo: {exc}")

    def reject(self) -> None:
        """The fingerprints do not match: drop the connection."""
        session = self.session
        if session is not None:
            self._end(session, "otisci se ne poklapaju — veza odbijena")

    def _require_session(self) -> Session:
        session = self.session
        if session is None or session.peer_key is None:
            raise RuntimeError("nema veze")
        return session

    def _read_loop(self, session: Session) -> None:
        reason = "druga strana je prekinula vezu"
        try:
            while True:
                message = session.conn.recv()
                if message is None:
                    break
                self._dispatch(session, message)
        except ProtocolError as exc:
            reason = f"neispravna poruka: {exc}"
        except OSError as exc:
            if not session.conn.closed:
                reason = f"greška mreže: {exc}"
        except _Busy:
            reason = "uređaj je zauzet (već ima vezu)"
        except _Declined:
            reason = "druga strana je odbila zahtjev za spajanje"
        self._end(session, reason)

    def _dispatch(self, session: Session, message: dict[str, Any]) -> None:
        kind = message["type"]
        if kind == "busy":
            raise _Busy
        if kind == "declined":
            raise _Declined
        if kind == "hello":
            if session.peer_key is not None:
                raise ProtocolError("second hello")
            try:
                key = load_key_pem(message["public_key"].encode("ascii"), "public")
            except (InvalidKeyError, UnicodeEncodeError) as exc:
                raise ProtocolError(f"invalid public key: {exc}") from exc
            session.peer_name = message["name"]
            session.peer_key = key
            session.peer_fingerprint = protocol.fingerprint(key)
            self._emit("connected", name=session.peer_name, address=session.conn.label,
                       peer_fingerprint=session.peer_fingerprint,
                       my_fingerprint=self.fingerprint, outgoing=session.outgoing)
            return
        if session.peer_key is None:
            raise ProtocolError("expected hello first")
        if kind == "verified":
            session.verified_remote = True
            self._emit("peer_verified", name=session.peer_name)
        elif kind == "document":
            self._receiver.submit(self._receive, session, message)
        elif kind == "receipt":
            info = session.pending.pop(message["id"], None)
            if info is None:
                return  # not ours (e.g. a stale or injected one)
            self._emit("receipt", id=message["id"], status=message["status"],
                       reason=message["reason"], filename=info["filename"],
                       round_trip_ms=ms_since(info["sent_at"]))

    # --- Sending ---------------------------------------------------------------

    def send_file(self, path: Path) -> str:
        path = Path(path)
        if path.stat().st_size > protocol.MAX_DOCUMENT_SIZE:
            raise ValueError("dokument je veći od 128 MiB")
        return self.send_document(path.name, path.read_bytes())

    def send_document(self, filename: str, contents: bytes) -> str:
        """Start sending in the background; returns the message id."""
        session = self._require_session()
        if not session.verified_local:
            raise RuntimeError("prvo potvrdite da se otisci poklapaju")
        if len(contents) > protocol.MAX_DOCUMENT_SIZE:
            raise ValueError("dokument je veći od 128 MiB")
        message_id = uuid.uuid4().hex
        threading.Thread(target=self._send, args=(session, message_id, filename, contents),
                         daemon=True).start()
        return message_id

    def _send(self, session: Session, message_id: str, filename: str, contents: bytes) -> None:
        name = protocol.safe_filename(filename)
        info = {"filename": name, "size": len(contents), "sha256": protocol.sha256_hex(contents),
                "backend": backend.current()}
        try:
            timings: dict[str, float] = {}
            start = time.perf_counter()
            package = encrypt_document_hybrid(protocol.pack_document(name, contents),
                                              session.peer_key, self.private_key)
            timings["šifrovanje i potpis"] = ms_since(start)
            start = time.perf_counter()
            message = {"type": "document", "id": message_id, "package": package_to_dict(package)}
            timings["pakovanje (JSON)"] = ms_since(start)
            session.pending[message_id] = {"filename": name, "sent_at": time.perf_counter()}
            start = time.perf_counter()
            session.conn.send(message)
            timings["slanje mrežom"] = ms_since(start)
        except Exception as exc:  # noqa: BLE001 - reported to the user
            session.pending.pop(message_id, None)
            self._emit("send_failed", id=message_id, reason=f"{type(exc).__name__}: {exc}", **info)
            return
        self._emit("sent", id=message_id, timings=timings, to=session.peer_name, **info)

    # --- Receiving -------------------------------------------------------------

    def _receive(self, session: Session, message: dict[str, Any]) -> None:
        message_id = message["id"]
        timings: dict[str, float] = {}
        filename = path = None
        contents = b""
        if not session.verified_local:
            status, code = "unverified", "unverified"
        else:
            status, code = "rejected", ""
            try:
                start = time.perf_counter()
                package = package_from_dict(message["package"])
                timings["raspakivanje (JSON)"] = ms_since(start)
                start = time.perf_counter()
                document = decrypt_document_hybrid(package, self.private_key, session.peer_key)
                timings["dekripcija i provjera"] = ms_since(start)
                if package_id(package) in self._seen:
                    status, code = "replay", "replay"
                else:
                    filename, contents = protocol.unpack_document(document)
                    start = time.perf_counter()
                    path = self._save(filename, contents)
                    timings["upis na disk"] = ms_since(start)
                    self._seen.add(package_id(package))
                    status = "accepted"
            except (MalformedPackageError, ProtocolError):
                code = "malformed"
            except DecryptionError:
                code = "decryption"
            except SignatureVerificationError:
                code = "signature"
            except OSError:
                code = "save"
        reason = REASONS.get(code, "")
        try:
            session.conn.send(protocol.receipt(message_id, status, reason))
        except OSError:
            pass
        if status == "accepted":
            self._emit("received", id=message_id, sender=session.peer_name, filename=filename,
                       size=len(contents), sha256=protocol.sha256_hex(contents),
                       path=str(path), timings=timings, backend=backend.current())
        else:
            self._emit("rejected", id=message_id, sender=session.peer_name, status=status,
                       reason=reason, timings=timings)

    def _save(self, filename: str, contents: bytes) -> Path:
        self.received_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        stem, dot, suffix = filename.rpartition(".")
        if not stem:
            stem, dot, suffix = filename, "", ""
        for n in range(1, 1000):
            name = filename if n == 1 else f"{stem} ({n}){dot}{suffix}"
            path = self.received_dir / name
            try:
                write_document(path, contents)
                return path
            except FileExistsError:
                continue
        raise OSError("previše fajlova sa istim imenom")


class _Busy(Exception):
    pass


class _Declined(Exception):
    pass


def default_data_dir(name: str) -> Path:
    base = os.environ.get("DOCCRYPT_APP_DIR")
    root = Path(base) if base else Path.home() / "DocCrypt"
    return root / protocol.safe_filename(name)
