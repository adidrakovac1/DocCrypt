"""Relay server: connects two devices that cannot reach each other directly.

Both devices open an outgoing connection to the server and send ``join`` with
the same room code; the server pairs them and from then on only passes bytes
in both directions. It never sees keys or document contents: documents are
encrypted and signed end to end, so a change made on the server (or by anyone
who controls it) is rejected by the receiver, exactly as with Eve. What the
server can see is who is connected, when, and how much is sent. A dishonest
server could also try to substitute keys; comparing the fingerprints out loud
is what catches that, as on the local network.

Run it with ``doccrypt-relay`` (or ``python -m doccrypt.app.relay``) on a
computer both devices can reach, or from the application's home window.
"""

from __future__ import annotations

import argparse
import socket
import sys
import threading
import time
from collections.abc import Callable
from typing import Any

from doccrypt.app import protocol
from doccrypt.app.protocol import ProtocolError

#: How long a device may wait in a room for the other one.
WAIT_TIMEOUT = 600.0
#: How long a new connection has to send ``join``.
JOIN_TIMEOUT = 15.0
MAX_WAITING = 256

EventHandler = Callable[..., None]


class RelayServer:
    """Pairs devices by room code and passes bytes between each pair."""

    def __init__(self, host: str = "0.0.0.0", port: int = protocol.DEFAULT_RELAY_PORT,
                 on_event: EventHandler | None = None, wait_timeout: float = WAIT_TIMEOUT) -> None:
        self.host = host
        self.requested_port = port
        self.port = 0
        self.wait_timeout = wait_timeout
        self._emit = on_event or (lambda kind, **data: None)
        self._lock = threading.Lock()
        self._waiting: dict[str, tuple[socket.socket, threading.Event]] = {}
        self._open: set[socket.socket] = set()
        self._server: socket.socket | None = None
        self._stopped = threading.Event()
        self.pairs = 0

    # --- Lifecycle ---------------------------------------------------------------

    def start(self) -> int:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, self.requested_port))
        server.listen(16)
        self._server = server
        self.port = server.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()
        self._emit("started", port=self.port)
        return self.port

    def stop(self) -> None:
        self._stopped.set()
        if self._server is not None:
            self._server.close()
        with self._lock:
            sockets = list(self._open)
            self._waiting.clear()
        for sock in sockets:
            _close(sock)

    def waiting_rooms(self) -> int:
        with self._lock:
            return len(self._waiting)

    # --- Connections ---------------------------------------------------------------

    def _accept_loop(self) -> None:
        assert self._server is not None
        while not self._stopped.is_set():
            try:
                sock, address = self._server.accept()
            except OSError:
                return
            with self._lock:
                self._open.add(sock)
            threading.Thread(target=self._handle, args=(sock, address), daemon=True).start()

    def _handle(self, sock: socket.socket, address: tuple[str, int]) -> None:
        try:
            sock.settimeout(JOIN_TIMEOUT)
            message = protocol.recv_message(sock)
            if message is None or message["type"] != "join":
                raise ProtocolError("expected join")
            room = message["room"]
        except (OSError, ProtocolError):
            self._drop(sock)
            return
        sock.settimeout(None)
        partner: socket.socket | None = None
        paired = threading.Event()
        with self._lock:
            if room in self._waiting:
                partner, partner_paired = self._waiting.pop(room)
            elif len(self._waiting) >= MAX_WAITING:
                full = True
            else:
                self._waiting[room] = (sock, paired)
                full = False
        if partner is None:
            if full:
                _send_quietly(sock, {"type": "busy"})
                self._drop(sock)
                return
            _send_quietly(sock, {"type": "waiting", "room": room})
            self._emit("waiting", room=room, address=address[0])
            if not paired.wait(self.wait_timeout):
                with self._lock:
                    if self._waiting.get(room, (None,))[0] is sock:
                        del self._waiting[room]
                        expired = True
                    else:
                        expired = False
                if expired:
                    self._emit("expired", room=room)
                    self._drop(sock)
            return
        # The second device: pair it with the one that waited.
        try:
            protocol.send_message(partner, {"type": "paired", "first": True})
        except OSError:
            # The first one left in the meantime: this one waits instead.
            self._drop(partner)
            partner_paired.set()
            with self._lock:
                self._waiting[room] = (sock, paired)
            _send_quietly(sock, {"type": "waiting", "room": room})
            if not paired.wait(self.wait_timeout):
                self._drop(sock)
            return
        partner_paired.set()
        if not _send_quietly(sock, {"type": "paired", "first": False}):
            self._drop(sock)
            self._drop(partner)
            return
        with self._lock:
            self.pairs += 1
        self._emit("paired", room=room)
        started = time.monotonic()
        done = threading.Event()
        counts = [0, 0]
        for i, (src, dst) in enumerate(((partner, sock), (sock, partner))):
            threading.Thread(target=self._pump, args=(src, dst, done, counts, i),
                             daemon=True).start()
        done.wait()
        self._drop(sock)
        self._drop(partner)
        self._emit("closed", room=room, bytes=sum(counts),
                   seconds=round(time.monotonic() - started, 1))

    def _pump(self, src: socket.socket, dst: socket.socket, done: threading.Event,
              counts: list[int], index: int) -> None:
        try:
            while True:
                data = src.recv(1 << 16)
                if not data:
                    break
                dst.sendall(data)
                counts[index] += len(data)
        except OSError:
            pass
        done.set()

    def _drop(self, sock: socket.socket) -> None:
        with self._lock:
            self._open.discard(sock)
        _close(sock)


def _send_quietly(sock: socket.socket, message: dict[str, Any]) -> bool:
    try:
        protocol.send_message(sock, message)
        return True
    except OSError:
        return False


def _close(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


# --- Command line ---------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="doccrypt-relay",
        description="DocCrypt relay server: spaja dva uređaja koji se ne mogu direktno "
                    "spojiti. Vidi samo šifrovane pakete.")
    parser.add_argument("--host", default="0.0.0.0", help="adresa za slušanje (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=protocol.DEFAULT_RELAY_PORT,
                        help=f"TCP port (default {protocol.DEFAULT_RELAY_PORT})")
    args = parser.parse_args(argv)

    def log(kind: str, **data: Any) -> None:
        # Only room codes, addresses and byte counts: the server sees nothing else.
        print(time.strftime("%H:%M:%S"), kind, " ".join(f"{k}={v}" for k, v in data.items()),
              flush=True)

    server = RelayServer(args.host, args.port, on_event=log)
    try:
        server.start()
    except OSError as exc:
        print(f"Server nije pokrenut: {exc}", file=sys.stderr)
        return 1
    print(f"Relay radi na portu {server.port}; Ctrl+C za kraj.", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
