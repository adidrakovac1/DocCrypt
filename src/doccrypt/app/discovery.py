"""Finding other DocCrypt devices on the local network and over Tailscale (UDP).

Every running application broadcasts a small announcement every
:data:`INTERVAL` seconds: its name, TCP port and key fingerprint. Tailscale does
not carry broadcasts, so the announcement is also sent directly to every online
computer the local Tailscale program lists. The address
is taken from the datagram itself. An announcement proves nothing: anybody
(Eve included) can broadcast any name and fingerprint. Trust comes only from
comparing fingerprints after connecting.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

ANNOUNCE_PORT = 47800
INTERVAL = 1.5
#: Faster rate Eve uses to "hide" a target: her announcement overwrites the
#: real device's entry (same instance id) more often than it is refreshed.
FAST_INTERVAL = 0.3
EXPIRY = 6.0
_APP = "doccrypt-app"
#: Tailscale addresses (100.64.0.0/10); a VPN does not carry broadcasts.
_VPN_RANGE = ipaddress.IPv4Network("100.64.0.0/10")
#: How often the list of Tailscale computers is refreshed, and its size limit.
VPN_REFRESH = 10.0
_MAX_VPN_PEERS = 64
_TAILSCALE_PATHS = ("/Applications/Tailscale.app/Contents/MacOS/Tailscale",
                    r"C:\Program Files\Tailscale\tailscale.exe")


@dataclass(frozen=True)
class Device:
    instance: str
    name: str
    host: str
    port: int
    fingerprint: str
    last_seen: float


def encode_announcement(instance: str, name: str, port: int, fingerprint: str) -> bytes:
    return json.dumps({"app": _APP, "instance": instance, "name": name,
                       "port": port, "fp": fingerprint}).encode("utf-8")


def decode_announcement(data: bytes, host: str, now: float) -> Device | None:
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(obj, dict) or obj.get("app") != _APP:
        return None
    instance, name, port, fp = (obj.get(k) for k in ("instance", "name", "port", "fp"))
    if not (isinstance(instance, str) and isinstance(name, str) and isinstance(fp, str)
            and isinstance(port, int) and not isinstance(port, bool)
            and 0 < port < 65536 and len(name) <= 64 and len(fp) <= 64
            and len(instance) <= 64):
        return None
    return Device(instance, name, host, port, fp, now)


def local_address() -> str:
    """This computer's address on the local network (best effort)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))  # nothing is sent
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def broadcast_targets(addresses: list[str]) -> list[str]:
    """Where to send announcements, given this computer's IPv4 addresses.

    With a VPN such as Tailscale installed the system may send the general
    broadcast into the VPN instead of the LAN. The broadcast address of each
    LAN follows the routing table, so it leaves through the right interface.
    Python's standard library does not expose the netmask; /24 is assumed.
    """
    targets = ["<broadcast>", "127.255.255.255"]
    for address in addresses:
        ip = ipaddress.IPv4Address(address)
        if ip.is_loopback or ip in _VPN_RANGE:
            continue
        target = str(ipaddress.IPv4Network((address, 24), strict=False).broadcast_address)
        if target not in targets:
            targets.append(target)
    return targets


def _local_addresses(primary: str) -> list[str]:
    try:
        return [primary, *socket.gethostbyname_ex(socket.gethostname())[2]]
    except OSError:
        return [primary]


def parse_tailscale_status(text: str) -> list[str]:
    """IPv4 addresses of the online computers in ``tailscale status --json``."""
    try:
        peers = (json.loads(text).get("Peer") or {}).values()
        found = [ip for peer in peers if peer.get("Online")
                 for ip in peer.get("TailscaleIPs") or []]
        return [ip for ip in found
                if ":" not in ip and ipaddress.ip_address(ip) in _VPN_RANGE][:_MAX_VPN_PEERS]
    except (ValueError, AttributeError, TypeError):
        return []


def tailscale_peers() -> list[str]:
    """Addresses of the other Tailscale computers; empty without Tailscale."""
    program = shutil.which("tailscale") or next(
        (path for path in _TAILSCALE_PATHS if os.path.exists(path)), None)
    if program is None:
        return []
    try:
        result = subprocess.run(
            [program, "status", "--json"], capture_output=True, timeout=5,
            stdin=subprocess.DEVNULL,
            env={**os.environ, "TAILSCALE_BE_CLI": "1"},  # macOS app: act as the command line
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_tailscale_status(result.stdout.decode("utf-8", "replace"))


def _rank(host: str) -> int:
    """How good an address is: LAN over VPN over loopback."""
    if host.startswith("127."):
        return 0
    return 1 if ipaddress.ip_address(host) in _VPN_RANGE else 2


class Discovery:
    """Announce this device and keep a list of the others.

    ``on_change`` is called from a background thread when the list changes.

    A directly addressed datagram (Tailscale) reaches only one of the sockets
    that share the port, so windows of one process pass datagrams to each other.
    """

    _running: list[Discovery] = []
    _running_lock = threading.Lock()

    def __init__(self, instance: str, on_change: Callable[[], None] | None = None,
                 port: int = ANNOUNCE_PORT) -> None:
        self.instance = instance
        self.port = port
        self._on_change = on_change or (lambda: None)
        self._announcement: bytes | None = None
        self._interval = INTERVAL
        self._devices: dict[str, Device] = {}
        self._host_seen: dict[str, float] = {}  # when the listed address was last heard from
        self._vpn_peers: list[str] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self.error: str | None = None

    def announce(self, name: str | None, port: int = 0, fingerprint: str = "",
                 instance: str | None = None, fast: bool = False) -> None:
        """Start (or with ``name=None`` stop) announcing this device.

        ``instance`` overrides this device's own id: Eve passes a target's id
        so her announcement lands on the same row in every listener's list,
        hiding the real device behind her own address. ``fast`` broadcasts more
        often so her announcement wins that shared row most of the time.
        """
        self._interval = FAST_INTERVAL if fast else INTERVAL
        self._announcement = (None if name is None else encode_announcement(
            instance or self.instance, name, port, fingerprint))

    def devices(self) -> list[Device]:
        with self._lock:
            return sorted(self._devices.values(), key=lambda d: (d.name, d.host, d.port))

    def start(self) -> None:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind(("", self.port))
            sock.settimeout(0.5)
        except OSError as exc:
            self.error = f"otkrivanje uređaja nije dostupno: {exc}"
            return
        self._sock = sock
        with self._running_lock:
            self._running.append(self)
        threading.Thread(target=self._watch_vpn, daemon=True).start()
        threading.Thread(target=self._listen, daemon=True).start()
        threading.Thread(target=self._broadcast, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        with self._running_lock:
            if self in self._running:
                self._running.remove(self)
        if self._sock is not None:
            self._sock.close()

    def _watch_vpn(self) -> None:
        while not self._stop.is_set():
            self._vpn_peers = tailscale_peers()
            self._stop.wait(VPN_REFRESH)

    def _broadcast(self) -> None:
        primary, targets = None, []
        while not self._stop.is_set():
            current = local_address()
            if current != primary:  # first round, or the network changed
                primary, targets = current, broadcast_targets(_local_addresses(current))
            data = self._announcement
            if data is not None and self._sock is not None:
                for target in targets + self._vpn_peers:
                    try:
                        self._sock.sendto(data, (target, self.port))
                    except OSError:
                        pass
            self._expire()
            self._stop.wait(self._interval)

    def _listen(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, (host, _) = self._sock.recvfrom(2048)
            except TimeoutError:
                continue
            except OSError:
                return
            with self._running_lock:
                windows = [d for d in self._running if d.port == self.port]
            for window in windows:
                window._heard(data, host)

    def _heard(self, data: bytes, host: str) -> None:
        now = time.monotonic()
        device = decode_announcement(data, host, now)
        if device is None or device.instance == self.instance:
            return
        key = device.instance
        with self._lock:
            old = self._devices.get(key)
            # The same device may be heard over the LAN, Tailscale and loopback
            # at once; keep the best address while it is still heard from. Only
            # when the port and fingerprint match is it the same endpoint seen
            # by another route -- a different port (e.g. Eve borrowing an
            # instance id to hide a target) must still take the row over.
            same_endpoint = old is not None and (old.port, old.fingerprint) == (
                device.port, device.fingerprint)
            if (same_endpoint and _rank(host) < _rank(old.host)
                    and now - self._host_seen[key] <= EXPIRY):
                device = Device(device.instance, device.name, old.host,
                                device.port, device.fingerprint, device.last_seen)
            else:
                self._host_seen[key] = now
            self._devices[key] = device
        if old is None or (old.name, old.host, old.port, old.fingerprint) != (
                device.name, device.host, device.port, device.fingerprint):
            self._on_change()

    def _expire(self) -> None:
        now = time.monotonic()
        with self._lock:
            stale = [k for k, d in self._devices.items() if now - d.last_seen > EXPIRY]
            for k in stale:
                del self._devices[k]
                self._host_seen.pop(k, None)
        if stale:
            self._on_change()
