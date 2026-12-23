"""Relay server: devices on different networks meet in a room on a server."""

from __future__ import annotations

import base64
import socket
import threading
import time

import pytest

from doccrypt.app import protocol
from doccrypt.app.protocol import ProtocolError
from doccrypt.app.relay import RelayServer
from doccrypt.app.relay import main as relay_main

from test_app import connect_and_confirm, make_peer  # noqa: F401  (shared helpers)


@pytest.fixture
def relay():
    server = RelayServer("127.0.0.1", 0)
    server.start()
    yield server
    server.stop()


@pytest.fixture
def peers(sender_keys, recipient_keys, tmp_path):
    alice, alice_events = make_peer("Alice", sender_keys, tmp_path)
    bob, bob_events = make_peer("Bob", recipient_keys, tmp_path)
    yield alice, alice_events, bob, bob_events
    alice.stop()
    bob.stop()


def meet(relay, peers, room="12-sunce-most"):
    """Alice opens the room, Bob joins it; both compare fingerprints."""
    alice, alice_events, bob, bob_events = peers
    errors: list[BaseException] = []

    def join(peer):
        try:
            peer.connect_relay("127.0.0.1", relay.port, room)
        except BaseException as exc:  # reported to the test thread
            errors.append(exc)

    first = threading.Thread(target=join, args=(alice,))
    first.start()
    assert alice_events.wait("relay_waiting")["room"] == room
    join(bob)
    first.join(10)
    assert not errors, errors
    a = alice_events.wait("connected")
    b = bob_events.wait("connected")
    alice.confirm()
    bob.confirm()
    alice_events.wait("peer_verified")
    bob_events.wait("peer_verified")
    return a, b


def test_room_codes():
    code = protocol.new_room_code()
    assert protocol.valid_room(code) and len(code.split("-")) == 3
    assert protocol.clean_room("  Sunce   MOST ") == "sunce most"
    assert not protocol.valid_room("ab")
    assert not protocol.valid_room("Velika")  # not normalised
    assert protocol.parse_address("relej.example.org", 47900) == ("relej.example.org", 47900)
    assert protocol.parse_address(" 10.0.0.5:5000 ", 47900) == ("10.0.0.5", 5000)
    for bad in ("", ":80", "host:abc", "host:70000"):
        with pytest.raises(ValueError):
            protocol.parse_address(bad, 47900)


@pytest.mark.parametrize("raw", [
    b'{"type":"join","room":"ab","protocol":"' + protocol.PROTOCOL.encode() + b'"}',
    b'{"type":"join","room":"12-sunce-most","protocol":"other/9"}',
    b'{"type":"paired","first":1}',
])
def test_invalid_relay_messages(raw):
    with pytest.raises(ProtocolError):
        protocol.parse_message(raw)


def test_documents_go_both_ways_through_the_relay(relay, peers):
    alice, alice_events, bob, bob_events = peers
    a, b = meet(relay, peers)
    assert a["peer_fingerprint"] == bob.fingerprint
    assert b["peer_fingerprint"] == alice.fingerprint
    assert "soba 12-sunce-most" in a["address"]
    assert a["outgoing"] is False and b["outgoing"] is True  # Bob joined the open room

    to_bob = alice.send_document("ugovor.pdf", b"A" * 70_000)
    to_alice = bob.send_document("odgovor.txt", b"B" * 300)
    got = bob_events.wait("received", id=to_bob)
    assert open(got["path"], "rb").read() == b"A" * 70_000
    got = alice_events.wait("received", id=to_alice)
    assert open(got["path"], "rb").read() == b"B" * 300
    assert alice_events.wait("receipt", id=to_bob)["status"] == "accepted"
    assert relay.pairs == 1 and relay.waiting_rooms() == 0


def test_different_rooms_do_not_meet(relay, peers):
    alice, alice_events, bob, bob_events = peers

    def join(peer, room):
        with pytest.raises(RuntimeError, match="otkazano"):
            peer.connect_relay("127.0.0.1", relay.port, room)

    threads = [threading.Thread(target=join, args=(p, room), daemon=True)
               for p, room in ((alice, "11-sunce-most"), (bob, "22-rijeka-grad"))]
    for t in threads:
        t.start()
    alice_events.wait("relay_waiting")
    bob_events.wait("relay_waiting")
    assert relay.waiting_rooms() == 2 and alice.session is None and bob.session is None
    alice.cancel_relay()
    bob.cancel_relay()
    for t in threads:
        t.join(5)


def test_waiting_can_be_cancelled_and_expires(peers):
    alice, alice_events, *_ = peers
    server = RelayServer("127.0.0.1", 0, wait_timeout=0.5)
    server.start()
    try:
        with pytest.raises(OSError, match="istekla"):
            alice.connect_relay("127.0.0.1", server.port, "33-luka-brod")
        assert alice_events.wait("relay_waiting")["room"] == "33-luka-brod"
        assert server.waiting_rooms() == 0

        result: list[BaseException] = []

        def wait() -> None:
            try:
                alice.connect_relay("127.0.0.1", server.port, "44-luka-brod")
            except BaseException as exc:
                result.append(exc)

        server.wait_timeout = 30
        t = threading.Thread(target=wait)
        t.start()
        alice_events.wait("relay_waiting")
        assert alice.relay_waiting
        alice.cancel_relay()
        t.join(5)
        assert isinstance(result[0], RuntimeError) and "otkazano" in str(result[0])
        assert not alice.relay_waiting
    finally:
        server.stop()


def test_relay_needs_join_first(relay):
    with socket.create_connection(("127.0.0.1", relay.port)) as sock:
        protocol.send_message(sock, {"type": "verified"})
        sock.settimeout(5)
        assert sock.recv(1) == b""  # dropped without pairing
    assert relay.waiting_rooms() == 0


class DishonestRelay(RelayServer):
    """A relay that changes one bit of every document's ciphertext."""

    def _pump(self, src, dst, done, counts, index):
        try:
            while True:
                message = protocol.recv_message(src)
                if message is None:
                    break
                if message["type"] == "document":
                    raw = bytearray(base64.b64decode(message["package"]["ciphertext"]))
                    raw[len(raw) // 2] ^= 0x01
                    message["package"]["ciphertext"] = base64.b64encode(bytes(raw)).decode()
                protocol.send_message(dst, message)
        except (OSError, ProtocolError):
            pass
        done.set()


def test_dishonest_relay_cannot_change_documents(peers):
    alice, alice_events, bob, bob_events = peers
    server = DishonestRelay("127.0.0.1", 0)
    server.start()
    try:
        meet(server, peers, room="55-otok-izvor")
        message_id = alice.send_document("ugovor.pdf", b"tajno" * 100)
        rejected = bob_events.wait("rejected", id=message_id)
        assert rejected["status"] == "rejected"
        assert alice_events.wait("receipt", id=message_id)["status"] == "rejected"
        assert not list(bob.received_dir.glob("*")) if bob.received_dir.exists() else True
    finally:
        server.stop()


def test_relay_command_line_refuses_taken_port(capsys):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        port = taken.getsockname()[1]
        assert relay_main(["--host", "127.0.0.1", "--port", str(port)]) == 1
    assert "nije pokrenut" in capsys.readouterr().err


def test_relay_stops_cleanly(relay, peers):
    alice, alice_events, bob, bob_events = peers
    meet(relay, peers, room="66-zora-noc")
    relay.stop()
    alice_events.wait("disconnected")
    bob_events.wait("disconnected")
    time.sleep(0.05)
    assert alice.session is None and bob.session is None
