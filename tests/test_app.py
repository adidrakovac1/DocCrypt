"""Desktop application without a display: protocol, two peers, Eve's relay."""

from __future__ import annotations

import json
import queue
import socket
import struct
import time
from pathlib import Path

import pytest

from doccrypt.app import protocol
from doccrypt.app.discovery import (
    EXPIRY,
    FAST_INTERVAL,
    INTERVAL,
    Discovery,
    broadcast_targets,
    decode_announcement,
    encode_announcement,
    parse_tailscale_status,
)
from doccrypt.app.eve import ACTIONS, Interceptor
from doccrypt.app.peer import Peer
from doccrypt.app.protocol import ProtocolError

TIMEOUT = 30


class Events:
    def __init__(self) -> None:
        self.queue: queue.Queue = queue.Queue()
        self.seen: list[tuple[str, dict]] = []

    def __call__(self, kind: str, **data) -> None:
        self.queue.put((kind, data))

    def wait(self, kind: str, **match) -> dict:
        for seen_kind, data in self.seen:
            if seen_kind == kind and all(data.get(k) == v for k, v in match.items()):
                self.seen.remove((seen_kind, data))
                return data
        deadline = time.monotonic() + TIMEOUT
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"no '{kind}' event {match}; seen {self.seen}")
            got_kind, data = self.queue.get(timeout=remaining)
            if got_kind == kind and all(data.get(k) == v for k, v in match.items()):
                return data
            self.seen.append((got_kind, data))


def make_peer(name, keys, tmp_path, **kwargs):
    events = Events()
    peer = Peer(name, tmp_path / name, events, port=0, host="127.0.0.1",
                private_key=keys[0], **kwargs)
    peer.start()
    return peer, events


@pytest.fixture
def pair(sender_keys, recipient_keys, tmp_path):
    alice, alice_events = make_peer("Alice", sender_keys, tmp_path)
    bob, bob_events = make_peer("Bob", recipient_keys, tmp_path)
    yield alice, alice_events, bob, bob_events
    alice.stop()
    bob.stop()


def connect_and_confirm(alice, alice_events, bob, bob_events, port=None):
    alice.connect("127.0.0.1", port or bob.port)
    a = alice_events.wait("connected")
    b = bob_events.wait("connected")
    alice.confirm()
    bob.confirm()
    alice_events.wait("peer_verified")
    bob_events.wait("peer_verified")
    return a, b


# --- Protocol --------------------------------------------------------------------


def test_envelope_roundtrip_and_name_sanitizing():
    data = protocol.pack_document("../../etc/passwd", b"abc")
    assert protocol.unpack_document(data) == ("passwd", b"abc")
    assert protocol.unpack_document(protocol.pack_document("", b"")) == ("dokument.bin", b"")
    with pytest.raises(ProtocolError):
        protocol.unpack_document(b"XX")
    with pytest.raises(ProtocolError):
        protocol.unpack_document(b"DCAPP1\x00\x09abc")


def test_fingerprint_format(sender_keys, recipient_keys):
    fp = protocol.fingerprint(sender_keys[1])
    assert len(fp.split()) == 6 and all(len(g) == 4 for g in fp.split())
    assert fp == protocol.fingerprint(sender_keys[1])
    assert fp != protocol.fingerprint(recipient_keys[1])


@pytest.mark.parametrize("raw", [
    b"not json",
    b'{"type":"unknown"}',
    b'{"type":"verified","x":1}',
    b'{"type":"receipt","id":"00","status":"accepted","reason":""}',
    b'{"type":"receipt","id":"' + b"0" * 32 + b'","status":"ok","reason":""}',
    b'{"type":"busy","type":"busy"}',
    b'{"type":"hello","name":"A","public_key":"x","protocol":"other/9"}',
])
def test_invalid_messages_are_rejected(raw):
    with pytest.raises(ProtocolError):
        protocol.parse_message(raw)


def test_frames_over_socket():
    a, b = socket.socketpair()
    with a, b:
        protocol.send_message(a, {"type": "verified"})
        assert protocol.recv_message(b) == {"type": "verified"}
        a.sendall(struct.pack(">I", protocol.MAX_FRAME + 1))
        with pytest.raises(ProtocolError):
            protocol.recv_message(b)


def test_announcements():
    data = encode_announcement("i1", "MacBook", 47801, "AAAA BBBB")
    device = decode_announcement(data, "192.168.1.5", 1.0)
    assert (device.name, device.host, device.port) == ("MacBook", "192.168.1.5", 47801)
    assert decode_announcement(b"{}", "h", 0) is None
    assert decode_announcement(b'{"app":"doccrypt-app","port":"x"}', "h", 0) is None


def test_eve_hiding_a_target_collapses_the_duplicate_row():
    # Alice keeps one row per instance id (as Discovery does). Normally Eve
    # posing as "Bob" has her own id, so Alice sees TWO "Bob" rows with
    # different addresses -- the giveaway. Hiding the target, Eve borrows Bob's
    # instance id, so both land on one row and Eve's address wins.
    bob = decode_announcement(encode_announcement("bob-id", "Bob", 47801, "FP"),
                              "192.168.1.5", 0.0)
    eve_dup = decode_announcement(encode_announcement("eve-id", "Bob", 47999, "FP"),
                                  "192.168.1.9", 0.0)
    assert bob.instance != eve_dup.instance  # two rows, different IP:port

    eve_hidden = decode_announcement(encode_announcement("bob-id", "Bob", 47999, "FP"),
                                     "192.168.1.9", 1.0)
    table: dict = {}
    for device in (bob, eve_hidden):  # newest announcement wins the shared row
        table[device.instance] = device
    assert len(table) == 1
    assert (table["bob-id"].host, table["bob-id"].port) == ("192.168.1.9", 47999)


def test_announce_can_borrow_an_instance_id_and_speed_up():
    disco = Discovery("eve-id")
    disco.announce("Bob", 47999, "FP", instance="bob-id", fast=True)
    hidden = decode_announcement(disco._announcement, "10.0.0.1", 0.0)
    assert (hidden.instance, hidden.name) == ("bob-id", "Bob")
    assert disco._interval == FAST_INTERVAL

    disco.announce("Eve", 47999, "FP")  # back to its own id and normal rate
    normal = decode_announcement(disco._announcement, "10.0.0.1", 0.0)
    assert normal.instance == "eve-id"
    assert disco._interval == INTERVAL


# --- Two peers -------------------------------------------------------------------


def test_both_sides_send_at_the_same_time(pair):
    alice, alice_events, bob, bob_events = pair
    a, b = connect_and_confirm(alice, alice_events, bob, bob_events)
    assert a["peer_fingerprint"] == bob.fingerprint
    assert b["peer_fingerprint"] == alice.fingerprint

    to_bob = alice.send_document("ugovor.pdf", b"A" * 5000)
    to_alice = bob.send_document("odgovor.txt", b"B" * 3000)

    got = bob_events.wait("received", id=to_bob)
    assert got["filename"] == "ugovor.pdf" and got["size"] == 5000
    assert open(got["path"], "rb").read() == b"A" * 5000
    got = alice_events.wait("received", id=to_alice)
    assert open(got["path"], "rb").read() == b"B" * 3000
    assert alice_events.wait("receipt", id=to_bob)["status"] == "accepted"
    assert bob_events.wait("receipt", id=to_alice)["status"] == "accepted"


def test_received_folder_can_be_changed(pair, tmp_path):
    alice, alice_events, bob, bob_events = pair
    connect_and_confirm(alice, alice_events, bob, bob_events)
    bob.received_dir = tmp_path / "moj folder"
    message_id = alice.send_document("ugovor.pdf", b"C" * 100)
    got = bob_events.wait("received", id=message_id)
    assert Path(got["path"]).parent == tmp_path / "moj folder"
    assert (tmp_path / "moj folder" / "ugovor.pdf").read_bytes() == b"C" * 100


def test_same_name_is_not_overwritten(pair):
    alice, alice_events, bob, bob_events = pair
    connect_and_confirm(alice, alice_events, bob, bob_events)
    first = alice.send_document("a.txt", b"1")
    p1 = bob_events.wait("received", id=first)["path"]
    second = alice.send_document("a.txt", b"2")
    p2 = bob_events.wait("received", id=second)["path"]
    assert p1 != p2 and p2.endswith("a (2).txt")


def test_sending_requires_confirmation(pair):
    alice, alice_events, bob, bob_events = pair
    alice.connect("127.0.0.1", bob.port)
    alice_events.wait("connected")
    with pytest.raises(RuntimeError):
        alice.send_document("x", b"x")
    # Alice confirms, Bob does not: Bob refuses without opening.
    alice.confirm()
    sent = alice.send_document("x", b"x")
    rejected = bob_events.wait("rejected", id=sent)
    assert rejected["status"] == "unverified"
    assert alice_events.wait("receipt", id=sent)["status"] == "unverified"


def test_rejecting_fingerprints_closes_connection(pair):
    alice, alice_events, bob, bob_events = pair
    alice.connect("127.0.0.1", bob.port)
    bob_events.wait("connected")
    bob.reject()
    bob_events.wait("disconnected")
    alice_events.wait("disconnected")
    assert alice.session is None and bob.session is None


def test_second_connection_gets_busy(pair, other_keys, tmp_path):
    alice, alice_events, bob, bob_events = pair
    alice.connect("127.0.0.1", bob.port)
    bob_events.wait("connected")
    carol, carol_events = make_peer("Carol", other_keys, tmp_path)
    try:
        carol.connect("127.0.0.1", bob.port)
        assert "zauzet" in carol_events.wait("disconnected")["reason"]
    finally:
        carol.stop()


# --- Eve ---------------------------------------------------------------------------


@pytest.fixture
def eve(other_keys, tmp_path):
    events = Events()
    interceptor = Interceptor(tmp_path / "eve", events, host="127.0.0.1",
                              private_key=other_keys[0])
    interceptor.start()
    yield interceptor, events
    interceptor.stop()


def through_eve(pair, eve, mode):
    alice, alice_events, bob, bob_events = pair
    interceptor, eve_events = eve
    interceptor.configure("127.0.0.1", bob.port, mode=mode, hold=True)
    alice.connect("127.0.0.1", interceptor.port)
    a = alice_events.wait("connected")
    b = bob_events.wait("connected")
    eve_events.wait("connected")
    return a, b


def send_held(alice, eve_events, data=b"tajni ugovor"):
    message_id = alice.send_document("ugovor.txt", data)
    eve_events.wait("intercepted", id=message_id)
    return message_id


@pytest.mark.parametrize("action,status", [
    ("ciphertext", "rejected"), ("tag", "rejected"), ("nonce", "rejected"),
    ("encrypted_key", "rejected"), ("signature", "rejected"),
    ("version", "rejected"), ("algorithm", "rejected"), ("forge", "rejected"),
])
def test_relay_attacks_are_rejected(pair, eve, action, status):
    alice, alice_events, bob, bob_events = pair
    interceptor, eve_events = eve
    a, b = through_eve(pair, eve, "relay")
    # Keys pass unchanged, so the fingerprints match.
    assert a["peer_fingerprint"] == bob.fingerprint
    assert b["peer_fingerprint"] == alice.fingerprint
    alice.confirm()
    bob.confirm()
    message_id = send_held(alice, eve_events)
    interceptor.act(message_id, action)
    assert bob_events.wait("rejected", id=message_id)["status"] == status
    assert alice_events.wait("receipt", id=message_id)["status"] == status
    assert not bob.received_dir.exists()


def test_relay_forward_then_replay(pair, eve):
    alice, alice_events, bob, bob_events = pair
    interceptor, eve_events = eve
    through_eve(pair, eve, "relay")
    alice.confirm()
    bob.confirm()
    message_id = send_held(alice, eve_events)
    interceptor.act(message_id, "forward")
    bob_events.wait("received", id=message_id)
    interceptor.act(message_id, "replay")
    rejected = bob_events.wait("rejected")
    assert rejected["status"] == "replay"
    receipt = eve_events.wait("receipt", status="replay")
    assert receipt["action"] == "ponovljen (replay)"


def test_drop_and_double_action(pair, eve):
    alice, alice_events, bob, bob_events = pair
    interceptor, eve_events = eve
    through_eve(pair, eve, "relay")
    alice.confirm()
    bob.confirm()
    message_id = send_held(alice, eve_events)
    interceptor.act(message_id, "drop")
    with pytest.raises(ValueError):
        interceptor.act(message_id, "forward")
    with pytest.raises(ValueError):
        interceptor.act(message_id, "replay")
    assert set(ACTIONS) >= {"forward", "drop", "replay"}


def test_key_substitution_is_visible_in_fingerprints(pair, eve):
    alice, alice_events, bob, bob_events = pair
    interceptor, eve_events = eve
    a, b = through_eve(pair, eve, "substitute")
    # What each side sees is Eve's key, not the other side's own fingerprint.
    assert a["peer_fingerprint"] == interceptor.fingerprint != bob.fingerprint
    assert b["peer_fingerprint"] == interceptor.fingerprint != alice.fingerprint


def test_confirming_wrong_fingerprints_lets_eve_read(pair, eve):
    alice, alice_events, bob, bob_events = pair
    interceptor, eve_events = eve
    through_eve(pair, eve, "substitute")
    alice.confirm()  # careless users: nobody compared out loud
    bob.confirm()
    message_id = send_held(alice, eve_events, b"tajni ugovor")
    stolen = eve_events.wait("decrypted", id=message_id)
    assert open(stolen["path"], "rb").read() == b"tajni ugovor"
    interceptor.act(message_id, "forward")
    assert bob_events.wait("received", id=message_id)["size"] == len(b"tajni ugovor")
    assert alice_events.wait("receipt", id=message_id)["status"] == "accepted"


def test_eve_saves_into_chosen_folder(pair, eve, tmp_path):
    alice, alice_events, bob, bob_events = pair
    interceptor, eve_events = eve
    interceptor.stolen_dir = tmp_path / "plijen"
    through_eve(pair, eve, "substitute")
    alice.confirm()
    bob.confirm()
    message_id = send_held(alice, eve_events, b"tajna")
    stolen = eve_events.wait("decrypted", id=message_id)
    assert Path(stolen["path"]).parent == tmp_path / "plijen"


def test_broadcast_targets_reach_the_lan_next_to_a_vpn():
    targets = broadcast_targets(["192.168.0.52", "127.0.0.1", "100.82.58.28", "192.168.0.52"])
    assert targets == ["<broadcast>", "127.255.255.255", "192.168.0.255"]


def test_tailscale_status_gives_online_ipv4_peers():
    status = {"Self": {"TailscaleIPs": ["100.82.58.28"]}, "Peer": {
        "a": {"Online": True, "TailscaleIPs": ["100.94.194.92", "fd7a:115c:a1e0::1"]},
        "b": {"Online": False, "TailscaleIPs": ["100.70.0.1"]},
        "c": {"Online": True, "TailscaleIPs": ["8.8.8.8"]},
        "d": {"Online": True, "TailscaleIPs": None}}}
    assert parse_tailscale_status(json.dumps(status)) == ["100.94.194.92"]
    for bad in ("", "[]", "null", '{"Peer": null}', '{"Peer": {"a": 1}}'):
        assert parse_tailscale_status(bad) == []


def test_lan_address_wins_over_tailscale_and_loopback_until_it_goes_silent():
    disco = Discovery("me")
    data = encode_announcement("bob-id", "Bob", 47801, "FP")
    for host, shown in (("127.0.0.1", "127.0.0.1"), ("100.94.194.92", "100.94.194.92"),
                        ("192.168.1.5", "192.168.1.5"), ("100.94.194.92", "192.168.1.5"),
                        ("127.0.0.1", "192.168.1.5")):
        disco._heard(data, host)
        assert [d.host for d in disco.devices()] == [shown]
    disco._host_seen["bob-id"] -= EXPIRY + 1  # Bob left the LAN
    disco._heard(data, "100.94.194.92")
    assert [d.host for d in disco.devices()] == ["100.94.194.92"]


def test_direct_announcement_reaches_every_window():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("", 0))
        port = probe.getsockname()[1]
    windows = [Discovery("adi", port=port), Discovery("eve", port=port)]
    try:
        for window in windows:
            window.start()
            assert window.error is None
        data = encode_announcement("bob-id", "Bob", 47801, "FP")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            deadline = time.monotonic() + 5
            while (not all(w.devices() for w in windows)) and time.monotonic() < deadline:
                sender.sendto(data, ("127.0.0.1", port))
                time.sleep(0.05)
        assert [[d.name for d in w.devices()] for w in windows] == [["Bob"], ["Bob"]]
    finally:
        for window in windows:
            window.stop()


# --- Approving incoming connections ----------------------------------------------


def test_incoming_connection_waits_for_approval(sender_keys, recipient_keys, tmp_path):
    alice, alice_events = make_peer("Alice", sender_keys, tmp_path)
    bob, bob_events = make_peer("Bob", recipient_keys, tmp_path, approve_incoming=True)
    try:
        alice.connect("127.0.0.1", bob.port)
        request = bob_events.wait("connection_request")
        assert request["host"] == "127.0.0.1"
        assert bob.session is None  # nothing happens until Bob answers
        assert bob.answer_request(request["id"], True) is True
        assert alice_events.wait("connected")["name"] == "Bob"
        assert bob_events.wait("connected")["name"] == "Alice"
    finally:
        alice.stop()
        bob.stop()


def test_declined_request_tells_the_sender_and_opens_no_session(sender_keys, recipient_keys,
                                                                tmp_path):
    alice, alice_events = make_peer("Alice", sender_keys, tmp_path)
    bob, bob_events = make_peer("Bob", recipient_keys, tmp_path, approve_incoming=True)
    try:
        alice.connect("127.0.0.1", bob.port)
        request = bob_events.wait("connection_request")
        bob.answer_request(request["id"], False)
        assert "odbila" in alice_events.wait("disconnected")["reason"]
        assert bob.session is None and bob._pending_request is None
    finally:
        alice.stop()
        bob.stop()


def test_muting_declines_further_requests_until_it_expires(sender_keys, recipient_keys, tmp_path):
    alice, alice_events = make_peer("Alice", sender_keys, tmp_path)
    bob, bob_events = make_peer("Bob", recipient_keys, tmp_path, approve_incoming=True)
    try:
        alice.connect("127.0.0.1", bob.port)
        bob.answer_request(bob_events.wait("connection_request")["id"], False, mute_minutes=10)
        alice_events.wait("disconnected")

        alice.connect("127.0.0.1", bob.port)  # muted: declined without bothering Bob
        alice_events.wait("disconnected")
        assert bob.session is None and bob._pending_request is None  # no request raised

        bob._muted["127.0.0.1"] = 0.0  # mute expired
        alice.connect("127.0.0.1", bob.port)
        assert bob_events.wait("connection_request")["host"] == "127.0.0.1"
    finally:
        alice.stop()
        bob.stop()


def test_unanswered_request_expires(monkeypatch, sender_keys, recipient_keys, tmp_path):
    monkeypatch.setattr("doccrypt.app.peer.REQUEST_TIMEOUT", 0.3)
    alice, alice_events = make_peer("Alice", sender_keys, tmp_path)
    bob, bob_events = make_peer("Bob", recipient_keys, tmp_path, approve_incoming=True)
    try:
        alice.connect("127.0.0.1", bob.port)
        request = bob_events.wait("connection_request")
        assert bob_events.wait("request_expired")["id"] == request["id"]
        assert bob.session is None and bob._pending_request is None
        assert "odbila" in alice_events.wait("disconnected")["reason"]
    finally:
        alice.stop()
        bob.stop()


def test_eve_hiding_a_target_wins_the_row_from_a_worse_address():
    # The real target is heard over Tailscale (rank 1); Eve borrows its instance
    # id but announces her own port from loopback (rank 0). Her announcement must
    # still take the row over -- the address-preference is only for one device.
    disco = Discovery("me")
    target = encode_announcement("bob-id", "Bob", 47801, "FP")
    eve = encode_announcement("bob-id", "Bob", 59000, "FP")
    disco._heard(target, "100.94.194.92")
    assert [(d.host, d.port) for d in disco.devices()] == [("100.94.194.92", 47801)]
    disco._heard(eve, "127.0.0.1")
    assert [(d.host, d.port) for d in disco.devices()] == [("127.0.0.1", 59000)]
