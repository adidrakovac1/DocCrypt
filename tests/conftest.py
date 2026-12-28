"""Shared fixtures. RSA keys are generated once per test session for speed."""

from __future__ import annotations

import pytest

from doccrypt.crypto import encrypt_document_hybrid, generate_rsa_keypair


@pytest.fixture(autouse=True)
def no_tailscale(monkeypatch):
    """Tests never announce themselves to the developer's real Tailscale network."""
    monkeypatch.setattr("doccrypt.app.discovery.tailscale_peers", lambda: [])


@pytest.fixture(scope="session")
def sender_keys():
    return generate_rsa_keypair(2048)


@pytest.fixture(scope="session")
def recipient_keys():
    return generate_rsa_keypair(2048)


@pytest.fixture(scope="session")
def other_keys():
    """An unrelated key pair: a wrong recipient or an impostor sender."""
    return generate_rsa_keypair(2048)


@pytest.fixture
def document() -> bytes:
    return b"Povjerljivi dokument \xc4\x8d\xc4\x87\xc5\xbe\n" + bytes(range(256)) * 4


@pytest.fixture
def package(document, sender_keys, recipient_keys):
    return encrypt_document_hybrid(document, recipient_keys[1], sender_keys[0])
