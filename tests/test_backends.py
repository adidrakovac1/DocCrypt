"""All three backends (python, bitsliced, c) must give identical results."""

from __future__ import annotations

import os
import random

import pytest

from doccrypt.crypto import decrypt_document_hybrid, encrypt_document_hybrid
from doccrypt.crypto.primitives import backend, rsa
from doccrypt.crypto.primitives.gcm import AuthenticationError, gcm_decrypt, gcm_encrypt

BACKENDS = [
    pytest.param(name, marks=pytest.mark.skipif(
        name == "c" and not backend.c_available(), reason="C extension not built"))
    for name in backend.NAMES
]


@pytest.fixture(params=BACKENDS)
def name(request):
    with backend.use(request.param):
        yield request.param


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 2048, 70_001, 300_000])
def test_gcm_identical_across_backends(name, size):
    key, nonce, aad = os.urandom(32), os.urandom(12), os.urandom(size % 29)
    data = os.urandom(size)
    ours = gcm_encrypt(key, nonce, data, aad)
    with backend.use("python"):
        reference = gcm_encrypt(key, nonce, data, aad)
    assert ours == reference
    assert gcm_decrypt(key, nonce, *ours, aad) == data


def test_gcm_rejects_tampering(name):
    key, nonce = os.urandom(32), os.urandom(12)
    ciphertext, tag = gcm_encrypt(key, nonce, os.urandom(5000))
    with pytest.raises(AuthenticationError):
        gcm_decrypt(key, nonce, ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), tag)


def test_hybrid_round_trip_and_cross_backend(name, sender_keys, recipient_keys):
    document = os.urandom(200_000)
    package = encrypt_document_hybrid(document, recipient_keys[1], sender_keys[0])
    assert decrypt_document_hybrid(package, recipient_keys[0], sender_keys[1]) == document
    for other in backend.available():
        with backend.use(other):
            assert decrypt_document_hybrid(package, recipient_keys[0], sender_keys[1]) == document


def test_rsa_operations(name, sender_keys):
    private_key, public_key = sender_keys
    secret = os.urandom(32)
    assert rsa.oaep_decrypt(private_key, rsa.oaep_encrypt(public_key, secret)) == secret
    signature = rsa.pss_sign(private_key, b"dokument")
    assert rsa.pss_verify(public_key, b"dokument", signature)
    assert not rsa.pss_verify(public_key, b"dokumenT", signature)


def test_key_generation(name):
    key = rsa.generate_private_key(1024)
    rsa.check_private_key(key)
    assert key.n.bit_length() == 1024


@pytest.mark.skipif(not backend.c_available(), reason="C extension not built")
@pytest.mark.parametrize("bits", [129, 255, 512, 1024, 1536, 2047, 4096])
def test_c_powmod_matches_pow(bits):
    rng = random.Random(bits)
    for _ in range(25):
        modulus = rng.getrandbits(bits) | 1 | (1 << (bits - 1))
        base = rng.getrandbits(bits + 7)
        exponent = rng.getrandbits(rng.choice([1, 2, 17, bits]))
        assert backend.c_powmod(base, exponent, modulus) == pow(base, exponent, modulus)


@pytest.mark.skipif(not backend.c_available(), reason="C extension not built")
@pytest.mark.parametrize("size", [(1 << 20) - 1, 1 << 20, (1 << 20) + 17, 3 * (1 << 20) + 5])
def test_c_gcm_threads_match_reference(size):
    """Multi-chunk C GCM: same result for any thread count, equal to OpenSSL."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key, nonce, aad = os.urandom(32), os.urandom(12), os.urandom(13)
    data = os.urandom(size)
    expected = AESGCM(key).encrypt(nonce, data, aad)
    with backend.use("c"):
        for workers in (1, 2, 3, 8):
            ciphertext, tag = gcm_encrypt(key, nonce, data, aad, workers=workers)
            assert ciphertext + tag == expected
            assert gcm_decrypt(key, nonce, ciphertext, tag, aad, workers=workers) == data


def test_unknown_backend_rejected(monkeypatch):
    with pytest.raises(ValueError):
        with backend.use("rust"):
            pass
    monkeypatch.setenv("DOCCRYPT_BACKEND", "nope")
    with pytest.raises(ValueError):
        backend.current()


def test_default_backend():
    expected = "c" if backend.c_available() else "bitsliced"
    assert backend.current() == expected or os.environ.get("DOCCRYPT_BACKEND")
