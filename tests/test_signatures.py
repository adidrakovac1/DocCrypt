"""Tests for RSA-PSS/SHA-256 document signatures."""

from __future__ import annotations

import pytest

from doccrypt.crypto import InvalidKeyError, sign_document, verify_signature


def _flip(data: bytes, index: int = 0) -> bytes:
    return data[:index] + bytes([data[index] ^ 0x01]) + data[index + 1 :]


def test_valid_signature_verifies(document, sender_keys):
    private_key, public_key = sender_keys
    signature = sign_document(document, private_key)
    assert len(signature) == private_key.key_size // 8
    assert verify_signature(document, signature, public_key) is True


def test_empty_document_can_be_signed(sender_keys):
    private_key, public_key = sender_keys
    signature = sign_document(b"", private_key)
    assert verify_signature(b"", signature, public_key) is True


def test_signatures_are_randomized(document, sender_keys):
    # PSS uses a random salt, so two signatures differ but both verify.
    private_key, public_key = sender_keys
    s1 = sign_document(document, private_key)
    s2 = sign_document(document, private_key)
    assert s1 != s2
    assert verify_signature(document, s1, public_key)
    assert verify_signature(document, s2, public_key)


def test_modified_document_fails(document, sender_keys):
    private_key, public_key = sender_keys
    signature = sign_document(document, private_key)
    assert verify_signature(_flip(document, 5), signature, public_key) is False
    assert verify_signature(document + b"x", signature, public_key) is False


def test_modified_signature_fails(document, sender_keys):
    private_key, public_key = sender_keys
    signature = sign_document(document, private_key)
    assert verify_signature(document, _flip(signature, 10), public_key) is False


@pytest.mark.parametrize("signature", [b"", b"\x00" * 10, b"\xff" * 256, b"\x00" * 512])
def test_malformed_signature_returns_false(document, sender_keys, signature):
    assert verify_signature(document, signature, sender_keys[1]) is False


def test_non_bytes_inputs_return_false(document, sender_keys):
    private_key, public_key = sender_keys
    signature = sign_document(document, private_key)
    assert verify_signature(document, signature.hex(), public_key) is False  # type: ignore[arg-type]
    assert verify_signature(document.decode("latin-1"), signature, public_key) is False  # type: ignore[arg-type]


def test_wrong_public_key_fails(document, sender_keys, other_keys):
    signature = sign_document(document, sender_keys[0])
    assert verify_signature(document, signature, other_keys[1]) is False


def test_sign_rejects_public_key(document, sender_keys):
    with pytest.raises(InvalidKeyError):
        sign_document(document, sender_keys[1])  # type: ignore[arg-type]


def test_verify_rejects_private_key(document, sender_keys):
    signature = sign_document(document, sender_keys[0])
    with pytest.raises(InvalidKeyError):
        verify_signature(document, signature, sender_keys[0])  # type: ignore[arg-type]


def test_sign_rejects_non_bytes_document(sender_keys):
    with pytest.raises(TypeError):
        sign_document("tekst", sender_keys[0])  # type: ignore[arg-type]
