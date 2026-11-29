"""Tests for the hybrid AES-256-GCM + RSA-OAEP + RSA-PSS flow."""

from __future__ import annotations

import dataclasses

import pytest
from cryptography.exceptions import InvalidSignature

from doccrypt.crypto import (
    PACKAGE_VERSION,
    DecryptionError,
    EncryptedPackage,
    InvalidKeyError,
    MalformedPackageError,
    SignatureVerificationError,
    UnsupportedVersionError,
    decrypt_document_hybrid,
    encrypt_document_hybrid,
    sign_document,
)
from doccrypt.crypto.hybrid import NONCE_SIZE, TAG_SIZE


def _flip(data: bytes, index: int = 0) -> bytes:
    return data[:index] + bytes([data[index] ^ 0x01]) + data[index + 1 :]


def _decrypt(package, sender_keys, recipient_keys):
    return decrypt_document_hybrid(package, recipient_keys[0], sender_keys[1])


# --- successful round trips ------------------------------------------------


@pytest.mark.parametrize(
    "doc",
    [b"", b"a", b"Pozdrav, svijete!", bytes(range(256)) * 400],
    ids=["empty", "one-byte", "text", "100KiB-binary"],
)
def test_round_trip(doc, sender_keys, recipient_keys):
    package = encrypt_document_hybrid(doc, recipient_keys[1], sender_keys[0])
    assert _decrypt(package, sender_keys, recipient_keys) == doc


def test_package_structure(package, document, sender_keys, recipient_keys):
    assert package.version == PACKAGE_VERSION
    assert len(package.nonce) == NONCE_SIZE
    assert len(package.tag) == TAG_SIZE
    assert len(package.ciphertext) == len(document)
    assert len(package.encrypted_key) == recipient_keys[0].key_size // 8
    assert len(package.signature) == sender_keys[0].key_size // 8
    assert document not in package.ciphertext


def test_fresh_key_and_nonce_each_time(document, sender_keys, recipient_keys):
    p1 = encrypt_document_hybrid(document, recipient_keys[1], sender_keys[0])
    p2 = encrypt_document_hybrid(document, recipient_keys[1], sender_keys[0])
    assert p1.nonce != p2.nonce
    assert p1.encrypted_key != p2.encrypted_key
    assert p1.ciphertext != p2.ciphertext


# --- wrong keys --------------------------------------------------------------


def test_wrong_recipient_cannot_decrypt(package, sender_keys, other_keys):
    with pytest.raises(DecryptionError):
        decrypt_document_hybrid(package, other_keys[0], sender_keys[1])


def test_wrong_sender_key_fails_signature(package, recipient_keys, other_keys):
    with pytest.raises(SignatureVerificationError):
        decrypt_document_hybrid(package, recipient_keys[0], other_keys[1])


def test_signature_error_is_invalid_signature(package, recipient_keys, other_keys):
    with pytest.raises(InvalidSignature):
        decrypt_document_hybrid(package, recipient_keys[0], other_keys[1])


def test_impostor_sender_rejected(document, recipient_keys, sender_keys, other_keys):
    # An attacker encrypts to the real recipient but signs with their own key.
    forged = encrypt_document_hybrid(document, recipient_keys[1], other_keys[0])
    with pytest.raises(SignatureVerificationError):
        _decrypt(forged, sender_keys, recipient_keys)


def test_encrypt_rejects_swapped_keys(document, sender_keys, recipient_keys):
    with pytest.raises(InvalidKeyError):
        encrypt_document_hybrid(document, recipient_keys[0], sender_keys[1])  # type: ignore[arg-type]


def test_decrypt_rejects_swapped_keys(package, sender_keys, recipient_keys):
    with pytest.raises(InvalidKeyError):
        decrypt_document_hybrid(package, recipient_keys[1], sender_keys[0])  # type: ignore[arg-type]


def test_encrypt_rejects_non_bytes(sender_keys, recipient_keys):
    with pytest.raises(TypeError):
        encrypt_document_hybrid("tekst", recipient_keys[1], sender_keys[0])  # type: ignore[arg-type]


# --- tampering ---------------------------------------------------------------


@pytest.mark.parametrize("field", ["ciphertext", "tag", "nonce", "encrypted_key"])
def test_tampered_field_fails_decryption(package, sender_keys, recipient_keys, field):
    tampered = dataclasses.replace(package, **{field: _flip(getattr(package, field))})
    with pytest.raises(DecryptionError):
        _decrypt(tampered, sender_keys, recipient_keys)


def test_tampered_ciphertext_last_byte(package, sender_keys, recipient_keys):
    ct = package.ciphertext
    tampered = dataclasses.replace(package, ciphertext=_flip(ct, len(ct) - 1))
    with pytest.raises(DecryptionError):
        _decrypt(tampered, sender_keys, recipient_keys)


def test_tampered_signature_fails(package, sender_keys, recipient_keys):
    tampered = dataclasses.replace(package, signature=_flip(package.signature, 7))
    with pytest.raises(SignatureVerificationError):
        _decrypt(tampered, sender_keys, recipient_keys)


def test_signature_for_other_document_fails(package, sender_keys, recipient_keys):
    other_sig = sign_document(b"neki drugi dokument", sender_keys[0])
    tampered = dataclasses.replace(package, signature=other_sig)
    with pytest.raises(SignatureVerificationError):
        _decrypt(tampered, sender_keys, recipient_keys)


def test_mixing_parts_of_two_packages_fails(document, sender_keys, recipient_keys):
    p1 = encrypt_document_hybrid(document, recipient_keys[1], sender_keys[0])
    p2 = encrypt_document_hybrid(document, recipient_keys[1], sender_keys[0])
    mixed = dataclasses.replace(p1, encrypted_key=p2.encrypted_key)
    with pytest.raises(DecryptionError):
        _decrypt(mixed, sender_keys, recipient_keys)


def test_truncated_ciphertext_fails(package, sender_keys, recipient_keys):
    tampered = dataclasses.replace(package, ciphertext=package.ciphertext[:-1])
    with pytest.raises(DecryptionError):
        _decrypt(tampered, sender_keys, recipient_keys)


# --- structure and version validation --------------------------------------


@pytest.mark.parametrize("version", [0, 2, 99, -1])
def test_unsupported_version(package, sender_keys, recipient_keys, version):
    with pytest.raises(UnsupportedVersionError):
        _decrypt(dataclasses.replace(package, version=version), sender_keys, recipient_keys)


@pytest.mark.parametrize("version", ["1", 1.0, True, None])
def test_non_int_version(package, sender_keys, recipient_keys, version):
    with pytest.raises(MalformedPackageError):
        _decrypt(dataclasses.replace(package, version=version), sender_keys, recipient_keys)


@pytest.mark.parametrize(
    "field, value",
    [
        ("nonce", b""),
        ("nonce", b"\x00" * 8),
        ("nonce", b"\x00" * 16),
        ("tag", b"\x00" * 12),
        ("tag", b""),
        ("encrypted_key", b"\x00" * 10),
        ("signature", b""),
        ("signature", b"\x00" * 100),
    ],
)
def test_wrong_field_length(package, sender_keys, recipient_keys, field, value):
    with pytest.raises(MalformedPackageError):
        _decrypt(dataclasses.replace(package, **{field: value}), sender_keys, recipient_keys)


@pytest.mark.parametrize(
    "field", ["encrypted_key", "nonce", "ciphertext", "tag", "signature"]
)
def test_non_bytes_field(package, sender_keys, recipient_keys, field):
    value = getattr(package, field).hex()
    with pytest.raises(MalformedPackageError):
        _decrypt(dataclasses.replace(package, **{field: value}), sender_keys, recipient_keys)


def test_non_package_input(sender_keys, recipient_keys):
    with pytest.raises(MalformedPackageError):
        _decrypt({"version": 1}, sender_keys, recipient_keys)


def test_errors_are_value_errors_where_documented(package, sender_keys, recipient_keys):
    with pytest.raises(ValueError):
        _decrypt(dataclasses.replace(package, version=2), sender_keys, recipient_keys)
    with pytest.raises(ValueError):
        _decrypt(dataclasses.replace(package, nonce=b""), sender_keys, recipient_keys)


def test_package_is_immutable(package):
    with pytest.raises(dataclasses.FrozenInstanceError):
        package.version = 2  # type: ignore[misc]


def test_handcrafted_package_with_random_bytes_fails(sender_keys, recipient_keys):
    import os

    fake = EncryptedPackage(
        encrypted_key=os.urandom(256),
        nonce=os.urandom(NONCE_SIZE),
        ciphertext=os.urandom(64),
        tag=os.urandom(TAG_SIZE),
        signature=os.urandom(256),
    )
    with pytest.raises(DecryptionError):
        _decrypt(fake, sender_keys, recipient_keys)
