"""Tests for RSA key generation and PEM import/export."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from doccrypt.crypto import (
    InvalidKeyError,
    export_key_pem,
    generate_rsa_keypair,
    load_key_pem,
)

PASSWORD = b"jaka-lozinka"


def _same_public(a: RSAPublicKey, b: RSAPublicKey) -> bool:
    return a.public_numbers() == b.public_numbers()


# --- generation ------------------------------------------------------------


def test_generate_returns_matching_pair(sender_keys):
    private_key, public_key = sender_keys
    assert isinstance(private_key, RSAPrivateKey)
    assert isinstance(public_key, RSAPublicKey)
    assert private_key.key_size == 2048
    assert _same_public(private_key.public_key(), public_key)


def test_generate_default_is_3072_bits():
    private_key, _ = generate_rsa_keypair()
    assert private_key.key_size == 3072


@pytest.mark.parametrize("size", [512, 1024, 2047, 0, -2048, 32768])
def test_generate_rejects_bad_sizes(size):
    with pytest.raises(InvalidKeyError):
        generate_rsa_keypair(size)


@pytest.mark.parametrize("size", ["2048", 2048.0, True])
def test_generate_rejects_non_int_sizes(size):
    with pytest.raises(InvalidKeyError):
        generate_rsa_keypair(size)


def test_invalid_key_error_is_value_error():
    with pytest.raises(ValueError):
        generate_rsa_keypair(1024)


# --- export / load round trips ---------------------------------------------


def test_public_key_round_trip(sender_keys):
    _, public_key = sender_keys
    pem = export_key_pem(public_key)
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    loaded = load_key_pem(pem, "public")
    assert _same_public(loaded, public_key)


def test_private_key_round_trip_unencrypted(sender_keys):
    private_key, public_key = sender_keys
    pem = export_key_pem(private_key)
    assert pem.startswith(b"-----BEGIN PRIVATE KEY-----")
    loaded = load_key_pem(pem, "private")
    assert _same_public(loaded.public_key(), public_key)


def test_private_key_round_trip_encrypted(sender_keys):
    private_key, public_key = sender_keys
    pem = export_key_pem(private_key, password=PASSWORD)
    assert pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    loaded = load_key_pem(pem, "private", password=PASSWORD)
    assert _same_public(loaded.public_key(), public_key)


# --- invalid key / password combinations -----------------------------------


def test_export_public_key_with_password_fails(sender_keys):
    with pytest.raises(InvalidKeyError):
        export_key_pem(sender_keys[1], password=PASSWORD)


@pytest.mark.parametrize("password", [b"", "string-not-bytes"])
def test_export_rejects_bad_password(sender_keys, password):
    with pytest.raises(InvalidKeyError):
        export_key_pem(sender_keys[0], password=password)


def test_export_rejects_non_rsa_key():
    ec_key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(InvalidKeyError):
        export_key_pem(ec_key)


def test_load_encrypted_without_password_fails(sender_keys):
    pem = export_key_pem(sender_keys[0], password=PASSWORD)
    with pytest.raises(InvalidKeyError):
        load_key_pem(pem, "private")


def test_load_encrypted_with_wrong_password_fails(sender_keys):
    pem = export_key_pem(sender_keys[0], password=PASSWORD)
    with pytest.raises(InvalidKeyError):
        load_key_pem(pem, "private", password=b"pogresna")


def test_load_unencrypted_with_password_fails(sender_keys):
    pem = export_key_pem(sender_keys[0])
    with pytest.raises(InvalidKeyError):
        load_key_pem(pem, "private", password=PASSWORD)


def test_load_public_with_password_fails(sender_keys):
    pem = export_key_pem(sender_keys[1])
    with pytest.raises(InvalidKeyError):
        load_key_pem(pem, "public", password=PASSWORD)


def test_load_private_pem_as_public_fails(sender_keys):
    pem = export_key_pem(sender_keys[0])
    with pytest.raises(InvalidKeyError):
        load_key_pem(pem, "public")


def test_load_public_pem_as_private_fails(sender_keys):
    pem = export_key_pem(sender_keys[1])
    with pytest.raises(InvalidKeyError):
        load_key_pem(pem, "private")


@pytest.mark.parametrize(
    "pem",
    [
        b"",
        b"not a pem at all",
        b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
    ],
)
@pytest.mark.parametrize("key_type", ["private", "public"])
def test_load_garbage_fails(pem, key_type):
    with pytest.raises(InvalidKeyError):
        load_key_pem(pem, key_type)


def test_load_truncated_pem_fails(sender_keys):
    pem = export_key_pem(sender_keys[1])
    with pytest.raises(InvalidKeyError):
        load_key_pem(pem[: len(pem) // 2], "public")


def test_load_rejects_unknown_key_type(sender_keys):
    pem = export_key_pem(sender_keys[1])
    with pytest.raises(InvalidKeyError):
        load_key_pem(pem, "secret")  # type: ignore[arg-type]


def test_load_rejects_non_bytes(sender_keys):
    pem = export_key_pem(sender_keys[1]).decode()
    with pytest.raises(InvalidKeyError):
        load_key_pem(pem, "public")  # type: ignore[arg-type]


def test_load_rejects_non_rsa_key():
    ec_pem = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    with pytest.raises(InvalidKeyError):
        load_key_pem(ec_pem, "public")


def test_load_rejects_weak_rsa_key():
    from cryptography.hazmat.primitives.asymmetric import rsa

    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    pem = weak.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with pytest.raises(InvalidKeyError):
        load_key_pem(pem, "public")
