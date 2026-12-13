"""Tests for RSA key generation and PEM import/export."""

from __future__ import annotations

import pytest

from doccrypt.crypto import (
    InvalidKeyError,
    export_key_pem,
    generate_rsa_keypair,
    load_key_pem,
)
from doccrypt.crypto.primitives import asn1, pem
from doccrypt.crypto.primitives.rsa import (
    RSAPrivateKey,
    RSAPublicKey,
    generate_private_key,
)

PASSWORD = b"jaka-lozinka"


def _same_public(a: RSAPublicKey, b: RSAPublicKey) -> bool:
    return (a.n, a.e) == (b.n, b.e)


def _spki_pem(algorithm_oid: str, key_bytes: bytes) -> bytes:
    der = asn1.encode_sequence(
        asn1.encode_sequence(asn1.encode_oid(algorithm_oid), asn1.encode_null()),
        asn1.encode_bit_string(key_bytes),
    )
    return pem.encode("PUBLIC KEY", der)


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
    with pytest.raises(InvalidKeyError):
        export_key_pem(object())  # type: ignore[arg-type]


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
    # SubjectPublicKeyInfo with the EC public key OID instead of RSA.
    ec_pem = _spki_pem("1.2.840.10045.2.1", b"\x04" + bytes(64))
    with pytest.raises(InvalidKeyError, match="not an RSA key"):
        load_key_pem(ec_pem, "public")


def test_load_rejects_weak_rsa_key():
    weak = generate_private_key(1024)  # low-level generator has no size policy
    with pytest.raises(InvalidKeyError, match="below the minimum"):
        load_key_pem(export_key_pem(weak.public_key()), "public")
    with pytest.raises(InvalidKeyError, match="below the minimum"):
        load_key_pem(export_key_pem(weak), "private")


def test_load_rejects_inconsistent_private_key(sender_keys):
    import dataclasses

    broken = dataclasses.replace(sender_keys[0], d=sender_keys[0].d + 2)
    with pytest.raises(InvalidKeyError):
        load_key_pem(export_key_pem(broken), "private")


@pytest.mark.parametrize("label", ["CERTIFICATE", "EC PRIVATE KEY"])
def test_load_rejects_other_pem_types(label):
    with pytest.raises(InvalidKeyError):
        load_key_pem(pem.encode(label, b"\x30\x00"), "public")


def test_load_accepts_pkcs1_formats(sender_keys):
    private_key, public_key = sender_keys
    pkcs1_public = pem.encode("RSA PUBLIC KEY", asn1.encode_sequence(
        asn1.encode_integer(public_key.n), asn1.encode_integer(public_key.e)))
    assert _same_public(load_key_pem(pkcs1_public, "public"), public_key)
    k = private_key
    pkcs1_private = pem.encode("RSA PRIVATE KEY", asn1.encode_sequence(*(
        asn1.encode_integer(v) for v in (0, k.n, k.e, k.d, k.p, k.q, k.dp, k.dq, k.qinv))))
    assert load_key_pem(pkcs1_private, "private") == private_key


def test_private_key_repr_hides_secrets(sender_keys):
    text = repr(sender_keys[0])
    assert str(sender_keys[0].d) not in text and "2048" in text
