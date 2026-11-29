"""Cross-check our own implementation against the `cryptography` library.

The library is a test-only dependency: it serves as a trusted reference. Each
test checks that data produced by one implementation is accepted by the other
(or that both produce byte-identical output where the algorithm is
deterministic).
"""

from __future__ import annotations

import os

import pytest

ref = pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa as ref_rsa  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from doccrypt.crypto import export_key_pem, load_key_pem  # noqa: E402
from doccrypt.crypto.primitives.aes import AES, cbc_decrypt, cbc_encrypt  # noqa: E402
from doccrypt.crypto.primitives.gcm import gcm_decrypt, gcm_encrypt  # noqa: E402
from doccrypt.crypto.primitives.rsa import (  # noqa: E402
    oaep_decrypt,
    oaep_encrypt,
    pss_sign,
    pss_verify,
)

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


@pytest.fixture(scope="module")
def ref_key():
    return ref_rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _to_ref(private_key):
    return serialization.load_pem_private_key(export_key_pem(private_key), password=None)


def _from_ref(ref_private):
    pem = ref_private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return load_key_pem(pem, "private")


# --- Symmetric ----------------------------------------------------------------------


@pytest.mark.parametrize("size", [0, 1, 16, 31, 1000, 65537])
def test_gcm_identical_to_reference(size):
    key, nonce = os.urandom(32), os.urandom(12)
    data, aad = os.urandom(size), os.urandom(size % 50)
    ciphertext, tag = gcm_encrypt(key, nonce, data, aad)
    assert ciphertext + tag == AESGCM(key).encrypt(nonce, data, aad)
    reference = AESGCM(key).encrypt(nonce, data, aad)
    assert gcm_decrypt(key, nonce, reference[:-16], reference[-16:], aad) == data


@pytest.mark.parametrize("key_len", [16, 24, 32])
def test_aes_block_identical_to_reference(key_len):
    key, block = os.urandom(key_len), os.urandom(16)
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    assert AES(key).encrypt_block(block) == encryptor.update(block) + encryptor.finalize()


def test_cbc_identical_to_reference():
    from cryptography.hazmat.primitives import padding as sym_padding

    key, iv, data = os.urandom(32), os.urandom(16), os.urandom(77)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    expected = encryptor.update(padded) + encryptor.finalize()
    assert cbc_encrypt(key, iv, data) == expected
    assert cbc_decrypt(key, iv, expected) == data


# --- RSA ----------------------------------------------------------------------------


def test_our_oaep_decrypts_with_reference(sender_keys):
    ours = sender_keys[0]
    secret = os.urandom(32)
    assert _to_ref(ours).decrypt(oaep_encrypt(ours.public_key(), secret), OAEP) == secret


def test_reference_oaep_decrypts_with_ours(ref_key):
    secret = os.urandom(32)
    assert oaep_decrypt(_from_ref(ref_key), ref_key.public_key().encrypt(secret, OAEP)) == secret


def test_our_pss_verifies_with_reference(sender_keys):
    signature = pss_sign(sender_keys[0], b"dokument")
    _to_ref(sender_keys[0]).public_key().verify(signature, b"dokument", PSS, hashes.SHA256())


def test_reference_pss_verifies_with_ours(ref_key):
    signature = ref_key.sign(b"dokument", PSS, hashes.SHA256())
    assert pss_verify(_from_ref(ref_key).public_key(), b"dokument", signature)


# --- Key formats --------------------------------------------------------------------


def test_our_pem_loads_in_reference(sender_keys):
    private_key, public_key = sender_keys
    ref_public = serialization.load_pem_public_key(export_key_pem(public_key))
    assert ref_public.public_numbers().n == public_key.n
    ref_private = serialization.load_pem_private_key(export_key_pem(private_key), None)
    assert ref_private.private_numbers().d == private_key.d


def test_our_pem_is_byte_identical_to_reference(ref_key):
    ours = _from_ref(ref_key)
    assert export_key_pem(ours) == ref_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    assert export_key_pem(ours.public_key()) == ref_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def test_our_encrypted_pem_loads_in_reference(sender_keys):
    pem = export_key_pem(sender_keys[0], password=b"lozinka")
    ref_private = serialization.load_pem_private_key(pem, password=b"lozinka")
    assert ref_private.private_numbers().d == sender_keys[0].d


def test_reference_encrypted_pem_loads_in_ours(ref_key):
    pem = ref_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"lozinka"),
    )
    assert load_key_pem(pem, "private", b"lozinka").d == ref_key.private_numbers().d
