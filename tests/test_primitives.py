"""Known-answer tests for the from-scratch primitives (no external libraries)."""

from __future__ import annotations

import os

import pytest

from doccrypt.crypto.primitives import asn1, backend, pem
from doccrypt.crypto.primitives.aes import AES, SBOX, cbc_decrypt, cbc_encrypt
from doccrypt.crypto.primitives.gcm import AuthenticationError, gcm_decrypt, gcm_encrypt
from doccrypt.crypto.primitives.rsa import (
    generate_prime,
    is_probable_prime,
    oaep_decrypt,
    oaep_encrypt,
    pss_sign,
    pss_verify,
)

PLAIN = bytes.fromhex("00112233445566778899aabbccddeeff")


# --- AES (FIPS 197, Appendix C) ---------------------------------------------------


def test_sbox_known_values():
    assert SBOX[0x00] == 0x63
    assert SBOX[0x53] == 0xED
    assert sorted(SBOX) == list(range(256))


@pytest.mark.parametrize(
    "key_len, expected",
    [
        (16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
        (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
        (32, "8ea2b7ca516745bfeafc49904b496089"),
    ],
)
def test_aes_fips197_vectors(key_len, expected):
    cipher = AES(bytes(range(key_len)))
    assert cipher.encrypt_block(PLAIN).hex() == expected
    assert cipher.decrypt_block(bytes.fromhex(expected)) == PLAIN


@pytest.mark.parametrize("key", [b"", bytes(15), bytes(33)])
def test_aes_rejects_bad_key_sizes(key):
    with pytest.raises(ValueError):
        AES(key)


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 100])
def test_cbc_round_trip(size):
    key, iv, data = os.urandom(32), os.urandom(16), os.urandom(size)
    ciphertext = cbc_encrypt(key, iv, data)
    assert len(ciphertext) % 16 == 0 and len(ciphertext) > size
    assert cbc_decrypt(key, iv, ciphertext) == data


def test_cbc_wrong_key_fails_padding_or_differs():
    key, iv = os.urandom(32), os.urandom(16)
    ciphertext = cbc_encrypt(key, iv, b"tajni podaci")
    try:
        assert cbc_decrypt(os.urandom(32), iv, ciphertext) != b"tajni podaci"
    except ValueError:
        pass


# --- AES-GCM (McGrew & Viega GCM spec test cases 13-16, AES-256) ------------------


def test_gcm_test_case_13_empty():
    ciphertext, tag = gcm_encrypt(bytes(32), bytes(12), b"")
    assert ciphertext == b""
    assert tag.hex() == "530f8afbc74536b9a963b4f1c4cb738b"


def test_gcm_test_case_14_one_block():
    ciphertext, tag = gcm_encrypt(bytes(32), bytes(12), bytes(16))
    assert ciphertext.hex() == "cea7403d4d606b6e074ec5d3baf39d18"
    assert tag.hex() == "d0d1c8a799996bf0265b98b5d48ab919"


_TC_KEY = bytes.fromhex(
    "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
)
_TC_IV = bytes.fromhex("cafebabefacedbaddecaf888")
_TC_PLAIN = bytes.fromhex(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
)


def test_gcm_test_case_15():
    ciphertext, tag = gcm_encrypt(_TC_KEY, _TC_IV, _TC_PLAIN)
    assert ciphertext.hex() == (
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
    )
    assert tag.hex() == "b094dac5d93471bdec1a502270e3cc6c"


def test_gcm_test_case_16_with_aad():
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    ciphertext, tag = gcm_encrypt(_TC_KEY, _TC_IV, _TC_PLAIN[:60], aad)
    assert ciphertext.hex() == (
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
    )
    assert tag.hex() == "76fc6ece0f4e1768cddf8853bb2d551b"
    assert gcm_decrypt(_TC_KEY, _TC_IV, ciphertext, tag, aad) == _TC_PLAIN[:60]


@pytest.mark.parametrize("what", ["ciphertext", "tag", "aad", "nonce", "key"])
def test_gcm_detects_any_change(what):
    key, nonce, aad = os.urandom(32), os.urandom(12), b"metadata"
    ciphertext, tag = gcm_encrypt(key, nonce, b"x" * 50, aad)
    flip = lambda b: bytes([b[0] ^ 1]) + b[1:]  # noqa: E731
    args = {"key": key, "nonce": nonce, "ciphertext": ciphertext, "tag": tag, "aad": aad}
    args[what] = flip(args[what])
    with pytest.raises(AuthenticationError):
        gcm_decrypt(**args)


@pytest.mark.parametrize("size", [0, 1, 16, 64 * 1024, 200_003, 300_000])
@pytest.mark.parametrize("workers", [2, 3, 5])
def test_gcm_parallel_matches_single_process(size, workers):
    key, nonce, aad = os.urandom(32), os.urandom(12), b"aad"
    data = os.urandom(size)
    with backend.use("bitsliced"):
        single = gcm_encrypt(key, nonce, data, aad, workers=1)
        assert gcm_encrypt(key, nonce, data, aad, workers=workers) == single
        assert gcm_decrypt(key, nonce, *single, aad, workers=workers) == data


def test_gcm_parallel_rejects_tampering():
    key, nonce = os.urandom(32), os.urandom(12)
    with backend.use("bitsliced"):
        ciphertext, tag = gcm_encrypt(key, nonce, os.urandom(300_000), workers=4)
        tampered = ciphertext[:150_000] + bytes([ciphertext[150_000] ^ 1]) + ciphertext[150_001:]
        with pytest.raises(AuthenticationError):
            gcm_decrypt(key, nonce, tampered, tag, workers=4)


def test_gcm_workers_env_variable(monkeypatch):
    from doccrypt.crypto.primitives import gcm

    monkeypatch.setenv("DOCCRYPT_WORKERS", "1")
    assert gcm._worker_count(10 * 1024 * 1024, None) == 1
    monkeypatch.delenv("DOCCRYPT_WORKERS")
    assert gcm._worker_count(1000, None) == 1  # small inputs stay single-process
    assert gcm._worker_count(10 * 1024 * 1024, 4) == 4


def test_ctr_keystream_matches_block_encryption():
    cipher = AES(os.urandom(32))
    prefix = int.from_bytes(os.urandom(12), "big") << 32
    expected = b"".join(
        cipher.encrypt_int(prefix | ((0xFFFFFFFE + i) & 0xFFFFFFFF)).to_bytes(16, "big")
        for i in range(4)
    )
    # Counter wraps around 2^32 exactly like inc32 in SP 800-38D.
    assert cipher.ctr_keystream(prefix, 0xFFFFFFFE, 4) == expected


def test_gcm_rejects_other_nonce_sizes():
    with pytest.raises(ValueError):
        gcm_encrypt(bytes(32), bytes(16), b"x")


# --- RSA --------------------------------------------------------------------------


@pytest.mark.parametrize("n", [2, 3, 5, 7919, 104729, 2**61 - 1, 2**127 - 1])
def test_known_primes(n):
    assert is_probable_prime(n)


@pytest.mark.parametrize("n", [0, 1, 4, 561, 1105, 7919 * 104729, (2**61 - 1) * (2**31 - 1)])
def test_known_composites(n):
    # 561 and 1105 are Carmichael numbers, which fool the Fermat test.
    assert not is_probable_prime(n)


def test_generated_prime_shape():
    p = generate_prime(256)
    assert p.bit_length() == 256 and p >> 254 == 0b11 and is_probable_prime(p)


def test_oaep_round_trip_and_max_length(sender_keys):
    private_key, public_key = sender_keys
    k = (public_key.n.bit_length() + 7) // 8
    for message in (b"", b"a", os.urandom(32), os.urandom(k - 2 * 32 - 2)):
        assert oaep_decrypt(private_key, oaep_encrypt(public_key, message)) == message
    with pytest.raises(ValueError):
        oaep_encrypt(public_key, os.urandom(k - 2 * 32 - 1))


def test_oaep_is_randomized(sender_keys):
    public_key = sender_keys[1]
    assert oaep_encrypt(public_key, b"key") != oaep_encrypt(public_key, b"key")


def test_oaep_wrong_label_or_key_fails(sender_keys, other_keys):
    ciphertext = oaep_encrypt(sender_keys[1], b"key")
    with pytest.raises(ValueError, match="decryption error"):
        oaep_decrypt(sender_keys[0], ciphertext, label=b"other")
    with pytest.raises(ValueError, match="decryption error"):
        oaep_decrypt(other_keys[0], ciphertext)


def test_pss_rejects_wrong_message_and_key(sender_keys, other_keys):
    signature = pss_sign(sender_keys[0], b"dokument")
    assert pss_verify(sender_keys[1], b"dokument", signature)
    assert not pss_verify(sender_keys[1], b"dokumenT", signature)
    assert not pss_verify(other_keys[1], b"dokument", signature)


# --- ASN.1 / PEM ------------------------------------------------------------------


@pytest.mark.parametrize("value", [0, 1, 127, 128, 255, 256, 2**64, 2**2048 - 1])
def test_der_integer_round_trip(value):
    encoded = asn1.encode_integer(value)
    assert asn1.decode_integer(asn1.decode_single(encoded, asn1.INTEGER)) == value


def test_der_known_encodings():
    assert asn1.encode_integer(0) == bytes.fromhex("020100")
    assert asn1.encode_integer(128) == bytes.fromhex("02020080")
    assert asn1.encode_null() == bytes.fromhex("0500")
    assert asn1.encode_oid("1.2.840.113549.1.1.1") == bytes.fromhex("06092a864886f70d010101")


@pytest.mark.parametrize("oid", ["1.2.840.113549.1.1.1", "2.16.840.1.101.3.4.1.42", "1.3.6.1"])
def test_der_oid_round_trip(oid):
    assert asn1.decode_oid(asn1.decode_single(asn1.encode_oid(oid), asn1.OID)) == oid


@pytest.mark.parametrize(
    "data",
    [
        b"",
        bytes.fromhex("0201"),  # truncated
        bytes.fromhex("020200ff00"),  # trailing data
        bytes.fromhex("02020001"),  # non-minimal integer
        bytes.fromhex("0281010100"),  # non-minimal length
        bytes.fromhex("0280"),  # indefinite length
        bytes.fromhex("0201ff"),  # negative
    ],
)
def test_der_rejects_malformed(data):
    with pytest.raises(asn1.ASN1Error):
        asn1.decode_integer(asn1.decode_single(data, asn1.INTEGER))


def test_pem_round_trip_and_errors():
    der = os.urandom(200)
    encoded = pem.encode("PUBLIC KEY", der)
    assert all(len(line) <= 64 for line in encoded.splitlines())
    assert pem.decode(encoded) == ("PUBLIC KEY", der)
    with pytest.raises(pem.PEMError):
        pem.decode(encoded.replace(b"END PUBLIC", b"END PRIVATE"))
    with pytest.raises(pem.PEMError):
        pem.decode(b"-----BEGIN X-----\n!!!!\n-----END X-----\n")


# --- Bitsliced AES-CTR ----------------------------------------------------------


def _reference_keystream(cipher, prefix, ctr0, n):
    return b"".join(
        cipher.encrypt_int(prefix | ((ctr0 + i) & 0xFFFFFFFF)).to_bytes(16, "big")
        for i in range(n)
    )


@pytest.mark.parametrize("key_len", [16, 24, 32])
@pytest.mark.parametrize(
    "ctr0, n",
    [
        (0, 128), (2, 129), (255, 300), (2**16 - 5, 1000),
        (2**32 - 100, 300),  # 32-bit counter wraps inside the range
        (12345, 1),  # below the bitslice threshold (T-table path)
    ],
)
def test_bitsliced_keystream_matches_block_encryption(key_len, ctr0, n):
    from doccrypt.crypto.primitives import bitslice

    cipher = AES(os.urandom(key_len))
    prefix = int.from_bytes(os.urandom(12), "big") << 32
    expected = _reference_keystream(cipher, prefix, ctr0, n)
    assert cipher.ctr_keystream(prefix, ctr0, n) == expected
    assert bitslice.ctr_keystream(cipher._round_key_bytes, prefix, ctr0, n) == expected


def test_bitsliced_keystream_across_segments(monkeypatch):
    from doccrypt.crypto.primitives import bitslice

    monkeypatch.setattr(bitslice, "SEGMENT_BLOCKS", 200)
    cipher = AES(os.urandom(32))
    prefix = int.from_bytes(os.urandom(12), "big") << 32
    assert bitslice.ctr_keystream(cipher._round_key_bytes, prefix, 7, 650) == \
        _reference_keystream(cipher, prefix, 7, 650)


def test_bitsliced_sbox_circuit_all_inputs():
    from doccrypt.crypto.primitives.bitslice import _sbox

    ones = (1 << 256) - 1
    planes = [sum(((v >> b) & 1) << v for v in range(256)) for b in range(8)]
    out = _sbox(planes, ones)
    assert [sum(((out[b] >> k) & 1) << b for b in range(8)) for k in range(256)] == SBOX


@pytest.mark.parametrize("size", [100, 300_000])
def test_gcm_encrypt_overlapped_returns_side_result(size):
    from doccrypt.crypto.primitives.gcm import gcm_encrypt_overlapped

    key, nonce, data = os.urandom(32), os.urandom(12), os.urandom(size)
    with backend.use("bitsliced"):
        ciphertext, tag, side = gcm_encrypt_overlapped(key, nonce, data, b"aad", pow, 3, 5, 7)
        assert side == pow(3, 5, 7)
        assert (ciphertext, tag) == gcm_encrypt(key, nonce, data, b"aad", workers=1)
