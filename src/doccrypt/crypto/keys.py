"""RSA key generation and PEM import/export, implemented without crypto libraries.

Formats (interoperable with OpenSSL and other tools):

* public key:  SubjectPublicKeyInfo (RFC 5280), PEM label ``PUBLIC KEY``;
* private key: PKCS#8 PrivateKeyInfo (RFC 5208), PEM label ``PRIVATE KEY``;
* password-protected private key: PKCS#8 EncryptedPrivateKeyInfo with PBES2
  (RFC 8018) = PBKDF2-HMAC-SHA256 + AES-256-CBC, label
  ``ENCRYPTED PRIVATE KEY``.

PKCS#1 ``RSA PUBLIC KEY`` / ``RSA PRIVATE KEY`` blocks are also accepted when
loading.
"""

from __future__ import annotations

import hashlib
import os
from typing import Literal

from doccrypt.crypto.errors import InvalidKeyError
from doccrypt.crypto.primitives import asn1, pem
from doccrypt.crypto.primitives import rsa as _rsa
from doccrypt.crypto.primitives.aes import cbc_decrypt, cbc_encrypt
from doccrypt.crypto.primitives.rsa import RSAPrivateKey, RSAPublicKey

RSAKey = RSAPrivateKey | RSAPublicKey

#: Smallest modulus accepted anywhere (generation, loading, use).
MIN_RSA_KEY_SIZE = 2048
#: Upper bound that keeps generation time and package size reasonable.
MAX_RSA_KEY_SIZE = 16384
#: Recommended size, used by default.
DEFAULT_RSA_KEY_SIZE = 3072
#: Standard public exponent.
RSA_PUBLIC_EXPONENT = _rsa.PUBLIC_EXPONENT

#: PBKDF2 iterations for new encrypted keys (OWASP 2023 for PBKDF2-HMAC-SHA256).
PBKDF2_ITERATIONS = 600_000
#: Refuse encrypted keys asking for more work than this (denial of service).
MAX_PBKDF2_ITERATIONS = 10_000_000

_OID_RSA = "1.2.840.113549.1.1.1"
_OID_PBES2 = "1.2.840.113549.1.5.13"
_OID_PBKDF2 = "1.2.840.113549.1.5.12"
_OID_HMAC_SHA256 = "1.2.840.113549.2.9"
_OID_AES256_CBC = "2.16.840.1.101.3.4.1.42"


def ensure_rsa_key(key: object, key_type: Literal["private", "public"]) -> None:
    """Check that ``key`` is an RSA key of the requested kind and strength.

    Raises:
        InvalidKeyError: If the type does not match or the modulus is too small.
    """
    expected = RSAPrivateKey if key_type == "private" else RSAPublicKey
    if not isinstance(key, expected):
        raise InvalidKeyError(
            f"expected an RSA {key_type} key, got {type(key).__name__}"
        )
    if key.key_size < MIN_RSA_KEY_SIZE:
        raise InvalidKeyError(
            f"RSA key size {key.key_size} is below the minimum of "
            f"{MIN_RSA_KEY_SIZE} bits"
        )


def generate_rsa_keypair(
    key_size: int = DEFAULT_RSA_KEY_SIZE,
) -> tuple[RSAPrivateKey, RSAPublicKey]:
    """Generate an RSA key pair suitable for key wrapping and signatures.

    Args:
        key_size: RSA modulus size in bits. Production use should use at least
            3072 bits; sizes below 2048 bits are rejected.

    Returns:
        A tuple containing the private key first and corresponding public key
        second.

    Raises:
        InvalidKeyError: (a ``ValueError``) If the requested key size is not
            supported or secure enough.
    """
    if isinstance(key_size, bool) or not isinstance(key_size, int):
        raise InvalidKeyError("key_size must be an integer")
    if not MIN_RSA_KEY_SIZE <= key_size <= MAX_RSA_KEY_SIZE or key_size % 2:
        raise InvalidKeyError(
            f"key_size must be an even number between {MIN_RSA_KEY_SIZE} and "
            f"{MAX_RSA_KEY_SIZE} bits, got {key_size}"
        )
    private_key = _rsa.generate_private_key(key_size, RSA_PUBLIC_EXPONENT)
    return private_key, private_key.public_key()


# --- DER structures ------------------------------------------------------------


def _algorithm_rsa() -> bytes:
    return asn1.encode_sequence(asn1.encode_oid(_OID_RSA), asn1.encode_null())


def _pkcs1_public(key: RSAPublicKey) -> bytes:
    return asn1.encode_sequence(asn1.encode_integer(key.n), asn1.encode_integer(key.e))


def _pkcs1_private(key: RSAPrivateKey) -> bytes:
    return asn1.encode_sequence(*(
        asn1.encode_integer(v)
        for v in (0, key.n, key.e, key.d, key.p, key.q, key.dp, key.dq, key.qinv)
    ))


def _spki(key: RSAPublicKey) -> bytes:
    return asn1.encode_sequence(_algorithm_rsa(), asn1.encode_bit_string(_pkcs1_public(key)))


def _pkcs8(key: RSAPrivateKey) -> bytes:
    return asn1.encode_sequence(
        asn1.encode_integer(0), _algorithm_rsa(), asn1.encode_octet_string(_pkcs1_private(key))
    )


def _check_rsa_algorithm(der: bytes) -> None:
    items = asn1.decode_sequence(der)
    if not items or items[0][0] != asn1.OID:
        raise asn1.ASN1Error("invalid AlgorithmIdentifier")
    oid = asn1.decode_oid(items[0][1])
    if oid != _OID_RSA:
        raise InvalidKeyError(f"not an RSA key (algorithm {oid})")
    if len(items) > 2 or (len(items) == 2 and items[1] != (asn1.NULL, b"")):
        raise asn1.ASN1Error("unexpected RSA algorithm parameters")


def _parse_pkcs1_public(der: bytes) -> RSAPublicKey:
    items = asn1.decode_sequence(der)
    if len(items) != 2 or any(tag != asn1.INTEGER for tag, _ in items):
        raise asn1.ASN1Error("invalid RSAPublicKey")
    key = RSAPublicKey(*(asn1.decode_integer(v) for _, v in items))
    _rsa.check_public_key(key)
    return key


def _parse_pkcs1_private(der: bytes) -> RSAPrivateKey:
    items = asn1.decode_sequence(der)
    if len(items) != 9 or any(tag != asn1.INTEGER for tag, _ in items):
        raise asn1.ASN1Error("invalid RSAPrivateKey (multi-prime keys are not supported)")
    version, *numbers = (asn1.decode_integer(v) for _, v in items)
    if version != 0:
        raise asn1.ASN1Error("unsupported RSAPrivateKey version")
    key = RSAPrivateKey(*numbers)
    _rsa.check_private_key(key)
    return key


def _parse_spki(der: bytes) -> RSAPublicKey:
    raw = asn1.decode_sequence_raw(der)
    if len(raw) != 2:
        raise asn1.ASN1Error("invalid SubjectPublicKeyInfo")
    _check_rsa_algorithm(raw[0])
    return _parse_pkcs1_public(asn1.decode_bit_string(asn1.decode_single(raw[1], asn1.BIT_STRING)))


def _parse_pkcs8(der: bytes) -> RSAPrivateKey:
    raw = asn1.decode_sequence_raw(der)
    if len(raw) < 3:
        raise asn1.ASN1Error("invalid PrivateKeyInfo")
    if asn1.decode_integer(asn1.decode_single(raw[0], asn1.INTEGER)) not in (0, 1):
        raise asn1.ASN1Error("unsupported PrivateKeyInfo version")
    _check_rsa_algorithm(raw[1])
    return _parse_pkcs1_private(asn1.decode_single(raw[2], asn1.OCTET_STRING))


# --- PBES2 (password-based encryption of PKCS#8) ----------------------------------


def _pbes2_encrypt(plaintext: bytes, password: bytes) -> bytes:
    salt, iv = os.urandom(16), os.urandom(16)
    key = hashlib.pbkdf2_hmac("sha256", password, salt, PBKDF2_ITERATIONS, 32)
    params = asn1.encode_sequence(
        asn1.encode_sequence(
            asn1.encode_oid(_OID_PBKDF2),
            asn1.encode_sequence(
                asn1.encode_octet_string(salt),
                asn1.encode_integer(PBKDF2_ITERATIONS),
                asn1.encode_sequence(asn1.encode_oid(_OID_HMAC_SHA256), asn1.encode_null()),
            ),
        ),
        asn1.encode_sequence(asn1.encode_oid(_OID_AES256_CBC), asn1.encode_octet_string(iv)),
    )
    algorithm = asn1.encode_sequence(asn1.encode_oid(_OID_PBES2), params)
    return asn1.encode_sequence(
        algorithm, asn1.encode_octet_string(cbc_encrypt(key, iv, plaintext))
    )


def _expect_oid(item: tuple[int, bytes], oid: str, what: str) -> None:
    """``item`` is a decoded ``(tag, value)`` pair that must be the given OID."""
    if item[0] != asn1.OID or asn1.decode_oid(item[1]) != oid:
        raise InvalidKeyError(f"unsupported {what}")


def _algorithm(der: bytes, oid: str, what: str) -> bytes:
    """Check an AlgorithmIdentifier's OID and return its raw parameters TLV."""
    items = asn1.decode_sequence_raw(der)
    if len(items) != 2:
        raise asn1.ASN1Error(f"invalid {what} AlgorithmIdentifier")
    _expect_oid(asn1.read_tlv(items[0])[:2], oid, what)
    return items[1]


def _pbes2_decrypt(der: bytes, password: bytes) -> bytes:
    """Decrypt EncryptedPrivateKeyInfo; only PBKDF2-HMAC-SHA256 + AES-256-CBC."""
    raw = asn1.decode_sequence_raw(der)
    if len(raw) != 2:
        raise asn1.ASN1Error("invalid EncryptedPrivateKeyInfo")
    pbes2_params = _algorithm(raw[0], _OID_PBES2, "key encryption scheme (only PBES2 is supported)")
    parts = asn1.decode_sequence_raw(pbes2_params)
    if len(parts) != 2:
        raise asn1.ASN1Error("invalid PBES2 parameters")
    kdf_raw, cipher_raw = parts

    kdf_params_raw = _algorithm(kdf_raw, _OID_PBKDF2, "key derivation function (only PBKDF2 is supported)")
    kdf_params = asn1.decode_sequence(kdf_params_raw)
    if len(kdf_params) < 2 or kdf_params[0][0] != asn1.OCTET_STRING or kdf_params[1][0] != asn1.INTEGER:
        raise asn1.ASN1Error("invalid PBKDF2 parameters")
    salt = kdf_params[0][1]
    iterations = asn1.decode_integer(kdf_params[1][1])
    rest = kdf_params[2:]
    if rest and rest[0][0] == asn1.INTEGER:  # optional keyLength
        if asn1.decode_integer(rest[0][1]) != 32:
            raise InvalidKeyError("unsupported PBKDF2 key length")
        rest = rest[1:]
    if len(rest) != 1 or rest[0][0] != asn1.SEQUENCE:
        raise InvalidKeyError("unsupported PBKDF2 PRF (only HMAC-SHA256 is supported)")
    prf = asn1.decode_sequence(asn1.tlv(asn1.SEQUENCE, rest[0][1]))
    _expect_oid(prf[0], _OID_HMAC_SHA256, "PBKDF2 PRF (only HMAC-SHA256 is supported)")
    if not 1 <= iterations <= MAX_PBKDF2_ITERATIONS:
        raise InvalidKeyError("PBKDF2 iteration count out of range")

    cipher = asn1.decode_sequence(cipher_raw)
    _expect_oid(cipher[0], _OID_AES256_CBC, "cipher (only AES-256-CBC is supported)")
    if len(cipher) != 2 or cipher[1][0] != asn1.OCTET_STRING or len(cipher[1][1]) != 16:
        raise asn1.ASN1Error("invalid AES-CBC IV")
    iv = cipher[1][1]

    key = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, 32)
    ciphertext = asn1.decode_single(raw[1], asn1.OCTET_STRING)
    return cbc_decrypt(key, iv, ciphertext)


# --- Public API ------------------------------------------------------------------


def export_key_pem(key: RSAKey, password: bytes | None = None) -> bytes:
    """Serialize an RSA key in PEM format.

    Private keys are written as PKCS#8; with a password they are encrypted
    with PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC). Public keys are written as
    SubjectPublicKeyInfo.

    Args:
        key: RSA private or public key to serialize.
        password: Optional password used to encrypt private-key PEM output.
            Passing a password together with a public key is an error.

    Returns:
        PEM-encoded key bytes.

    Raises:
        InvalidKeyError: (a ``ValueError``) If password usage is incompatible
            with the key or the key cannot be serialized.
    """
    if password is not None:
        if not isinstance(password, bytes):
            raise InvalidKeyError("password must be bytes")
        if not password:
            raise InvalidKeyError("password must not be empty")

    if isinstance(key, RSAPrivateKey):
        der = _pkcs8(key)
        if password is None:
            return pem.encode("PRIVATE KEY", der)
        return pem.encode("ENCRYPTED PRIVATE KEY", _pbes2_encrypt(der, password))

    if isinstance(key, RSAPublicKey):
        if password is not None:
            raise InvalidKeyError("public keys cannot be password-protected")
        return pem.encode("PUBLIC KEY", _spki(key))

    raise InvalidKeyError(f"expected an RSA key, got {type(key).__name__}")


def load_key_pem(
    pem_data: bytes,
    key_type: Literal["private", "public"],
    password: bytes | None = None,
) -> RSAKey:
    """Load an RSA key from PEM bytes and ensure it has the requested type.

    Args:
        pem_data: PEM-encoded RSA key data.
        key_type: Expected key kind, either ``"private"`` or ``"public"``.
        password: Password for an encrypted private-key PEM, if applicable.

    Returns:
        The loaded RSA private or public key.

    Raises:
        InvalidKeyError: (a ``ValueError``) If PEM parsing fails, the password
            is missing or wrong, the key is not RSA, it is too small, its
            numbers are inconsistent, or it does not match ``key_type``.
    """
    if key_type not in ("private", "public"):
        raise InvalidKeyError("key_type must be 'private' or 'public'")
    if not isinstance(pem_data, bytes):
        raise InvalidKeyError("pem_data must be bytes")
    if password is not None and not isinstance(password, bytes):
        raise InvalidKeyError("password must be bytes")
    if key_type == "public" and password is not None:
        raise InvalidKeyError("public keys cannot be password-protected")

    try:
        label, der = pem.decode(pem_data)
    except pem.PEMError as exc:
        raise InvalidKeyError(f"could not parse PEM: {exc}") from exc

    public_labels = {"PUBLIC KEY", "RSA PUBLIC KEY"}
    private_labels = {"PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"}
    if label not in public_labels | private_labels:
        raise InvalidKeyError(f"unsupported PEM type '{label}'")
    if (key_type == "public") != (label in public_labels):
        raise InvalidKeyError(f"expected an RSA {key_type} key, got PEM type '{label}'")

    if label == "ENCRYPTED PRIVATE KEY":
        if password is None:
            raise InvalidKeyError("password does not match the private key's encryption state")
        try:
            der = _pbes2_decrypt(der, password)
        except ValueError as exc:
            if isinstance(exc, InvalidKeyError):
                raise
            raise InvalidKeyError(
                "could not load private key PEM (corrupt data or wrong password)"
            ) from exc
    elif key_type == "private" and password is not None:
        raise InvalidKeyError("password does not match the private key's encryption state")

    parsers = {
        "PUBLIC KEY": _parse_spki,
        "RSA PUBLIC KEY": _parse_pkcs1_public,
        "PRIVATE KEY": _parse_pkcs8,
        "ENCRYPTED PRIVATE KEY": _parse_pkcs8,
        "RSA PRIVATE KEY": _parse_pkcs1_private,
    }
    try:
        key = parsers[label](der)
    except InvalidKeyError:
        raise
    except ValueError as exc:
        what = "corrupt data or wrong password" if label == "ENCRYPTED PRIVATE KEY" else exc
        raise InvalidKeyError(f"could not load {key_type} key: {what}") from exc

    ensure_rsa_key(key, key_type)
    return key
