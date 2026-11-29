"""AES-GCM document encryption with RSA-OAEP key wrapping.

Package format version 1:

* a fresh 256-bit AES key and 96-bit nonce per document;
* AES-256-GCM over the document, with a 128-bit tag stored separately;
* the AES key wrapped with RSA-OAEP (SHA-256, MGF1-SHA-256) for the recipient;
* an RSA-PSS/SHA-256 signature by the sender over the original document bytes;
* the format version and algorithm suite bound into AES-GCM as associated
  data, so changing the ``version`` field (or reinterpreting the package under
  another suite) fails authentication.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from doccrypt.crypto.errors import (
    DecryptionError,
    MalformedPackageError,
    SignatureVerificationError,
    UnsupportedVersionError,
)
from doccrypt.crypto.keys import ensure_rsa_key
from doccrypt.crypto.models import PACKAGE_VERSION, EncryptedPackage
from doccrypt.crypto.signatures import sign_document, verify_signature

AES_KEY_SIZE = 32  # bytes -> AES-256
NONCE_SIZE = 12  # bytes -> 96-bit GCM nonce
TAG_SIZE = 16  # bytes -> 128-bit GCM tag

ALGORITHM_SUITE = "AES-256-GCM+RSA-OAEP-SHA256+RSA-PSS-SHA256"

_BYTE_FIELDS = ("encrypted_key", "nonce", "ciphertext", "tag", "signature")
_DECRYPTION_FAILED = "package could not be decrypted or authenticated"


def _associated_data(version: int) -> bytes:
    return f"doccrypt/v{version}/{ALGORITHM_SUITE}".encode("ascii")


def _oaep_padding() -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def encrypt_document_hybrid(
    document: bytes,
    recipient_public_key: RSAPublicKey,
    sender_private_key: RSAPrivateKey,
) -> EncryptedPackage:
    """Sign and encrypt a document for a recipient.

    Args:
        document: Original document bytes to protect. May be empty.
        recipient_public_key: Recipient's RSA public key used with OAEP/SHA-256
            to wrap a fresh AES-256 key.
        sender_private_key: Sender's RSA private key used with PSS/SHA-256 to
            sign the original document bytes.

    Returns:
        An :class:`EncryptedPackage` containing the wrapped AES key, AES-GCM
        nonce, ciphertext, authentication tag, signature, and format version.

    Raises:
        InvalidKeyError: (a ``ValueError``) If the keys are unsuitable.
        TypeError: If ``document`` is not bytes.
    """
    if not isinstance(document, bytes):
        raise TypeError("document must be bytes")
    ensure_rsa_key(recipient_public_key, "public")
    ensure_rsa_key(sender_private_key, "private")

    signature = sign_document(document, sender_private_key)

    aes_key = AESGCM.generate_key(bit_length=AES_KEY_SIZE * 8)
    nonce = os.urandom(NONCE_SIZE)
    sealed = AESGCM(aes_key).encrypt(
        nonce, document, _associated_data(PACKAGE_VERSION)
    )
    ciphertext, tag = sealed[:-TAG_SIZE], sealed[-TAG_SIZE:]

    encrypted_key = recipient_public_key.encrypt(aes_key, _oaep_padding())

    return EncryptedPackage(
        encrypted_key=encrypted_key,
        nonce=nonce,
        ciphertext=ciphertext,
        tag=tag,
        signature=signature,
        version=PACKAGE_VERSION,
    )


def _validate_package(
    package: EncryptedPackage,
    recipient_private_key: RSAPrivateKey,
    sender_public_key: RSAPublicKey,
) -> None:
    if not isinstance(package, EncryptedPackage):
        raise MalformedPackageError(
            f"expected an EncryptedPackage, got {type(package).__name__}"
        )

    version = package.version
    if isinstance(version, bool) or not isinstance(version, int):
        raise MalformedPackageError("package version must be an integer")
    if version != PACKAGE_VERSION:
        raise UnsupportedVersionError(
            f"unsupported package version {version}; expected {PACKAGE_VERSION}"
        )

    for name in _BYTE_FIELDS:
        if not isinstance(getattr(package, name), bytes):
            raise MalformedPackageError(f"package field '{name}' must be bytes")

    expected_lengths = {
        "nonce": NONCE_SIZE,
        "tag": TAG_SIZE,
        "encrypted_key": recipient_private_key.key_size // 8,
        "signature": sender_public_key.key_size // 8,
    }
    for name, expected in expected_lengths.items():
        actual = len(getattr(package, name))
        if actual != expected:
            raise MalformedPackageError(
                f"package field '{name}' has length {actual}, expected {expected}"
            )


def decrypt_document_hybrid(
    package: EncryptedPackage,
    recipient_private_key: RSAPrivateKey,
    sender_public_key: RSAPublicKey,
) -> bytes:
    """Authenticate and decrypt a package addressed to the recipient.

    Nothing is returned unless every check passes: structure and version,
    AES key unwrapping, AES-GCM authentication, and the sender's signature.

    Args:
        package: Package produced by :func:`encrypt_document_hybrid`.
        recipient_private_key: Recipient's RSA private key used to unwrap the
            AES key.
        sender_public_key: Authenticated sender's RSA public key used to verify
            the signature.

    Returns:
        Original document bytes.

    Raises:
        InvalidKeyError: (a ``ValueError``) If a supplied key is unsuitable.
        UnsupportedVersionError: (a ``ValueError``) For an unknown version.
        MalformedPackageError: (a ``ValueError``) For missing, mistyped, or
            wrongly sized fields.
        DecryptionError: If the AES key cannot be unwrapped (e.g. wrong
            recipient) or AES-GCM authentication fails (tampered ciphertext,
            tag, nonce, or associated data).
        SignatureVerificationError: (an ``InvalidSignature``) If the signature
            does not verify under ``sender_public_key``.
    """
    ensure_rsa_key(recipient_private_key, "private")
    ensure_rsa_key(sender_public_key, "public")
    _validate_package(package, recipient_private_key, sender_public_key)

    try:
        aes_key = recipient_private_key.decrypt(
            package.encrypted_key, _oaep_padding()
        )
    except ValueError:
        raise DecryptionError(_DECRYPTION_FAILED) from None
    if len(aes_key) != AES_KEY_SIZE:
        raise DecryptionError(_DECRYPTION_FAILED)

    try:
        document = AESGCM(aes_key).decrypt(
            package.nonce,
            package.ciphertext + package.tag,
            _associated_data(package.version),
        )
    except InvalidTag:
        raise DecryptionError(_DECRYPTION_FAILED) from None

    if not verify_signature(document, package.signature, sender_public_key):
        raise SignatureVerificationError(
            "document signature is not valid for the given sender key"
        )

    return document
