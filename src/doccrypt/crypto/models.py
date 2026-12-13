"""Data models exchanged by cryptographic operations."""

from __future__ import annotations

from dataclasses import dataclass

#: The only package format version produced and accepted by this code.
PACKAGE_VERSION = 1


@dataclass(frozen=True, slots=True)
class EncryptedPackage:
    """Transport representation of an encrypted and signed document.

    Attributes:
        encrypted_key: AES key encrypted with the recipient's RSA public key.
        nonce: Unique AES-GCM nonce for this encryption operation.
        ciphertext: Encrypted document bytes, excluding the GCM tag.
        tag: AES-GCM authentication tag.
        signature: RSA-PSS signature over the original, unencrypted document.
        version: Package format version used for compatibility checks.
    """

    encrypted_key: bytes
    nonce: bytes
    ciphertext: bytes
    tag: bytes
    signature: bytes
    version: int = PACKAGE_VERSION
