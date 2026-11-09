"""AES-GCM document encryption with RSA-OAEP key wrapping."""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from doccrypt.crypto.models import EncryptedPackage


def encrypt_document_hybrid(
    document: bytes,
    recipient_public_key: RSAPublicKey,
    sender_private_key: RSAPrivateKey,
) -> EncryptedPackage:
    """Sign and encrypt a document for a recipient.

    Args:
        document: Original document bytes to protect.
        recipient_public_key: Recipient's RSA public key used with OAEP/SHA-256
            to wrap a fresh AES-256 key.
        sender_private_key: Sender's RSA private key used with PSS/SHA-256 to
            sign the original document bytes.

    Returns:
        An :class:`EncryptedPackage` containing the wrapped AES key, AES-GCM
        nonce, ciphertext, authentication tag, signature, and format version.

    Raises:
        ValueError: If the keys are unsuitable or encryption cannot be
            completed.
    """
    pass


def decrypt_document_hybrid(
    package: EncryptedPackage,
    recipient_private_key: RSAPrivateKey,
    sender_public_key: RSAPublicKey,
) -> bytes:
    """Authenticate and decrypt a package addressed to the recipient.

    Args:
        package: Package produced by :func:`encrypt_document_hybrid`.
        recipient_private_key: Recipient's RSA private key used to unwrap the
            AES key.
        sender_public_key: Authenticated sender's RSA public key used to verify
            the signature.

    Returns:
        Original document bytes, but only after AES-GCM authentication and
        signature verification both succeed.

    Raises:
        ValueError: If the package version or structure is invalid.
        InvalidSignature: If the sender signature is invalid. AES-GCM
            authentication failures should also be propagated as decryption
            failures, not converted into successful output.
    """
    pass

