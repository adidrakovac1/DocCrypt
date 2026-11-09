"""Digital-signature interfaces for document authenticity."""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey


def sign_document(document: bytes, private_key: RSAPrivateKey) -> bytes:
    """Create an RSA-PSS/SHA-256 signature for the exact document bytes.

    Args:
        document: Original document contents; do not normalize or decode them.
        private_key: Trusted signing identity's RSA private key.

    Returns:
        Signature bytes to include in the encrypted package.

    Raises:
        ValueError: If the key is unsuitable for signing.
    """
    pass


def verify_signature(
    document: bytes,
    signature: bytes,
    public_key: RSAPublicKey,
) -> bool:
    """Verify an RSA-PSS/SHA-256 signature over the exact document bytes.

    Args:
        document: Decrypted original document contents.
        signature: Signature bytes produced by :func:`sign_document`.
        public_key: Authenticated public key belonging to the claimed sender.

    Returns:
        ``True`` only when the signature is valid; malformed or invalid
        signatures should return ``False``.
    """
    pass

