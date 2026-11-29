"""Digital-signature interfaces for document authenticity."""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from doccrypt.crypto.keys import ensure_rsa_key


def _pss_padding() -> padding.PSS:
    # A fixed salt length (equal to the digest size) is the common, interoperable
    # choice and lets verification be strict about it.
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.DIGEST_LENGTH,
    )


def sign_document(document: bytes, private_key: RSAPrivateKey) -> bytes:
    """Create an RSA-PSS/SHA-256 signature for the exact document bytes.

    Args:
        document: Original document contents; do not normalize or decode them.
        private_key: Trusted signing identity's RSA private key.

    Returns:
        Signature bytes to include in the encrypted package.

    Raises:
        InvalidKeyError: (a ``ValueError``) If the key is unsuitable for
            signing.
        TypeError: If ``document`` is not bytes.
    """
    if not isinstance(document, bytes):
        raise TypeError("document must be bytes")
    ensure_rsa_key(private_key, "private")
    return private_key.sign(document, _pss_padding(), hashes.SHA256())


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
        signatures return ``False``.

    Raises:
        InvalidKeyError: (a ``ValueError``) If ``public_key`` is not a usable
            RSA public key. A bad key is a caller error, not a bad signature.
    """
    ensure_rsa_key(public_key, "public")
    if not isinstance(document, bytes) or not isinstance(signature, bytes):
        return False
    try:
        public_key.verify(signature, document, _pss_padding(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True
