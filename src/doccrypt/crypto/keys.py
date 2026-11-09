"""RSA key generation and PEM import/export interfaces."""

from __future__ import annotations

from typing import Literal

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

RSAKey = RSAPrivateKey | RSAPublicKey


def generate_rsa_keypair(
    key_size: int = 3072,
) -> tuple[RSAPrivateKey, RSAPublicKey]:
    """Generate an RSA key pair suitable for key wrapping and signatures.

    Args:
        key_size: RSA modulus size in bits. Production use should use at least
            3072 bits; the implementation should reject insecure sizes.

    Returns:
        A tuple containing the private key first and corresponding public key
        second.

    Raises:
        ValueError: If the requested key size is not supported or secure enough.
    """
    pass


def export_key_pem(key: RSAKey, password: bytes | None = None) -> bytes:
    """Serialize an RSA key in PEM format.

    Args:
        key: RSA private or public key to serialize.
        password: Optional password used to encrypt private-key PEM output.
            Public keys are exported without password encryption.

    Returns:
        PEM-encoded key bytes.

    Raises:
        ValueError: If password usage is incompatible with the key or the key
            cannot be serialized.
    """
    pass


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
        ValueError: If PEM parsing fails or the loaded key does not match
            ``key_type``.
    """
    pass

