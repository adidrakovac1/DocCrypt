"""RSA key generation and PEM import/export interfaces."""

from __future__ import annotations

from typing import Literal

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from doccrypt.crypto.errors import InvalidKeyError

RSAKey = RSAPrivateKey | RSAPublicKey

#: Smallest modulus accepted anywhere (generation, loading, use).
MIN_RSA_KEY_SIZE = 2048
#: Upper bound that keeps generation time and package size reasonable.
MAX_RSA_KEY_SIZE = 16384
#: Recommended size, used by default.
DEFAULT_RSA_KEY_SIZE = 3072
#: Standard public exponent.
RSA_PUBLIC_EXPONENT = 65537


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
    if not MIN_RSA_KEY_SIZE <= key_size <= MAX_RSA_KEY_SIZE:
        raise InvalidKeyError(
            f"key_size must be between {MIN_RSA_KEY_SIZE} and "
            f"{MAX_RSA_KEY_SIZE} bits, got {key_size}"
        )

    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=key_size,
    )
    return private_key, private_key.public_key()


def export_key_pem(key: RSAKey, password: bytes | None = None) -> bytes:
    """Serialize an RSA key in PEM format.

    Private keys are written as PKCS#8; with a password they are encrypted
    using the best available scheme. Public keys are written as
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
        encryption: serialization.KeySerializationEncryption
        if password is None:
            encryption = serialization.NoEncryption()
        else:
            encryption = serialization.BestAvailableEncryption(password)
        return key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )

    if isinstance(key, RSAPublicKey):
        if password is not None:
            raise InvalidKeyError("public keys cannot be password-protected")
        return key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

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
            is missing or wrong, the key is not RSA, it is too small, or it does
            not match ``key_type``.
    """
    if key_type not in ("private", "public"):
        raise InvalidKeyError("key_type must be 'private' or 'public'")
    if not isinstance(pem_data, bytes):
        raise InvalidKeyError("pem_data must be bytes")
    if password is not None and not isinstance(password, bytes):
        raise InvalidKeyError("password must be bytes")

    if key_type == "public":
        if password is not None:
            raise InvalidKeyError("public keys cannot be password-protected")
        try:
            key = serialization.load_pem_public_key(pem_data)
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise InvalidKeyError("could not parse public key PEM") from exc
    else:
        try:
            key = serialization.load_pem_private_key(pem_data, password=password)
        except TypeError as exc:
            # Raised when a password is missing for an encrypted key or given
            # for an unencrypted one.
            raise InvalidKeyError(
                "password does not match the private key's encryption state"
            ) from exc
        except (ValueError, UnsupportedAlgorithm) as exc:
            # The library does not distinguish a wrong password from corrupt
            # data, so neither do we.
            raise InvalidKeyError(
                "could not load private key PEM (corrupt data or wrong password)"
            ) from exc

    ensure_rsa_key(key, key_type)
    return key
