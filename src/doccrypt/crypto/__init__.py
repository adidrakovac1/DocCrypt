"""Cryptographic interfaces for keys, signatures, and hybrid encryption."""

from doccrypt.crypto.errors import (
    DecryptionError,
    DocCryptError,
    InvalidKeyError,
    MalformedPackageError,
    SignatureVerificationError,
    UnsupportedVersionError,
)
from doccrypt.crypto.hybrid import decrypt_document_hybrid, encrypt_document_hybrid
from doccrypt.crypto.keys import export_key_pem, generate_rsa_keypair, load_key_pem
from doccrypt.crypto.models import PACKAGE_VERSION, EncryptedPackage
from doccrypt.crypto.signatures import sign_document, verify_signature

__all__ = [
    "PACKAGE_VERSION",
    "DecryptionError",
    "DocCryptError",
    "EncryptedPackage",
    "InvalidKeyError",
    "MalformedPackageError",
    "SignatureVerificationError",
    "UnsupportedVersionError",
    "decrypt_document_hybrid",
    "encrypt_document_hybrid",
    "export_key_pem",
    "generate_rsa_keypair",
    "load_key_pem",
    "sign_document",
    "verify_signature",
]
