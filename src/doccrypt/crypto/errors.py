"""Exception hierarchy shared by all cryptographic operations.

Every error raised deliberately by :mod:`doccrypt.crypto` derives from
:class:`DocCryptError`, so callers can catch a single base class. The
key, package and version errors also inherit from ``ValueError`` so that code
catching the standard exception keeps working.
"""

from __future__ import annotations


class DocCryptError(Exception):
    """Base class for all DocCrypt cryptographic failures."""


class InvalidKeyError(DocCryptError, ValueError):
    """A key is malformed, of the wrong type, too weak, or wrongly protected."""


class MalformedPackageError(DocCryptError, ValueError):
    """An encrypted package has missing, mistyped, or wrongly sized fields."""


class UnsupportedVersionError(MalformedPackageError):
    """An encrypted package uses a format version this code does not support."""


class DecryptionError(DocCryptError):
    """The AES key could not be unwrapped or AES-GCM authentication failed.

    Both cases are reported with the same class and message on purpose, so a
    caller (or attacker) cannot tell which stage rejected the package.
    """


class SignatureVerificationError(DocCryptError):
    """The decrypted document's signature does not match the sender's key."""
