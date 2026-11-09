"""Filesystem interfaces for source documents and encrypted packages."""

from __future__ import annotations

from pathlib import Path

from doccrypt.crypto.models import EncryptedPackage


def read_document(path: Path) -> bytes:
    """Read a document as raw bytes without modifying its contents.

    Args:
        path: Input document path.

    Returns:
        The complete document contents.

    Raises:
        OSError: If the path cannot be read.
    """
    pass


def write_document(path: Path, contents: bytes) -> None:
    """Write document bytes to the requested destination.

    Args:
        path: Destination path. The implementation should avoid partial output
            where practical, for example by writing to a temporary file first.
        contents: Decrypted document bytes.

    Raises:
        OSError: If the destination cannot be written.
    """
    pass


def save_package(path: Path, package: EncryptedPackage) -> None:
    """Serialize and save an encrypted package to disk.

    Args:
        path: Destination path for the transport representation.
        package: Package to serialize; binary fields should be Base64 encoded.

    Raises:
        OSError: If the destination cannot be written.
        ValueError: If the package cannot be serialized.
    """
    pass


def load_package(path: Path) -> EncryptedPackage:
    """Load and validate a serialized encrypted package.

    Args:
        path: Source path of a package saved by :func:`save_package`.

    Returns:
        Reconstructed package after validating required fields and encoding.

    Raises:
        OSError: If the source cannot be read.
        ValueError: If the package data is malformed or unsupported.
    """
    pass

