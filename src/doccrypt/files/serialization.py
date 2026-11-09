"""JSON-compatible conversion interfaces for encrypted packages."""

from __future__ import annotations

from typing import Any

from doccrypt.crypto.models import EncryptedPackage


def package_to_dict(package: EncryptedPackage) -> dict[str, Any]:
    """Convert a package to a JSON-compatible mapping.

    Args:
        package: Package whose byte fields should be Base64-encoded.

    Returns:
        Mapping with explicit version/algorithm metadata and encoded binary
        fields.
    """
    pass


def package_from_dict(data: dict[str, Any]) -> EncryptedPackage:
    """Validate a JSON-compatible mapping and reconstruct a package.

    Args:
        data: Mapping produced by :func:`package_to_dict`.

    Returns:
        A validated encrypted package.

    Raises:
        ValueError: If required fields, types, version, or Base64 encodings are
            invalid.
    """
    pass

