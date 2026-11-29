"""JSON-compatible conversion interfaces for encrypted packages.

Transport format (version 1)::

    {
      "format": "doccrypt-package",
      "version": 1,
      "algorithms": {
        "encryption": "AES-256-GCM",
        "key_wrap": "RSA-OAEP-SHA256",
        "signature": "RSA-PSS-SHA256"
      },
      "encrypted_key": "<base64>",
      "nonce": "<base64>",
      "ciphertext": "<base64>",
      "tag": "<base64>",
      "signature": "<base64>"
    }

Binary fields use standard Base64 with padding. Reading is strict: unknown or
missing keys, unknown algorithms, other versions, and invalid Base64 are all
rejected instead of being guessed or ignored.
"""

from __future__ import annotations

import base64
import binascii
from typing import Any

from doccrypt.crypto.errors import MalformedPackageError, UnsupportedVersionError
from doccrypt.crypto.hybrid import NONCE_SIZE, TAG_SIZE
from doccrypt.crypto.models import PACKAGE_VERSION, EncryptedPackage

FORMAT_NAME = "doccrypt-package"

ALGORITHMS: dict[str, str] = {
    "encryption": "AES-256-GCM",
    "key_wrap": "RSA-OAEP-SHA256",
    "signature": "RSA-PSS-SHA256",
}

BINARY_FIELDS = ("encrypted_key", "nonce", "ciphertext", "tag", "signature")
_FIXED_LENGTHS = {"nonce": NONCE_SIZE, "tag": TAG_SIZE}
_ALL_FIELDS = frozenset({"format", "version", "algorithms", *BINARY_FIELDS})


def package_to_dict(package: EncryptedPackage) -> dict[str, Any]:
    """Convert a package to a JSON-compatible mapping.

    Args:
        package: Package whose byte fields should be Base64-encoded.

    Returns:
        Mapping with explicit format, version and algorithm metadata, and
        Base64-encoded binary fields.

    Raises:
        MalformedPackageError: (a ``ValueError``) If ``package`` is not an
            :class:`EncryptedPackage` or a field has the wrong type.
        UnsupportedVersionError: If the package version is not supported.
    """
    if not isinstance(package, EncryptedPackage):
        raise MalformedPackageError(
            f"expected an EncryptedPackage, got {type(package).__name__}"
        )
    _check_version(package.version)

    data: dict[str, Any] = {
        "format": FORMAT_NAME,
        "version": package.version,
        "algorithms": dict(ALGORITHMS),
    }
    for name in BINARY_FIELDS:
        value = getattr(package, name)
        if not isinstance(value, bytes):
            raise MalformedPackageError(f"package field '{name}' must be bytes")
        data[name] = base64.b64encode(value).decode("ascii")
    return data


def package_from_dict(data: dict[str, Any]) -> EncryptedPackage:
    """Validate a JSON-compatible mapping and reconstruct a package.

    Args:
        data: Mapping produced by :func:`package_to_dict`.

    Returns:
        A validated encrypted package.

    Raises:
        MalformedPackageError: (a ``ValueError``) If the mapping has missing or
            unknown keys, wrong types, unknown algorithms, invalid Base64, or
            wrongly sized nonce/tag.
        UnsupportedVersionError: (a ``ValueError``) If the version is not
            supported.
    """
    if not isinstance(data, dict):
        raise MalformedPackageError(
            f"package data must be an object, got {type(data).__name__}"
        )

    keys = set(data)
    missing = _ALL_FIELDS - keys
    if missing:
        raise MalformedPackageError(f"missing fields: {', '.join(sorted(missing))}")
    unknown = keys - _ALL_FIELDS
    if unknown:
        raise MalformedPackageError(
            f"unknown fields: {', '.join(sorted(map(str, unknown)))}"
        )

    if data["format"] != FORMAT_NAME:
        raise MalformedPackageError(f"not a {FORMAT_NAME} document")
    _check_version(data["version"])
    if data["algorithms"] != ALGORITHMS:
        raise MalformedPackageError(
            f"unsupported algorithms {data['algorithms']!r}; expected {ALGORITHMS!r}"
        )

    fields = {name: _decode_base64(name, data[name]) for name in BINARY_FIELDS}
    for name, expected in _FIXED_LENGTHS.items():
        if len(fields[name]) != expected:
            raise MalformedPackageError(
                f"field '{name}' has length {len(fields[name])}, expected {expected}"
            )

    return EncryptedPackage(version=data["version"], **fields)


def _check_version(version: object) -> None:
    if isinstance(version, bool) or not isinstance(version, int):
        raise MalformedPackageError("package version must be an integer")
    if version != PACKAGE_VERSION:
        raise UnsupportedVersionError(
            f"unsupported package version {version}; expected {PACKAGE_VERSION}"
        )


def _decode_base64(name: str, value: object) -> bytes:
    if not isinstance(value, str):
        raise MalformedPackageError(f"field '{name}' must be a Base64 string")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise MalformedPackageError(f"field '{name}' is not valid Base64") from exc
