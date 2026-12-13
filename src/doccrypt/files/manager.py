"""Filesystem interfaces for source documents and encrypted packages.

All writes are atomic: data goes to a temporary file in the destination
directory, is flushed to disk, and only then appears under the final name. A
failed write therefore never leaves a partial file behind. Existing files are
not replaced unless the caller passes ``overwrite=True``. New files are created
with owner-only permissions (``0o600`` on POSIX) because they may hold
decrypted documents.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from doccrypt.crypto.errors import MalformedPackageError
from doccrypt.crypto.models import EncryptedPackage
from doccrypt.files.serialization import package_from_dict, package_to_dict

#: Packages larger than this are refused before parsing (256 MiB).
MAX_PACKAGE_FILE_SIZE = 256 * 1024 * 1024


def read_document(path: Path) -> bytes:
    """Read a document as raw bytes without modifying its contents.

    Args:
        path: Input document path.

    Returns:
        The complete document contents.

    Raises:
        OSError: If the path cannot be read (missing, a directory, no access).
    """
    return Path(path).read_bytes()


def write_document(path: Path, contents: bytes, *, overwrite: bool = False) -> None:
    """Atomically write document bytes to the requested destination.

    Args:
        path: Destination path. Its parent directory must exist.
        contents: Decrypted document bytes.
        overwrite: Replace an existing file. Without it an existing
            destination raises :class:`FileExistsError`.

    Raises:
        FileExistsError: If the destination exists and ``overwrite`` is false.
        OSError: If the destination cannot be written.
        TypeError: If ``contents`` is not bytes.
    """
    if not isinstance(contents, bytes):
        raise TypeError("contents must be bytes")
    _atomic_write(Path(path), contents, overwrite=overwrite)


def save_package(
    path: Path, package: EncryptedPackage, *, overwrite: bool = False
) -> None:
    """Serialize and atomically save an encrypted package as JSON.

    Args:
        path: Destination path for the transport representation.
        package: Package to serialize; binary fields are Base64 encoded.
        overwrite: Replace an existing file instead of raising
            :class:`FileExistsError`.

    Raises:
        FileExistsError: If the destination exists and ``overwrite`` is false.
        OSError: If the destination cannot be written.
        ValueError: If the package cannot be serialized.
    """
    data = package_to_dict(package)
    encoded = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    _atomic_write(Path(path), encoded, overwrite=overwrite)


def load_package(path: Path) -> EncryptedPackage:
    """Load and validate a serialized encrypted package.

    Args:
        path: Source path of a package saved by :func:`save_package`.

    Returns:
        Reconstructed package after validating required fields and encoding.

    Raises:
        OSError: If the source cannot be read.
        ValueError: (:class:`MalformedPackageError`) If the file is too large,
            not UTF-8 JSON, has duplicate keys, or the package is malformed or
            unsupported.
    """
    path = Path(path)
    if path.stat().st_size > MAX_PACKAGE_FILE_SIZE:
        raise MalformedPackageError("package file is too large")

    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8")
        data = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except UnicodeDecodeError as exc:
        raise MalformedPackageError("package file is not valid UTF-8") from exc
    except json.JSONDecodeError as exc:
        raise MalformedPackageError(f"package file is not valid JSON: {exc}") from exc
    return package_from_dict(data)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise MalformedPackageError(f"duplicate key '{key}' in package")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise MalformedPackageError(f"invalid JSON constant {name}")


def _atomic_write(path: Path, data: bytes, *, overwrite: bool) -> None:
    """Write ``data`` to a temp file next to ``path``, then move it into place."""
    if not overwrite and path.exists():
        raise FileExistsError(f"refusing to overwrite existing file: {path}")

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if overwrite:
            os.replace(tmp, path)
        else:
            _move_no_clobber(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _move_no_clobber(tmp: Path, path: Path) -> None:
    """Move ``tmp`` to ``path`` without replacing a file created meanwhile."""
    try:
        # A hard link fails atomically if ``path`` already exists.
        os.link(tmp, path)
    except FileExistsError:
        raise FileExistsError(f"refusing to overwrite existing file: {path}") from None
    except OSError:
        # Filesystem without hard links (e.g. FAT): fall back to a re-check.
        if path.exists():
            raise FileExistsError(
                f"refusing to overwrite existing file: {path}"
            ) from None
        os.replace(tmp, path)
        return
    tmp.unlink()
