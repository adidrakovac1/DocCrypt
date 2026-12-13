"""Tests for reading/writing documents and packages on disk."""

from __future__ import annotations

import json
import os
import sys

import pytest

from doccrypt.crypto import MalformedPackageError, UnsupportedVersionError
from doccrypt.files import (
    load_package,
    read_document,
    save_package,
    write_document,
)
from doccrypt.files import manager


def _leftover_temp_files(directory):
    return [p for p in directory.iterdir() if p.name.endswith(".tmp")]


# --- documents ---------------------------------------------------------------


def test_document_round_trip(tmp_path, document):
    path = tmp_path / "doc.bin"
    write_document(path, document)
    assert read_document(path) == document
    assert _leftover_temp_files(tmp_path) == []


def test_empty_document(tmp_path):
    path = tmp_path / "empty.bin"
    write_document(path, b"")
    assert read_document(path) == b""


def test_read_accepts_str_path(tmp_path, document):
    path = tmp_path / "doc.bin"
    write_document(path, document)
    assert read_document(str(path)) == document


def test_read_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_document(tmp_path / "nema.bin")


def test_read_directory(tmp_path):
    with pytest.raises(OSError):
        read_document(tmp_path)


def test_write_refuses_to_overwrite(tmp_path):
    path = tmp_path / "doc.bin"
    path.write_bytes(b"original")
    with pytest.raises(FileExistsError):
        write_document(path, b"novo")
    assert path.read_bytes() == b"original"
    assert _leftover_temp_files(tmp_path) == []


def test_write_overwrite_when_allowed(tmp_path):
    path = tmp_path / "doc.bin"
    path.write_bytes(b"original")
    write_document(path, b"novo", overwrite=True)
    assert path.read_bytes() == b"novo"


def test_write_into_missing_directory(tmp_path):
    with pytest.raises(FileNotFoundError):
        write_document(tmp_path / "nema" / "doc.bin", b"x")


def test_write_rejects_non_bytes(tmp_path):
    with pytest.raises(TypeError):
        write_document(tmp_path / "doc.txt", "tekst")  # type: ignore[arg-type]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_written_file_is_owner_only(tmp_path):
    path = tmp_path / "doc.bin"
    write_document(path, b"tajno")
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0,
    reason="needs POSIX permissions and a non-root user",
)
def test_write_into_read_only_directory(tmp_path):
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        with pytest.raises(PermissionError):
            write_document(ro / "doc.bin", b"x")
    finally:
        ro.chmod(0o700)


def test_failed_write_leaves_no_partial_file(tmp_path, monkeypatch):
    path = tmp_path / "doc.bin"

    def boom(fd):
        raise OSError("disk full")

    monkeypatch.setattr(manager.os, "fsync", boom)
    with pytest.raises(OSError, match="disk full"):
        write_document(path, b"x" * 1000)
    assert not path.exists()
    assert _leftover_temp_files(tmp_path) == []


def test_no_clobber_race_is_detected(tmp_path, monkeypatch):
    """A file created between the existence check and the final move wins."""
    path = tmp_path / "doc.bin"
    real_link = os.link

    def link_after_competitor(src, dst):
        path.write_bytes(b"competitor")
        return real_link(src, dst)

    monkeypatch.setattr(manager.os, "link", link_after_competitor)
    with pytest.raises(FileExistsError):
        write_document(path, b"mine")
    assert path.read_bytes() == b"competitor"
    assert _leftover_temp_files(tmp_path) == []


def test_no_hardlink_fallback(tmp_path, monkeypatch):
    def no_links(src, dst):
        raise OSError("hard links not supported")

    monkeypatch.setattr(manager.os, "link", no_links)
    path = tmp_path / "doc.bin"
    write_document(path, b"data")
    assert path.read_bytes() == b"data"
    with pytest.raises(FileExistsError):
        write_document(path, b"other")
    assert _leftover_temp_files(tmp_path) == []


# --- packages ------------------------------------------------------------------


def test_package_round_trip(tmp_path, package):
    path = tmp_path / "paket.json"
    save_package(path, package)
    assert load_package(path) == package
    assert json.loads(path.read_text("utf-8"))["format"] == "doccrypt-package"


def test_save_package_refuses_to_overwrite(tmp_path, package):
    path = tmp_path / "paket.json"
    save_package(path, package)
    with pytest.raises(FileExistsError):
        save_package(path, package)
    save_package(path, package, overwrite=True)
    assert load_package(path) == package


def test_save_invalid_package_writes_nothing(tmp_path):
    path = tmp_path / "paket.json"
    with pytest.raises(ValueError):
        save_package(path, "nije paket")  # type: ignore[arg-type]
    assert not path.exists()
    assert _leftover_temp_files(tmp_path) == []


def test_load_missing_package(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_package(tmp_path / "nema.json")


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not json",
        b"{",
        b"[]",
        b"null",
        b'{"format": "doccrypt-package"}',
        b"\xff\xfe\x00garbage",
    ],
)
def test_load_malformed_files(tmp_path, content):
    path = tmp_path / "paket.json"
    path.write_bytes(content)
    with pytest.raises(MalformedPackageError):
        load_package(path)


def test_load_rejects_duplicate_keys(tmp_path, package):
    path = tmp_path / "paket.json"
    save_package(path, package)
    text = path.read_text("utf-8")
    path.write_text(text.replace('"version": 1,', '"version": 1, "version": 1,'))
    with pytest.raises(MalformedPackageError, match="duplicate"):
        load_package(path)


def test_load_rejects_nan(tmp_path, package):
    path = tmp_path / "paket.json"
    save_package(path, package)
    text = path.read_text("utf-8")
    path.write_text(text.replace('"version": 1', '"version": NaN'))
    with pytest.raises(MalformedPackageError):
        load_package(path)


def test_load_unsupported_version(tmp_path, package):
    path = tmp_path / "paket.json"
    save_package(path, package)
    text = path.read_text("utf-8")
    path.write_text(text.replace('"version": 1', '"version": 2'))
    with pytest.raises(UnsupportedVersionError):
        load_package(path)


def test_load_rejects_oversized_file(tmp_path, package, monkeypatch):
    path = tmp_path / "paket.json"
    save_package(path, package)
    monkeypatch.setattr(manager, "MAX_PACKAGE_FILE_SIZE", 10)
    with pytest.raises(MalformedPackageError, match="too large"):
        load_package(path)
