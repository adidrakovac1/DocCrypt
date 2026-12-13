"""Tests for package <-> JSON-compatible dict conversion."""

from __future__ import annotations

import base64
import dataclasses
import json

import pytest

from doccrypt.crypto import MalformedPackageError, UnsupportedVersionError
from doccrypt.crypto.hybrid import ALGORITHM_SUITE
from doccrypt.files.serialization import (
    ALGORITHMS,
    BINARY_FIELDS,
    package_from_dict,
    package_to_dict,
)


def test_round_trip(package):
    assert package_from_dict(package_to_dict(package)) == package


def test_round_trip_through_json_text(package):
    text = json.dumps(package_to_dict(package))
    assert package_from_dict(json.loads(text)) == package


def test_dict_shape(package):
    data = package_to_dict(package)
    assert data["format"] == "doccrypt-package"
    assert data["version"] == 1
    assert data["algorithms"] == ALGORITHMS
    for name in BINARY_FIELDS:
        assert base64.b64decode(data[name]) == getattr(package, name)


def test_algorithms_match_crypto_suite():
    assert "+".join(ALGORITHMS.values()) == ALGORITHM_SUITE


def test_empty_ciphertext_round_trip(package):
    empty = dataclasses.replace(package, ciphertext=b"")
    assert package_from_dict(package_to_dict(empty)) == empty


# --- package_to_dict errors -------------------------------------------------


def test_to_dict_rejects_non_package():
    with pytest.raises(MalformedPackageError):
        package_to_dict({"version": 1})  # type: ignore[arg-type]


def test_to_dict_rejects_non_bytes_field(package):
    with pytest.raises(MalformedPackageError):
        package_to_dict(dataclasses.replace(package, nonce="abc"))


def test_to_dict_rejects_unsupported_version(package):
    with pytest.raises(UnsupportedVersionError):
        package_to_dict(dataclasses.replace(package, version=2))


# --- package_from_dict errors -----------------------------------------------


@pytest.fixture
def data(package):
    return package_to_dict(package)


@pytest.mark.parametrize("value", [None, [], "text", 1])
def test_from_dict_rejects_non_dict(value):
    with pytest.raises(MalformedPackageError):
        package_from_dict(value)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "field", ["format", "version", "algorithms", *BINARY_FIELDS]
)
def test_missing_field(data, field):
    del data[field]
    with pytest.raises(MalformedPackageError, match=field):
        package_from_dict(data)


def test_unknown_field(data):
    data["extra"] = "x"
    with pytest.raises(MalformedPackageError, match="extra"):
        package_from_dict(data)


@pytest.mark.parametrize("value", ["other-format", None, 1])
def test_wrong_format(data, value):
    data["format"] = value
    with pytest.raises(MalformedPackageError):
        package_from_dict(data)


@pytest.mark.parametrize("version", [0, 2, 99])
def test_unsupported_version(data, version):
    data["version"] = version
    with pytest.raises(UnsupportedVersionError):
        package_from_dict(data)


@pytest.mark.parametrize("version", ["1", 1.0, True, None])
def test_wrong_version_type(data, version):
    data["version"] = version
    with pytest.raises(MalformedPackageError):
        package_from_dict(data)


@pytest.mark.parametrize(
    "algorithms",
    [
        {**ALGORITHMS, "encryption": "AES-128-CBC"},
        {**ALGORITHMS, "key_wrap": "RSA-PKCS1v15"},
        {**ALGORITHMS, "signature": "RSA-PKCS1v15-SHA1"},
        {k: v for k, v in ALGORITHMS.items() if k != "signature"},
        {**ALGORITHMS, "compression": "zlib"},
        "AES-256-GCM",
        None,
    ],
)
def test_unknown_algorithms(data, algorithms):
    data["algorithms"] = algorithms
    with pytest.raises(MalformedPackageError):
        package_from_dict(data)


@pytest.mark.parametrize("field", BINARY_FIELDS)
@pytest.mark.parametrize(
    "value",
    ["***not base64***", "abc", "QUJD=", "QUJD\n", "čćž", 123, None, ["QUJD"]],
)
def test_invalid_base64_or_type(data, field, value):
    data[field] = value
    with pytest.raises(MalformedPackageError, match=field):
        package_from_dict(data)


@pytest.mark.parametrize("field, size", [("nonce", 8), ("nonce", 16), ("tag", 12)])
def test_wrong_fixed_length(data, field, size):
    data[field] = base64.b64encode(b"\x00" * size).decode()
    with pytest.raises(MalformedPackageError, match=field):
        package_from_dict(data)


def test_errors_are_value_errors(data):
    data["version"] = 2
    with pytest.raises(ValueError):
        package_from_dict(data)
