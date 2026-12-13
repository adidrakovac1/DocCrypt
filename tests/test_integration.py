"""End-to-end send/receive through files: a bad package never yields output."""

from __future__ import annotations

import json

import pytest

from doccrypt.crypto import (
    DocCryptError,
    decrypt_document_hybrid,
    encrypt_document_hybrid,
)
from doccrypt.files import load_package, read_document, save_package, write_document


def _receive(package_path, output_path, recipient_private, sender_public):
    """Recipient side: only write the document if every check passes."""
    package = load_package(package_path)
    document = decrypt_document_hybrid(package, recipient_private, sender_public)
    write_document(output_path, document)


@pytest.fixture
def sent(tmp_path, document, sender_keys, recipient_keys):
    source = tmp_path / "izvor.bin"
    source.write_bytes(document)
    package = encrypt_document_hybrid(
        read_document(source), recipient_keys[1], sender_keys[0]
    )
    package_path = tmp_path / "paket.json"
    save_package(package_path, package)
    return package_path


def test_send_and_receive(tmp_path, sent, document, sender_keys, recipient_keys):
    output = tmp_path / "primljeno.bin"
    _receive(sent, output, recipient_keys[0], sender_keys[1])
    assert output.read_bytes() == document


def _mutate_b64(text: str) -> str:
    # Swap the first character for a different valid Base64 character.
    return ("B" if text[0] == "A" else "A") + text[1:]


@pytest.mark.parametrize(
    "field", ["encrypted_key", "nonce", "ciphertext", "tag", "signature"]
)
def test_tampered_package_produces_no_output(
    tmp_path, sent, sender_keys, recipient_keys, field
):
    data = json.loads(sent.read_text("utf-8"))
    data[field] = _mutate_b64(data[field])
    sent.write_text(json.dumps(data))

    output = tmp_path / "primljeno.bin"
    with pytest.raises(DocCryptError):
        _receive(sent, output, recipient_keys[0], sender_keys[1])
    assert not output.exists()


def test_wrong_recipient_produces_no_output(tmp_path, sent, sender_keys, other_keys):
    output = tmp_path / "primljeno.bin"
    with pytest.raises(DocCryptError):
        _receive(sent, output, other_keys[0], sender_keys[1])
    assert not output.exists()


def test_wrong_sender_produces_no_output(tmp_path, sent, recipient_keys, other_keys):
    output = tmp_path / "primljeno.bin"
    with pytest.raises(DocCryptError):
        _receive(sent, output, recipient_keys[0], other_keys[1])
    assert not output.exists()


def test_corrupt_file_produces_no_output(tmp_path, sent, sender_keys, recipient_keys):
    sent.write_bytes(sent.read_bytes()[:-20])
    output = tmp_path / "primljeno.bin"
    with pytest.raises(DocCryptError):
        _receive(sent, output, recipient_keys[0], sender_keys[1])
    assert not output.exists()
