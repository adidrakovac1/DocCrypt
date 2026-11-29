"""Minimal DER (ITU-T X.690) encoder and strict decoder.

Supports exactly what RSA key formats need: SEQUENCE, INTEGER, NULL,
OBJECT IDENTIFIER, OCTET STRING and BIT STRING. The decoder rejects anything
that is not canonical DER (indefinite or non-minimal lengths, non-minimal
integers, trailing data), so malformed keys fail early.
"""

from __future__ import annotations

INTEGER = 0x02
BIT_STRING = 0x03
OCTET_STRING = 0x04
NULL = 0x05
OID = 0x06
SEQUENCE = 0x30


class ASN1Error(ValueError):
    """Data is not valid DER for the expected structure."""


# --- Encoding --------------------------------------------------------------------


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _length(len(value)) + value


def encode_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("only non-negative integers are supported")
    body = value.to_bytes(value.bit_length() // 8 + 1, "big")  # leading 0 keeps it positive
    if len(body) > 1 and body[0] == 0 and body[1] < 0x80:
        body = body[1:]
    return tlv(INTEGER, body)


def encode_null() -> bytes:
    return tlv(NULL, b"")


def encode_oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    if len(parts) < 2:
        raise ValueError("OID needs at least two arcs")
    arcs = [40 * parts[0] + parts[1], *parts[2:]]
    body = bytearray()
    for arc in arcs:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        body += bytes(reversed(chunk))
    return tlv(OID, bytes(body))


def encode_octet_string(value: bytes) -> bytes:
    return tlv(OCTET_STRING, value)


def encode_bit_string(value: bytes) -> bytes:
    return tlv(BIT_STRING, b"\x00" + value)  # 0 unused bits


def encode_sequence(*items: bytes) -> bytes:
    return tlv(SEQUENCE, b"".join(items))


# --- Decoding --------------------------------------------------------------------


def read_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    """Read one element at ``offset``. Returns ``(tag, value, next_offset)``."""
    if offset + 2 > len(data):
        raise ASN1Error("truncated element")
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise ASN1Error("multi-byte tags are not supported")
    first = data[offset + 1]
    pos = offset + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0:
            raise ASN1Error("indefinite length is not allowed in DER")
        if count > 4 or pos + count > len(data):
            raise ASN1Error("invalid length")
        length = int.from_bytes(data[pos : pos + count], "big")
        if length < 0x80 or data[pos] == 0:
            raise ASN1Error("non-minimal length encoding")
        pos += count
    end = pos + length
    if end > len(data):
        raise ASN1Error("truncated element")
    return tag, data[pos:end], end


def decode_single(data: bytes, expected_tag: int) -> bytes:
    """Decode exactly one element of ``expected_tag`` spanning all of ``data``."""
    tag, value, end = read_tlv(data)
    if tag != expected_tag:
        raise ASN1Error(f"expected tag 0x{expected_tag:02x}, got 0x{tag:02x}")
    if end != len(data):
        raise ASN1Error("trailing data after element")
    return value


def decode_sequence(data: bytes) -> list[tuple[int, bytes]]:
    """Decode a SEQUENCE spanning ``data`` into its ``(tag, value)`` items."""
    content = decode_single(data, SEQUENCE)
    items = []
    offset = 0
    while offset < len(content):
        tag, value, offset = read_tlv(content, offset)
        items.append((tag, value))
    return items


def decode_sequence_raw(data: bytes) -> list[bytes]:
    """Like :func:`decode_sequence` but returns each item's full TLV bytes."""
    content = decode_single(data, SEQUENCE)
    items = []
    offset = 0
    while offset < len(content):
        _, _, end = read_tlv(content, offset)
        items.append(content[offset:end])
        offset = end
    return items


def decode_integer(value: bytes) -> int:
    """Decode the value of a non-negative INTEGER."""
    if not value:
        raise ASN1Error("empty INTEGER")
    if value[0] & 0x80:
        raise ASN1Error("negative INTEGER not allowed here")
    if len(value) > 1 and value[0] == 0 and value[1] < 0x80:
        raise ASN1Error("non-minimal INTEGER encoding")
    return int.from_bytes(value, "big")


def decode_oid(value: bytes) -> str:
    if not value or value[-1] & 0x80:
        raise ASN1Error("invalid OBJECT IDENTIFIER")
    arcs = []
    arc = 0
    start = True
    for byte in value:
        if start and byte == 0x80:
            raise ASN1Error("non-minimal OID arc")
        arc = (arc << 7) | (byte & 0x7F)
        start = not byte & 0x80
        if start:
            arcs.append(arc)
            arc = 0
    first = arcs[0]
    head = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    return ".".join(str(a) for a in head + arcs[1:])


def decode_bit_string(value: bytes) -> bytes:
    if not value or value[0] != 0:
        raise ASN1Error("BIT STRING with unused bits is not supported")
    return value[1:]
