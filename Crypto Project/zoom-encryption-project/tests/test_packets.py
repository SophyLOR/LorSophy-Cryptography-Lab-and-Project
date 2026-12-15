import struct

import pytest

from core.encryption import StreamEncryptor
from core.packet import (ALICE_ID, HEADER_LEN, MAGIC, MEDIA_VIDEO, Packet, PacketError)

SID = b"\x07" * 8


@pytest.fixture
def wire():
    return StreamEncryptor(b"k" * 32, SID, ALICE_ID, MEDIA_VIDEO).seal(b"frame-bytes").packet.to_bytes()


def test_serialize_parse_roundtrip(wire):
    p = Packet.from_bytes(wire)
    assert p.to_bytes() == wire
    assert p.session_id == SID and p.sender_id == ALICE_ID and p.seq == 0


def test_header_length_is_46():
    assert HEADER_LEN == 46


@pytest.mark.parametrize("cut", [0, 10, HEADER_LEN - 1])
def test_too_short_rejected(wire, cut):
    with pytest.raises(PacketError):
        Packet.from_bytes(wire[:cut])


def test_bad_magic_rejected(wire):
    with pytest.raises(PacketError, match="magic"):
        Packet.from_bytes(b"XX" + wire[2:])


def test_bad_version_rejected(wire):
    with pytest.raises(PacketError, match="version"):
        Packet.from_bytes(wire[:2] + bytes([9]) + wire[3:])


def test_unknown_media_rejected(wire):
    with pytest.raises(PacketError, match="media"):
        Packet.from_bytes(wire[:3] + bytes([77]) + wire[4:])


def test_length_mismatch_rejected(wire):
    with pytest.raises(PacketError):
        Packet.from_bytes(wire + b"extra")
    with pytest.raises(PacketError):
        Packet.from_bytes(wire[:-1])


def test_huge_declared_length_rejected(wire):
    head = bytearray(wire[:HEADER_LEN])
    head[-4:] = struct.pack(">I", 0xFFFFFFFF)
    with pytest.raises(PacketError):
        Packet.from_bytes(bytes(head) + b"\x00" * 16)


def test_non_bytes_rejected():
    with pytest.raises(PacketError):
        Packet.from_bytes("not bytes")


def test_hex_preview_has_no_plaintext(wire):
    p = Packet.from_bytes(wire)
    assert b"frame-bytes".hex() not in p.hex_preview(64).replace(" ", "")