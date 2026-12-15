"""Binary packet format. Structure and validation only, no cryptography here.

Wire layout (big-endian, 46-byte header + ciphertext):

  magic(2) version(1) media(1) session_id(8) sender_id(2) seq(8) timestamp_ms(8)
  |<-------------------- AAD: authenticated, 30 bytes ------------------------->|
  nonce(12) ct_len(4) | ciphertext || GCM tag(16)

The nonce and length are not in the AAD: a wrong nonce makes the tag check fail,
and a wrong length makes the packet fail structural validation.
"""
import struct
from dataclasses import dataclass

from config.settings import NONCE_BYTES, TAG_BYTES

MAGIC = b"ZE"
VERSION = 1

MEDIA_VIDEO = 1
MEDIA_AUDIO = 2
VALID_MEDIA = {MEDIA_VIDEO: "video", MEDIA_AUDIO: "audio"}

SERVER_ID, ALICE_ID, BOB_ID = 0, 1, 2
SESSION_ID_LEN = 8

_AAD_FMT = ">2sBB8sHQQ"
_HDR_FMT = _AAD_FMT + "12sI"
AAD_LEN = struct.calcsize(_AAD_FMT)        # 30
HEADER_LEN = struct.calcsize(_HDR_FMT)     # 46
assert NONCE_BYTES == 12 and AAD_LEN == 30 and HEADER_LEN == 46

MAX_CIPHERTEXT = 4 * 1024 * 1024           # reject absurd sizes before allocating
MAX_SEQ = 2**64 - 1


class PacketError(Exception):
    """Malformed packet (structure, size, or metadata)."""


def make_nonce(sender_id: int, media_type: int, seq: int) -> bytes:
    """96-bit nonce = 4-byte stream prefix || 8-byte counter.

    Unique per key because each (direction, media) stream has its own key and
    the counter never repeats.
    """
    try:
        return struct.pack(">HBBQ", sender_id, media_type, 0, seq)
    except struct.error as e:
        raise PacketError(f"cannot build nonce: {e}") from e


@dataclass(frozen=True)
class Packet:
    media_type: int
    session_id: bytes
    sender_id: int
    seq: int
    timestamp_ms: int
    nonce: bytes
    ciphertext: bytes          # includes the 16-byte GCM tag at the end

    def aad(self) -> bytes:
        """Metadata that AES-GCM authenticates (but does not encrypt)."""
        try:
            return struct.pack(_AAD_FMT, MAGIC, VERSION, self.media_type,
                               self.session_id, self.sender_id, self.seq,
                               self.timestamp_ms)
        except struct.error as e:
            raise PacketError(f"invalid packet metadata: {e}") from e

    def to_bytes(self) -> bytes:
        if len(self.nonce) != NONCE_BYTES:
            raise PacketError("nonce must be 12 bytes")
        try:
            head = struct.pack(_HDR_FMT, MAGIC, VERSION, self.media_type,
                               self.session_id, self.sender_id, self.seq,
                               self.timestamp_ms, self.nonce, len(self.ciphertext))
        except struct.error as e:
            raise PacketError(f"invalid packet metadata: {e}") from e
        return head + self.ciphertext

    @classmethod
    def from_bytes(cls, data) -> "Packet":
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise PacketError("packet must be bytes")
        data = bytes(data)
        if len(data) < HEADER_LEN:
            raise PacketError(f"packet too short ({len(data)} < {HEADER_LEN})")
        (magic, ver, media, sid, sender, seq, ts, nonce, ct_len
         ) = struct.unpack_from(_HDR_FMT, data, 0)
        if magic != MAGIC:
            raise PacketError("bad magic")
        if ver != VERSION:
            raise PacketError(f"unsupported version {ver}")
        if media not in VALID_MEDIA:
            raise PacketError(f"unknown media type {media}")
        if not TAG_BYTES <= ct_len <= MAX_CIPHERTEXT + TAG_BYTES:
            raise PacketError(f"unexpected ciphertext length {ct_len}")
        if len(data) != HEADER_LEN + ct_len:
            raise PacketError("length field does not match packet size")
        return cls(media, sid, sender, seq, ts, nonce, data[HEADER_LEN:])

    @property
    def wire_size(self) -> int:
        return HEADER_LEN + len(self.ciphertext)

    def hex_preview(self, n: int = 24) -> str:
        """Hex of the first n ciphertext bytes, for the UI (not secret)."""
        return self.ciphertext[:n].hex(" ") + (" ..." if len(self.ciphertext) > n else "")