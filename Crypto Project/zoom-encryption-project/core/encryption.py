"""AES-256-GCM sealing/opening of media packets.

One StreamEncryptor / StreamDecryptor per (direction, media) stream. Each
stream has its own key (see key_manager), so nonce spaces never collide.
"""
import threading
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config.settings import AES_KEY_BYTES
from core.authentication import REPLAY_DUP, REPLAY_OK, REPLAY_STALE, ReplayWindow
from core.packet import (MAX_CIPHERTEXT, MAX_SEQ, SESSION_ID_LEN, VALID_MEDIA,
                         Packet, PacketError, make_nonce)


class CryptoError(Exception):
    """Base class: every failure to accept a packet derives from this."""


class InvalidKeyError(CryptoError):
    pass


class NonceExhaustedError(CryptoError):
    pass


class SessionMismatchError(CryptoError):
    pass


class NonceMismatchError(CryptoError):
    pass


class AuthenticationError(CryptoError):
    """GCM tag verification failed: wrong key, or data/metadata was modified."""


class ReplayError(CryptoError):
    pass


class StaleError(CryptoError):
    pass


@dataclass
class SealResult:
    packet: Packet
    encrypt_ms: float


@dataclass
class OpenResult:
    plaintext: bytes
    packet: Packet
    decrypt_ms: float
    latency_ms: float          # receiver clock - sender timestamp (same host: accurate)


def _check_key(key) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != AES_KEY_BYTES:
        raise InvalidKeyError("AES-256 key must be exactly 32 bytes")
    return bytes(key)


def _check_stream(session_id, media_type):
    if not isinstance(session_id, (bytes, bytearray)) or len(session_id) != SESSION_ID_LEN:
        raise PacketError("session id must be 8 bytes")
    if media_type not in VALID_MEDIA:
        raise PacketError("unknown media type")


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


class StreamEncryptor:
    def __init__(self, key: bytes, session_id: bytes, sender_id: int, media_type: int):
        _check_stream(session_id, media_type)
        self._aead = AESGCM(_check_key(key))
        self._session_id = bytes(session_id)
        self._sender_id = sender_id
        self._media = media_type
        self._next_seq = 0
        self._lock = threading.Lock()

    def seal(self, plaintext: bytes, timestamp_ms: int | None = None) -> SealResult:
        if len(plaintext) > MAX_CIPHERTEXT:
            raise PacketError("payload too large")
        t0 = time.perf_counter()
        with self._lock:                       # counter is the ONLY nonce source
            seq = self._next_seq
            if seq > MAX_SEQ:
                raise NonceExhaustedError("nonce space exhausted; rekey required")
            self._next_seq += 1                # consumed even if encryption fails
        nonce = make_nonce(self._sender_id, self._media, seq)
        ts = _now_ms() if timestamp_ms is None else timestamp_ms
        header = Packet(self._media, self._session_id, self._sender_id, seq, ts, nonce, b"")
        ct = self._aead.encrypt(nonce, bytes(plaintext), header.aad())
        pkt = Packet(self._media, self._session_id, self._sender_id, seq, ts, nonce, ct)
        return SealResult(pkt, (time.perf_counter() - t0) * 1000)


class StreamDecryptor:
    def __init__(self, key: bytes, session_id: bytes, expected_sender_id: int,
                 media_type: int, window_size: int = 128):
        _check_stream(session_id, media_type)
        self._aead = AESGCM(_check_key(key))
        self._session_id = bytes(session_id)
        self._sender_id = expected_sender_id
        self._media = media_type
        self._window = ReplayWindow(window_size)
        self._lock = threading.Lock()          # check+decrypt+commit must be atomic

    def open(self, data) -> OpenResult:
        t0 = time.perf_counter()
        pkt = data if isinstance(data, Packet) else Packet.from_bytes(data)  # PacketError
        with self._lock:
            if (pkt.session_id != self._session_id or pkt.sender_id != self._sender_id
                    or pkt.media_type != self._media):
                raise SessionMismatchError("packet is not for this session/stream")
            if pkt.nonce != make_nonce(pkt.sender_id, pkt.media_type, pkt.seq):
                raise NonceMismatchError("nonce does not match sequence number")
            status = self._window.check(pkt.seq)
            if status == REPLAY_DUP:
                raise ReplayError(f"replayed packet seq={pkt.seq}")
            if status == REPLAY_STALE:
                raise StaleError(f"packet seq={pkt.seq} is older than the replay window")
            try:
                plaintext = self._aead.decrypt(pkt.nonce, pkt.ciphertext, pkt.aad())
            except InvalidTag:
                raise AuthenticationError("authentication tag mismatch") from None
            self._window.commit(pkt.seq)       # only AFTER the tag verified
        done = time.perf_counter()
        return OpenResult(plaintext, pkt, (done - t0) * 1000, max(0.0, _now_ms() - pkt.timestamp_ms))