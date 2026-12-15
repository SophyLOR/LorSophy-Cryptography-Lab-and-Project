"""Key establishment: X25519 key agreement + HKDF-SHA256 key derivation.

IMPORTANT: unauthenticated X25519 protects against passive eavesdroppers only.
An active man-in-the-middle can run two handshakes. Use
core.authentication.safety_code() to authenticate the peer out-of-band.
"""
import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.packet import MEDIA_AUDIO, MEDIA_VIDEO, SESSION_ID_LEN, VALID_MEDIA

DIR_A2B = "a2b"   # initiator (Alice) -> responder (Bob)
DIR_B2A = "b2a"
_DIRECTIONS = (DIR_A2B, DIR_B2A)
KEY_LEN = 32


class KeyManagerError(Exception):
    pass


class HandshakeError(KeyManagerError):
    pass


class MissingKeyError(KeyManagerError):
    pass


def new_session_id() -> bytes:
    return os.urandom(SESSION_ID_LEN)


def _hkdf(secret: bytes, salt: bytes, info: bytes, length: int = KEY_LEN) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)


class SessionKeys:
    """Four independent AES-256 keys: {a2b, b2a} x {video, audio}.

    Secret bytes are only reachable via send_key()/recv_key(); repr/str never
    reveal them. `key_id` is a public 4-byte check value (derived with its own
    HKDF label, so it reveals nothing about the keys) used to spot mismatches.
    """

    def __init__(self, keys: dict, key_id: str, session_id: bytes, initiator: bool):
        self._keys = keys
        self.key_id = key_id
        self.session_id = session_id
        self.initiator = initiator

    def get(self, direction: str, media_type: int) -> bytes:
        try:
            return self._keys[(direction, media_type)]
        except KeyError:
            raise MissingKeyError(f"no key for {direction}/{media_type}") from None

    def send_key(self, media_type: int) -> bytes:
        return self.get(DIR_A2B if self.initiator else DIR_B2A, media_type)

    def recv_key(self, media_type: int) -> bytes:
        return self.get(DIR_B2A if self.initiator else DIR_A2B, media_type)

    def __repr__(self) -> str:
        return f"SessionKeys(key_id={self.key_id}, keys=<hidden>)"

    __str__ = __repr__


class KeyExchange:
    """One ephemeral X25519 key pair, usable for exactly one handshake."""

    def __init__(self):
        self._private = X25519PrivateKey.generate()
        self.public_bytes = self._private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)          # 32 bytes, safe to send

    def derive_session_keys(self, peer_public: bytes, session_id: bytes,
                            initiator: bool) -> SessionKeys:
        if self._private is None:
            raise HandshakeError("this key pair was already used; create a new KeyExchange")
        if len(session_id) != SESSION_ID_LEN:
            raise HandshakeError("session id must be 8 bytes")
        if not isinstance(peer_public, (bytes, bytearray)) or len(peer_public) != 32:
            raise HandshakeError("peer public key must be 32 bytes")
        try:
            peer = X25519PublicKey.from_public_bytes(bytes(peer_public))
            shared = self._private.exchange(peer)
        except ValueError as e:
            raise HandshakeError(f"invalid peer public key: {e}") from e
        if shared == bytes(32):
            raise HandshakeError("low-order peer public key rejected")

        init_pub, resp_pub = ((self.public_bytes, bytes(peer_public)) if initiator
                              else (bytes(peer_public), self.public_bytes))
        # Salt binds the keys to both public keys and this session.
        salt = hashlib.sha256(b"zes/v1/transcript" + init_pub + resp_pub + session_id).digest()

        keys = {}
        for direction in _DIRECTIONS:
            for media, name in VALID_MEDIA.items():
                info = f"zes/v1/key/{direction}/{name}".encode()
                keys[(direction, media)] = _hkdf(shared, salt, info)
        key_id = _hkdf(shared, salt, b"zes/v1/key-check", 4).hex()

        self._private = None                         # one-shot: drop the private key
        return SessionKeys(keys, key_id, session_id, initiator)
