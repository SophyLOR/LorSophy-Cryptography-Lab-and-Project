"""Replay protection and peer-authentication helpers.

Key exchange gives both sides a shared secret. It does NOT tell you WHO you
share it with. Authentication (here: comparing a safety code out-of-band)
closes that gap.
"""
import hashlib
import threading

REPLAY_OK = "ok"
REPLAY_DUP = "replay"      # seen before
REPLAY_STALE = "stale"     # older than the window


class ReplayWindow:
    """Sliding-window replay filter (same idea as IPsec/DTLS).

    Two-step use, so forged packets can never move the window:
        status = window.check(seq)      # before decrypting
        ... authenticate + decrypt ...
        window.commit(seq)              # only after the GCM tag verified
    """

    def __init__(self, size: int = 128):
        if not 1 <= size <= 4096:
            raise ValueError("window size must be 1..4096")
        self._size = size
        self._mask = (1 << size) - 1
        self._highest = -1
        self._bitmap = 0          # bit i set => seq (highest - i) was accepted
        self._lock = threading.Lock()

    @property
    def highest(self) -> int:
        return self._highest

    def check(self, seq: int) -> str:
        with self._lock:
            return self._check(seq)

    def _check(self, seq: int) -> str:
        if seq > self._highest:
            return REPLAY_OK
        diff = self._highest - seq
        if diff >= self._size:
            return REPLAY_STALE
        return REPLAY_DUP if (self._bitmap >> diff) & 1 else REPLAY_OK

    def commit(self, seq: int) -> None:
        with self._lock:
            if seq > self._highest:
                shift = seq - self._highest
                self._bitmap = 1 if shift >= self._size else ((self._bitmap << shift) | 1) & self._mask
                self._highest = seq
            elif self._highest - seq < self._size:
                self._bitmap |= 1 << (self._highest - seq)

    def reset(self) -> None:
        with self._lock:
            self._highest, self._bitmap = -1, 0


def safety_code(public_a: bytes, public_b: bytes) -> str:
    """Short code both users compare over a trusted channel (voice, in person).

    Same result on both sides regardless of argument order. If a
    man-in-the-middle swapped public keys, the two codes will differ.
    """
    lo, hi = sorted((bytes(public_a), bytes(public_b)))
    digest = hashlib.sha256(b"zes/v1/safety" + lo + hi).digest()
    groups = [int.from_bytes(digest[i * 4:(i + 1) * 4], "big") % 100000 for i in range(6)]
    return " ".join(f"{g:05d}" for g in groups)