"""Video pipeline: JPEG-encode -> AES-256-GCM seal -> open -> JPEG-decode.

VideoSender and VideoReceiver are independent (the network layer in Phase 5
puts a socket between them). VideoLoopback wires both ends together inside one
process using a REAL X25519/HKDF handshake, so Phase 3 can be demonstrated alone.
"""
import dataclasses
import threading
import time
from collections import deque
from dataclasses import dataclass

import cv2
import numpy as np

from core.encryption import (AuthenticationError, CryptoError, ReplayError, StaleError,
                             StreamDecryptor, StreamEncryptor)
from core.key_manager import KeyExchange, new_session_id
from core.packet import ALICE_ID, HEADER_LEN, MEDIA_VIDEO, Packet, PacketError
from media.queues import DropOldestQueue
from media.video_capture import CaptureThread, Frame, FrameSource
from monitoring.logger import event_log
from monitoring.statistics import stats

CIPHER_IMG_W, CIPHER_IMG_H = 160, 120


class MediaError(Exception):
    pass


def encode_jpeg(img: np.ndarray, quality: int) -> bytes:
    ok, buf = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, int(quality)])
    if not ok:
        raise MediaError("JPEG encoding failed")
    return buf.tobytes()


def decode_jpeg(data: bytes) -> np.ndarray:
    img = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        raise MediaError("decrypted data is not a valid JPEG")
    return img


def cipher_to_image(ciphertext: bytes) -> np.ndarray:
    """Show ciphertext bytes as grayscale pixels: it looks like random noise.

    Width is fixed; height follows the data (up to CIPHER_IMG_H rows).
    """
    rows = min(CIPHER_IMG_H, max(1, len(ciphertext) // CIPHER_IMG_W))
    arr = np.frombuffer(ciphertext[:rows * CIPHER_IMG_W], np.uint8)
    if arr.size < rows * CIPHER_IMG_W:
        arr = np.pad(arr, (0, rows * CIPHER_IMG_W - arr.size))
    return np.ascontiguousarray(arr.reshape(rows, CIPHER_IMG_W))


@dataclass
class SentFrame:
    packet: Packet
    raw_bytes: int
    jpeg_bytes: int
    jpeg_ms: float
    encrypt_ms: float


@dataclass
class ReceivedFrame:
    image: np.ndarray
    packet: Packet
    decrypt_ms: float
    decode_ms: float
    latency_ms: float


class VideoSender:
    def __init__(self, encryptor: StreamEncryptor, quality: int = 80):
        self._enc = encryptor
        self.quality = quality

    def send(self, frame: Frame) -> SentFrame:
        t0 = time.perf_counter()
        jpeg = encode_jpeg(frame.image, self.quality)
        jpeg_ms = (time.perf_counter() - t0) * 1000
        res = self._enc.seal(jpeg, timestamp_ms=frame.ts_ms)
        stats.record_encrypt(res.encrypt_ms, res.packet.wire_size)
        stats.update(packets_sent=1)
        return SentFrame(res.packet, frame.image.nbytes, len(jpeg), jpeg_ms, res.encrypt_ms)


class VideoReceiver:
    def __init__(self, decryptor: StreamDecryptor):
        self._dec = decryptor

    def receive(self, data) -> ReceivedFrame:
        """Authenticate, decrypt, decode. Updates statistics; re-raises on rejection."""
        stats.update(packets_received=1)
        try:
            res = self._dec.open(data)
        except AuthenticationError:
            stats.update(auth_failures=1)
            event_log.security("video-rx", "Authentication FAILED: packet rejected")
            raise
        except (ReplayError, StaleError) as e:
            stats.update(replays_rejected=1)
            event_log.security("video-rx", f"Replay protection: {e}")
            raise
        except (CryptoError, PacketError) as e:
            event_log.warn("video-rx", f"Packet rejected: {e}")
            raise
        stats.record_decrypt(res.decrypt_ms)
        t0 = time.perf_counter()
        try:
            img = decode_jpeg(res.plaintext)
        except MediaError as e:
            event_log.warn("video-rx", str(e))
            raise
        decode_ms = (time.perf_counter() - t0) * 1000
        latency = max(0.0, time.time_ns() / 1e6 - res.packet.timestamp_ms)
        stats.record_latency(latency)
        return ReceivedFrame(img, res.packet, res.decrypt_ms, decode_ms, latency)


@dataclass
class FrameReport:
    """Everything the GUI needs to show one frame's journey."""
    original: np.ndarray | None = None
    decrypted: np.ndarray | None = None
    cipher_image: np.ndarray | None = None
    hex_preview: str = ""
    ok: bool = False
    tampered: bool = False
    status: str = ""
    error: str | None = None
    seq: int | None = None
    raw_bytes: int = 0
    jpeg_bytes: int = 0
    wire_bytes: int = 0
    overhead_bytes: int = 0
    jpeg_ms: float = 0.0
    enc_ms: float = 0.0
    dec_ms: float = 0.0
    decode_ms: float = 0.0
    latency_ms: float = 0.0
    key_id: str = ""


class VideoLoopback:
    """Alice and Bob in ONE process, with real keys. Never raises from process()."""

    def __init__(self, quality: int = 80):
        alice, bob, sid = KeyExchange(), KeyExchange(), new_session_id()
        ka = alice.derive_session_keys(bob.public_bytes, sid, initiator=True)
        kb = bob.derive_session_keys(alice.public_bytes, sid, initiator=False)
        self.key_id = ka.key_id
        self.sender = VideoSender(
            StreamEncryptor(ka.send_key(MEDIA_VIDEO), sid, ALICE_ID, MEDIA_VIDEO), quality)
        self.receiver = VideoReceiver(
            StreamDecryptor(kb.recv_key(MEDIA_VIDEO), sid, ALICE_ID, MEDIA_VIDEO))
        self._tamper = threading.Event()
        event_log.info("video", f"Loopback session established (X25519 + HKDF-SHA256, "
                                f"AES-256-GCM, key id {self.key_id})")

    def tamper_next(self) -> None:
        """Flip one ciphertext bit in the next packet (a preview of Eve, Phase 7)."""
        self._tamper.set()

    def process(self, frame: Frame) -> FrameReport:
        rep = FrameReport(original=frame.image, key_id=self.key_id)
        try:
            sent = self.sender.send(frame)
        except Exception as e:
            event_log.error("video", f"Encode/encrypt failed: {e}")
            rep.status, rep.error = "Encode/Encrypt Error", str(e)
            return rep
        pkt = sent.packet
        rep.seq, rep.raw_bytes, rep.jpeg_bytes = pkt.seq, sent.raw_bytes, sent.jpeg_bytes
        rep.wire_bytes = pkt.wire_size
        rep.overhead_bytes = pkt.wire_size - sent.jpeg_bytes
        rep.jpeg_ms, rep.enc_ms = sent.jpeg_ms, sent.encrypt_ms
        rep.hex_preview = pkt.hex_preview(32)
        rep.cipher_image = cipher_to_image(pkt.ciphertext)

        if self._tamper.is_set():
            self._tamper.clear()
            ct = bytearray(pkt.ciphertext)
            ct[len(ct) // 2] ^= 0x01
            pkt = dataclasses.replace(pkt, ciphertext=bytes(ct))
            rep.tampered = True
            event_log.security("eve-preview", f"Flipped 1 ciphertext bit in packet seq={pkt.seq}")
        try:
            got = self.receiver.receive(pkt.to_bytes())
        except AuthenticationError:
            rep.status, rep.error = "Authentication Failed", "GCM tag mismatch: packet rejected"
            return rep
        except (ReplayError, StaleError) as e:
            rep.status, rep.error = "Replay Rejected", str(e)
            return rep
        except (CryptoError, PacketError, MediaError) as e:
            rep.status, rep.error = "Packet Rejected", str(e)
            return rep
        except Exception as e:
            event_log.error("video", f"Unexpected receive error: {e}")
            rep.status, rep.error = "Receive Error", str(e)
            return rep
        rep.ok, rep.status = True, "Protected"
        rep.decrypted = got.image
        rep.dec_ms, rep.decode_ms, rep.latency_ms = got.decrypt_ms, got.decode_ms, got.latency_ms
        return rep


class VideoRunner:
    """Capture thread -> bounded queue -> processing thread -> latest FrameReport."""

    def __init__(self, source: FrameSource, quality: int = 80, queue_size: int = 3):
        self.queue = DropOldestQueue(queue_size)
        self.capture = CaptureThread(source, self.queue)
        self.loop = VideoLoopback(quality)
        self.processed = 0
        self._latest: FrameReport | None = None
        self._stamps: deque = deque(maxlen=30)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._worker = threading.Thread(target=self._run, name="video-process", daemon=True)

    def start(self) -> None:
        self.capture.start()
        self._worker.start()

    def stop(self) -> None:
        self._stop.set()
        self.capture.stop()
        self.queue.close()
        self.capture.join(2.0)
        self._worker.join(2.0)

    def set_quality(self, q: int) -> None:
        self.loop.sender.quality = int(q)

    @property
    def state(self) -> str:
        return self.capture.state

    @property
    def error(self) -> str | None:
        return self.capture.error

    def latest(self) -> FrameReport | None:
        with self._lock:
            return self._latest

    def fps(self) -> float:
        with self._lock:
            s = list(self._stamps)
        if len(s) < 2 or time.monotonic() - s[-1] > 1.0:
            return 0.0
        return (len(s) - 1) / (s[-1] - s[0]) if s[-1] > s[0] else 0.0

    def _run(self) -> None:
        while not self._stop.is_set():
            frame = self.queue.get(timeout=0.2)
            if frame is None:
                if self.queue.closed:
                    break
                continue
            rep = self.loop.process(frame)
            with self._lock:
                self._latest = rep
                self._stamps.append(time.monotonic())
            self.processed += 1