"""Audio pipeline: PCM chunk -> AES-256-GCM seal -> open -> jitter buffer -> playback.

AudioSender / AudioReceiver are independent (Phase 5 puts a socket between them).
AudioLoopback runs both ends in one process with a REAL X25519/HKDF handshake.
"""
import threading
import time
from collections import deque
from dataclasses import dataclass

import numpy as np

from core.encryption import (AuthenticationError, CryptoError, ReplayError, StaleError,
                             StreamDecryptor, StreamEncryptor)
from core.key_manager import KeyExchange, new_session_id
from core.packet import ALICE_ID, HEADER_LEN, MEDIA_AUDIO, Packet, PacketError
from media.audio_capture import AudioCapture, AudioChunk, AudioError
from media.audio_player import AudioPlayer, JitterBuffer
from media.queues import DropOldestQueue
from monitoring.logger import event_log
from monitoring.statistics import stats


class AudioFormatError(Exception):
    pass


def dbfs(pcm: np.ndarray) -> float:
    if pcm.size == 0:
        return -90.0
    rms = float(np.sqrt(np.mean(pcm.astype(np.float64) ** 2)))
    return max(-90.0, 20 * np.log10(max(rms, 1.0) / 32768.0))


@dataclass
class SentAudio:
    packet: Packet
    pcm_bytes: int
    encrypt_ms: float


@dataclass
class ReceivedAudio:
    pcm: bytes
    packet: Packet
    decrypt_ms: float
    latency_ms: float


class AudioSender:
    def __init__(self, encryptor: StreamEncryptor):
        self._enc = encryptor

    def send(self, chunk: AudioChunk) -> SentAudio:
        res = self._enc.seal(chunk.pcm, timestamp_ms=chunk.ts_ms)
        stats.record_encrypt(res.encrypt_ms, res.packet.wire_size)
        stats.update(packets_sent=1)
        return SentAudio(res.packet, len(chunk.pcm), res.encrypt_ms)


class AudioReceiver:
    def __init__(self, decryptor: StreamDecryptor):
        self._dec = decryptor

    def receive(self, data) -> ReceivedAudio:
        stats.update(packets_received=1)
        try:
            res = self._dec.open(data)
        except AuthenticationError:
            stats.update(auth_failures=1)
            event_log.security("audio-rx", "Authentication FAILED: packet rejected")
            raise
        except (ReplayError, StaleError) as e:
            stats.update(replays_rejected=1)
            event_log.security("audio-rx", f"Replay protection: {e}")
            raise
        except (CryptoError, PacketError) as e:
            event_log.warn("audio-rx", f"Packet rejected: {e}")
            raise
        stats.record_decrypt(res.decrypt_ms)
        if len(res.plaintext) == 0 or len(res.plaintext) % 2:
            event_log.warn("audio-rx", "Decrypted payload is not valid 16-bit PCM")
            raise AudioFormatError("payload is not 16-bit PCM")
        latency = max(0.0, time.time_ns() / 1e6 - res.packet.timestamp_ms)
        stats.record_latency(latency)
        return ReceivedAudio(res.plaintext, res.packet, res.decrypt_ms, latency)


@dataclass
class AudioReport:
    orig: np.ndarray | None = None
    cipher: np.ndarray | None = None
    dec: np.ndarray | None = None
    hex_preview: str = ""
    ok: bool = False
    dropped: bool = False
    tampered: bool = False
    status: str = ""
    event: str = ""             # one-off security event for the GUI to announce
    error: str | None = None
    seq: int | None = None
    pcm_bytes: int = 0
    wire_bytes: int = 0
    overhead_bytes: int = 0
    enc_ms: float = 0.0
    dec_ms: float = 0.0
    latency_ms: float = 0.0
    level_dbfs: float = -90.0
    key_id: str = ""


class AudioLoopback:
    """Alice and Bob in ONE process, real keys. process() never raises."""

    def __init__(self):
        alice, bob, sid = KeyExchange(), KeyExchange(), new_session_id()
        ka = alice.derive_session_keys(bob.public_bytes, sid, initiator=True)
        kb = bob.derive_session_keys(alice.public_bytes, sid, initiator=False)
        self.key_id = ka.key_id
        self.sender = AudioSender(StreamEncryptor(ka.send_key(MEDIA_AUDIO), sid, ALICE_ID, MEDIA_AUDIO))
        self.receiver = AudioReceiver(StreamDecryptor(kb.recv_key(MEDIA_AUDIO), sid, ALICE_ID, MEDIA_AUDIO))
        self.jitter: JitterBuffer | None = None
        self._tamper, self._drop, self._replay = (threading.Event() for _ in range(3))
        event_log.info("audio", f"Loopback session established (X25519 + HKDF-SHA256, "
                                f"AES-256-GCM, key id {self.key_id})")

    # Eve previews (full attacker module arrives in Phase 7)
    def tamper_next(self) -> None: self._tamper.set()
    def drop_next(self) -> None: self._drop.set()
    def replay_next(self) -> None: self._replay.set()

    def process(self, chunk: AudioChunk) -> AudioReport:
        pcm = np.frombuffer(chunk.pcm, "<i2")
        rep = AudioReport(orig=pcm, key_id=self.key_id, level_dbfs=dbfs(pcm))
        try:
            sent = self.sender.send(chunk)
        except Exception as e:
            event_log.error("audio", f"Encrypt failed: {e}")
            rep.status, rep.error = "Encrypt Error", str(e)
            return rep
        pkt = sent.packet
        rep.seq, rep.pcm_bytes, rep.wire_bytes = pkt.seq, sent.pcm_bytes, pkt.wire_size
        rep.overhead_bytes = pkt.wire_size - sent.pcm_bytes
        rep.enc_ms = sent.encrypt_ms
        rep.hex_preview = pkt.hex_preview(32)
        rep.cipher = np.frombuffer(pkt.ciphertext[:len(chunk.pcm)], "<i2")
        original_wire = pkt.to_bytes()
        wire = original_wire

        if self._drop.is_set():
            self._drop.clear()
            stats.update(packets_dropped=1)
            event_log.security("eve-preview", f"Dropped packet seq={pkt.seq}")
            rep.status, rep.event, rep.dropped = "Dropped", f"PACKET DROPPED (seq {pkt.seq}): silence plays", True
            return rep
        if self._tamper.is_set():
            self._tamper.clear()
            b = bytearray(wire)
            b[HEADER_LEN + len(pkt.ciphertext) // 2] ^= 0x01
            wire, rep.tampered = bytes(b), True
            event_log.security("eve-preview", f"Flipped 1 ciphertext bit in packet seq={pkt.seq}")
        try:
            got = self.receiver.receive(wire)
        except AuthenticationError:
            rep.status, rep.error = "Authentication Failed", "GCM tag mismatch: packet rejected"
            rep.event = f"AUTHENTICATION FAILED (seq {pkt.seq}): packet rejected, silence plays"
            return rep
        except (ReplayError, StaleError) as e:
            rep.status, rep.error, rep.event = "Replay Rejected", str(e), f"REPLAY REJECTED: {e}"
            return rep
        except (CryptoError, PacketError, AudioFormatError) as e:
            rep.status, rep.error, rep.event = "Packet Rejected", str(e), f"PACKET REJECTED: {e}"
            return rep
        except Exception as e:
            event_log.error("audio", f"Unexpected receive error: {e}")
            rep.status, rep.error = "Receive Error", str(e)
            return rep
        rep.ok, rep.status = True, "Protected"
        rep.dec = np.frombuffer(got.pcm, "<i2")
        rep.dec_ms, rep.latency_ms = got.decrypt_ms, got.latency_ms
        j = self.jitter
        if j is not None:
            j.push(pkt.seq, got.pcm)
        if self._replay.is_set():
            self._replay.clear()
            try:
                self.receiver.receive(original_wire)
                rep.event = "REPLAY ACCEPTED (this is a bug)"
            except ReplayError:
                rep.event = f"REPLAY REJECTED: attacker re-sent packet seq {pkt.seq}"
                event_log.security("eve-preview", f"Replayed packet seq={pkt.seq}")
            except Exception as e:
                rep.event = f"REPLAY REJECTED: {e}"
        return rep


class RollingBuffer:
    """Last `n` samples, for the waveform display."""

    def __init__(self, n: int):
        self._a = np.zeros(n, np.int16)
        self._lock = threading.Lock()

    def append(self, x: np.ndarray) -> None:
        k = len(x)
        with self._lock:
            if k >= len(self._a):
                self._a[:] = x[-len(self._a):]
            elif k:
                self._a[:-k] = self._a[k:].copy()
                self._a[-k:] = x

    def snapshot(self) -> np.ndarray:
        with self._lock:
            return self._a.copy()


class AudioRunner:
    """Capture -> bounded queue -> encrypt/decrypt thread -> (optional) playback."""

    def __init__(self, capture: AudioCapture, queue_size: int = 50,
                 stall_timeout: float = 1.5, sd_module=None):
        self.capture = capture
        self.queue = DropOldestQueue(queue_size)
        self.loop = AudioLoopback()
        self.stall_timeout = stall_timeout
        self.state = "starting"            # starting | running | stopped | error
        self.error: str | None = None
        self.playback_error: str | None = None
        self.processed = self.rejected = self.dropped = self.replays = 0
        self.rings: dict[str, RollingBuffer] | None = None
        self.events: deque = deque(maxlen=100)
        self._latest: AudioReport | None = None
        self._stamps: deque = deque(maxlen=100)
        self._lock = threading.Lock()
        self._play_lock = threading.Lock()
        self._stop = threading.Event()
        self._sd = sd_module
        self._want_play = False
        self._player: AudioPlayer | None = None
        self._jitter: JitterBuffer | None = None
        self._boot = threading.Thread(target=self._boot_run, name="audio-boot", daemon=True)
        self._worker = threading.Thread(target=self._run, name="audio-process", daemon=True)

    # ---- lifecycle ----------------------------------------------------------
    def start(self) -> None:
        self._boot.start()

    def _fail(self, msg: str) -> None:
        self.error, self.state = msg, "error"
        event_log.error("audio", msg)
        self.queue.close()

    def _boot_run(self) -> None:
        try:
            self.capture.start(self.queue)
        except AudioError as e:
            self._fail(str(e))
            return
        except Exception as e:
            self._fail(f"Unexpected audio error: {e}")
            return
        if self._stop.is_set():
            self.capture.stop()
            return
        self.rings = {k: RollingBuffer(self.capture.rate) for k in ("orig", "cipher", "dec")}
        self.state = "running"
        event_log.info("audio", f"Capture started: {self.capture.name} at {self.capture.rate} Hz")
        self._apply_playback()
        self._worker.start()

    def stop(self) -> None:
        self._stop.set()
        self._boot.join(2.0)
        try:
            self.capture.stop()
        except Exception:
            pass
        self.queue.close()
        if self._worker.is_alive():
            self._worker.join(2.0)
        self.set_playback(False)
        if self.state != "error":
            self.state = "stopped"
            event_log.info("audio", "Capture stopped")

    # ---- playback -----------------------------------------------------------------
    def set_playback(self, enabled: bool) -> None:
        self._want_play = enabled
        self._apply_playback()

    def _apply_playback(self) -> None:
        with self._play_lock:
            if self._want_play and self._player is None and self.state == "running":
                try:
                    jitter = JitterBuffer(prefill=3, max_depth=20)
                    player = AudioPlayer(jitter, self.capture.rate, sd_module=self._sd)
                    player.start()
                    self._jitter, self._player = jitter, player
                    self.loop.jitter = jitter
                    self.playback_error = None
                except AudioError as e:
                    self.playback_error, self._want_play = str(e), False
                    event_log.error("audio", self.playback_error)
            elif not self._want_play and self._player is not None:
                self.loop.jitter = None
                self._player.stop()
                self._player, self._jitter = None, None

    def jitter_stats(self) -> dict | None:
        j = self._jitter
        if j is None:
            return None
        return {"depth": j.depth, "late": j.late, "lost": j.lost,
                "overflow": j.overflow, "underruns": j.underruns}

    # ---- results --------------------------------------------------------------------
    def latest(self) -> AudioReport | None:
        with self._lock:
            return self._latest

    def pop_events(self) -> list[str]:
        out = []
        while True:
            try:
                out.append(self.events.popleft())
            except IndexError:
                return out

    def pps(self) -> float:
        with self._lock:
            s = list(self._stamps)
        if len(s) < 2 or time.monotonic() - s[-1] > 1.0 or s[-1] <= s[0]:
            return 0.0
        return (len(s) - 1) / (s[-1] - s[0])

    def _run(self) -> None:
        last_data = time.monotonic()
        while not self._stop.is_set():
            chunk = self.queue.get(timeout=0.2)
            if chunk is None:
                if self.queue.closed:
                    break
                if time.monotonic() - last_data > self.stall_timeout:
                    self._fail("Audio input stopped delivering data (device disconnected?)")
                    break
                continue
            last_data = time.monotonic()
            rep = self.loop.process(chunk)
            rings = self.rings
            if rings is not None:
                rings["orig"].append(rep.orig)
                if rep.cipher is not None:
                    rings["cipher"].append(rep.cipher)
                rings["dec"].append(rep.dec if rep.dec is not None else np.zeros_like(rep.orig))
            with self._lock:
                self._latest = rep
                self._stamps.append(time.monotonic())
            self.processed += 1
            if rep.dropped:
                self.dropped += 1
            elif not rep.ok:
                self.rejected += 1
            if rep.event:
                if rep.event.startswith("REPLAY REJECTED"):
                    self.replays += 1
                self.events.append(rep.event)