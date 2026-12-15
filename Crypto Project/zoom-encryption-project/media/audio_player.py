"""Playback: a jitter buffer (reorders, conceals loss) and a sounddevice output stream."""
import threading

from media.audio_capture import CHUNK_MS, AudioError, _load_sd, chunk_samples, explain_audio_error
from monitoring.logger import event_log


class JitterBuffer:
    """Holds decrypted chunks by sequence number and releases them in order.

    - prefill: chunks to collect before playback starts (absorbs network jitter)
    - a missing chunk becomes one slot of silence, so timing never drifts
    - late chunks (already played past) are discarded
    - bounded: when full, the OLDEST chunk is dropped
    """

    def __init__(self, prefill: int = 3, max_depth: int = 20):
        self.prefill, self.max_depth = prefill, max_depth
        self._buf: dict[int, bytes] = {}
        self._next = 0
        self._started = False
        self._lock = threading.Lock()
        self.late = self.lost = self.overflow = self.underruns = 0

    @property
    def depth(self) -> int:
        with self._lock:
            return len(self._buf)

    def push(self, seq: int, pcm: bytes) -> None:
        with self._lock:
            if self._started and seq < self._next:
                self.late += 1
                return
            self._buf[seq] = pcm
            while len(self._buf) > self.max_depth:
                del self._buf[min(self._buf)]
                self.overflow += 1

    def pop(self) -> bytes | None:
        """Next chunk to play, or None meaning 'play silence'. Never blocks."""
        with self._lock:
            if not self._started:
                if len(self._buf) < self.prefill:
                    return None
                self._started = True
                self._next = min(self._buf)
            if not self._buf:                     # starvation: re-buffer
                self._started = False
                self.underruns += 1
                return None
            oldest = min(self._buf)
            if self._next < oldest and oldest - self._next > self.max_depth:
                self.lost += oldest - self._next  # huge gap: resynchronise
                self._next = oldest
            pcm = self._buf.pop(self._next, None)
            if pcm is None:
                self.lost += 1
            self._next += 1
            return pcm


class AudioPlayer:
    def __init__(self, jitter: JitterBuffer, rate: int, device: int | None = None, sd_module=None):
        self.jitter, self.rate, self.device = jitter, rate, device
        self._sd = sd_module
        self._stream = None
        self._pending = bytearray()

    def start(self) -> None:
        sd = self._sd or _load_sd()
        try:
            self._stream = sd.RawOutputStream(
                samplerate=self.rate, channels=1, dtype="int16",
                blocksize=chunk_samples(self.rate), device=self.device, callback=self._callback)
            self._stream.start()
        except Exception as e:
            self._stream = None
            raise AudioError(explain_audio_error(e, "speakers/headphones")) from e
        event_log.info("audio", f"Playback started ({self.rate} Hz)")

    def _callback(self, outdata, frames, time_info, status) -> None:
        need = frames * 2
        try:
            while len(self._pending) < need:
                pcm = self.jitter.pop()
                if pcm is None:
                    self._pending += bytes(need - len(self._pending))   # silence
                    break
                self._pending += pcm
            outdata[:] = bytes(self._pending[:need])
            del self._pending[:need]
        except Exception:
            outdata[:] = bytes(need)

    def stop(self) -> None:
        s, self._stream = self._stream, None
        if s is not None:
            try:
                s.stop()
                s.close()
            except Exception:
                pass