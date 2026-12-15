"""Audio capture: microphone (sounddevice) and a test-tone source.

Both produce fixed-size 20 ms chunks of 16-bit mono PCM into a bounded queue.
sounddevice is imported lazily so everything else works without PortAudio.
"""
import threading
import time
from dataclasses import dataclass

import numpy as np

from media.queues import DropOldestQueue
from monitoring.logger import event_log

CHUNK_MS = 20
PREFERRED_RATES = (16000, 48000, 44100)     # tried in this order


class AudioError(Exception):
    """Microphone/speaker missing, busy, forbidden, or PortAudio unavailable."""


def chunk_samples(rate: int) -> int:
    return rate * CHUNK_MS // 1000


@dataclass
class AudioChunk:
    pcm: bytes             # int16 little-endian mono
    ts_ms: int             # capture time (wall clock, ms)
    index: int


@dataclass
class AudioDeviceInfo:
    index: int
    name: str
    channels: int

    @property
    def label(self) -> str:
        return f"{self.name}  [#{self.index}]"


def _load_sd():
    try:
        import sounddevice as sd
        return sd
    except Exception as e:
        raise AudioError(
            "Audio library not available (sounddevice/PortAudio). On Fedora run: "
            "sudo dnf install portaudio  and  python -m pip install sounddevice") from e


def list_input_devices(sd_module=None) -> list[AudioDeviceInfo]:
    sd = sd_module or _load_sd()
    try:
        devices = sd.query_devices()
    except Exception as e:
        raise AudioError(f"Cannot list audio devices: {e}") from e
    return [AudioDeviceInfo(i, d["name"], d["max_input_channels"])
            for i, d in enumerate(devices) if d["max_input_channels"] > 0]


def explain_audio_error(e: Exception | None, what: str = "microphone") -> str:
    if e is None:
        return f"No usable sample rate for the {what}."
    msg = str(e)
    low = msg.lower()
    if "unavailable" in low or "busy" in low or "in use" in low:
        return f"The {what} is in use by another application. Close it and try again."
    if "permission" in low or "denied" in low:
        return f"Permission to use the {what} was denied. Check your system privacy/sound settings."
    return f"Cannot open the {what}: {msg}"


class ChunkAssembler:
    """Turns arbitrary-sized byte blocks into exact fixed-size chunks."""

    def __init__(self, chunk_bytes: int):
        self.n = chunk_bytes
        self._buf = bytearray()

    def feed(self, data: bytes) -> list[bytes]:
        self._buf += data
        out = []
        while len(self._buf) >= self.n:
            out.append(bytes(self._buf[:self.n]))
            del self._buf[:self.n]
        return out


class AudioCapture:
    name = "audio"

    def __init__(self):
        self.rate = 0
        self.captured = 0
        self.xruns = 0

    def start(self, out: DropOldestQueue) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        raise NotImplementedError


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


class MicrophoneCapture(AudioCapture):
    def __init__(self, device: int | None = None, sd_module=None):
        super().__init__()
        self.device = device
        self.name = "microphone" if device is None else f"microphone #{device}"
        self._sd = sd_module
        self._stream = None

    def _make_callback(self, asm: ChunkAssembler, out: DropOldestQueue):
        def callback(indata, frames, time_info, status):
            try:
                if status:
                    self.xruns += 1
                for pcm in asm.feed(bytes(indata)):
                    out.put(AudioChunk(pcm, _now_ms(), self.captured))
                    self.captured += 1
            except Exception:
                pass            # never let an exception abort the audio callback
        return callback

    def start(self, out: DropOldestQueue) -> None:
        sd = self._sd or _load_sd()
        last_err = None
        for rate in PREFERRED_RATES:
            samples = chunk_samples(rate)
            asm = ChunkAssembler(samples * 2)
            stream = None
            try:
                stream = sd.RawInputStream(
                    samplerate=rate, channels=1, dtype="int16", blocksize=samples,
                    device=self.device, callback=self._make_callback(asm, out))
                stream.start()
            except Exception as e:
                last_err = e
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
                continue
            self._stream, self.rate = stream, rate
            event_log.info("audio", f"Microphone opened: {rate} Hz mono 16-bit, {CHUNK_MS} ms chunks")
            return
        raise AudioError(explain_audio_error(last_err))

    def stop(self) -> None:
        s, self._stream = self._stream, None
        if s is not None:
            try:
                s.stop()
                s.close()
            except Exception:
                pass


class ToneCapture(AudioCapture):
    """Synthetic 'voice-like' tone. Demonstrates the pipeline without a microphone."""
    name = "test tone"

    def __init__(self, rate: int = 16000):
        super().__init__()
        self.rate = rate
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self, out: DropOldestQueue) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, args=(out,), name="audio-tone", daemon=True)
        self._thread.start()

    def _run(self, out: DropOldestQueue) -> None:
        n = chunk_samples(self.rate)
        period = n / self.rate
        next_t = time.monotonic()
        sample_pos = 0
        while not self._stop.is_set():
            t = (sample_pos + np.arange(n)) / self.rate
            amp = 0.55 + 0.45 * np.sin(2 * np.pi * 1.3 * t)          # slow "syllable" envelope
            wave = np.sin(2 * np.pi * 220 * t) + 0.5 * np.sin(2 * np.pi * 440 * t)
            pcm = np.clip(wave * amp * 9000, -32768, 32767).astype("<i2").tobytes()
            out.put(AudioChunk(pcm, _now_ms(), self.captured))
            self.captured += 1
            sample_pos += n
            next_t += period
            delay = next_t - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            else:
                next_t = time.monotonic()

    def stop(self) -> None:
        self._stop.set()
        t = self._thread
        if t is not None:
            t.join(2.0)
        self._thread = None