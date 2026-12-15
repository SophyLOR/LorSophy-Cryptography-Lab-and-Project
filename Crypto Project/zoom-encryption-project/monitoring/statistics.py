"""Thread-safe statistics store used by every module."""
import threading
from dataclasses import dataclass, field, asdict


@dataclass
class Stats:
    packets_sent: int = 0
    packets_received: int = 0
    packets_decrypted: int = 0
    bytes_encrypted: int = 0
    auth_failures: int = 0
    replays_rejected: int = 0
    packets_dropped: int = 0
    enc_time_total_ms: float = 0.0
    enc_count: int = 0
    dec_time_total_ms: float = 0.0
    dec_count: int = 0
    latency_total_ms: float = 0.0
    latency_count: int = 0
    algorithm: str = "AES-256-GCM"
    key_bits: int = 256
    mode: str = "E2EE"

    @property
    def avg_enc_ms(self): return self.enc_time_total_ms / self.enc_count if self.enc_count else 0.0
    @property
    def avg_dec_ms(self): return self.dec_time_total_ms / self.dec_count if self.dec_count else 0.0
    @property
    def avg_latency_ms(self): return self.latency_total_ms / self.latency_count if self.latency_count else 0.0


class StatsStore:
    def __init__(self):
        self._s = Stats()
        self._lock = threading.Lock()

    def update(self, **deltas):
        """Add numeric deltas, or set strings: update(packets_sent=1)."""
        with self._lock:
            for k, v in deltas.items():
                cur = getattr(self._s, k)
                setattr(self._s, k, cur + v if isinstance(cur, (int, float)) else v)

    def record_encrypt(self, ms: float, nbytes: int):
        self.update(enc_time_total_ms=ms, enc_count=1, bytes_encrypted=nbytes)

    def record_decrypt(self, ms: float):
        self.update(dec_time_total_ms=ms, dec_count=1, packets_decrypted=1)

    def record_latency(self, ms: float):
        self.update(latency_total_ms=ms, latency_count=1)

    def snapshot(self) -> Stats:
        with self._lock:
            return Stats(**asdict(self._s))

    def reset(self):
        with self._lock:
            mode = self._s.mode
            self._s = Stats(mode=mode)


stats = StatsStore()