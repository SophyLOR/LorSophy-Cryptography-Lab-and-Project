"""Security event logger that also feeds the GUI via a callback list."""
import logging
import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime

LEVELS = {"INFO": logging.INFO, "WARN": logging.WARNING,
          "ERROR": logging.ERROR, "SECURITY": logging.WARNING}


@dataclass
class LogEvent:
    time: str
    level: str
    source: str
    message: str


class EventLog:
    """Thread-safe bounded event log. GUI registers listeners."""

    def __init__(self, maxlen: int = 1000):
        self._events = deque(maxlen=maxlen)
        self._listeners = []
        self._lock = threading.Lock()
        self._py = logging.getLogger("zes")
        if not self._py.handlers:
            logging.basicConfig(
                level=logging.INFO,
                format="%(asctime)s [%(levelname)s] %(message)s")

    def add_listener(self, fn):
        self._listeners.append(fn)

    def log(self, level: str, source: str, message: str):
        # NEVER pass key material into this function.
        ev = LogEvent(datetime.now().strftime("%H:%M:%S"), level, source, message)
        with self._lock:
            self._events.append(ev)
            listeners = list(self._listeners)
        self._py.log(LEVELS.get(level, logging.INFO), "%s: %s", source, message)
        for fn in listeners:
            try:
                fn(ev)
            except Exception:
                self._py.exception("log listener failed")

    def info(self, source, msg): self.log("INFO", source, msg)
    def warn(self, source, msg): self.log("WARN", source, msg)
    def error(self, source, msg): self.log("ERROR", source, msg)
    def security(self, source, msg): self.log("SECURITY", source, msg)

    def snapshot(self):
        with self._lock:
            return list(self._events)


# Single shared instance
event_log = EventLog()