"""Bounded, thread-safe queue that drops the OLDEST item when full.

Real-time video must never build a backlog: if the processor falls behind,
stale frames are discarded so the picture stays current.
"""
import threading
import time
from collections import deque


class DropOldestQueue:
    def __init__(self, maxsize: int):
        if maxsize < 1:
            raise ValueError("maxsize must be >= 1")
        self._items = deque()
        self._max = maxsize
        self._cv = threading.Condition()
        self._closed = False
        self.dropped = 0

    def put(self, item) -> bool:
        """Add item. Returns True if an older item had to be discarded."""
        with self._cv:
            if self._closed:
                return False
            dropped = False
            if len(self._items) >= self._max:
                self._items.popleft()
                self.dropped += 1
                dropped = True
            self._items.append(item)
            self._cv.notify()
            return dropped

    def get(self, timeout: float | None = None):
        """Next item, or None on timeout / when closed and empty."""
        with self._cv:
            end = None if timeout is None else time.monotonic() + timeout
            while not self._items:
                if self._closed:
                    return None
                remaining = None if end is None else end - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return None
                self._cv.wait(remaining)
            return self._items.popleft()

    def close(self) -> None:
        with self._cv:
            self._closed = True
            self._cv.notify_all()

    @property
    def closed(self) -> bool:
        return self._closed

    def __len__(self) -> int:
        with self._cv:
            return len(self._items)