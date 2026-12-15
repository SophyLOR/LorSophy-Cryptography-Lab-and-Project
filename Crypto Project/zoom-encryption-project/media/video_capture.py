"""Video capture: camera probing, frame sources, and a threaded capture loop."""
import threading
import time
from dataclasses import dataclass

import cv2
import numpy as np

from media.queues import DropOldestQueue
from monitoring.logger import event_log

_API = getattr(cv2, "CAP_V4L2", cv2.CAP_ANY)


def _quiet_opencv() -> None:
    try:
        cv2.utils.logging.setLogLevel(cv2.utils.logging.LOG_LEVEL_SILENT)
    except Exception:
        pass


_quiet_opencv()


class CameraError(Exception):
    """Camera missing, busy, forbidden, or not a capture device."""


@dataclass
class Frame:
    image: np.ndarray      # BGR, uint8
    ts_ms: int             # capture time (wall clock, ms)
    index: int


@dataclass
class CameraInfo:
    index: int
    width: int
    height: int

    @property
    def label(self) -> str:
        return f"/dev/video{self.index}  ({self.width}x{self.height})"


def find_cameras(max_index: int = 8) -> list[CameraInfo]:
    """Return the /dev/videoN nodes that actually deliver frames.

    Many laptops expose several nodes per camera (capture, metadata, IR);
    only some can be read as video, so each one is probed.
    """
    found = []
    for i in range(max_index):
        cap = cv2.VideoCapture(i, _API)
        try:
            if not cap.isOpened():
                continue
            ok, img = cap.read()
            if ok and img is not None:
                h, w = img.shape[:2]
                found.append(CameraInfo(i, w, h))
        except Exception:
            pass
        finally:
            cap.release()
    return found


class FrameSource:
    name = "source"

    def open(self) -> None: ...
    def read(self):  # -> ndarray | None
        raise NotImplementedError
    def release(self) -> None: ...


class OpenCVCameraSource(FrameSource):
    def __init__(self, index: int, width: int = 640, height: int = 480, fps: int = 30):
        self.index, self.width, self.height, self.fps = index, width, height, fps
        self.name = f"camera /dev/video{index}"
        self._cap = None

    def open(self) -> None:
        cap = cv2.VideoCapture(self.index, _API)
        if not cap.isOpened():
            cap.release()
            raise CameraError(
                f"Cannot open /dev/video{self.index}. It may not exist, be in use by "
                "another application (browser, Zoom, Teams), or you may lack permission "
                "(add yourself to the 'video' group and log in again).")
        cap.set(cv2.CAP_PROP_FRAME_WIDTH, self.width)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, self.height)
        cap.set(cv2.CAP_PROP_FPS, self.fps)
        ok, img = cap.read()
        if not ok or img is None:
            cap.release()
            raise CameraError(
                f"/dev/video{self.index} opened but returns no frames. It is probably "
                "not a capture device; click Scan and choose another entry.")
        self._cap = cap

    def read(self):
        if self._cap is None:
            return None
        ok, img = self._cap.read()
        return img if ok else None

    def release(self) -> None:
        if self._cap is not None:
            self._cap.release()
            self._cap = None


class SyntheticSource(FrameSource):
    """Moving test pattern. Lets the whole pipeline be demonstrated without a camera."""
    name = "test pattern"

    def __init__(self, width: int = 640, height: int = 480, fps: int = 30):
        self.width, self.height, self.fps = width, height, fps
        self._n = 0
        self._next_t = 0.0
        base = np.zeros((height, width, 3), np.uint8)
        base[..., 0] = np.linspace(0, 255, width, dtype=np.uint8)[None, :]
        base[..., 1] = np.linspace(0, 255, height, dtype=np.uint8)[:, None]
        base[..., 2] = 120
        self._base = base

    def open(self) -> None:
        self._next_t = time.monotonic()

    def read(self):
        self._next_t += 1.0 / self.fps
        delay = self._next_t - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        else:
            self._next_t = time.monotonic()
        t = self._n / self.fps
        img = self._base.copy()
        x = int(self.width / 2 + self.width / 3 * np.sin(t * 1.5))
        y = int(self.height / 2 + self.height / 4 * np.cos(t * 2.0))
        cv2.circle(img, (x, y), 40, (156, 255, 0), -1)
        cv2.putText(img, f"TEST PATTERN  frame {self._n}", (16, 36),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.8, (255, 255, 255), 2)
        self._n += 1
        return img


class CaptureThread(threading.Thread):
    """Reads frames from a source into a bounded drop-oldest queue."""

    def __init__(self, source: FrameSource, out: DropOldestQueue, max_failures: int = 30):
        super().__init__(name="video-capture", daemon=True)
        self.source, self.out, self.max_failures = source, out, max_failures
        self._stop_evt = threading.Event()
        self.state = "starting"       # starting | running | stopped | error
        self.error: str | None = None
        self.captured = 0

    def stop(self) -> None:
        self._stop_evt.set()

    def _fail(self, msg: str) -> None:
        self.error, self.state = msg, "error"
        event_log.error("video", msg)
        self.out.close()

    def run(self) -> None:
        try:
            self.source.open()
        except CameraError as e:
            self._fail(str(e))
            return
        except Exception as e:
            self._fail(f"Unexpected error opening camera: {e}")
            return
        self.state = "running"
        event_log.info("video", f"Capture started: {self.source.name}")
        failures = 0
        try:
            while not self._stop_evt.is_set():
                img = self.source.read()
                if img is None:
                    failures += 1
                    if failures >= self.max_failures:
                        self._fail("Camera stopped delivering frames (disconnected?)")
                        return
                    time.sleep(0.02)
                    continue
                failures = 0
                self.out.put(Frame(img, time.time_ns() // 1_000_000, self.captured))
                self.captured += 1
        except Exception as e:
            self._fail(f"Capture error: {e}")
        finally:
            self.source.release()
            if self.state != "error":
                self.state = "stopped"
                event_log.info("video", "Capture stopped")
            self.out.close()


if __name__ == "__main__":      # python -m media.video_capture
    cams = find_cameras()
    print("Working cameras:", [c.label for c in cams] or "none found")
    