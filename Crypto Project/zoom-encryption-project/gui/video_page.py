"""Video Encryption page: camera -> JPEG -> AES-256-GCM -> decrypt -> display.

The GUI thread only DISPLAYS. Capture, encryption and decryption run in worker
threads; this page polls the latest result with a timer, so a slow UI can never
create a backlog.
"""
import threading
import time

import numpy as np
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QImage, QPixmap
from PySide6.QtWidgets import (QComboBox, QFrame, QGridLayout, QHBoxLayout, QLabel,
                               QPlainTextEdit, QPushButton, QSpinBox, QVBoxLayout, QWidget)

from config import settings as S
from media.media_processor import FrameReport, VideoRunner
from media.video_capture import OpenCVCameraSource, SyntheticSource, find_cameras
from monitoring.logger import event_log

IMG_W, IMG_H = 320, 240


def to_qimage(img: np.ndarray) -> QImage:
    img = np.ascontiguousarray(img)
    h, w = img.shape[:2]
    if img.ndim == 2:
        return QImage(img.data, w, h, w, QImage.Format.Format_Grayscale8).copy()
    return QImage(img.data, w, h, 3 * w, QImage.Format.Format_BGR888).copy()


def _button(text: str, kind: str = "action") -> QPushButton:
    b = QPushButton(text)
    b.setProperty("class", kind)
    return b


def _card() -> QFrame:
    f = QFrame()
    f.setProperty("class", "card")
    return f


class VideoPage(QWidget):
    def __init__(self, config):
        super().__init__()
        self.config = config
        self._runner: VideoRunner | None = None
        self._shown = None
        self._scan_result = None
        self._scanning = False
        self._hold_until = 0.0       # keep a rejection message visible for a moment
        self._rejected = 0

        root = QVBoxLayout(self)
        title = QLabel("VIDEO ENCRYPTION"); title.setObjectName("title")
        sub = QLabel("Local loopback: Alice and Bob run inside this app with a real X25519 key "
                     "exchange. Network transport arrives in Phase 5.")
        sub.setObjectName("muted"); sub.setWordWrap(True)
        root.addWidget(title); root.addWidget(sub)

        # ---- controls
        ctl = QHBoxLayout()
        self.camera = QComboBox(); self.camera.setMinimumWidth(240)
        self.camera.addItem("Test pattern (no camera)", None)
        self.scan_btn = _button("Scan cameras")
        self.quality = QSpinBox(); self.quality.setRange(30, 95); self.quality.setValue(80)
        self.quality.setPrefix("JPEG quality ")
        self.start_btn = _button("Start")
        self.tamper_btn = _button("Flip 1 bit in next frame", "danger")
        self.tamper_btn.setEnabled(False)
        for w in (self.camera, self.scan_btn, self.quality, self.start_btn, self.tamper_btn):
            ctl.addWidget(w)
        ctl.addStretch()
        root.addLayout(ctl)

        # ---- three panels
        row = QHBoxLayout()
        self.img_orig = self._image_label()
        self.img_cipher = self._image_label()
        self.img_plain = self._image_label()
        self.hex_view = QPlainTextEdit(); self.hex_view.setReadOnly(True)
        self.hex_view.setFixedSize(IMG_W, 70)
        for caption, img, extra in (
                ("ALICE: original frame", self.img_orig, None),
                ("NETWORK: ciphertext (bytes shown as pixels)", self.img_cipher, self.hex_view),
                ("BOB: decrypted frame", self.img_plain, None)):
            card = _card(); lay = QVBoxLayout(card)
            cap = QLabel(caption); cap.setObjectName("muted"); cap.setWordWrap(True)
            lay.addWidget(cap); lay.addWidget(img, alignment=Qt.AlignmentFlag.AlignCenter)
            if extra is not None:
                lay.addWidget(extra, alignment=Qt.AlignmentFlag.AlignCenter)
            else:
                lay.addStretch()
            row.addWidget(card, 1)
        root.addLayout(row)

        # ---- status + numbers
        self.status = QLabel("Idle"); self.status.setObjectName("mono")
        self.status.setStyleSheet(f"font-size:16px; color:{S.TEXT_MUTED}")
        root.addWidget(self.status)

        card = _card(); grid = QGridLayout(card)
        self.v = {}
        fields = ["Packet seq", "Key ID (public)", "Raw frame", "JPEG size", "Encrypted packet",
                  "Crypto overhead", "JPEG encode", "Encrypt (AES-GCM)", "Decrypt (AES-GCM)",
                  "JPEG decode", "Capture to display", "Processing FPS", "Stale frames dropped",
                  "Rejected frames"]
        for i, f in enumerate(fields):
            k = QLabel(f); k.setObjectName("muted")
            val = QLabel("-"); val.setObjectName("mono")
            grid.addWidget(k, i // 3, (i % 3) * 2)
            grid.addWidget(val, i // 3, (i % 3) * 2 + 1)
            self.v[f] = val
        root.addWidget(card)
        root.addStretch()

        self.scan_btn.clicked.connect(self._scan)
        self.start_btn.clicked.connect(self._toggle)
        self.tamper_btn.clicked.connect(self._tamper)
        self.quality.valueChanged.connect(self._quality_changed)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(33)
        self._scan()

    # ---- helpers ---------------------------------------------------------
    @staticmethod
    def _image_label() -> QLabel:
        lb = QLabel("no image"); lb.setObjectName("muted")
        lb.setFixedSize(IMG_W, IMG_H)
        lb.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lb.setStyleSheet(f"background:#070A0E; border:1px solid {S.BORDER}")
        return lb

    @staticmethod
    def _show(label: QLabel, img: np.ndarray, smooth: bool = True, keep_aspect: bool = True) -> None:
        mode = (Qt.TransformationMode.SmoothTransformation if smooth
                else Qt.TransformationMode.FastTransformation)
        aspect = (Qt.AspectRatioMode.KeepAspectRatio if keep_aspect
                  else Qt.AspectRatioMode.IgnoreAspectRatio)
        label.setPixmap(QPixmap.fromImage(to_qimage(img)).scaled(IMG_W, IMG_H, aspect, mode))

    def _set_status(self, text: str, color: str) -> None:
        self.status.setText(text)
        self.status.setStyleSheet(f"font-size:16px; color:{color}")

    # ---- camera scan (background thread) ------------------------------------
    def _scan(self) -> None:
        if self._scanning or self._runner is not None:
            return
        self._scanning = True
        self.scan_btn.setEnabled(False)
        self._set_status("Scanning /dev/video* for working cameras...", S.ACCENT_CYAN)

        def work():
            try:
                self._scan_result = find_cameras()
            except Exception as e:
                event_log.error("video", f"Camera scan failed: {e}")
                self._scan_result = []
        threading.Thread(target=work, daemon=True).start()

    def _apply_scan(self, cams) -> None:
        self._scanning = False
        self.scan_btn.setEnabled(self._runner is None)
        self.camera.clear()
        for c in cams:
            self.camera.addItem(c.label, c.index)
        self.camera.addItem("Test pattern (no camera)", None)
        if cams:
            self._set_status(f"Found {len(cams)} working camera(s). Press Start.", S.ACCENT_GREEN)
        else:
            self._set_status("No working camera found. You can still run the test pattern.", S.WARNING)
        event_log.info("video", f"Camera scan: {[c.label for c in cams] or 'none'}")

    # ---- start / stop ---------------------------------------------------------
    def _toggle(self) -> None:
        if self._runner is None:
            self._start()
        else:
            self._stop()

    def _start(self) -> None:
        idx = self.camera.currentData()
        source = SyntheticSource() if idx is None else OpenCVCameraSource(idx)
        self._runner = VideoRunner(source, quality=self.quality.value())
        self._runner.start()
        self._shown = None
        self._rejected = 0
        self._hold_until = 0.0
        self.v["Rejected frames"].setText("0")
        self.start_btn.setText("Stop")
        self.scan_btn.setEnabled(False)
        self.camera.setEnabled(False)
        self.tamper_btn.setEnabled(True)
        self._set_status("Starting capture...", S.ACCENT_CYAN)

    def _stop(self, keep_message: bool = False) -> None:
        r, self._runner = self._runner, None
        if r is not None:
            r.stop()
        self.start_btn.setText("Start")
        self.scan_btn.setEnabled(not self._scanning)
        self.camera.setEnabled(True)
        self.tamper_btn.setEnabled(False)
        if not keep_message:
            self._set_status("Stopped.", S.TEXT_MUTED)

    def shutdown(self) -> None:
        """Called when the application closes."""
        self._timer.stop()
        self._stop(keep_message=True)

    def _tamper(self) -> None:
        if self._runner is not None:
            self._runner.loop.tamper_next()
            self._set_status("Next packet will be modified in transit...", S.WARNING)

    def _quality_changed(self, q: int) -> None:
        if self._runner is not None:
            self._runner.set_quality(q)

    # ---- periodic UI update -------------------------------------------------------
    def _tick(self) -> None:
        if self._scan_result is not None:
            cams, self._scan_result = self._scan_result, None
            self._apply_scan(cams)
        r = self._runner
        if r is None:
            return
        if r.state == "error":
            msg = r.error or "Unknown camera error"
            self._stop(keep_message=True)
            self._set_status("ERROR: " + msg, S.ERROR)
            return
        rep = r.latest()
        if rep is not None and rep is not self._shown:
            self._shown = rep
            self._render(rep)
        self.v["Processing FPS"].setText(f"{r.fps():.1f}")
        self.v["Stale frames dropped"].setText(str(r.queue.dropped))

    def _render(self, rep: FrameReport) -> None:
        if rep.original is not None:
            self._show(self.img_orig, rep.original)
        if rep.cipher_image is not None:
            self._show(self.img_cipher, rep.cipher_image, smooth=False, keep_aspect=False)
            self.hex_view.setPlainText(rep.hex_preview)
        if rep.ok and rep.decrypted is not None:
            self._show(self.img_plain, rep.decrypted)   # on rejection Bob keeps the last good frame
            if time.monotonic() >= self._hold_until:
                self._set_status("PROTECTED  AES-256-GCM tag verified, frame decrypted", S.ACCENT_GREEN)
        elif rep.status:
            self._rejected += 1
            self._hold_until = time.monotonic() + 2.0     # long enough to read at 30 fps
            note = "  (modified in transit)" if rep.tampered else ""
            self._set_status(f"{rep.status.upper()}{note}: {rep.error or ''}  Bob keeps the last good frame",
                             S.ERROR)
        v = self.v
        v["Rejected frames"].setText(str(self._rejected))
        h, w = (rep.original.shape[:2] if rep.original is not None else (0, 0))
        v["Packet seq"].setText("-" if rep.seq is None else str(rep.seq))
        v["Key ID (public)"].setText(rep.key_id)
        v["Raw frame"].setText(f"{w}x{h}  {rep.raw_bytes:,} B")
        v["JPEG size"].setText(f"{rep.jpeg_bytes:,} B")
        v["Encrypted packet"].setText(f"{rep.wire_bytes:,} B")
        v["Crypto overhead"].setText(f"{rep.overhead_bytes} B")
        v["JPEG encode"].setText(f"{rep.jpeg_ms:.2f} ms")
        v["Encrypt (AES-GCM)"].setText(f"{rep.enc_ms:.3f} ms")
        v["Decrypt (AES-GCM)"].setText(f"{rep.dec_ms:.3f} ms" if rep.ok else "-")
        v["JPEG decode"].setText(f"{rep.decode_ms:.2f} ms" if rep.ok else "-")
        v["Capture to display"].setText(f"{rep.latency_ms:.1f} ms" if rep.ok else "-")