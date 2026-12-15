"""Audio Encryption page: microphone -> PCM -> AES-256-GCM -> decrypt -> jitter buffer -> playback.

All audio work happens in worker threads. This page only DRAWS: a timer reads
the latest results and rolling waveform buffers.
"""
import threading
import time

import numpy as np
from PySide6.QtCore import QPointF, Qt, QTimer
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFrame, QGridLayout, QHBoxLayout, QLabel,
                               QPlainTextEdit, QPushButton, QVBoxLayout, QWidget)

from config import settings as S
from media.audio_capture import (CHUNK_MS, AudioError, MicrophoneCapture, ToneCapture,
                                 list_input_devices)
from media.audio_processor import AudioRunner
from monitoring.logger import event_log


class WaveformWidget(QWidget):
    def __init__(self, color: str):
        super().__init__()
        self._color = QColor(color)
        self._samples: np.ndarray | None = None
        self.setMinimumHeight(86)
        self.setMinimumWidth(240)

    def set_samples(self, arr: np.ndarray | None) -> None:
        self._samples = arr
        self.update()

    def paintEvent(self, _ev) -> None:
        p = QPainter(self)
        p.fillRect(self.rect(), QColor("#070A0E"))
        w, h = self.width(), self.height()
        mid = h / 2
        p.setPen(QPen(QColor(S.BORDER), 1))
        p.drawLine(0, int(mid), w, int(mid))
        a = self._samples
        if a is None or len(a) == 0:
            return
        per = max(1, len(a) // w)
        cols = len(a) // per
        blocks = a[:cols * per].reshape(cols, per).astype(np.float32) / 32768.0
        mx, mn = blocks.max(axis=1), blocks.min(axis=1)
        p.setPen(QPen(self._color, 1))
        step = w / cols
        for i in range(cols):
            x = i * step
            p.drawLine(QPointF(x, mid - mx[i] * mid * 0.95), QPointF(x, mid - mn[i] * mid * 0.95 + 1))


def _button(text: str, kind: str = "action") -> QPushButton:
    b = QPushButton(text)
    b.setProperty("class", kind)
    return b


def _card() -> QFrame:
    f = QFrame()
    f.setProperty("class", "card")
    return f


class AudioPage(QWidget):
    def __init__(self, config):
        super().__init__()
        self.config = config
        self._runner: AudioRunner | None = None
        self._scan_result = None
        self._scanning = False
        self._hold_until = 0.0

        root = QVBoxLayout(self)
        title = QLabel("AUDIO ENCRYPTION"); title.setObjectName("title")
        sub = QLabel(f"Local loopback: microphone audio is cut into {CHUNK_MS} ms PCM chunks, each sealed "
                     "with AES-256-GCM. Network transport arrives in Phase 5.")
        sub.setObjectName("muted"); sub.setWordWrap(True)
        root.addWidget(title); root.addWidget(sub)

        # ---- controls
        ctl = QHBoxLayout()
        self.device = QComboBox(); self.device.setMinimumWidth(260)
        self.device.addItem("Test tone (no microphone)", "tone")
        self.scan_btn = _button("Scan microphones")
        self.start_btn = _button("Start")
        self.play_chk = QCheckBox("Play Bob's audio (use headphones!)")
        ctl.addWidget(self.device); ctl.addWidget(self.scan_btn)
        ctl.addWidget(self.start_btn); ctl.addWidget(self.play_chk); ctl.addStretch()
        root.addLayout(ctl)

        eve = QHBoxLayout()
        lbl = QLabel("Attacker preview (Phase 7 has the full Eve):"); lbl.setObjectName("muted")
        self.tamper_btn = _button("Flip 1 bit", "danger")
        self.drop_btn = _button("Drop next packet", "danger")
        self.replay_btn = _button("Replay a packet", "danger")
        eve.addWidget(lbl)
        for b in (self.tamper_btn, self.drop_btn, self.replay_btn):
            b.setEnabled(False); eve.addWidget(b)
        eve.addStretch()
        root.addLayout(eve)

        # ---- waveforms
        self.w_orig = WaveformWidget(S.ACCENT_GREEN)
        self.w_cipher = WaveformWidget(S.ACCENT_CYAN)
        self.w_dec = WaveformWidget(S.ACCENT_GREEN)
        self.hex_view = QPlainTextEdit(); self.hex_view.setReadOnly(True); self.hex_view.setFixedHeight(46)
        row = QHBoxLayout()
        for caption, wf, extra in (
                ("ALICE: microphone waveform (last 1 s)", self.w_orig, None),
                ("NETWORK: ciphertext read as audio samples = noise", self.w_cipher, self.hex_view),
                ("BOB: decrypted waveform (flat = packet rejected or dropped)", self.w_dec, None)):
            card = _card(); lay = QVBoxLayout(card)
            cap = QLabel(caption); cap.setObjectName("muted"); cap.setWordWrap(True)
            lay.addWidget(cap); lay.addWidget(wf)
            if extra is not None:
                lay.addWidget(extra)
            else:
                lay.addStretch()
            row.addWidget(card, 1)
        root.addLayout(row)

        self.status = QLabel("Idle"); self.status.setObjectName("mono")
        self._set_status("Idle", S.TEXT_MUTED)
        root.addWidget(self.status)

        card = _card(); grid = QGridLayout(card)
        self.v = {}
        fields = ["Input status", "Packet seq", "Key ID (public)",
                  "Audio format", "PCM payload", "Encrypted packet",
                  "Crypto overhead", "Encrypt (AES-GCM)", "Decrypt (AES-GCM)",
                  "Capture to decrypt", "Input level", "Packets per second",
                  "Rejected packets", "Dropped packets", "Replays rejected",
                  "Jitter buffer", "Lost / late / overflow", "Underruns / mic overruns"]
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
        self.play_chk.toggled.connect(self._playback_toggled)
        self.tamper_btn.clicked.connect(lambda: self._eve("tamper"))
        self.drop_btn.clicked.connect(lambda: self._eve("drop"))
        self.replay_btn.clicked.connect(lambda: self._eve("replay"))

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(33)
        self._scan()

    # ---- helpers ---------------------------------------------------------------
    def _set_status(self, text: str, color: str) -> None:
        self.status.setText(text)
        self.status.setStyleSheet(f"font-size:16px; color:{color}")

    def _set_running_ui(self, running: bool) -> None:
        self.start_btn.setText("Stop" if running else "Start")
        self.device.setEnabled(not running)
        self.scan_btn.setEnabled(not running and not self._scanning)
        for b in (self.tamper_btn, self.drop_btn, self.replay_btn):
            b.setEnabled(running)

    # ---- device scan (background thread) ----------------------------------------------
    def _scan(self) -> None:
        if self._scanning or self._runner is not None:
            return
        self._scanning = True
        self.scan_btn.setEnabled(False)
        self._set_status("Scanning audio inputs...", S.ACCENT_CYAN)

        def work():
            try:
                self._scan_result = ("ok", list_input_devices())
            except AudioError as e:
                self._scan_result = ("error", str(e))
            except Exception as e:
                self._scan_result = ("error", f"Audio scan failed: {e}")
        threading.Thread(target=work, daemon=True).start()

    def _apply_scan(self, result) -> None:
        self._scanning = False
        self.scan_btn.setEnabled(self._runner is None)
        kind, data = result
        self.device.clear()
        if kind == "ok":
            self.device.addItem("Default microphone", "mic:default")
            for d in data:
                self.device.addItem(d.label, f"mic:{d.index}")
            self.device.addItem("Test tone (no microphone)", "tone")
            self._set_status(f"Found {len(data)} audio input device(s). Press Start.", S.ACCENT_GREEN)
            event_log.info("audio", f"Audio scan: {[d.name for d in data] or 'none'}")
        else:
            self.device.addItem("Test tone (no microphone)", "tone")
            self._set_status(data, S.WARNING)

    # ---- start / stop --------------------------------------------------------------------
    def _toggle(self) -> None:
        if self._runner is None:
            self._start()
        else:
            self._stop()

    def _start(self) -> None:
        choice = self.device.currentData()
        if choice == "tone":
            capture = ToneCapture(16000)
        else:
            idx = choice.split(":", 1)[1]
            capture = MicrophoneCapture(None if idx == "default" else int(idx))
        self._runner = AudioRunner(capture)
        self._runner.set_playback(self.play_chk.isChecked())
        self._runner.start()
        self._hold_until = 0.0
        self._set_running_ui(True)
        self._set_status("Opening audio device...", S.ACCENT_CYAN)

    def _stop(self, keep_message: bool = False) -> None:
        r, self._runner = self._runner, None
        if r is not None:
            r.stop()
        self._set_running_ui(False)
        self.v["Input status"].setText("stopped")
        if not keep_message:
            self._set_status("Stopped.", S.TEXT_MUTED)

    def shutdown(self) -> None:
        self._timer.stop()
        self._stop(keep_message=True)

    def _playback_toggled(self, on: bool) -> None:
        r = self._runner
        if r is None:
            return
        r.set_playback(on)
        if on and r.playback_error:
            self.play_chk.blockSignals(True)
            self.play_chk.setChecked(False)
            self.play_chk.blockSignals(False)
            self._set_status("Playback unavailable: " + r.playback_error, S.WARNING)

    def _eve(self, what: str) -> None:
        r = self._runner
        if r is None:
            return
        {"tamper": r.loop.tamper_next, "drop": r.loop.drop_next, "replay": r.loop.replay_next}[what]()

    # ---- periodic update --------------------------------------------------------------------
    def _tick(self) -> None:
        if self._scan_result is not None:
            res, self._scan_result = self._scan_result, None
            self._apply_scan(res)
        r = self._runner
        if r is None:
            return
        if r.state == "error":
            msg = r.error or "Unknown audio error"
            self._stop(keep_message=True)
            self._set_status("ERROR: " + msg, S.ERROR)
            self.v["Input status"].setText("error")
            return
        if r.state != "running":
            return
        v = self.v
        v["Input status"].setText(f"capturing ({r.capture.name})")
        events = r.pop_events()
        if events:
            self._hold_until = time.monotonic() + 2.5
            self._set_status(events[-1], S.ERROR if "REJECTED" in events[-1] or "FAILED" in events[-1]
                             else S.WARNING)
        elif time.monotonic() >= self._hold_until:
            rep = r.latest()
            if rep is not None and rep.ok:
                self._set_status("PROTECTED  every packet authenticated with AES-256-GCM", S.ACCENT_GREEN)
        rings = r.rings
        if rings:
            self.w_orig.set_samples(rings["orig"].snapshot())
            self.w_cipher.set_samples(rings["cipher"].snapshot())
            self.w_dec.set_samples(rings["dec"].snapshot())
        rep = r.latest()
        if rep is not None:
            n = rep.pcm_bytes // 2
            v["Packet seq"].setText("-" if rep.seq is None else str(rep.seq))
            v["Key ID (public)"].setText(rep.key_id)
            v["Audio format"].setText(f"{r.capture.rate} Hz mono 16-bit, {n} samples")
            v["PCM payload"].setText(f"{rep.pcm_bytes} B")
            v["Encrypted packet"].setText(f"{rep.wire_bytes} B")
            pct = 100.0 * rep.overhead_bytes / rep.wire_bytes if rep.wire_bytes else 0.0
            v["Crypto overhead"].setText(f"{rep.overhead_bytes} B ({pct:.1f}%)")
            v["Encrypt (AES-GCM)"].setText(f"{rep.enc_ms:.3f} ms")
            v["Decrypt (AES-GCM)"].setText(f"{rep.dec_ms:.3f} ms" if rep.ok else "-")
            v["Capture to decrypt"].setText(f"{rep.latency_ms:.1f} ms" if rep.ok else "-")
            v["Input level"].setText(f"{rep.level_dbfs:.0f} dBFS")
            if rep.hex_preview:
                self.hex_view.setPlainText(rep.hex_preview)
        v["Packets per second"].setText(f"{r.pps():.1f}")
        v["Rejected packets"].setText(str(r.rejected))
        v["Dropped packets"].setText(str(r.dropped))
        v["Replays rejected"].setText(str(r.replays))
        j = r.jitter_stats()
        if j is None:
            v["Jitter buffer"].setText("playback off")
            v["Lost / late / overflow"].setText("-")
            v["Underruns / mic overruns"].setText(f"- / {r.capture.xruns}")
        else:
            v["Jitter buffer"].setText(f"{j['depth']} chunks ({j['depth'] * CHUNK_MS} ms)")
            v["Lost / late / overflow"].setText(f"{j['lost']} / {j['late']} / {j['overflow']}")
            v["Underruns / mic overruns"].setText(f"{j['underruns']} / {r.capture.xruns}")