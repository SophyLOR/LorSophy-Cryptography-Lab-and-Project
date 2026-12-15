"""Dashboard page: participants, live stats, security event log."""
from PySide6.QtCore import QTimer, Signal, QObject, Qt
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
                               QLabel, QFrame, QPlainTextEdit)
from config import settings as S
from monitoring.statistics import stats
from monitoring.logger import event_log, LogEvent


class _LogBridge(QObject):
    """Moves log events from any thread onto the GUI thread."""
    event = Signal(object)


def _card(title: str):
    f = QFrame(); f.setProperty("class", "card")
    f.setStyleSheet("")  # class selector applied via app stylesheet
    lay = QVBoxLayout(f)
    t = QLabel(title); t.setObjectName("muted")
    lay.addWidget(t)
    return f, lay


class DashboardPage(QWidget):
    def __init__(self, config):
        super().__init__()
        self.config = config
        root = QVBoxLayout(self)

        # --- top bar
        top = QHBoxLayout()
        title = QLabel(S.APP_NAME.upper()); title.setObjectName("title")
        self.conn = QLabel("● DISCONNECTED"); self.conn.setStyleSheet(f"color:{S.ERROR}")
        self.meeting = QLabel(); self.mode = QLabel()
        for w in (self.meeting, self.mode):
            w.setObjectName("mono")
        top.addWidget(title); top.addStretch()
        for w in (self.meeting, self.mode, self.conn):
            top.addWidget(w); top.addSpacing(18)
        root.addLayout(top)

        # --- participants row
        row = QHBoxLayout()
        self.status_labels = {}
        for name, role in (("Alice", "Sender"), ("Relay Server", "Forwards packets"),
                           ("Bob", "Receiver"), ("Eve", "Network attacker")):
            card, lay = _card(f"{name}  ·  {role}")
            st = QLabel("idle"); st.setObjectName("mono")
            lay.addWidget(st); lay.addStretch()
            self.status_labels[name] = st
            row.addWidget(card)
        root.addLayout(row)

        # --- stats grid
        card, lay = _card("ENCRYPTION STATISTICS")
        grid = QGridLayout(); lay.addLayout(grid)
        self.stat_labels = {}
        fields = ["Algorithm", "Key size", "Mode", "Packets sent", "Packets decrypted",
                  "Encrypted bytes", "Auth failures", "Replays rejected", "Dropped",
                  "Avg encrypt (ms)", "Avg decrypt (ms)", "Avg latency (ms)"]
        for i, f in enumerate(fields):
            k = QLabel(f); k.setObjectName("muted")
            v = QLabel("-"); v.setObjectName("mono")
            grid.addWidget(k, i // 3, (i % 3) * 2)
            grid.addWidget(v, i // 3, (i % 3) * 2 + 1)
            self.stat_labels[f] = v
        root.addWidget(card)

        # --- event log
        card, lay = _card("SECURITY EVENT LOG")
        self.log_view = QPlainTextEdit(); self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(500)
        lay.addWidget(self.log_view)
        root.addWidget(card, 1)

        self._bridge = _LogBridge()
        self._bridge.event.connect(self._append_log, Qt.QueuedConnection)
        event_log.add_listener(self._bridge.event.emit)
        for ev in event_log.snapshot():
            self._append_log(ev)

        self._timer = QTimer(self); self._timer.timeout.connect(self.refresh)
        self._timer.start(500)
        self.refresh()

    def _append_log(self, ev: LogEvent):
        self.log_view.appendPlainText(f"{ev.time} [{ev.level:<8}] {ev.source}: {ev.message}")

    def refresh(self):
        s = stats.snapshot()
        c = self.config
        self.meeting.setText(f"MEETING {c.meeting_id}")
        self.mode.setText(f"MODE {c.mode}")
        vals = {
            "Algorithm": s.algorithm, "Key size": f"{s.key_bits}-bit", "Mode": c.mode,
            "Packets sent": s.packets_sent, "Packets decrypted": s.packets_decrypted,
            "Encrypted bytes": s.bytes_encrypted, "Auth failures": s.auth_failures,
            "Replays rejected": s.replays_rejected, "Dropped": s.packets_dropped,
            "Avg encrypt (ms)": f"{s.avg_enc_ms:.3f}", "Avg decrypt (ms)": f"{s.avg_dec_ms:.3f}",
            "Avg latency (ms)": f"{s.avg_latency_ms:.1f}",
        }
        for k, v in vals.items():
            self.stat_labels[k].setText(str(v))