"""Main window: sidebar + stacked pages."""
from PySide6.QtWidgets import (QMainWindow, QWidget, QHBoxLayout, QVBoxLayout,
                               QPushButton, QLabel, QStackedWidget, QButtonGroup,
                               QFormLayout, QLineEdit, QSpinBox, QComboBox)
from config import settings as S
from monitoring.logger import event_log
from gui.dashboard import DashboardPage
from gui.video_page import VideoPage

NAV = ["Dashboard", "Meeting Room", "Video Encryption", "Audio Encryption",
       "Network Traffic", "E2EE Simulation", "Attacker Simulation",
       "Security Analysis", "Settings", "Exit"]


PHASE_OF = {"Meeting Room": 5, "Audio Encryption": 4,
            "Network Traffic": 5, "E2EE Simulation": 6,
            "Attacker Simulation": 7, "Security Analysis": 8}


class FuturePage(QWidget):
    def __init__(self, name, phase):
        super().__init__()
        lay = QVBoxLayout(self)
        t = QLabel(name.upper()); t.setObjectName("title")
        m = QLabel(f"Not built yet. Scheduled for Phase {phase}."); m.setObjectName("muted")
        lay.addWidget(t); lay.addWidget(m); lay.addStretch()


class SettingsPage(QWidget):
    """Real settings bound to MeetingConfig."""
    def __init__(self, config):
        super().__init__()
        self.config = config
        lay = QVBoxLayout(self)
        t = QLabel("SETTINGS"); t.setObjectName("title"); lay.addWidget(t)
        form = QFormLayout(); lay.addLayout(form)
        self.meeting = QLineEdit(config.meeting_id)
        self.name = QLineEdit(config.participant_name)
        self.host = QLineEdit(config.host)
        self.port = QSpinBox(); self.port.setRange(1024, 65535); self.port.setValue(config.port)
        self.mode = QComboBox(); self.mode.addItems(["E2EE", "TRANSPORT"])
        self.mode.setCurrentText(config.mode)
        for label, w in (("Meeting ID", self.meeting), ("Participant name", self.name),
                         ("Host address", self.host), ("Port", self.port),
                         ("Encryption mode", self.mode)):
            form.addRow(label, w)
        btn = QPushButton("Apply"); btn.setProperty("class", "action")
        btn.clicked.connect(self.apply); lay.addWidget(btn); lay.addStretch()

    def apply(self):
        c = self.config
        c.meeting_id = self.meeting.text().strip() or c.meeting_id
        c.participant_name = self.name.text().strip() or c.participant_name
        c.host = self.host.text().strip() or "127.0.0.1"
        c.port = self.port.value()
        c.mode = self.mode.currentText()
        event_log.info("settings", f"Applied: meeting={c.meeting_id}, host={c.host}:{c.port}, mode={c.mode}")


class MainWindow(QMainWindow):
    def __init__(self, config):
        super().__init__()
        self.setWindowTitle(f"{S.APP_NAME} v{S.APP_VERSION}")
        self.resize(1280, 800)
        root = QWidget(); root.setObjectName("root"); self.setCentralWidget(root)
        outer = QHBoxLayout(root); outer.setContentsMargins(0, 0, 0, 0); outer.setSpacing(0)

        side = QWidget(); side.setObjectName("sidebar"); side.setFixedWidth(210)
        sl = QVBoxLayout(side); sl.setContentsMargins(0, 12, 0, 12)
        logo = QLabel("▌ZES // CRYPTO LAB"); logo.setObjectName("logo")
        sl.addWidget(logo); sl.addSpacing(12)

        self.stack = QStackedWidget()
        self.group = QButtonGroup(self); self.group.setExclusive(True)
        for i, name in enumerate(NAV):
            if name == "Dashboard": page = DashboardPage(config)
            elif name == "Settings": page = SettingsPage(config)
            elif name == "Video Encryption": page = VideoPage(config)
            elif name == "Exit": page = QWidget()
            else: page = FuturePage(name, PHASE_OF[name])
            self.stack.addWidget(page)
            b = QPushButton(f"{i+1:>2}  {name}")
            b.setProperty("class", "nav"); b.setCheckable(True)
            if name == "Exit":
                b.setCheckable(False); b.clicked.connect(self.close)
            else:
                self.group.addButton(b, i)
                b.clicked.connect(lambda _=False, idx=i: self.stack.setCurrentIndex(idx))
            sl.addWidget(b)
            if i == 0: b.setChecked(True)
        sl.addStretch()
        v = QLabel(f"v{S.APP_VERSION}"); v.setObjectName("muted"); sl.addWidget(v)

        outer.addWidget(side)
        wrap = QVBoxLayout(); wrap.setContentsMargins(18, 14, 18, 14)
        wrap.addWidget(self.stack)
        outer.addLayout(wrap, 1)
        event_log.info("app", "Application started")

    def closeEvent(self, e):
        for i in range(self.stack.count()):
            w = self.stack.widget(i)
            if hasattr(w, "shutdown"):
                w.shutdown()
        event_log.info("app", "Shutting down")
        super().closeEvent(e)