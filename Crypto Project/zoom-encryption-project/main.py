import sys
from PySide6.QtWidgets import QApplication
from config.settings import MeetingConfig
from gui.theme import STYLESHEET
from gui.main_window import MainWindow


def main():
    app = QApplication(sys.argv)
    app.setStyleSheet(STYLESHEET)
    win = MainWindow(MeetingConfig())
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()