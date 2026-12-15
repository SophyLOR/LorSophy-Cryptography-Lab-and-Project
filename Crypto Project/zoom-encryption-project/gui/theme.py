"""Qt stylesheet for the dark cybersecurity theme.

Custom styles use attribute selectors, e.g. QPushButton[class="nav"], which is
how Qt matches a widget.setProperty("class", "nav").
"""
from config import settings as S

STYLESHEET = f"""
* {{ color: {S.TEXT_MAIN}; font-size: 13px; }}
QMainWindow, QWidget#root {{ background: {S.BG_PRIMARY}; }}
QWidget#sidebar {{ background: {S.BG_SECONDARY}; border-right: 1px solid {S.BORDER}; }}
QLabel {{ background: transparent; }}
QLabel#logo {{ color: {S.ACCENT_GREEN}; font-family: {S.MONO_FONT}; font-size: 15px; font-weight: bold; }}
QLabel#title {{ font-size: 20px; font-weight: bold; color: {S.ACCENT_GREEN}; font-family: {S.MONO_FONT}; }}
QLabel#muted {{ color: {S.TEXT_MUTED}; }}
QLabel#mono {{ font-family: {S.MONO_FONT}; }}
QPushButton[class="nav"] {{ text-align: left; padding: 10px 16px; border: none;
    background: transparent; font-family: {S.MONO_FONT}; }}
QPushButton[class="nav"]:hover {{ background: {S.BG_PANEL}; color: {S.ACCENT_CYAN}; }}
QPushButton[class="nav"]:checked {{ background: {S.BG_PANEL}; color: {S.ACCENT_GREEN};
    border-left: 3px solid {S.ACCENT_GREEN}; }}
QPushButton[class="action"] {{ background: {S.BG_SECONDARY}; border: 1px solid {S.ACCENT_GREEN};
    padding: 8px 16px; border-radius: 4px; color: {S.ACCENT_GREEN}; font-family: {S.MONO_FONT}; }}
QPushButton[class="action"]:hover {{ background: {S.ACCENT_GREEN}; color: {S.BG_PRIMARY}; }}
QPushButton[class="action"]:disabled {{ border-color: {S.BORDER}; color: {S.TEXT_MUTED}; background: transparent; }}
QPushButton[class="danger"] {{ background: {S.BG_SECONDARY}; border: 1px solid {S.ERROR};
    padding: 8px 16px; border-radius: 4px; color: {S.ERROR}; font-family: {S.MONO_FONT}; }}
QPushButton[class="danger"]:hover {{ background: {S.ERROR}; color: {S.BG_PRIMARY}; }}
QPushButton[class="danger"]:disabled {{ border-color: {S.BORDER}; color: {S.TEXT_MUTED}; background: transparent; }}
QFrame[class="card"] {{ background: {S.BG_PANEL}; border: 1px solid {S.BORDER}; border-radius: 6px; }}
QPlainTextEdit {{ background: #070A0E; border: 1px solid {S.BORDER};
    font-family: {S.MONO_FONT}; color: {S.ACCENT_GREEN}; }}
QLineEdit, QComboBox, QSpinBox {{ background: {S.BG_SECONDARY}; border: 1px solid {S.BORDER};
    padding: 5px; border-radius: 3px; font-family: {S.MONO_FONT}; }}
QComboBox QAbstractItemView {{ background: {S.BG_SECONDARY}; selection-background-color: {S.BG_PANEL}; }}
"""