"""Central configuration and theme constants."""
from dataclasses import dataclass

APP_NAME = "Zoom Encryption Simulator"
APP_VERSION = "0.1.0"

# Theme (from project spec)
BG_PRIMARY = "#0B0F14"
BG_SECONDARY = "#111827"
BG_PANEL = "#0F1620"
BORDER = "#1F2937"
ACCENT_GREEN = "#00FF9C"
ACCENT_CYAN = "#00D9FF"
WARNING = "#FFB020"
ERROR = "#FF4545"
TEXT_MAIN = "#E5E7EB"
TEXT_MUTED = "#6B7280"
MONO_FONT = "JetBrains Mono, Fira Code, DejaVu Sans Mono, monospace"


@dataclass
class MeetingConfig:
    meeting_id: str = "DEMO-0001"
    participant_name: str = "Alice"
    host: str = "127.0.0.1"
    port: int = 9000
    mode: str = "E2EE"          # "E2EE" or "TRANSPORT"


# Crypto parameters (fixed by spec)
AES_KEY_BYTES = 32      # AES-256
NONCE_BYTES = 12        # 96-bit GCM nonce
TAG_BYTES = 16