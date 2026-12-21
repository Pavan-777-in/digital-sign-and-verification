"""Local application configuration."""
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

def _path(env_name: str, default: str) -> Path:
    path = Path(os.environ.get(env_name, default)).expanduser()
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path.resolve()

DATA_DIR = _path("SDS_DATA_DIR", "data")
KEYS_DIR = _path("SDS_KEYS_DIR", "keys")
DB_PATH = DATA_DIR / "audit.db"
MAX_PDF_BYTES = int(os.environ.get("SDS_MAX_PDF_MB", "20")) * 1024 * 1024
MAX_RECORD_BYTES = 128 * 1024
