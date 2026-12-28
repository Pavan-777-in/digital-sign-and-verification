"""Local configuration; credentials are loaded from an ignored .env file."""
import os
from pathlib import Path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
try:
    from dotenv import load_dotenv
    load_dotenv(PROJECT_ROOT / ".env", override=False, interpolate=False)
except ImportError:
    pass  # mandatory dependencies are installed for the actual app

def _path(env_name: str, default: str) -> Path:
    path = Path(os.environ.get(env_name, default)).expanduser()
    return (PROJECT_ROOT / path).resolve() if not path.is_absolute() else path.resolve()

KEYS_DIR = _path("SDS_KEYS_DIR", "keys")
DATABASE_URL = os.environ.get("SDS_DATABASE_URL")
MAX_PDF_BYTES = int(os.environ.get("SDS_MAX_PDF_MB", "20")) * 1024 * 1024
MAX_RECORD_BYTES = 128 * 1024
