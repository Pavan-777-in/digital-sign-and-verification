"""Read PDF bytes exactly as uploaded, without re-saving them."""
from src.utils.file_validator import validate_pdf


def read_pdf(upload: bytes) -> bytes:
    return validate_pdf(upload)
