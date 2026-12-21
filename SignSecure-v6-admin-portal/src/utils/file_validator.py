"""Validation of untrusted user uploads."""
from io import BytesIO
from pypdf import PdfReader
from src.config import MAX_PDF_BYTES


def validate_pdf(data: bytes) -> bytes:
    if not isinstance(data, bytes) or not data:
        raise ValueError("PDF is missing or empty")
    if len(data) > MAX_PDF_BYTES:
        raise ValueError("PDF exceeds the configured size limit")
    if not data.startswith(b"%PDF-"):
        raise ValueError("Not a PDF file")
    try:
        reader = PdfReader(BytesIO(data), strict=True)
        if reader.is_encrypted:
            raise ValueError("Encrypted PDFs are not supported")
        if len(reader.pages) == 0:
            raise ValueError("PDF contains no pages")
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("PDF is unreadable or malformed") from exc
    return data
