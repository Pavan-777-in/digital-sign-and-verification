"""Binary-safe JSON encodings."""
import base64


def to_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def from_b64(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("Expected a base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("Invalid base64 signature") from exc
