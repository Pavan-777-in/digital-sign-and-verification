"""Validate and normalize a user-provided handwritten signature image."""
from io import BytesIO
from PIL import Image, ImageOps


def normalize_signature(data):
    if not isinstance(data, bytes) or not data or len(data) > 5 * 1024 * 1024:
        raise ValueError('Signature image must be between 1 byte and 5 MB.')
    try:
        with Image.open(BytesIO(data)) as source:
            if source.format not in ('PNG', 'JPEG') or source.width * source.height > 12_000_000:
                raise ValueError('Use a PNG or JPEG image of at most 12 megapixels.')
            image = ImageOps.exif_transpose(source).convert('RGBA')
            image.thumbnail((1200, 600))
            out = BytesIO()
            image.save(out, format='PNG')
            return out.getvalue()
    except (OSError, Image.DecompressionBombError) as exc:
        raise ValueError('Unreadable signature image.') from exc
