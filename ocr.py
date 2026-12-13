import io
import logging
from typing import Any, Dict

logger = logging.getLogger(__name__)

MAX_PIXELS = 25_000_000   # refuse decompression bombs well below Pillow's own limit
MAX_SIDE = 2000           # screenshots are shrunk to this before OCR


def extract_text_from_image_bytes(image_bytes: bytes, lang: str = "eng+hin") -> Dict[str, Any]:
    """Extract text from screenshot bytes. Errors are user-safe; details go to the log."""
    if not image_bytes:
        return {"ok": False, "text": "", "error": "The image is empty."}
    try:
        from PIL import Image
    except ImportError:
        return {"ok": False, "text": "", "error": "Screenshot reading is not available on this server."}

    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    try:
        image = Image.open(io.BytesIO(image_bytes))
        if image.width * image.height > MAX_PIXELS:
            return {"ok": False, "text": "", "error": "The image is too large. Upload a normal phone screenshot."}
        image = image.convert("RGB")
        image.thumbnail((MAX_SIDE, MAX_SIDE))
    except Exception as exc:
        logger.info("Rejected image: %s", exc)
        return {"ok": False, "text": "", "error": "That file could not be read as an image. Upload a PNG, JPG or WEBP screenshot."}

    try:
        import pytesseract  # type: ignore
        text = pytesseract.image_to_string(image, lang=lang, timeout=20)
        if not text.strip() and "+" in lang:
            text = pytesseract.image_to_string(image, lang="eng", timeout=20)
        return {"ok": True, "text": text.strip(), "error": ""}
    except Exception as exc:
        logger.warning("OCR failed: %s", exc)
        return {"ok": False, "text": "", "error": "Text could not be read from this screenshot. Type or paste the message instead."}
