import io
from typing import Any, Dict


def extract_text_from_image_bytes(image_bytes: bytes, lang: str = "eng+hin") -> Dict[str, Any]:
    """Extract text from screenshot bytes with graceful fallback if OCR/PIL is unavailable."""
    if not image_bytes:
        return {"ok": False, "text": "", "engine": "none", "error": "Empty image bytes."}

    try:
        from PIL import Image
    except ImportError:
        return {
            "ok": False,
            "text": "",
            "engine": "none",
            "error": "Pillow (PIL) is not installed. Run: pip install pillow pytesseract",
        }

    try:
        image = Image.open(io.BytesIO(image_bytes)).convert("RGB")
    except Exception as exc:
        return {"ok": False, "text": "", "engine": "none", "error": f"Invalid image: {exc}"}

    try:
        import pytesseract  # type: ignore

        text = pytesseract.image_to_string(image, lang=lang)
        if not text.strip() and "+" in lang:
            text = pytesseract.image_to_string(image, lang="eng")
        return {"ok": True, "text": text.strip(), "engine": "pytesseract", "error": ""}
    except Exception as tess_exc:
        return {
            "ok": False,
            "text": "",
            "engine": "pytesseract",
            "error": (
                "OCR engine (pytesseract/Tesseract) is not available in this environment. "
                f"Details: {tess_exc}"
            ),
        }
