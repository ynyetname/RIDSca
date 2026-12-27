"""Document text extraction, OCR and QR decoding. Runs inside the parser subprocess.
PDFs are handled in pdf.py; OCR and QR helpers are in ocr.py."""

import json
from . import ocr
from .pdf import parse_pdf

TEXT_FILES = {".txt", ".md", ".json", ".html", ".htm"}
OFFICE_FILES = {".pdf", ".docx", ".pptx"}


def parse(path, ext, parsed, images):
    """Fill `parsed` with the text of a document or image. `images` is the set of image extensions."""
    if ext in TEXT_FILES:
        parsed.text = read_text_file(path, ext)
    elif ext == ".pdf":
        parse_pdf(path, parsed)
    elif ext == ".docx":
        parse_docx(path, parsed)
    elif ext == ".pptx":
        parse_pptx(path, parsed)
    elif ext in images:
        parse_image(path, parsed)


def read_text_file(path, ext):
    text = path.read_text(encoding="utf-8-sig")
    if "\x00" in text:
        raise ValueError("Binary content is not accepted as text")
    if ext == ".json":
        return json.dumps(json.loads(text), ensure_ascii=False)
    if ext in {".html", ".htm"}:
        from bs4 import BeautifulSoup

        soup = BeautifulSoup(text, "html.parser")
        for tag in soup(["script", "style", "iframe", "object"]):
            tag.decompose()
        links = [a.get("href", "") for a in soup.find_all("a")][:100]
        return soup.get_text(" ", strip=True) + "\n" + "\n".join(links)
    return text


def parse_docx(path, parsed):
    from docx import Document

    doc = Document(path)
    parsed.text = "\n".join(
        [p.text for p in doc.paragraphs]
        + [" | ".join(c.text for c in row.cells) for t in doc.tables for row in t.rows]
    )
    parsed.add_check(
        "DOCX coverage", "partial", "Body paragraphs and tables only; embedded images, headers and comments not read."
    )


def parse_pptx(path, parsed):
    from pptx import Presentation

    slides = list(Presentation(path).slides)
    parsed.text = "\n".join(
        f"[Slide {i + 1}] " + " ".join(s.text for s in slide.shapes if s.has_text_frame)
        for i, slide in enumerate(slides[:30])
    )
    parsed.add_check("PPTX coverage", "partial", "Text boxes on up to 30 slides only; embedded images and notes not read.")


def parse_image(path, parsed):
    """English/Hindi OCR and QR decoding. Whether the image itself is genuine is not checked."""
    from PIL import Image

    parsed.kind = "image"
    Image.MAX_IMAGE_PIXELS = 16_000_000
    with Image.open(path) as im:
        rgb = im.convert("RGB")
        rgb.thumbnail((1800, 1800))
        try:
            parsed.text, confidence = ocr.read_text(rgb)
            parsed.add_check("OCR", "complete", "English/Hindi OCR; transcription errors are possible.")
            if confidence is not None and confidence < ocr.LOW_CONFIDENCE:
                parsed.add_check(
                    "OCR quality",
                    "partial",
                    f"OCR confidence was {confidence:.0f}%; the text may be wrong or missing.",
                )
        except Exception:
            parsed.add_check("OCR", "unavailable", "Tesseract or language data unavailable; no text inferred.")
        parsed.qr = ocr.decode_qr(rgb)
        parsed.add_check("QR decoding", "complete", f"Decoded {len(parsed.qr)} payload(s); never opened automatically.")
