"""OCR and QR decoding shared by image uploads and scanned PDF pages. Parser subprocess only."""

LOW_CONFIDENCE = 60  # mean Tesseract word confidence (0-100) below which OCR text is unreliable
MAX_QR = 10


def read_text(image, timeout=15):
    """English/Hindi OCR of a PIL image. Returns (text, mean word confidence 0-100 or None).

    Raises if Tesseract or its language data is missing, or on timeout."""
    import pytesseract

    data = pytesseract.image_to_data(
        image, lang="eng+hin", timeout=timeout, output_type=pytesseract.Output.DICT
    )
    lines, confidences = {}, []
    for i, word in enumerate(data["text"]):
        word = word.strip()
        if not word:
            continue
        key = (data["block_num"][i], data["par_num"][i], data["line_num"][i])
        lines.setdefault(key, []).append(word)
        confidence = float(data["conf"][i])
        if confidence >= 0:
            confidences.append(confidence)
    text, paragraph = [], None
    for (block, par, _), words in lines.items():
        if paragraph is not None and paragraph != (block, par):
            text.append("")  # blank line between paragraphs keeps chunk boundaries meaningful
        paragraph = (block, par)
        text.append(" ".join(words))
    mean = sum(confidences) / len(confidences) if confidences else None
    return "\n".join(text), mean


def decode_qr(image):
    """QR payloads in a PIL image. Payloads are text only; they are never opened."""
    import cv2
    import numpy as np

    array = np.asarray(image.convert("L"))
    detector = cv2.QRCodeDetector()
    ok, payloads, _, _ = detector.detectAndDecodeMulti(array)
    if ok:
        return [s[:2048] for s in payloads if s][:MAX_QR]
    payload, _, _ = detector.detectAndDecode(array)
    return [payload[:2048]] if payload else []
