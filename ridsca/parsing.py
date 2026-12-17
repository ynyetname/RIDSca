"""Bounded file parsing in a short-lived subprocess; files are never executed."""

import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile
import zipfile
from ridsca.core.config import MAX_FILE_BYTES, MAX_TEXT, ROOT
from ridsca.core.schema import ParsedInput

EXTENSIONS = {
    ".txt",
    ".md",
    ".json",
    ".html",
    ".htm",
    ".pdf",
    ".docx",
    ".pptx",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".wav",
    ".mp3",
    ".ogg",
    ".opus",
    ".amr",
    ".aac",
    ".m4a",
    ".mp4",
    ".mov",
    ".avi",
    ".webm",
    ".apk",
}
IMAGES = {".png", ".jpg", ".jpeg", ".webp"}
AUDIO = {".wav", ".mp3", ".ogg", ".opus", ".amr", ".aac", ".m4a"}
VIDEO = {".mp4", ".mov", ".avi", ".webm"}
# Wall-clock limit for the parser subprocess. PDFs get more because scanned pages are OCR'd
# (text.pdf.OCR_SECONDS of OCR, plus rendering and text extraction).
PARSE_SECONDS = {".pdf": 110}
DEFAULT_PARSE_SECONDS = 50


class UploadRejected(ValueError):
    """A file refused before or while parsing. The message is a fixed sentence written here,
    safe to show the user: it never contains the file name or any of the file's content."""


ARCHIVES = {
    ".docx": ("word/document.xml", "Word (DOCX)"),
    ".pptx": ("ppt/presentation.xml", "PowerPoint (PPTX)"),
    ".apk": ("AndroidManifest.xml", "Android app (APK)"),
}


def inspect_zip(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        members = z.infolist()
        if len(members) > 5000 or sum(i.file_size for i in members) > 80 * 1024 * 1024:
            raise UploadRejected("The archive inside this file would unpack to too many or too large files, so it was not opened.")
        for item in members:
            path = PurePosixPath(item.filename.replace("\\", "/"))
            if path.is_absolute() or ".." in path.parts or item.flag_bits & 1:
                raise UploadRejected("The archive inside this file is encrypted or has unsafe file paths, so it was not opened.")
            if item.file_size > max(1024 * 1024, item.compress_size * 200):
                raise UploadRejected("The archive inside this file is compressed suspiciously hard (a possible zip bomb), so it was not opened.")
        return {i.filename for i in members}


def mismatch(ext, kind):
    return UploadRejected(f"The name ends in {ext}, but the content is not a valid {kind} file, so it was not opened.")


def validate_upload(name, data):
    ext = Path(name).suffix.lower()
    if ext not in EXTENSIONS:
        raise UploadRejected(
            "This file type is not supported. Use text, PDF, DOCX, PPTX, PNG/JPEG/WEBP, common audio or video, "
            "or APK (PPTX instead of legacy PPT)."
        )
    if not data:
        raise UploadRejected("The file is empty.")
    if len(data) > MAX_FILE_BYTES:
        raise UploadRejected("The file is larger than the 20 MB limit.")
    if ext == ".pdf" and not data.startswith(b"%PDF-"):
        raise mismatch(ext, "PDF")
    if ext in ARCHIVES:
        expected, kind = ARCHIVES[ext]
        try:
            names = inspect_zip(data)
        except zipfile.BadZipFile:
            raise mismatch(ext, kind) from None
        if expected not in names:
            raise mismatch(ext, kind)
    if ext in IMAGES:
        from PIL import Image

        Image.MAX_IMAGE_PIXELS = 16_000_000
        try:
            with Image.open(io.BytesIO(data)) as image:
                if image.width * image.height > 16_000_000:
                    raise UploadRejected("The image is larger than the 16-megapixel limit.")
                if image.format not in {"PNG", "JPEG", "WEBP"}:
                    raise mismatch(ext, "PNG, JPEG or WEBP image")
                image.verify()
        except UploadRejected:
            raise
        except Image.DecompressionBombError:
            raise UploadRejected("The image is larger than the 16-megapixel limit.") from None
        except Exception:
            raise mismatch(ext, "PNG, JPEG or WEBP image") from None
    if ext in AUDIO | VIDEO:
        plausible = (
            data.startswith((b"RIFF", b"ID3", b"OggS", b"#!AMR", b"\x1a\x45\xdf\xa3"))
            or data[4:8] == b"ftyp"
            or data[0] == 0xFF
        )
        if not plausible:
            raise mismatch(ext, "audio or video")
    return ext


def parse_upload(name, data, source):
    ext = validate_upload(name, data)
    seconds = PARSE_SECONDS.get(ext, DEFAULT_PARSE_SECONDS)
    with tempfile.TemporaryDirectory(prefix="ridsca-") as directory:
        path = Path(directory) / ("input" + ext)
        path.write_bytes(data)
        try:
            result = subprocess.run(
                [sys.executable, "-m", "ridsca.parser_worker", str(path), source],
                cwd=ROOT,
                capture_output=True,
                timeout=seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise UploadRejected(f"Reading this file took longer than {seconds} seconds, so it was stopped.") from None
        if result.returncode or len(result.stdout) > 250_000:
            raise UploadRejected("The file reader stopped early: it crashed or hit a memory or output limit.")
        obj = json.loads(result.stdout.decode("utf-8"))
        if "error" in obj:
            # The worker's own message names only an exception type; keep the user-facing one plain.
            raise UploadRejected("The file could not be read. It may be damaged or use a variant RIDSca does not support.")
        return ParsedInput.model_validate(obj)


def clamp_text(text):
    return text[:MAX_TEXT], len(text) > MAX_TEXT
