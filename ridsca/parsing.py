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
from .file_problems import explain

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
    ".apk",
}
IMAGES = {".png", ".jpg", ".jpeg", ".webp"}
# Wall-clock limit for the parser subprocess. PDFs get more because scanned pages are OCR'd
# (text.pdf.OCR_SECONDS of OCR, plus rendering and text extraction).
PARSE_SECONDS = {".pdf": 110}
DEFAULT_PARSE_SECONDS = 50


MEDIA = {
    ".mp3", ".wav", ".ogg", ".opus", ".amr", ".aac", ".m4a", ".flac",
    ".mp4", ".mov", ".avi", ".webm", ".mkv", ".3gp",
}  # fmt: skip
PROGRAMS = {
    ".exe", ".msi", ".scr", ".com", ".bat", ".cmd", ".ps1", ".js", ".vbs", ".hta", ".lnk",
    ".jar", ".sh", ".dmg", ".pkg", ".xapk", ".apks", ".apkm",
}  # fmt: skip


class UploadRejected(ValueError):
    """A file refused before or while parsing. `kind` is a key of FILE_PROBLEMS, which holds the
    fixed label and message shown to the user."""

    def __init__(self, kind, **values):
        self.kind = kind
        self.label, message = explain(kind, **values)
        super().__init__(message)


ARCHIVES = {
    ".docx": ("word/document.xml", "Word (DOCX)"),
    ".pptx": ("ppt/presentation.xml", "PowerPoint (PPTX)"),
    ".apk": ("AndroidManifest.xml", "Android app (APK)"),
}


def inspect_zip(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        members = z.infolist()
        if len(members) > 5000 or sum(i.file_size for i in members) > 80 * 1024 * 1024:
            raise UploadRejected("zip_bomb")
        for item in members:
            path = PurePosixPath(item.filename.replace("\\", "/"))
            if path.is_absolute() or ".." in path.parts:
                raise UploadRejected("unsafe_paths")
            if item.flag_bits & 1:
                raise UploadRejected("locked")
            if item.file_size > max(1024 * 1024, item.compress_size * 200):
                raise UploadRejected("zip_bomb")
        return {i.filename for i in members}


def mismatch(ext, expected):
    return UploadRejected("mismatch", ext=ext, expected=expected)


# First bytes of Mac programs: 32/64-bit, both byte orders.
MACH_O = {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}
OLD_OFFICE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"  # DOC/PPT, and DOCX/PPTX locked with a password
ENCRYPTED_OFFICE = "EncryptedPackage".encode("utf-16-le")  # the part name a password-locked DOCX/PPTX has


def program_kind(ext, data):
    """Name the kind of program these bytes are, or None. Reads headers only."""
    if data[:2] == b"MZ" and len(data) >= 64:
        # "MZ" alone could start ordinary text; a real Windows program also points to a PE header.
        start = int.from_bytes(data[60:64], "little")
        if data[start : start + 4] == b"PE\0\0":
            return "a Windows program"
    if data[:4] == b"\x7fELF":
        return "a Linux or Android program"
    if data[:4] in MACH_O:
        return "a Mac program"
    if ext != ".apk" and data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                if "AndroidManifest.xml" in z.NameToInfo:
                    return "an Android app"
        except Exception:
            return None  # damaged archive: the checks below give the reason
    return None


def validate_upload(name, data):
    ext = Path(name).suffix.lower()
    if ext not in EXTENSIONS:
        raise UploadRejected("media" if ext in MEDIA else "program" if ext in PROGRAMS else "unsupported")
    if not data:
        raise UploadRejected("empty")
    program = program_kind(ext, data)
    if program:
        raise UploadRejected("disguised", ext=ext, program=program)
    if len(data) > MAX_FILE_BYTES:
        raise UploadRejected("too_large")
    if ext == ".pdf" and not data.startswith(b"%PDF-"):
        raise mismatch(ext, "PDF")
    if ext in ARCHIVES:
        expected, kind = ARCHIVES[ext]
        if ext != ".apk" and data.startswith(OLD_OFFICE):
            raise UploadRejected("locked" if ENCRYPTED_OFFICE in data else "old_office", ext=ext)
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
                    raise UploadRejected("image_too_large")
                if image.format not in {"PNG", "JPEG", "WEBP"}:
                    raise mismatch(ext, "PNG, JPEG or WEBP image")
                image.verify()
        except UploadRejected:
            raise
        except Image.DecompressionBombError:
            raise UploadRejected("image_too_large") from None
        except Exception:
            raise mismatch(ext, "PNG, JPEG or WEBP image") from None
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
            raise UploadRejected("timeout", seconds=seconds) from None
        if result.returncode or len(result.stdout) > 250_000:
            raise UploadRejected("reader_stopped")
        obj = json.loads(result.stdout.decode("utf-8"))
        if "error" in obj:
            # The worker's own message names only an exception type; keep the user-facing one plain.
            raise UploadRejected("unreadable")
        return ParsedInput.model_validate(obj)


def clamp_text(text):
    return text[:MAX_TEXT], len(text) > MAX_TEXT
