"""Private parser entrypoint (shared). Routes each file type to the owning track's parser.
No incoming filenames become commands or output paths."""

import json
from pathlib import Path
import sys
from ridsca.core.config import MAX_TEXT
from ridsca.core.schema import ParsedInput
from ridsca.media.decode import probe
from ridsca.text import documents
from ridsca.text.apk import inspect_package
from .parsing import AUDIO, VIDEO, IMAGES, clamp_text


def parse(path, source):
    ext = path.suffix.lower()
    r = ParsedInput(source=source, kind="document")
    if ext in documents.TEXT_FILES | documents.OFFICE_FILES | IMAGES:
        documents.parse(path, ext, r, IMAGES)
    elif ext in AUDIO:
        probe(path, r, "audio")
    elif ext in VIDEO:
        probe(path, r, "video")
    elif ext == ".apk":
        inspect_package(path, r)
    r.text, truncated = clamp_text(r.text)
    if truncated:
        r.add_check("Text coverage", "partial", f"Extracted text limited to {MAX_TEXT} characters.")
    return r


def main():
    try:
        # Linux defense in depth. This is resource isolation, not a kernel sandbox.
        try:
            import resource

            resource.setrlimit(resource.RLIMIT_CPU, (40, 40))
            resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 * 1024, 32 * 1024 * 1024))
            resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
            # Address-space cap against decompression and page-render bombs (inherited by Tesseract).
            resource.setrlimit(resource.RLIMIT_AS, (3 * 1024**3, 3 * 1024**3))
        except (ImportError, ValueError):
            pass
        result = parse(Path(sys.argv[1]), sys.argv[2]).model_dump()
    except Exception as exc:
        # Do not leak paths, document text, or subprocess diagnostics.
        result = {"error": f"Unable to parse this file ({type(exc).__name__})."}
    # Always UTF-8: on Windows the default stdout code page cannot encode Hindi or the OCR page labels.
    sys.stdout.buffer.write(json.dumps(result, ensure_ascii=False).encode("utf-8") + b"\n")


if __name__ == "__main__":
    main()
