"""PDF reading and PDF risk findings.

parse_pdf() runs inside the parser subprocess. It never runs scripts, never initialises
forms, never extracts embedded files and never opens links. What the PDF *could* do is
recorded in metadata["pdf"]. analyze_pdf() runs in the service and turns that record into
findings, and sends link targets to the same URL checks as typed URLs.
"""

import hashlib
from pathlib import PurePosixPath
import re
import time
from urllib.parse import urlsplit

from ridsca.core.schema import Check, Finding
from . import ocr
from .urls import analyze_url, canonical_url

MAX_PAGES = 20
SCANNED_CHARS = 30  # a page with fewer non-space characters in its text layer is treated as scanned
OCR_PAGES = 5  # scanned pages OCR'd per PDF
OCR_SECONDS = 60  # wall-clock OCR budget per PDF; parsing.PARSE_SECONDS allows for it
OCR_DPI = 200
MIN_DPI = 100  # below this OCR is unreliable, so an oversized page is skipped instead
MAX_PIXELS = 16_000_000  # same cap as uploaded images
MAX_NODES = 50_000  # objects visited by the structure scan
MAX_LINKS = 50
MAX_ANNOTS = 200  # per page
RISKY_FILES = {
    ".apk", ".exe", ".msi", ".scr", ".bat", ".cmd", ".com", ".ps1", ".vbs", ".js", ".jse",
    ".wsf", ".hta", ".jar", ".dll", ".lnk", ".iso", ".dmg", ".sh", ".xapk", ".apks",
}  # fmt: skip
ACTIONS = {
    "/JavaScript": "javascript",
    "/Launch": "launch",
    "/SubmitForm": "submit_form",
    "/ImportData": "import_data",
    "/GoToR": "remote_goto",
    "/GoToE": "remote_goto",
    "/URI": "uri",
}

def parse_pdf(path, parsed):
    from pypdf import PdfReader

    reader = PdfReader(path)
    info = {"encrypted": bool(reader.is_encrypted)}
    parsed.metadata["pdf"] = info
    if reader.is_encrypted and not _unlock(reader):
        parsed.add_check(
            "PDF extraction",
            "unavailable",
            "Password-protected PDF: its content could not be read. Locked files are sometimes used "
            "to get past scanners; get the content another way and do not treat this file as checked.",
        )
        return
    pages = reader.pages
    info["pages"] = len(pages)
    info.update(scan_structure(reader))
    parts, scanned, links = [], [], []
    for i, page in enumerate(pages[:MAX_PAGES]):
        annots = link_annotations(page)
        text, anchors = page_text(page, [rect for rect, _ in annots])
        for (_, uri), anchor in zip(annots, anchors):
            if len(links) < MAX_LINKS:
                links.append({"page": i + 1, "uri": uri[:2048], "text": anchor[:200]})
        if len(re.sub(r"\s", "", text)) < SCANNED_CHARS:
            scanned.append(i)
        parts.append((f"[Page {i + 1}]", text))
    info["links"] = links
    ocr_scanned(path, scanned, parts, parsed)
    parsed.text = "\n\n".join(f"{label}\n{text}" for label, text in parts)
    if len(pages) > MAX_PAGES:
        parsed.add_check("PDF extraction", "partial", f"Only the first {MAX_PAGES} pages were read.")


def _unlock(reader):
    """Opens PDFs locked only with an owner password (permissions). Never guesses passwords."""
    try:
        return bool(reader.decrypt(""))
    except Exception:  # unsupported cipher or missing crypto dependency
        return False


def _res(value):
    return value.get_object() if hasattr(value, "get_object") else value


def _text(value):
    value = _res(value)
    if isinstance(value, bytes):
        return value.decode("latin-1", "replace")
    return "" if value is None else str(value)


def scan_structure(reader):
    """Counts actions and attachments in every object reachable from the trailer.

    pypdf decodes object streams and #-escaped names, so obfuscated spellings are seen too.
    Nothing is executed; stream contents are not decoded."""
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject

    counts, embedded, uris, triggers = {}, [], [], []
    seen, stack, nodes, complete = set(), [reader.trailer], 0, True

    def bump(key):
        counts[key] = counts.get(key, 0) + 1

    while stack:
        obj = stack.pop()
        if isinstance(obj, IndirectObject):
            ref = (obj.idnum, obj.generation)
            if ref in seen:
                continue
            seen.add(ref)
            try:
                obj = obj.get_object()
            except Exception:
                complete = False
                continue
        if not isinstance(obj, (DictionaryObject, ArrayObject)):
            continue
        nodes += 1
        if nodes > MAX_NODES:
            complete = False
            break
        if isinstance(obj, ArrayObject):
            stack.extend(obj)
            continue
        kind = _action_kind(obj)
        if kind == "uri":
            uri = _text(obj.get("/URI"))
            if uri.lower().startswith("javascript:"):
                kind = "javascript"
            elif len(uris) < MAX_LINKS:
                uris.append(uri[:2048])
        if kind:
            bump(kind)
        if "/EF" in obj:
            bump("embedded_file")
            if len(embedded) < 10:
                embedded.append(_text(obj.get("/UF") or obj.get("/F"))[:120])
        for key, value in dict.items(obj):
            if key in ("/OpenAction", "/AA"):
                triggers.append(value)
            elif key == "/JavaScript" and isinstance(_res(value), DictionaryObject) and "/S" not in _res(value):
                bump("auto_javascript")  # document-level scripts in the /Names tree run on open
            if key != "/Parent":
                stack.append(value)
    for trigger in triggers:
        for kind in set(_auto_actions(trigger)):
            bump("auto_" + kind)
    return {"features": counts, "embedded": embedded, "uris": uris, "scan_complete": complete}


def _action_kind(obj):
    kind = ACTIONS.get(_text(obj.get("/S")))
    if kind is None and "/JS" in obj:
        kind = "javascript"
    return kind


def _auto_actions(value, depth=0):
    """Action kinds that run automatically from an /OpenAction or /AA entry.

    A destination array (open at page 1, fit width) is not an action and yields nothing."""
    from pypdf.generic import ArrayObject, DictionaryObject

    value = _res(value)
    if depth > 8:
        return
    if isinstance(value, ArrayObject):  # an /Next chain of actions
        for item in list(value)[:50]:
            item = _res(item)
            if isinstance(item, DictionaryObject) and "/S" in item:
                yield from _auto_actions(item, depth + 1)
    elif isinstance(value, DictionaryObject):
        if "/S" in value:
            kind = _action_kind(value)
            if kind == "uri" and _text(value.get("/URI")).lower().startswith("javascript:"):
                kind = "javascript"
            if kind:
                yield kind
            if "/Next" in value:
                yield from _auto_actions(value["/Next"], depth + 1)
        else:  # additional-actions dictionary: /O, /C, /K, /F, /WC ... each holding an action
            for item in list(dict.values(value))[:20]:
                yield from _auto_actions(item, depth + 1)


def link_annotations(page):
    """[(rect, uri)] for clickable web links on a page."""
    from pypdf.generic import DictionaryObject

    found = []
    try:
        annots = _res(page.get("/Annots")) or []
        annots = list(annots)[:MAX_ANNOTS]
    except Exception:
        return found
    for ref in annots:
        try:
            annot = _res(ref)
            if not isinstance(annot, DictionaryObject) or _text(annot.get("/Subtype")) != "/Link":
                continue
            action = _res(annot.get("/A"))
            if not isinstance(action, DictionaryObject) or _text(action.get("/S")) != "/URI":
                continue
            uri = _text(action.get("/URI"))
            rect = [float(_res(x)) for x in _res(annot.get("/Rect"))][:4]
            if uri and len(rect) == 4:
                found.append((rect, uri))
        except Exception:
            continue
    return found


def page_text(page, rects):
    """Page text, plus the visible text inside each link rectangle."""
    if not rects:
        return page.extract_text() or "", []
    pieces = []

    def visit(text, cm, tm, _font, _size):
        if text.strip():
            x = tm[4] * cm[0] + tm[5] * cm[2] + cm[4]
            y = tm[4] * cm[1] + tm[5] * cm[3] + cm[5]
            pieces.append((x, y, text.strip()))

    text = page.extract_text(visitor_text=visit) or ""
    anchors = []
    for x1, y1, x2, y2 in rects:
        x1, x2 = sorted((x1, x2))
        y1, y2 = sorted((y1, y2))
        inside = [t for x, y, t in pieces if x1 - 2 <= x <= x2 + 2 and y1 - 2 <= y <= y2 + 2]
        anchors.append(" ".join(inside))
    return text, anchors


def render(page):
    """Grayscale bitmap of a page for OCR, or None when it cannot fit the pixel cap at MIN_DPI.

    Forms are not initialised, so no form scripts run; pdfium builds used here have no
    JavaScript engine."""
    width, height = page.get_size()  # points (1/72 inch)
    if width <= 0 or height <= 0:
        return None
    scale = OCR_DPI / 72
    if width * height * scale * scale > MAX_PIXELS:
        scale = (MAX_PIXELS / (width * height)) ** 0.5
    if scale < MIN_DPI / 72:
        return None
    bitmap = page.render(scale=scale, may_draw_forms=False, grayscale=True)
    return bitmap.to_pil()


def ocr_scanned(path, scanned, parts, parsed):
    """OCR pages that have no text layer; also decodes QR codes on them."""
    if not scanned:
        return
    todo, skipped = scanned[:OCR_PAGES], scanned[OCR_PAGES:]
    try:
        import pypdfium2 as pdfium

        document = pdfium.PdfDocument(str(path))
    except Exception:
        parsed.add_check(
            "PDF OCR",
            "unavailable",
            f"{_pages(scanned)} no text layer and could not be rendered for OCR; not read.",
        )
        return
    done, low, unread, too_large, qr = [], [], [], [], []
    engine = True
    deadline = time.monotonic() + OCR_SECONDS
    try:
        for i in todo:
            remaining = deadline - time.monotonic()
            if remaining < 3 or i >= len(document):
                skipped.append(i)
                continue
            image = render(document[i])
            if image is None:
                too_large.append(i)
                continue
            qr += ocr.decode_qr(image)
            if not engine:
                unread.append(i)
                continue
            try:
                text, confidence = ocr.read_text(image, timeout=min(15, remaining))
            except Exception as exc:
                engine = type(exc).__name__ != "TesseractNotFoundError"
                unread.append(i)
                continue
            label, layer = parts[i]
            parts[i] = (f"[Page {i + 1} · OCR]", (text + "\n" + layer).strip())
            done.append(i)
            if confidence is not None and confidence < ocr.LOW_CONFIDENCE:
                low.append((i, confidence))
    finally:
        document.close()
    if done:
        parsed.add_check(
            "PDF OCR",
            "complete",
            f"{_pages(done)} no text layer and were read with English/Hindi OCR; "
            "transcription errors are possible.",
        )
    for i, confidence in low:
        parsed.add_check(
            "PDF OCR quality",
            "partial",
            f"Page {i + 1} OCR confidence was {confidence:.0f}%; its text may be wrong or missing.",
        )
    if unread:
        parsed.add_check(
            "PDF OCR",
            "unavailable",
            f"OCR engine unavailable or timed out; {_pages(unread)} no text layer and were not read.",
        )
    if too_large:
        parsed.add_check(
            "PDF OCR", "partial", f"{_pages(too_large)} too large to render safely and were not read."
        )
    if skipped:
        parsed.add_check(
            "PDF OCR",
            "partial",
            f"OCR budget is {OCR_PAGES} scanned pages / {OCR_SECONDS} s per PDF; "
            f"{_pages(sorted(skipped))} not read.",
        )
    if qr:
        parsed.qr = (parsed.qr + qr)[: ocr.MAX_QR]
        parsed.add_check(
            "QR decoding",
            "complete",
            f"Decoded {len(qr)} QR payload(s) on scanned pages; never opened automatically.",
        )


def _pages(indexes):
    numbers = ", ".join(str(i + 1) for i in indexes[:10]) + ("…" if len(indexes) > 10 else "")
    return f"Page {numbers} has" if len(indexes) == 1 else f"Pages {numbers} have"


# ---------------------------------------------------------------- service (text track)

HOST = re.compile(r"(?i)\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}))\b")
NOT_TLDS = {"pdf", "doc", "docx", "jpg", "jpeg", "png", "apk", "html", "htm", "txt", "exe", "zip"}


def shown_host(text):
    for match in HOST.finditer(text):
        if match.group(2).lower() not in NOT_TLDS:
            return match.group(1).lower()
    return None


def link_mismatch(shown, uri):
    """True when the visible link text names a host that is not where the link goes."""
    host = shown_host(shown)
    if not host:
        return False
    try:
        target = urlsplit(canonical_url(uri)).hostname or ""
    except (ValueError, UnicodeError):
        return False
    host, target = host.removeprefix("www."), target.removeprefix("www.")
    return not (target == host or target.endswith("." + host))


def analyze_pdf(parsed, index_path):
    """Returns (findings, checks) from what parse_pdf recorded about the PDF's structure."""
    info = parsed.metadata.get("pdf") or {}
    if "features" not in info:
        return [], []
    source, findings, checks = parsed.source, [], []
    features = info["features"]

    def add(category, title, detail, weight, excerpt=""):
        ident = hashlib.sha256(f"{source}:{category}:{title}:{excerpt}".encode()).hexdigest()[:12]
        findings.append(
            Finding(
                id="F-" + ident,
                category=category,
                source=source,
                title=title,
                detail=detail,
                excerpt=excerpt[:350],
                weight=weight,
                method="pdf-structure",
            )
        )

    if features.get("launch") or features.get("auto_launch"):
        add(
            "pdf_launch",
            "PDF tries to start a program or open a file",
            "Launch actions can run software on the device. RIDSca never runs them.",
            60,
        )
    if features.get("auto_javascript"):
        add(
            "pdf_script",
            "PDF runs JavaScript when it is opened",
            "Letters, bills and official notices do not need scripts that run on opening. RIDSca did not run it.",
            40,
        )
    elif features.get("javascript"):
        add(
            "pdf_script",
            "PDF contains JavaScript",
            "Letters, bills and official notices rarely need scripts. RIDSca did not run it.",
            30,
        )
    if features.get("auto_uri"):
        add(
            "pdf_auto_link",
            "PDF opens a web address by itself",
            "The file is set to open a website as soon as it is viewed.",
            30,
        )
    if features.get("submit_form") or features.get("import_data"):
        add(
            "pdf_form_submit",
            "PDF form can send what you type to a server",
            "Do not type personal or banking details into a form in a file you were sent.",
            30,
        )
    if features.get("embedded_file"):
        names = [n for n in info.get("embedded", []) if n]
        risky = [n for n in names if PurePosixPath(n.lower()).suffix in RISKY_FILES]
        if risky:
            add(
                "pdf_embedded_file",
                "PDF hides an app or program file",
                f"Attached inside the PDF: {', '.join(risky[:3])}. Do not open or install it.",
                55,
                risky[0],
            )
        else:
            listed = f": {', '.join(names[:3])}" if names else ""
            add(
                "pdf_embedded_file",
                "PDF has files attached inside it",
                f"{features['embedded_file']} attached file(s){listed}. RIDSca did not open them.",
                20,
            )
    checks.append(
        Check(
            component="PDF structure scan",
            status="complete" if info.get("scan_complete") else "partial",
            source=source,
            detail="Looked for scripts, launch actions, form submission and attached files without running "
            "or extracting anything."
            + ("" if info.get("scan_complete") else " Some objects were unreadable or over the scan limit."),
        )
    )

    # Link targets: those with visible text first, then other URI actions found in the structure.
    links = list(info.get("links", []))
    known = {link["uri"] for link in links}
    links += [{"page": None, "uri": u, "text": ""} for u in info.get("uris", []) if u not in known]
    web = [link for link in links if re.match(r"(?i)(?:https?://|www\.)", link["uri"])]
    checked = set()
    for link in web:
        uri, shown = link["uri"], link.get("text", "")
        if shown and link_mismatch(shown, uri):
            add(
                "url_deception",
                "Link text shows a different address than where it leads",
                f'The link reads "{shown[:80]}" but opens {urlsplit(uri).hostname or uri}.',
                40,
                uri,
            )
        if uri in checked or uri in parsed.text:
            continue  # visible URLs are already checked with the rest of the text
        checked.add(uri)
        fs, cs = analyze_url(uri, source, index_path)
        findings += fs
        checks += cs
    if web:
        checks.append(
            Check(
                component="PDF links",
                status="complete",
                source=source,
                detail=f"{len(web)} clickable link target(s) checked like typed URLs; none were opened.",
            )
        )
    return findings, checks
