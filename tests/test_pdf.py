"""Scanned and malicious PDFs: structure findings, link checks, contained OCR, chunked LLM reading.
All sample PDFs are generated here; nothing in them is run or opened."""

import io
import shutil

import pytest
from pypdf import PdfWriter
from pypdf.annotations import Link
from pypdf.generic import ArrayObject, DecodedStreamObject, DictionaryObject, NameObject, TextStringObject

from ridsca.core.config import Settings
from ridsca.core.schema import SemanticFinding, SemanticResponse
from ridsca.parsing import parse_upload
from ridsca.service import Analyzer
from ridsca.text import chunking
from ridsca.text.pdf import link_mismatch
from ridsca.text.semantic import guarded_llm


def text_pdf(text="Your statement is attached.", size=(300, 300)):
    writer = PdfWriter()
    page = writer.add_blank_page(width=size[0], height=size[1])
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    page[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): writer._add_object(font)})}
    )
    stream = DecodedStreamObject()
    stream.set_data(f"BT /F1 12 Tf 30 250 Td ({text}) Tj ET".encode())
    page[NameObject("/Contents")] = writer._add_object(stream)
    return writer


def pdf_bytes(writer):
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def analyze(data, tmp_path):
    settings = Settings(url_index=str(tmp_path / "urls.csv"), apk_index=str(tmp_path / "apk.sqlite"))
    return Analyzer(settings).analyze(uploads=[("letter.pdf", data)], consent=True)


def categories(report):
    return {f.category for f in report.findings}


def test_plain_pdf_has_no_structure_findings(tmp_path):
    writer = text_pdf()
    # Opening at page 1 is a destination, not an action, and must not be flagged.
    writer._root_object[NameObject("/OpenAction")] = ArrayObject(
        [writer.pages[0].indirect_reference, NameObject("/Fit")]
    )
    report = analyze(pdf_bytes(writer), tmp_path)
    assert not {c for c in categories(report) if c.startswith("pdf_")}
    assert any(c.component == "PDF structure scan" and c.status == "complete" for c in report.checks)


def test_document_javascript_and_hidden_apk(tmp_path):
    writer = text_pdf()
    writer.add_js("app.alert('Update your KYC');")
    writer.add_attachment("KYC-update.apk", b"PK\x03\x04 not a real app")
    report = analyze(pdf_bytes(writer), tmp_path)
    titles = {f.title for f in report.findings}
    assert "PDF runs JavaScript when it is opened" in titles
    assert "PDF hides an app or program file" in titles
    assert report.risk_score >= 70


def test_launch_action_on_open(tmp_path):
    writer = text_pdf()
    action = DictionaryObject(
        {NameObject("/S"): NameObject("/Launch"), NameObject("/F"): TextStringObject("cmd.exe")}
    )
    writer._root_object[NameObject("/OpenAction")] = writer._add_object(action)
    assert "pdf_launch" in categories(analyze(pdf_bytes(writer), tmp_path))


def test_link_text_differs_from_target(tmp_path):
    writer = text_pdf("www.sbi.co.in")
    writer.add_annotation(0, Link(rect=(25, 240, 140, 265), url="http://sbi-kyc-update.example/login"))
    parsed = parse_upload("letter.pdf", pdf_bytes(writer), "attachment-1")
    link = parsed.metadata["pdf"]["links"][0]
    assert link["text"] == "www.sbi.co.in" and link["uri"].startswith("http://sbi-kyc")
    report = analyze(pdf_bytes(writer), tmp_path)
    assert "Link text shows a different address than where it leads" in {f.title for f in report.findings}
    # The visible URL and the hidden target both went through the URL checks (never visited).
    assert sum(c.component == "URL lexical analysis" for c in report.checks) == 2
    assert any(c.component == "PDF links" for c in report.checks)


@pytest.mark.parametrize(
    "shown,uri,expected",
    [
        ("www.sbi.co.in", "https://sbi.co.in/x", False),
        ("sbi.co.in", "https://retail.sbi.co.in/x", False),
        ("Click here to update KYC", "https://evil.example/", False),
        ("sbi.co.in", "https://sbi.co.in.evil.example/", True),
        ("statement.pdf", "https://evil.example/", False),
    ],
)
def test_link_mismatch(shown, uri, expected):
    assert link_mismatch(shown, uri) is expected


def test_locked_pdf_is_a_visible_check():
    writer = text_pdf("Send your OTP")
    writer.encrypt("secret", algorithm="RC4-128")
    parsed = parse_upload("locked.pdf", pdf_bytes(writer), "a")
    assert any(c.status == "failed" and c.component == "File is locked with a password" for c in parsed.checks)


def test_owner_password_only_is_still_read():
    writer = text_pdf("Send your OTP")
    writer.encrypt("", owner_password="owner", algorithm="RC4-128")
    assert "Send your OTP" in parse_upload("permissions.pdf", pdf_bytes(writer), "a").text


def scanned_pdf(image):
    out = io.BytesIO()
    image.save(out, "PDF", resolution=100)
    return out.getvalue()


def test_scanned_page_qr_is_decoded():
    import cv2
    import numpy as np
    from PIL import Image

    qr = cv2.QRCodeEncoder_create().encode("upi://pay?pa=refund@examplebank&am=1")
    qr = np.pad(qr, 4, constant_values=255)
    qr = cv2.resize(qr, None, fx=8, fy=8, interpolation=cv2.INTER_NEAREST)
    page = Image.new("L", (850, 1100), 255)
    page.paste(Image.fromarray(qr), (100, 100))
    parsed = parse_upload("scan.pdf", scanned_pdf(page), "a")
    assert parsed.qr == ["upi://pay?pa=refund@examplebank&am=1"]
    assert any(c.component == "PDF OCR" for c in parsed.checks)


@pytest.mark.skipif(not shutil.which("tesseract"), reason="tesseract not installed")
def test_scanned_page_text_is_ocrd():
    from PIL import Image, ImageDraw, ImageFont

    page = Image.new("L", (1700, 400), 255)
    ImageDraw.Draw(page).text((50, 100), "Send your OTP now", fill=0, font=ImageFont.load_default(size=80))
    parsed = parse_upload("scan.pdf", scanned_pdf(page), "a")
    assert "[Page 1 · OCR]" in parsed.text and "OTP" in parsed.text


def test_oversized_scanned_page_is_skipped():
    writer = PdfWriter()
    writer.add_blank_page(width=14400, height=14400)  # 200 x 200 inch page
    parsed = parse_upload("huge.pdf", pdf_bytes(writer), "a")
    assert any("too large to render" in c.detail for c in parsed.checks)


# ---------------------------------------------------------------- semantic chunking


def long_document():
    loan = "Congratulations, your personal loan of Rs 5,00,000 is pre-approved at 2% interest. " * 40
    bank = "Your KYC is pending. Share the OTP sent to your phone to keep the account active. " * 40
    weather = "Tomorrow will be sunny with light winds in the evening and clear skies. " * 40
    return f"[Page 1]\n{weather}\n\n[Page 2]\n{loan}\n\n[Page 3]\n{bank}"


def test_chunks_are_exact_bounded_and_cover_everything():
    text = long_document() * 3
    chunks, method = chunking.chunk(text)
    assert method == "paragraph" and len(chunks) > 1
    assert all(len(c) <= chunking.MAX_CHARS and c in text for c in chunks)
    covered = "".join(chunks)
    assert sum(not ch.isspace() for ch in covered) == sum(not ch.isspace() for ch in text)


def test_semantic_breaks_follow_topic_shift():
    topics = ("loan", "otp", "weather")
    paragraphs = [f"{topic} paragraph {i}. " * 40 for topic in topics for i in range(4)]
    text = "\n\n".join(paragraphs)

    def embed(texts, query=False):  # one direction per topic
        return [[float(topic in t) for topic in topics] for t in texts]

    chunks, method = chunking.chunk(text, embed)
    assert method == "semantic"
    assert all(len({topic for topic in topics if topic in c}) == 1 for c in chunks)


class CountingModels:
    def __init__(self):
        self.read = []

    def embed(self, *args, **kwargs):
        raise RuntimeError("offline")

    def injection(self, text):
        return False

    def semantic(self, text, refs):
        self.read.append(text)
        quote = "Share the OTP sent to your phone"
        found = [SemanticFinding(category="credentials", quote=quote)] if quote in text else []
        return SemanticResponse(findings=found)


def test_llm_reads_risky_chunk_beyond_5000_characters():
    body = long_document()
    assert body.index("Share the OTP") > 5000
    models = CountingModels()
    settings = Settings(mode="local", llm_chunks=1)
    findings, checks = guarded_llm("attachment-1", body, [], settings, models)
    assert len(models.read) == 1 and "Share the OTP" in models.read[0]
    assert {f.category for f in findings} == {"credentials"}
    assert "not read by the model" in checks[0].detail
