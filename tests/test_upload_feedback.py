"""Rejected uploads: a plain reason in the check, an honest summary, and a chat that can explain it."""

import io
import subprocess
import zipfile

import pytest

from ridsca.core.config import Settings
from ridsca.file_problems import FILE_PROBLEMS
from ridsca.parsing import EXTENSIONS, UploadRejected, parse_upload, validate_upload
from ridsca.service import Analyzer
from ridsca.text.chat import explain_coverage
from ridsca.text.guardrails import explicit_chat_topic

# Smallest headers that identify a program; none of these can run.
WINDOWS_PROGRAM = b"MZ" + b"\x00" * 58 + (128).to_bytes(4, "little") + b"\x00" * 64 + b"PE\x00\x00" + b"\x00" * 80
LINUX_PROGRAM = b"\x7fELF" + b"\x00" * 200
MAC_PROGRAM = b"\xcf\xfa\xed\xfe" + b"\x00" * 200
OLD_OFFICE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 200
LOCKED_OFFICE = OLD_OFFICE + "EncryptedPackage".encode("utf-16-le")


@pytest.fixture
def engine(tmp_path):
    return Analyzer(Settings(url_index=str(tmp_path / "urls.csv"), apk_index=str(tmp_path / "apk.sqlite")))


def zipped(**members):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for name, body in members.items():
            z.writestr(name, body)
    return b.getvalue()


@pytest.mark.parametrize(
    "name,data,expected",
    [
        ("invoice.pdf", b"hello", "not a valid PDF"),
        ("letter.docx", b"hello", "not a valid Word (DOCX)"),
        ("letter.docx", zipped(**{"other.xml": "x"}), "not a valid Word (DOCX)"),
        ("slides.pptx", b"plain text", "not a valid PowerPoint (PPTX)"),
        ("app.apk", b"hello", "not a valid Android app (APK)"),
        ("photo.jpg", b"hello", "not a valid PNG, JPEG or WEBP image"),
        ("setup.exe", WINDOWS_PROGRAM, "type is not supported"),
        ("empty.pdf", b"", "nothing inside"),
    ],
)
def test_rejection_states_the_reason(name, data, expected):
    with pytest.raises(UploadRejected) as caught:
        validate_upload(name, data)
    assert expected in str(caught.value)


@pytest.mark.parametrize(
    "name,data,kind",
    [
        ("invoice.pdf", WINDOWS_PROGRAM, "disguised"),
        ("bill.txt", WINDOWS_PROGRAM, "disguised"),
        ("photo.jpg", LINUX_PROGRAM, "disguised"),
        ("letter.docx", MAC_PROGRAM, "disguised"),
        ("app.apk", WINDOWS_PROGRAM, "disguised"),
        ("statement.pdf", zipped(**{"AndroidManifest.xml": "x"}), "disguised"),
        ("letter.docx", zipped(**{"AndroidManifest.xml": "x"}), "disguised"),
        ("setup.exe", WINDOWS_PROGRAM, "program"),  # openly a program, not disguised
        ("invoice.pdf", b"<html>not found</html>", "mismatch"),
        ("invoice.pdf", b"MZ" + b"\x00" * 200, "mismatch"),  # no PE header: not proven to be a program
        ("letter.docx", OLD_OFFICE, "old_office"),
        ("letter.docx", LOCKED_OFFICE, "locked"),
        ("song.mp3", b"x", "media"),
        ("letter.doc", OLD_OFFICE, "unsupported"),
        ("letter.docx", zipped(**{"word/document.xml": "x", "../escape": "x"}), "unsafe_paths"),
        ("empty.pdf", b"", "empty"),
    ],
)
def test_each_situation_has_its_own_kind(name, data, kind):
    with pytest.raises(UploadRejected) as caught:
        validate_upload(name, data)
    assert caught.value.kind == kind and caught.value.label == FILE_PROBLEMS[kind][0]


def test_size_limit_has_its_own_kind():
    with pytest.raises(UploadRejected) as caught:
        validate_upload("big.pdf", b"%PDF-" + bytes(20 * 1024 * 1024))
    assert caught.value.kind == "too_large"


def test_harmless_files_are_not_called_programs():
    assert validate_upload("note.txt", b"MZ Traders: your order is ready. " * 10) == ".txt"
    assert validate_upload("app.apk", zipped(**{"AndroidManifest.xml": "x"})) == ".apk"
    assert validate_upload("letter.docx", zipped(**{"word/document.xml": "x"})) == ".docx"


def test_huge_image_has_its_own_kind():
    from PIL import Image

    out = io.BytesIO()
    Image.new("1", (5000, 4000)).save(out, "PNG")  # 20 megapixels
    with pytest.raises(UploadRejected) as caught:
        validate_upload("photo.png", out.getvalue())
    assert caught.value.kind == "image_too_large"


def test_file_without_words_is_said_plainly(engine):
    r = engine.analyze("", [("note.txt", b"  \n ")], consent=True)
    assert any(c.component == "No readable text found" for c in r.checks)
    assert "No readable text was found in attachment-1." in r.summary
    assert r.risk_band == "Inconclusive"


def test_locked_pdf_is_named_in_the_summary(engine):
    from pypdf import PdfWriter

    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.encrypt("secret", algorithm="RC4-128")
    out = io.BytesIO()
    writer.write(out)
    r = engine.analyze("", [("locked.pdf", out.getvalue())], consent=True)
    assert r.summary.startswith("Nothing in this case could be analysed: attachment-1 (file is locked with a password).")
    assert not any(c.component == "No readable text found" for c in r.checks)


def test_coverage_tab_writes_file_problems_in_full():
    from streamlit.testing.v1 import AppTest

    def page():
        from ridsca.core.config import Settings
        from ridsca.service import Analyzer
        from ridsca.ui.evidence import render_coverage

        files = [("a.pdf", b""), ("a.txt", b"hello"), ("b.txt", b"hello")]
        render_coverage(Analyzer(Settings()).analyze("", files, consent=True))

    at = AppTest.from_function(page, default_timeout=30).run()
    assert not at.exception
    assert [w.value.split("\n")[0] for w in at.warning] == ["**Attachment 1: File is empty**"]
    assert "looked at it only once" in at.info[0].value


def test_encrypted_archive_is_locked_not_unsafe():
    data = bytearray(zipped(**{"word/document.xml": "x"}))
    data[data.index(b"PK\x01\x02") + 8] |= 1  # "encrypted" flag in the central directory
    with pytest.raises(UploadRejected) as caught:
        validate_upload("letter.docx", bytes(data))
    assert caught.value.kind == "locked"


def test_reader_timeout_crash_and_damage_are_different(monkeypatch):
    def run(result):
        def fake(*args, **kwargs):
            if isinstance(result, Exception):
                raise result
            return result

        monkeypatch.setattr("ridsca.parsing.subprocess.run", fake)
        with pytest.raises(UploadRejected) as caught:
            parse_upload("a.txt", b"hello", "attachment-1")
        return caught.value.kind

    assert run(subprocess.TimeoutExpired("reader", 50)) == "timeout"
    assert run(subprocess.CompletedProcess([], 1, b"", b"")) == "reader_stopped"
    assert run(subprocess.CompletedProcess([], 0, b'{"error": "x"}', b"")) == "unreadable"


VOICE_NOTE = b"OggS" + b"\x00" * 200


@pytest.mark.parametrize(
    "ext", ["wav", "mp3", "ogg", "opus", "amr", "aac", "m4a", "mp4", "mov", "avi", "webm"]
)
def test_audio_and_video_are_refused(ext):
    assert f".{ext}" not in EXTENSIONS
    with pytest.raises(UploadRejected, match="type is not supported"):
        validate_upload(f"clip.{ext}", VOICE_NOTE)


def test_voice_note_next_to_a_message(engine):
    r = engine.analyze("Send your OTP now", [("voice.ogg", VOICE_NOTE)], consent=True)
    assert r.risk_band == "High risk"  # the message was still analysed
    assert any(c.status == "failed" and "type is not supported" in c.detail for c in r.checks)
    assert "Not analysed: attachment-1 (audio and video cannot be checked)." in r.summary


def test_chat_says_ai_authorship_is_not_checked(engine):
    r = engine.analyze("Send your OTP now", consent=True)
    assert "does not check whether text or images were generated" in engine.chat("Was this written by AI?", r)


def test_rejection_is_still_a_value_error():
    # Older callers catch ValueError; the new class must not break them.
    with pytest.raises(ValueError):
        validate_upload("x.pdf", b"hello")


def test_zip_limits_state_the_reason():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", "x" * 2_000_000)
    with pytest.raises(UploadRejected, match="zip bomb"):
        validate_upload("x.apk", b.getvalue())
    with pytest.raises(UploadRejected, match="unsafe file paths"):
        validate_upload("x.apk", zipped(**{"AndroidManifest.xml": "x", "../escape": "x"}))


def test_reason_never_contains_name_or_content(engine):
    r = engine.analyze("", [("my-bank-statement-4321.pdf", b"SECRET-OTP-998877 not a pdf")], consent=True)
    text = r.model_dump_json()
    assert "my-bank-statement" not in text and "998877" not in text


def test_disguised_program_is_a_warning_sign(engine):
    r = engine.analyze("", [("invoice.pdf", WINDOWS_PROGRAM)], consent=True)
    assert [f.category for f in r.findings] == ["disguised_file"]
    assert "really a Windows program" in r.findings[0].detail
    assert r.risk_band == "Suspicious" and r.risk_score == 55
    failed = [c for c in r.checks if c.status == "failed"]
    assert [c.component for c in failed] == ["Program disguised as another file"]
    assert "Not analysed: attachment-1 (program disguised as another file)." in r.summary


@pytest.mark.parametrize(
    "name,data,label",
    [
        ("invoice.pdf", b"hello", "File content does not match its name"),
        ("letter.docx", OLD_OFFICE, "Old Word or PowerPoint format"),
        ("letter.docx", LOCKED_OFFICE, "File is locked with a password"),
        ("letter.docx", zipped(**{"word/document.xml": "x", "../escape": "x"}), "File has unsafe contents inside"),
        ("setup.exe", WINDOWS_PROGRAM, "Program files cannot be checked"),
        ("empty.pdf", b"", "File is empty"),
        ("notes.json", b"{broken", "File is damaged or cannot be read"),
    ],
)
def test_other_rejections_never_add_risk(engine, name, data, label):
    r = engine.analyze("", [(name, data)], consent=True)
    assert [c.component for c in r.checks if c.status == "failed"] == [label]
    assert not r.findings and r.risk_band == "Inconclusive" and r.risk_score is None
    assert r.summary.startswith(f"Nothing in this case could be analysed: attachment-1 ({label[0].lower()}{label[1:]}).")
    assert "safe" in r.summary  # still says it does not establish safety


def test_summary_names_each_file_and_reason(engine):
    r = engine.analyze("Hello", [("a.pdf", b"hello"), ("b.pdf", b"")], consent=True)
    assert "Not analysed: attachment-1 (file content does not match its name), attachment-2 (file is empty)." in r.summary


def test_rejected_file_next_to_a_message(engine):
    r = engine.analyze("Send your OTP now", [("photo.jpg", b"hello")], consent=True)
    assert r.risk_band == "High risk"  # the message was still analysed
    assert r.summary.endswith("Not analysed: attachment-1 (file content does not match its name). See Check coverage for details.")


def test_no_rejection_leaves_summary_alone(engine):
    r = engine.analyze("Hello, see you at 5", consent=True)
    assert "Not analysed" not in r.summary and r.summary.startswith("No supported warning indicator")


def test_unexpected_parser_error_stays_generic(engine, monkeypatch):
    def boom(name, data, source):
        raise RuntimeError("C:/secret/path/input.pdf line 7")

    monkeypatch.setattr("ridsca.service.parse_upload", boom)
    r = engine.analyze("", [("a.pdf", b"%PDF-1.4")], consent=True)
    detail = next(c.detail for c in r.checks if c.component == "File is damaged or cannot be read")
    assert "could not read this file" in detail and "secret" not in detail


@pytest.mark.parametrize(
    "question",
    [
        "why did my file fail?",
        "Why was my image rejected?",
        "I don't understand this output, please explain it",
        "I dont understand",
        "what does this mean?",
        "why is it inconclusive",
        "the pdf couldn't be read",
        "it didn’t work",
        "samajh nahi aaya",
        "मुझे समझ नहीं आया",
    ],
)
def test_coverage_questions_route_to_coverage(question):
    assert explicit_chat_topic(question) == "coverage"


@pytest.mark.parametrize(
    "question,expected",
    [("What should I do next?", "actions"), ("Is this AI-generated?", "limits"), ("Explain the score", None)],
)
def test_other_questions_keep_their_topic(question, expected):
    assert explicit_chat_topic(question) == expected


def test_chat_explains_the_rejected_file(engine):
    r = engine.analyze("", [("invoice.pdf", b"hello")], consent=True)
    for question in ["why did my file fail?", "I don't understand this output, please explain it", "Explain the score"]:
        reply = engine.chat(question, r)
        assert "not a valid PDF" in reply and "attachment-1" in reply


def test_chat_explains_the_disguised_program(engine):
    r = engine.analyze("", [("invoice.pdf", WINDOWS_PROGRAM)], consent=True)
    for question in ["why did my file fail?", "Explain the score"]:
        assert "Program disguised as another file" in engine.chat(question, r)


def test_chat_with_findings_is_unchanged(engine):
    r = engine.analyze("Send your OTP now", consent=True)
    reply = engine.chat("Explain the score", r)
    assert reply.startswith(r.summary) and "[F-" in reply and "did not fully run" not in reply


def test_coverage_reply_lists_failures_first_and_caps():
    from ridsca.core.schema import Check, Report

    checks = [Check(component=f"Step {i}", status="partial", detail="part") for i in range(7)]
    checks.append(Check(component="File is empty", status="failed", source="attachment-2", detail="bad file"))
    report = Report(
        case_id="c", created_at="t", mode="baseline", risk_score=None, risk_band="Inconclusive",
        summary="S", checks=checks,
    )
    reply = explain_coverage(report)
    lines = [line for line in reply.splitlines() if line.startswith("- ")]
    assert lines[0].startswith("- attachment-2 · File is empty (failed)")
    assert lines[-1] == "- …and 2 more in the Check coverage tab."


def test_coverage_reply_when_everything_completed():
    from ridsca.core.schema import Check, Report

    report = Report(
        case_id="c", created_at="t", mode="baseline", risk_score=None, risk_band="Inconclusive",
        summary="S", checks=[Check(component="Rules", status="complete", detail="ok")],
    )
    assert explain_coverage(report).endswith("Every check that ran completed.")
