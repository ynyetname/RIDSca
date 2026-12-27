"""Rejected uploads: a plain reason in the check, an honest summary, and a chat that can explain it."""

import io
import zipfile

import pytest

from ridsca.core.config import Settings
from ridsca.parsing import EXTENSIONS, UploadRejected, validate_upload
from ridsca.service import Analyzer
from ridsca.text.chat import explain_coverage
from ridsca.text.guardrails import explicit_chat_topic

WINDOWS_PROGRAM = b"MZ\x90\x00" + b"\x00" * 200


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
        ("invoice.pdf", WINDOWS_PROGRAM, "not a valid PDF"),
        ("letter.docx", WINDOWS_PROGRAM, "not a valid Word (DOCX)"),
        ("letter.docx", zipped(**{"other.xml": "x"}), "not a valid Word (DOCX)"),
        ("slides.pptx", b"plain text", "not a valid PowerPoint (PPTX)"),
        ("app.apk", WINDOWS_PROGRAM, "not a valid Android app (APK)"),
        ("photo.jpg", WINDOWS_PROGRAM, "not a valid PNG, JPEG or WEBP image"),
        ("setup.exe", WINDOWS_PROGRAM, "type is not supported"),
        ("empty.pdf", b"", "empty"),
    ],
)
def test_rejection_states_the_reason(name, data, expected):
    with pytest.raises(UploadRejected) as caught:
        validate_upload(name, data)
    assert expected in str(caught.value)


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
    assert "1 attachment was rejected" in r.summary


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


def test_disguised_file_alone(engine):
    r = engine.analyze("", [("invoice.pdf", WINDOWS_PROGRAM)], consent=True)
    failed = [c for c in r.checks if c.status == "failed"]
    assert len(failed) == 1 and "not a valid PDF" in failed[0].detail
    assert "Other inputs were still analyzed" not in failed[0].detail
    assert r.risk_band == "Inconclusive" and r.risk_score is None
    assert r.summary.startswith("Nothing in this case could be analysed: 1 attachment was rejected")
    assert "safe" in r.summary  # still says it does not establish safety


def test_rejected_file_next_to_a_message(engine):
    r = engine.analyze("Send your OTP now", [("photo.jpg", WINDOWS_PROGRAM)], consent=True)
    assert r.risk_band == "High risk"  # the message was still analysed
    assert r.summary.endswith("1 attachment was rejected and not analysed; see Check coverage for the reason.")


def test_no_rejection_leaves_summary_alone(engine):
    r = engine.analyze("Hello, see you at 5", consent=True)
    assert "rejected" not in r.summary and r.summary.startswith("No supported warning indicator")


def test_unexpected_parser_error_stays_generic(engine, monkeypatch):
    def boom(name, data, source):
        raise RuntimeError("C:/secret/path/input.pdf line 7")

    monkeypatch.setattr("ridsca.service.parse_upload", boom)
    r = engine.analyze("", [("a.pdf", b"%PDF-1.4")], consent=True)
    detail = next(c.detail for c in r.checks if c.component == "Upload parsing")
    assert "could not be read" in detail and "secret" not in detail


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
    r = engine.analyze("", [("invoice.pdf", WINDOWS_PROGRAM)], consent=True)
    for question in ["why did my file fail?", "I don't understand this output, please explain it", "Explain the score"]:
        reply = engine.chat(question, r)
        assert "not a valid PDF" in reply and "attachment-1" in reply


def test_chat_with_findings_is_unchanged(engine):
    r = engine.analyze("Send your OTP now", consent=True)
    reply = engine.chat("Explain the score", r)
    assert reply.startswith(r.summary) and "[F-" in reply and "did not fully run" not in reply


def test_coverage_reply_lists_failures_first_and_caps():
    from ridsca.core.schema import Check, Report

    checks = [Check(component=f"Step {i}", status="partial", detail="part") for i in range(7)]
    checks.append(Check(component="Upload parsing", status="failed", source="attachment-2", detail="bad file"))
    report = Report(
        case_id="c", created_at="t", mode="baseline", risk_score=None, risk_band="Inconclusive",
        summary="S", checks=checks,
    )
    reply = explain_coverage(report)
    lines = [line for line in reply.splitlines() if line.startswith("- ")]
    assert lines[0].startswith("- attachment-2 · Upload parsing (failed)")
    assert lines[-1] == "- …and 2 more in the Check coverage tab."


def test_coverage_reply_when_everything_completed():
    from ridsca.core.schema import Check, Report

    report = Report(
        case_id="c", created_at="t", mode="baseline", risk_score=None, risk_band="Inconclusive",
        summary="S", checks=[Check(component="Rules", status="complete", detail="ok")],
    )
    assert explain_coverage(report).endswith("Every check that ran completed.")
