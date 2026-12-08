"""Shared contracts between the text and media tracks, tested without ffmpeg or real models."""

import ast
import io
from pathlib import Path

import numpy as np
import pytest

from ridsca.core.config import Settings
from ridsca.core.schema import AudioClip, ParsedInput, SemanticResponse
from ridsca.media import audio as media_audio, video as media_video
from ridsca.media.quality import measure, quality_checks
from ridsca.media.vad import windows
from ridsca.service import Analyzer
from ridsca.text import asr

ROOT = Path(__file__).resolve().parents[1]
RATE = 16000


def clip(seconds=10.0, level=0.1, source="attachment-1"):
    samples = (np.random.default_rng(0).standard_normal(int(seconds * RATE)) * level).astype(np.float32)
    return AudioClip(source=source, samples=samples, duration=seconds, quality=measure(samples))


class FakeTextModels:
    def __init__(self, segments=None):
        self.s = Settings(mode="local")
        self.segments = segments or []

    def embed(self, *args, **kwargs):
        raise RuntimeError("offline")

    def rerank(self, *args):
        raise RuntimeError("offline")

    def injection(self, text):
        return False

    def semantic(self, text, refs):
        return SemanticResponse(findings=[])

    def transcribe(self, samples):
        return self.segments, "en"


class FakeMediaModels:
    def __init__(self):
        self.s = Settings(mode="local")

    def audio_score(self, samples):
        return 0.75

    def image_score(self, image):
        return 0.25


@pytest.mark.parametrize("track,forbidden", [("text", "ridsca.media"), ("media", "ridsca.text")])
def test_tracks_do_not_import_each_other(track, forbidden):
    for path in (ROOT / "ridsca" / track).glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(forbidden), f"{path.name} imports {node.module}"
            if isinstance(node, ast.Import):
                assert not any(a.name.startswith(forbidden) for a in node.names), path.name


def test_audio_clip_usable_and_quality():
    loud, quiet = clip(level=0.1), clip(level=0.0001)
    assert loud.usable and not quiet.usable
    assert quality_checks(loud)[0].status == "complete"
    assert "Near-silence" in quality_checks(quiet)[0].detail


def test_windows_are_4s_every_2s():
    starts = [start / RATE for start, _ in windows(clip(seconds=10))]
    assert starts == [0, 2, 4, 6]


def test_asr_produces_transcript_on_the_clip_clock():
    models = FakeTextModels([{"start": 1.5, "end": 3.0, "text": "Send your OTP now"}])
    transcript, checks = asr.transcribe(clip(), models)
    assert transcript.source == "attachment-1" and transcript.language == "en"
    assert transcript.segments[0].start == 1.5
    assert asr.render(transcript) == "[1.5-3.0s] Send your OTP now"
    assert checks[0].component == "Speech recognition" and checks[0].status == "partial"


def test_asr_failure_is_visible():
    class Broken(FakeTextModels):
        def transcribe(self, samples):
            raise RuntimeError("no whisper")

    transcript, checks = asr.transcribe(clip(), Broken())
    assert transcript is None and checks[0].status == "unavailable"


def test_parsed_input_add_check():
    parsed = ParsedInput(source="a", kind="document")
    parsed.add_check("OCR", "complete", "ok")
    assert parsed.checks[0].source == "a" and parsed.checks[0].component == "OCR"


def local_analyzer(tmp_path, text_models):
    settings = Settings(mode="local", url_index=str(tmp_path / "u.csv"), apk_index=str(tmp_path / "a.sqlite"))
    return Analyzer(settings, text_models, FakeMediaModels())


def test_voice_note_flows_from_media_to_text(tmp_path, monkeypatch):
    """Media decodes, text transcribes the same clip, text findings and media scores share one case."""
    parsed = ParsedInput(source="attachment-1", kind="audio", metadata={"duration": 10.0, "has_audio": True})
    monkeypatch.setattr("ridsca.service.parse_upload", lambda name, data, source: parsed)
    monkeypatch.setattr(media_audio, "decode_audio", lambda path, source: clip(source=source))
    models = FakeTextModels([{"start": 2.0, "end": 4.0, "text": "Send your OTP immediately"}])

    report = local_analyzer(tmp_path, models).analyze(uploads=[("voice.ogg", b"OggS")], consent=True)

    transcript_findings = [f for f in report.findings if f.source == "attachment-1:transcript"]
    assert {f.category for f in transcript_findings} >= {"credentials"}
    assert [m.modality for m in report.media] == ["audio"] * 4
    assert report.media[0].start == 0 and report.media[0].end == 4
    components = [c.component for c in report.checks if c.source == "attachment-1"]
    order = ["Audio quality", "Speech recognition", "Audio spoof detector"]
    assert [c for c in components if c in order] == order


def test_quiet_voice_note_skips_asr_and_spoof(tmp_path, monkeypatch):
    parsed = ParsedInput(source="attachment-1", kind="audio", metadata={"duration": 10.0, "has_audio": True})
    monkeypatch.setattr("ridsca.service.parse_upload", lambda name, data, source: parsed)
    monkeypatch.setattr(media_audio, "decode_audio", lambda path, source: clip(level=0.0001, source=source))
    report = local_analyzer(tmp_path, FakeTextModels()).analyze(uploads=[("v.ogg", b"OggS")], consent=True)
    components = {c.component for c in report.checks}
    assert "Speech recognition" not in components and "Audio spoof detector" not in components
    assert not report.media


def test_video_without_audio_scores_frames(tmp_path, monkeypatch):
    from PIL import Image

    png = io.BytesIO()
    Image.new("RGB", (32, 32), "gray").save(png, format="PNG")
    parsed = ParsedInput(source="attachment-1", kind="video", metadata={"duration": 12.0, "has_audio": False})
    monkeypatch.setattr("ridsca.service.parse_upload", lambda name, data, source: parsed)
    monkeypatch.setattr(media_video, "extract_frame", lambda path, timestamp: png.getvalue())
    report = local_analyzer(tmp_path, FakeTextModels()).analyze(uploads=[("v.mp4", b"....ftyp")], consent=True)
    assert [m.modality for m in report.media] == ["video_frame"] * 6
    assert report.media[0].start == 1.0
    components = [c.component for c in report.checks]
    assert "Audio stream" in components and "Video forensic coverage" in components


def test_baseline_mode_runs_no_media_models(tmp_path, monkeypatch):
    parsed = ParsedInput(source="attachment-1", kind="audio", metadata={"duration": 10.0, "has_audio": True})
    monkeypatch.setattr("ridsca.service.parse_upload", lambda name, data, source: parsed)
    monkeypatch.setattr(media_audio, "decode_audio", lambda *a: pytest.fail("baseline must not decode"))
    settings = Settings(url_index=str(tmp_path / "u.csv"), apk_index=str(tmp_path / "a.sqlite"))
    report = Analyzer(settings).analyze(uploads=[("v.ogg", b"OggS")], consent=True)
    assert any(c.component == "Media models" and c.status == "skipped" for c in report.checks)
