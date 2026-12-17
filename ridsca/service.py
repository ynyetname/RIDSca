"""One bounded case pipeline used by Streamlit, CLI, and tests (shared).

Orchestrates the two tracks: the text track (ridsca.text) and the media track
(ridsca.media). They exchange data only through the contracts in ridsca.core.schema.
"""

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import threading
import uuid

from ridsca import media
from ridsca.core.config import MAX_FILES, MAX_TEXT, MAX_CASE_TEXT, MAX_TOTAL_BYTES
from ridsca.core.schema import Check, Report
from ridsca.media.models import MediaModels
from ridsca.text import asr, chat
from ridsca.text.apk import analyze_apk
from ridsca.text.guardrails import redact
from ridsca.text.models import TextModels
from ridsca.text.pdf import analyze_pdf
from ridsca.text.retrieval import Retriever
from ridsca.text.semantic import analyze_text, has_hits
from .fusion import ACTIONS, fuse
from .parsing import UploadRejected, parse_upload

LIMITATIONS = [
    "Risk scores are hand-weighted triage indicators, not calibrated probabilities.",
    "Synthetic media is not automatically fraudulent; media scores never increase scam risk by themselves.",
    "Missing, failed, partial or skipped checks do not establish safety.",
    "No native mobile share-sheet integration, live web search, temporal video detector or pixel-level manipulation masks.",
]


class BusyError(RuntimeError):
    pass


class Analyzer:
    def __init__(self, settings, text_models=None, media_models=None):
        self.settings = settings
        self.text_models = text_models or TextModels(settings)
        self.media_models = media_models or MediaModels(settings)
        self.retriever = Retriever(self.text_models)
        self.lock = threading.Lock()

    def analyze(self, text="", uploads=(), consent=False):
        if not consent:
            raise ValueError("Consent is required before analysis")
        if not text.strip() and not uploads:
            raise ValueError("Add text or at least one file")
        if (
            len(text) > MAX_TEXT
            or len(uploads) > MAX_FILES
            or sum(len(data) for _, data in uploads) > MAX_TOTAL_BYTES
        ):
            raise ValueError("Case limit: 16,000 text characters, 5 files, 40 MiB total")
        if not self.lock.acquire(blocking=False):
            raise BusyError("Another analysis is using this instance. Please retry shortly.")
        try:
            return self._analyze(text, uploads)
        finally:
            self.lock.release()

    def _analyze(self, text, uploads):
        checks, findings, signals, inputs, texts = [], [], [], [], []
        if text.strip():
            texts.append(("message", text))
            inputs.append({"source": "message", "kind": "text", "characters": len(text)})
        seen = set()
        for i, (name, data) in enumerate(uploads, 1):
            source = f"attachment-{i}"
            digest = hashlib.sha256(data).hexdigest()
            if digest in seen:
                checks.append(
                    Check(
                        component="Deduplication",
                        status="skipped",
                        source=source,
                        detail="Duplicate attachment ignored.",
                    )
                )
                continue
            seen.add(digest)
            try:
                parsed = parse_upload(name, data, source)
            except Exception as exc:
                # UploadRejected carries a fixed, user-safe reason; anything else stays generic.
                reason = (
                    str(exc)
                    if isinstance(exc, UploadRejected)
                    else "The file could not be read. It may be damaged or use a variant RIDSca does not support."
                )
                checks.append(Check(component="Upload parsing", status="failed", source=source, detail=reason))
                inputs.append({"source": source, "kind": "unparsed", "sha256": digest})
                continue
            inputs.append({"source": source, "kind": parsed.kind, "sha256": digest, "metadata": parsed.metadata})
            checks.extend(parsed.checks)
            if parsed.text.strip():
                texts.append((source, parsed.text))
            for qr in parsed.qr:
                texts.append((source + ":QR", qr))
            if parsed.kind in {"audio", "video", "image"}:
                media_signals, media_checks, transcript = self._media(data, Path(name).suffix.lower(), parsed)
                signals.extend(media_signals)
                checks.extend(media_checks)
                if transcript:
                    texts.append((source + ":transcript", transcript[:MAX_TEXT]))
            if parsed.metadata.get("pdf"):
                fs, cs = analyze_pdf(parsed, self.settings.url_index)
                findings.extend(fs)
                checks.extend(cs)
            if parsed.kind == "apk":
                fs, cs = analyze_apk(parsed, self.settings.apk_index)
                findings.extend(fs)
                checks.extend(cs)
        texts, budget_checks = self._bound(texts)
        checks.extend(budget_checks)
        refs, retrieval_checks = self.retriever.search("\n".join(b for _, b in texts)[:4000])
        checks.extend(retrieval_checks)
        # A file-level finding, or a rule or link hit in any text of the case, disables the
        # fast-scan early exit for every text, so attachment order does not matter.
        flagged = bool(findings) or any(has_hits(source, body) for source, body in texts)
        for source, body in texts:
            fs, cs = analyze_text(source, body, refs, self.settings, self.text_models, case_flagged=flagged)
            findings.extend(fs)
            checks.extend(cs)
        # Keep evidence from separate inputs, collapse repeated exact findings.
        findings = list({(f.source, f.category, f.excerpt): f for f in findings}.values())
        score, band, summary = fuse(findings)
        summary = self._coverage_summary(summary, findings, inputs)
        # Reports never include full raw inputs. Excerpts are best-effort redacted.
        for f in findings:
            f.excerpt = redact(f.excerpt)
        return Report(
            case_id=str(uuid.uuid4()),
            created_at=datetime.now(timezone.utc).isoformat(),
            mode=self.settings.mode,
            risk_score=score,
            risk_band=band,
            summary=summary,
            findings=findings,
            checks=checks,
            media=signals,
            references=refs,
            actions=ACTIONS,
            inputs=inputs,
            limitations=LIMITATIONS,
        )

    def _media(self, data, ext, parsed):
        """Media track decodes and scores; text track transcribes the same AudioClip.

        Returns (signals, checks, rendered transcript text).
        """
        if self.settings.mode != "local":
            return [], [media.skipped_check(parsed)], ""
        if parsed.kind == "image":
            result = media.analyze_image(data, parsed, self.media_models)
            return result.signals, result.checks, ""
        checks, transcript_text = media.coverage_checks(parsed), ""
        with media.staged_file(data, ext) as path:
            clip, audio_checks = media.prepare_audio(path, parsed)
            checks += audio_checks
            if clip is not None and clip.usable:
                transcript, asr_checks = asr.transcribe(clip, self.text_models)
                checks += asr_checks
                if transcript is not None:
                    transcript_text = asr.render(transcript)
            result = media.analyze(path, clip, parsed, self.media_models)
        return result.signals, checks + result.checks, transcript_text

    @staticmethod
    def _coverage_summary(summary, findings, inputs):
        """Say plainly when attachments were rejected, so "no warning sign found" is never read
        as "the file was checked and looked fine"."""
        rejected = sum(i["kind"] == "unparsed" for i in inputs)
        if not rejected:
            return summary
        files = "1 attachment was" if rejected == 1 else f"{rejected} attachments were"
        if not findings and all(i["kind"] == "unparsed" for i in inputs):
            return (
                f"Nothing in this case could be analysed: {files} rejected before reading. "
                "See Check coverage for the reason. No result was inferred, and this does not "
                "establish that the communication is safe."
            )
        return f"{summary} {files} rejected and not analysed; see Check coverage for the reason."

    @staticmethod
    def _bound(texts):
        total, bounded, checks = 0, [], []
        for source, body in texts:
            allowed = max(0, MAX_CASE_TEXT - total)
            bounded.append((source, body[:allowed]))
            total += min(len(body), allowed)
            if len(body) > allowed:
                checks.append(
                    Check(
                        component="Case coverage",
                        status="partial",
                        source=source,
                        detail="Case text budget exceeded; some extracted text was not analyzed.",
                    )
                )
        return [(s, b) for s, b in bounded if b.strip()], checks

    def chat(self, question, report):
        if not chat.allowed(question):
            return chat.REFUSAL
        if not self.lock.acquire(blocking=False):
            return "The analysis service is busy. Please retry shortly."
        try:
            return chat.answer(question, report, self.settings, self.text_models)
        finally:
            self.lock.release()
