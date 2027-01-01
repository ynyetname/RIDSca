"""One bounded case pipeline used by Streamlit, CLI, and tests.

Parses each input, runs the checks in ridsca.text on every extracted text, and builds the Report.
"""

from datetime import datetime, timezone
import hashlib
import re
import threading
import uuid

from ridsca.core.config import MAX_FILES, MAX_TEXT, MAX_CASE_TEXT, MAX_TOTAL_BYTES
from ridsca.core.schema import Check, Finding, Report
from ridsca.text import chat
from ridsca.text.apk import analyze_apk
from ridsca.text.guardrails import redact
from ridsca.text.models import TextModels
from ridsca.text.pdf import analyze_pdf
from ridsca.text.retrieval import Retriever
from ridsca.text.safe_browsing import SafeBrowsing, check_links
from ridsca.text.semantic import analyze_text, has_hits
from ridsca.text.urls import extract_urls
from ridsca.text.web_search import WebSearch
from .fusion import ACTIONS, fuse
from .file_problems import explain
from .parsing import UploadRejected, parse_upload

LIMITATIONS = [
    "Risk scores are hand-weighted triage indicators, not calibrated probabilities.",
    "RIDSca does not check whether text or images were generated or edited with AI. AI-written content is not automatically a scam.",
    "Missing, failed, partial or skipped checks do not establish safety.",
    "Audio and video files are not supported.",
    "References describe known scam patterns. No web search checks the sender or the claims in a message.",
    "No native mobile share-sheet integration.",
]


class BusyError(RuntimeError):
    pass


PAGE_LABEL = re.compile(r"\[(?:Page|Slide) \d+(?: · OCR)?\]")  # added by the parsers, not file text


def has_text(parsed):
    return bool(PAGE_LABEL.sub("", parsed.text).strip() or parsed.qr)


def is_locked(parsed):
    pdf = parsed.metadata.get("pdf") or {}
    return bool(pdf.get("encrypted")) and "pages" not in pdf


def in_summary(source, label):
    return f"{source} ({label[0].lower()}{label[1:]})"


def disguised_finding(source, digest, refusal):
    """The one rejection that is itself a warning sign: a program under a harmless-looking name."""
    return Finding(
        id="F-" + hashlib.sha256((digest + "disguised").encode()).hexdigest()[:12],
        category="disguised_file",
        source=source,
        title=refusal.label,
        detail=str(refusal),
        weight=55,
        method="file-header",
    )


class Analyzer:
    def __init__(self, settings, text_models=None):
        self.settings = settings
        self.text_models = text_models or TextModels(settings)
        key = settings.web_search_key
        self.retriever = Retriever(self.text_models, web=WebSearch(key) if key else None)
        key = settings.safe_browsing_key
        self.safe_browsing = SafeBrowsing(key) if key else None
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
        checks, findings, inputs, texts, rejected, no_text = [], [], [], [], [], []
        links = []  # (source, link) pairs for the live check
        if text.strip():
            texts.append(("message", text))
            inputs.append({"source": "message", "kind": "text", "characters": len(text)})
        seen = set()
        for i, (name, data) in enumerate(uploads, 1):
            source = f"attachment-{i}"
            digest = hashlib.sha256(data).hexdigest()
            if digest in seen:
                label, detail = explain("duplicate")
                checks.append(Check(component=label, status="skipped", source=source, detail=detail))
                continue
            seen.add(digest)
            try:
                parsed = parse_upload(name, data, source)
            except Exception as exc:
                # UploadRejected carries a fixed, user-safe reason; anything else stays generic.
                refusal = exc if isinstance(exc, UploadRejected) else UploadRejected("unreadable")
                checks.append(Check(component=refusal.label, status="failed", source=source, detail=str(refusal)))
                rejected.append(in_summary(source, refusal.label))
                if refusal.kind == "disguised":
                    findings.append(disguised_finding(source, digest, refusal))
                inputs.append({"source": source, "kind": "unparsed", "sha256": digest})
                continue
            inputs.append({"source": source, "kind": parsed.kind, "sha256": digest, "metadata": parsed.metadata})
            checks.extend(parsed.checks)
            if is_locked(parsed):
                rejected.append(in_summary(source, explain("locked")[0]))  # the parser added the check
            elif parsed.kind != "apk" and not has_text(parsed):
                label, detail = explain("no_text")
                checks.append(Check(component=label, status="partial", source=source, detail=detail))
                no_text.append(source)
            if parsed.text.strip():
                texts.append((source, parsed.text))
            for qr in parsed.qr:
                texts.append((source + ":QR", qr))
            if parsed.metadata.get("pdf"):
                uris = [link["uri"] for link in parsed.metadata["pdf"].get("links", [])]
                links += [(source, u) for u in uris if re.match(r"(?i)https?://|www\.", u)]
                fs, cs = analyze_pdf(parsed, self.settings.url_index)
                findings.extend(fs)
                checks.extend(cs)
            if parsed.kind == "apk":
                fs, cs = analyze_apk(parsed, self.settings.apk_index)
                findings.extend(fs)
                checks.extend(cs)
        texts, budget_checks = self._bound(texts)
        checks.extend(budget_checks)
        refs, retrieval_checks = self.retriever.search("\n".join(b for _, b in texts))
        checks.extend(retrieval_checks)
        # A file-level finding, or a rule or link hit in any text of the case, disables the
        # fast-scan early exit for every text, so attachment order does not matter.
        flagged = bool(findings) or any(has_hits(source, body) for source, body in texts)
        for source, body in texts:
            fs, cs = analyze_text(source, body, refs, self.settings, self.text_models, case_flagged=flagged)
            findings.extend(fs)
            checks.extend(cs)
            links += [(source, url) for url in extract_urls(body)]
        fs, cs = check_links(list(dict.fromkeys(links)), self.safe_browsing)
        findings.extend(fs)
        checks.extend(cs)
        # Keep evidence from separate inputs, collapse repeated exact findings.
        findings = list({(f.source, f.category, f.excerpt): f for f in findings}.values())
        score, band, summary = fuse(findings)
        summary = self._coverage_summary(summary, findings, inputs, rejected, no_text)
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
            references=refs,
            actions=ACTIONS,
            inputs=inputs,
            limitations=LIMITATIONS,
        )

    @staticmethod
    def _coverage_summary(summary, findings, inputs, rejected, no_text):
        """Name each attachment that was not analysed and why, so "no warning sign found" is never
        read as "the file was checked and looked fine"."""
        if no_text:
            summary += f" No readable text was found in {', '.join(no_text)}."
        if not rejected:
            return summary
        files = ", ".join(rejected)
        if not findings and len(rejected) == len(inputs):
            return (
                f"Nothing in this case could be analysed: {files}. "
                "See Check coverage for details. No result was inferred, and this does not "
                "establish that the communication is safe."
            )
        return f"{summary} Not analysed: {files}. See Check coverage for details."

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
                        component="Only part of the text was checked",
                        status="partial",
                        source=source,
                        detail="This case has more text than RIDSca can check at once, so some of this text was not checked.",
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
