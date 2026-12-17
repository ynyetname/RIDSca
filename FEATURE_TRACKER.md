# Feature tracker

Status is checked against the code on 2026-12-17 (after `0d6ff0c`), not
against the docs. Deck-to-code mapping: [docs/FEATURES.md](docs/FEATURES.md).
Plan and owners: [docs/ROADMAP.md](docs/ROADMAP.md).

**Done** = implemented and covered by tests. **In progress** = partly in code.
**Pending** = not in code. **Broken** = in code but misbehaves.

## Input and parsing

| Feature | Status | Where / evidence |
|---|---|---|
| Case = message + many attachments, SHA-256 dedupe | Done | `service.py` |
| Content validation (magic bytes, zip and pixel limits) | Done | `parsing.py` |
| Rejected file explained: plain reason in the failed Check, summary says when nothing could be read | Done | `parsing.py` `UploadRejected`, `service.py` `_coverage_summary`, `tests/test_upload_feedback.py`. The reason never includes the file name or content |
| Parser subprocess with timeout, 250 KB output cap, Linux rlimits | Done | `parsing.py`, `parser_worker.py` |
| DOCX / PPTX / HTML / JSON / TXT parsing | Done | `text/documents.py`, `tests/test_parsers.py` |
| PDF text with link positions (first 20 pages) | Done | `text/pdf.py` |
| Scanned-PDF OCR (up to 5 pages, 60 s) | Done | `text/pdf.py` `ocr_scanned`, `tests/test_pdf.py` |
| Encrypted PDF: empty-password unlock, else visible Check | Done | `text/pdf.py` `_unlock` |
| Image OCR (eng + hin) with confidence Check; QR decode | Done | `text/ocr.py` |
| Legacy `.ppt` | Pending | rejected by design |

## Text analysis (owner: Ayyan)

| Feature | Status | Where / evidence |
|---|---|---|
| Rule catalogue (OTP/credentials, urgency, remote access, advance fee, returns, APK install, unexpected money request) | Done | `text/rules.py` |
| Common Indian scam rules: English (fees, remote apps, card details, disconnection, arrest/parcel/sextortion threats, % returns), Hindi and Hinglish (negation inside the match) | Done | `text/rules.py`; tests in `tests/test_rules_india.py`. UPI collect requests and "send money to my new number" go to the new `money_request` category (weight 55). The LLM schema (`core/schema.py` `SemanticFinding`) still lists only the six older categories, so only rules can raise it |
| Offline URL checks (transport, IP host, shortener, deception, APK link) | Done | `text/urls.py` |
| Local URL reputation CSV | Done | `text/urls.py`, `data/url_reputation.example.csv` |
| URL lookalike-domain detection vs real bank/UPI/gov domains | Pending | not in code |
| APK hash + `aapt` manifest + permission findings | Done | `text/apk.py` (aapt optional; Check when missing) |
| APK metadata CSV → SQLite import | Done | `scripts/import_apk_metadata.py` |
| APK impersonation check (label vs official package) | Pending | not in code |
| PDF structure findings (JS, Launch, SubmitForm, embedded files, auto-actions) | Done | `text/pdf.py` `scan_structure` |
| PDF link text vs target mismatch | Done | `text/pdf.py` `link_mismatch` |
| Regex injection guard blocks the LLM | Done | `text/guardrails.py` `INJECTION` |
| DeBERTa guard warns only (does not block analysis) | Done | `text/semantic.py` `guarded_llm` |
| Qwen3-4B structured classification + quote check + evidence audit | Done | `text/semantic.py`, `text/models.py` |
| Semantic chunking of long text, hit-first chunk order | Done | `text/chunking.py`, `semantic.chunked_llm` |
| Hybrid retrieval (BM25 + E5, RRF, cross-encoder rerank, top 3) | Done | `text/retrieval.py` |
| FlashRank reranking | Pending | cross-encoder used instead |
| Advisory corpus 50–80 entries | Pending | `data/advisories.json` has 5 |
| Whisper speech-to-text | In progress | `text/asr.py` works on the whole clip; speech regions and segment confidence not used |
| Transcript analysis with timestamped findings | In progress | transcript text goes through `analyze_text`; `Finding` has no timestamps |
| Follow-up chat (topic + finding ids, report-assembled replies) | Done | `text/chat.py`; the DeBERTa guard only adds a note to the reply, regex and misuse guards still refuse |
| Chat explains coverage ("why did my file fail?", "I don't understand") | Done | `coverage` topic routed by keywords (`text/guardrails.py` `COVERAGE_QUESTION`), reply lists failed, unavailable and partial checks (`text/chat.py` `explain_coverage`). Also used when a case has no findings. Qwen cannot pick this topic: that needs a `contract` change to `ChatSelection` |
| Fast scan (deck: DeBERTa-v3-small; built: E5 + logistic head; early exit only, never adds risk) | In progress | Gate, JSON-head loader, CPU training script and tests done (`text/semantic.py`, `text/models.py`, `scripts/train_fast_scan.py`). No head shipped: a UCI-only head lets 4 Indian scams skip the LLM, so it stays off. [docs/FAST_SCAN.md](docs/FAST_SCAN.md) |
| CRAG/web fallback, evidence-sufficiency grader | Pending | Phase 2 |

## Media analysis (owner: Priyanshu)

| Feature | Status | Where / evidence |
|---|---|---|
| ffprobe/ffmpeg decode → 16 kHz mono `AudioClip` | Done | `media/decode.py` `decode_audio` |
| Quality: RMS, clipping, near-silence | Done | `media/quality.py` |
| Quality: SNR, codec, bitrate, speech ratio | Pending | noted in `media/quality.py` docstring |
| 4 s / 2 s windowing, quiet windows skipped | Done | `media/vad.py` |
| Real voice-activity detection (`AudioClip.speech`) | Pending | field never filled |
| Audio spoof score (Wav2Vec2 stand-in, uncalibrated) | Done | `media/audio.py` |
| Image synthetic score (ViT stand-in) | Done | `media/image.py` |
| Video: sampled-frame scores + audio branch | Done | `media/video.py` |
| Suspicious timestamps, `reason`, `reliability`, calibration | Pending | `MediaSignal` fields never filled |
| Face alignment, lip-sync, NPR/frequency image branch | Pending | Phase 2 |

## Scoring, reporting, platform

| Feature | Status | Where / evidence |
|---|---|---|
| Fusion: max per category, summed, capped; Inconclusive when empty | Done | `fusion.py` |
| Media kept out of the risk score | Done | `fusion.py`, `service.py` |
| Coverage Checks across all steps | Done | `core/schema.py` `Check` |
| Excerpt redaction | Done | `service.py` |
| Streamlit UI with evidence and media panels | Done | `app.py`, `ui/`, `tests/test_ui.py` |
| CLI and smoke evaluation | Done | `scripts/analyze.py`, `scripts/evaluate.py` |
| Track isolation test, `[text]`/`[media]`/`[all]` extras | Done | `tests/test_contracts.py`, `pyproject.toml` |
| CODEOWNERS, PR template | Done | `.github/` |
| CI (ruff + baseline tests + container build) | Done | `.github/workflows/ci.yml`; green on `3c95601` |
| HF Space deploy workflow | Done | `scripts/deploy_hf.py`, `deploy.yml` (manual) |
| Labelled text / media evaluation sets, calibration | Pending | Phase 1–2 |
| REST API, AI indicator, mobile client | Pending | Phase 3–4 |

## Known issues

1. **Regex guard false positive.** "The system message said the server is down"
   matches `INJECTION` and blocks the LLM for that text.
2. **Unfilled contract fields.** `AudioClip.speech`, `TranscriptSegment.confidence`,
   `MediaSignal.reliability`, `reason` and `calibrated` are always defaults.
3. **Silent truncation limits.** PDF reads only the first 20 pages; each text is cut at
   16,000 chars; the retrieval query uses only the first 4,000 chars of the case
   (`service.py`). Checks report the PDF page cap; the retrieval cap is not reported.
4. **Only 5 advisories**, so references are often weak or missing.
5. **`aapt` missing on the Windows dev machine**, so APK manifest checks are
   `unavailable` locally; CI has no Tesseract/FFmpeg, so OCR/ffprobe tests skip there.
6. **No accuracy evidence.** Weights and thresholds are hand-set; the smoke set
   is synthetic.
