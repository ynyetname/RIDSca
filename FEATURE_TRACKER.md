# Feature tracker

Status is checked against the code on 2026-12-27, not against the docs.
Scope is text only; voice, video and image-authenticity features were removed that day. Deck-to-code mapping: [docs/FEATURES.md](docs/FEATURES.md).
Plan: [docs/ROADMAP.md](docs/ROADMAP.md).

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
| Audio, video and legacy `.ppt` | Not supported | refused with a plain reason; `tests/test_upload_feedback.py` |

## Text analysis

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
| Follow-up chat (topic + finding ids, report-assembled replies) | Done | `text/chat.py`; the DeBERTa guard only adds a note to the reply, regex and misuse guards still refuse |
| Chat explains coverage ("why did my file fail?", "I don't understand") | Done | `coverage` topic routed by keywords (`text/guardrails.py` `COVERAGE_QUESTION`), reply lists failed, unavailable and partial checks (`text/chat.py` `explain_coverage`). Also used when a case has no findings. Qwen cannot pick this topic: `ChatSelection` does not list it |
| Fast scan (deck: DeBERTa-v3-small; built: E5 + logistic head; early exit only, never adds risk) | In progress | Gate, JSON-head loader, CPU training script and tests done (`text/semantic.py`, `text/models.py`, `scripts/train_fast_scan.py`). No head shipped: a UCI-only head lets 4 Indian scams skip the LLM, so it stays off. [docs/FAST_SCAN.md](docs/FAST_SCAN.md) |
| CRAG/web fallback, evidence-sufficiency grader | Pending | Phase 3 |
| **AI-generated text detection** | Pending | Phase 2, not in code. The report limitations and the chat say it is not checked |

## Scoring, reporting, platform

| Feature | Status | Where / evidence |
|---|---|---|
| Fusion: max per category, summed, capped; Inconclusive when empty | Done | `fusion.py` |
| Coverage Checks across all steps | Done | `core/schema.py` `Check` |
| Excerpt redaction | Done | `service.py` |
| Streamlit UI: warning signs, check coverage, references, chat | Done | `app.py`, `ui/`, `tests/test_ui.py` |
| CLI and smoke evaluation | Done | `scripts/analyze.py`, `scripts/evaluate.py` |
| One model dependency file and `[models]` extra | Done | `requirements-models.txt`, `pyproject.toml` |
| CI (ruff + baseline tests + container build) | Done | `.github/workflows/ci.yml`; green on `3c95601` |
| HF Space deploy workflow | Done | `scripts/deploy_hf.py`, `deploy.yml` (manual) |
| Labelled text evaluation set, calibration | Pending | Phase 1–2 |
| REST API, mobile client | Pending | Phase 4–5 |

## Known issues

1. **Regex guard false positive.** "The system message said the server is down"
   matches `INJECTION` and blocks the LLM for that text.
2. **Silent truncation limits.** PDF reads only the first 20 pages; each text is cut at
   16,000 chars; the retrieval query uses only the first 4,000 chars of the case
   (`service.py`). Checks report the PDF page cap; the retrieval cap is not reported.
3. **Only 5 advisories**, so references are often weak or missing.
4. **`aapt` missing on the Windows dev machine**, so APK manifest checks are
   `unavailable` locally; CI has no Tesseract, so OCR tests skip there.
5. **No accuracy evidence.** Weights and thresholds are hand-set; the smoke set
   is synthetic.
