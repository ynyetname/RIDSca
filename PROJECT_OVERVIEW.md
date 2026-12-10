# RIDSca project overview

RIDSca is a scam-triage prototype. A person submits one **case**: a message plus
any attachments (PDF, DOCX, PPTX, HTML, text, images, voice notes, videos, APKs).
The app answers four questions about that case:

1. Which warning signs are present, and where exactly is the evidence?
2. How risky is it overall (a hand-weighted band, not a probability)?
3. What could not be checked (coverage)?
4. What should the person do next?

It runs locally on CPU with open, pretrained models. Nothing is trained or
calibrated in this repo. The team pitch deck is the target; what exists today
versus the deck is tracked in [FEATURE_TRACKER.md](FEATURE_TRACKER.md).

Deeper reading: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
[docs/FEATURES.md](docs/FEATURES.md) · [docs/MODELS.md](docs/MODELS.md) ·
[docs/ROADMAP.md](docs/ROADMAP.md) · [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) ·
[docs/VALIDATION.md](docs/VALIDATION.md) · [SECURITY.md](SECURITY.md)

## Entry points

| Entry | Purpose |
|---|---|
| `app.py` + `ridsca/ui/` | Streamlit UI (port 7860): case form, report, follow-up chat |
| `scripts/analyze.py` | CLI; prints the JSON report |
| `scripts/evaluate.py` | Runs the synthetic smoke set (behaviour check, not accuracy) |
| `scripts/doctor.py` | Lists installed modules and system tools |
| `scripts/download_models.py`, `deploy_hf.py` | Model prefetch; Hugging Face Space upload |

All three user-facing entries call the same orchestrator:
`ridsca/service.py` → `Analyzer.analyze`.

## Data flow

```
upload bytes ──► parsing.parse_upload ──► subprocess: parser_worker ──► ParsedInput (JSON)
                 (magic bytes, zip/pixel        (documents, pdf, ocr, apk manifest,
                  limits, size)                  media probe; records facts only)
                                                         │
service.Analyzer ◄───────────────────────────────────────┘
  ├─ file-level analyzers:  text/pdf.analyze_pdf, text/apk.analyze_apk   → Findings
  ├─ media:  media.prepare_audio → AudioClip → text/asr (Whisper) → transcript text
  │          media scores (audio windows, image, video frames)          → MediaSignals
  ├─ bound all text to MAX_CASE_TEXT
  ├─ text/retrieval.search (once per case)                              → references
  ├─ per text: text/semantic.analyze_text
  │     rules.py + urls.py ─────────────────────────────────────────────► Findings
  │     guardrails (regex blocks LLM; DeBERTa only warns)
  │     chunking → Qwen3-4B (JSON grammar) → quotes verified → audit ──► Findings
  ├─ dedupe findings → fusion.fuse → risk band
  └─ redact excerpts → Report (findings, checks, references, media, next steps)
```

Follow-up chat (`text/chat.py`) works only from the finished report: the model
may pick a topic and existing finding ids; the reply text is assembled from the
report, never generated free-form.

## Code layout

| Path | Owner | Role |
|---|---|---|
| `ridsca/core/` | shared | `schema.py` (contracts), `config.py` (env + hard limits), `model_cache.py` (lazy, pinned loading) |
| `ridsca/parsing.py`, `parser_worker.py` | shared | Content validation and the isolated parser subprocess |
| `ridsca/service.py`, `fusion.py` | shared | Orchestration and scoring |
| `ridsca/text/` | Ayyan | Documents, PDF, OCR/QR, URLs, APK, rules, guard, LLM, chunking, retrieval, ASR, chat |
| `ridsca/media/` | Priyanshu | Decode, quality, windowing, audio/image/video authenticity scores |
| `ridsca/ui/` | shared | Evidence and media panels |
| `data/` | shared | Advisories corpus, model lock file, examples, example CSVs |
| `tests/` | shared | Unit, contract, UI, deploy and opt-in real-model tests |

`text/` and `media/` never import each other; they exchange only the types in
`core/schema.py` (`AudioClip`, `Transcript`, `MediaSignal`, `MediaResult`, `Check`).
A test enforces this. Ownership and branch rules: [docs/ROADMAP.md](docs/ROADMAP.md) §1.

## How risk is decided

- Only `Finding`s carry risk. Each has a category and a hand-set weight
  (`text/rules.py` `CATALOG`, `text/urls.py`, `text/apk.py`, `text/pdf.py`).
- `fusion.fuse`: highest weight per category, summed across categories, capped at 100.
  ≥70 High, ≥40 Suspicious, 1–39 Low. No findings → **Inconclusive**, never "safe".
- Media authenticity scores are shown but never change the score.
- Every step also emits `Check`s (`complete / partial / skipped / unavailable / failed`)
  so missing coverage is visible in the report.

## Modes

`RIDSCA_MODE=baseline` runs rules, URL/APK/PDF checks and BM25 only; any model
call raises inside `ModelCache` and the step degrades to an `unavailable` Check.
`RIDSCA_MODE=local` adds the seven pinned open models (list and licences in
[docs/MODELS.md](docs/MODELS.md); revisions in `data/models.lock.json`).
CI runs baseline mode only.

## Key design decisions

Decisions visible in the code. Where the code does not state the reason, the
[development log](DEVELOPMENT_LOG.md) says "reason: ask owner".

1. **Evidence before verdict.** The LLM may add findings only with verbatim quotes
   that `guardrails.validate_semantic` finds in the input; a second audit pass
   reviews them. It can never lower risk.
2. **Untrusted bytes stay out of the main process.** Every parser runs in
   `parser_worker` with a timeout, output cap and (on Linux) rlimits. The
   parser side records facts; findings are created in the service.
3. **Nothing reaches the network or executes.** URLs are checked lexically
   (plus an optional local reputation CSV); APKs are hashed and read with `aapt`;
   PDF scripts, forms and embedded files are listed, never run or extracted.
4. **Coverage is part of the answer.** Skipped pages, OCR limits, missing tools
   and withheld models all appear as Checks.
5. **Two guards with different powers.** The regex injection guard blocks the LLM;
   the DeBERTa guard only warns because it flags ordinary OTP/KYC scam text
   (comment in `text/semantic.py`).
6. **Bounded work.** Hard limits in `core/config.py` (16k chars per text, 48k per
   case, 20 MB per file, 120 s media), 20 PDF pages, 5 OCR pages, up to
   `RIDSCA_LLM_CHUNKS` (default 3) LLM chunks, rule/URL-hit chunks first.
7. **Pinned, local, safetensors-only models** with `trust_remote_code=False`;
   detector labels are looked up by name, not by index.
8. **No raw input in reports.** Excerpts are redacted before the report is built.

## Deployment

Target is a private Hugging Face Docker Space; packaging and limits are in
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). `docker compose up --build` runs the
full local-mode container (12 GB memory limit, 2 CPUs).
