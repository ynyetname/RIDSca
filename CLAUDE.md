# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

RIDSca is a Streamlit scam-triage prototype. A message and its attachments are analysed
as one case. The report gives evidence-backed warning signs, a hand-weighted risk band,
check coverage and next steps.

## Every session

- **Start:** read [PROJECT_OVERVIEW.md](PROJECT_OVERVIEW.md) and [FEATURE_TRACKER.md](FEATURE_TRACKER.md).
  Then run `git log` for commits newer than the latest DEVELOPMENT_LOG entry. If there
  are any, bring the docs below up to date for them first.
- **After any change or commit:** update the affected Markdown files without asking.
  This covers FEATURE_TRACKER.md, DEVELOPMENT_LOG.md and the ticks in
  [docs/ROADMAP.md](docs/ROADMAP.md), plus any doc that describes the changed code.
  Tick only what the code shows. Leave media rows for Priyanshu.
- **End:**
  - Update the statuses in FEATURE_TRACKER.md, checked against the code.
  - Add a dated entry at the top of [DEVELOPMENT_LOG.md](DEVELOPMENT_LOG.md).
  - Where the code does not explain a decision, write "reason: ask owner". Don't invent one.

## Commands

Python 3.11 (3.12 also works), conda env `ridsca`. CI runs exactly the first two:

```bash
python -m ruff check .
RIDSCA_MODE=baseline python -m pytest -m "not models" -q
python -m pytest tests/test_pdf.py::test_link_mismatch -q          # one test
RIDSCA_MODE=local RUN_MODEL_TESTS=1 python -m pytest tests/test_models_integration.py -v  # real models, multi-GB
python -m streamlit run app.py                                     # http://localhost:7860
python scripts/analyze.py --text "Send your OTP" --consent         # CLI, JSON report
python scripts/evaluate.py --dataset data/evaluation_smoke.jsonl   # synthetic smoke check
python scripts/doctor.py                                           # installed modules/tools
docker compose up --build                                          # full local-mode container
```

Install:

1. `pip install -r requirements-dev.txt`
2. For models, install CPU torch first:
   `pip install torch==2.8.0 --index-url https://download.pytorch.org/whl/cpu`
3. Then `pip install -r requirements-models.txt`.

System tools: Tesseract (`eng` and `hin` data), FFmpeg/ffprobe, and optionally `aapt`.
Tests that need them skip when the tool is missing.

## Folder map

```
app.py                 Streamlit entry
ridsca/service.py      Analyzer.analyze: the one orchestrator (UI, CLI, tests)
ridsca/parsing.py      content validation, launches parser_worker subprocess
ridsca/parser_worker.py  isolated parser process (returns ParsedInput JSON)
ridsca/fusion.py       findings -> risk score and band
ridsca/core/           schema.py (contracts), config.py (env, limits), model_cache.py
ridsca/text/           Ayyan: documents, pdf, ocr, urls, apk, rules, guardrails,
                       semantic (LLM), chunking, retrieval, asr, chat, models
ridsca/media/          Priyanshu: decode, quality, vad, audio, image, video, models
ridsca/ui/             evidence and media panels
data/                  advisories.json, models.lock.json, examples, smoke set
scripts/               analyze, evaluate, doctor, download_models, deploy_hf
tests/                 unit, contracts, ui, deploy, opt-in real-model tests
docs/                  architecture, features, models, roadmap, deployment, validation
```

## Hard rules

- `ridsca/text` and `ridsca/media` never import each other. They share only
  `core/schema.py` types (`tests/test_contracts.py` checks this).
- Changing `core/schema.py` needs an agreed GitHub issue labelled `contract`, landed in
  its own commit. Pydantic models use `extra="forbid"`.
- Code that opens untrusted bytes runs only in code reached from `parser_worker`.
  Parser-side code records facts (`parsed.metadata`, `parsed.add_check`); `Finding`s
  are created in the service.
- Never fetch URLs.
- Never install or run APKs.
- Never run PDF scripts or forms, and never extract embedded files.
- Reports never contain full raw input.
- Risk comes only from `Finding`s; media scores never change it.
- With no findings the result is "Inconclusive", never "safe".
- Every step emits `Check`s; missing coverage must stay visible.
- The LLM may only add findings, with verbatim quotes, and never lower risk.
- The regex guard blocks the LLM; the DeBERTa guard only warns.
- Model code must degrade to an `unavailable` Check in `RIDSCA_MODE=baseline`.
  `ModelCache._get` raises in that mode.
- Tests never download models: use the fakes (`FakeModels` in `tests/test_core.py`,
  `FakeTextModels` in `tests/test_contracts.py`). Build sample files inside the tests.
- Models load only through `ModelCache`, at revisions pinned in `data/models.lock.json`,
  safetensors only, with `trust_remote_code=False`.
- Look up detector labels by name, never by index.
- Weights are hand-set; don't describe them as trained or calibrated.

## Workflow

- Ayyan commits directly to `main`.
- Priyanshu uses `media/<feature>` or `shared/<topic>` branches and merges by PR. The PR
  needs Code Owner review by `@ynyetname` and a passing `tests` check.
- Commit prefixes: `feat:`, `fix:`, `test:`, `docs:`, `refactor:`.
- Deploy target: a private Hugging Face Docker Space. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
