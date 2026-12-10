# Development log

Newest first. One entry per working session or commit. Each entry gives what
changed, why (only when the code or commit states it; otherwise
"reason: ask owner"), and what is left.

## 2026-12-11: project docs for agent sessions (uncommitted)

- Added `PROJECT_OVERVIEW.md`, `FEATURE_TRACKER.md`, this log, and a short `CLAUDE.md`.
- Tracker statuses were checked against the code at `3c95601`.
- Contradictions between `docs/` and the code were found. They are listed in the
  tracker's Known issues and in the session report. Docs not yet corrected.

## 2026-12-09: `3c95601` fix(text): guard model warns instead of blocking; stronger regex guard

- `text/semantic.guarded_llm`: the regex `INJECTION` match blocks the LLM; the DeBERTa
  guard now only adds a `partial` "Input guard model" Check. A guard that is
  unavailable no longer blocks either.
  Reason (code comment and tests): the real DeBERTa model flagged ordinary OTP, KYC and
  remote-access scams and two of the curated advisories, so local mode skipped the LLM
  on the very messages it should read.
- `text/guardrails.INJECTION` gained patterns for "classify/label … as safe",
  "return no findings", "developer mode", "jailbreak", "forget your rules".
- References passed to the LLM are screened by the regex only.
- Tests: guard-warns and regex-blocks cases in `tests/test_core.py`; real-model
  false-positive test in `tests/test_models_integration.py`.
- CI: green.
- Left: the same DeBERTa block still exists in `text/chat.py`.

## 2026-12-09: `faa95c0` restructure into core/text/media tracks, add PDF OCR, PDF risk checks, semantic chunking

- Code moved into `core/`, `text/`, `media/`, `ui/`, with the contracts in `core/schema.py`
  and an AST test that keeps `text` and `media` apart.
  Reason: two owners working in parallel ([docs/ROADMAP.md](docs/ROADMAP.md) §2).
- Phase 0 defects fixed:
  - README YAML block restored;
  - `NOTICE.md` restored;
  - unused `rank-bm25` removed;
  - unused `has_text` removed from `fusion.fuse`.
- New `text/pdf.py`:
  - structure scan of reachable objects;
  - link annotations with a text-versus-target mismatch check;
  - empty-password unlock;
  - scanned-page OCR via pypdfium2.
  - Limits are 20 pages, 5 OCR pages, 60 s OCR, 200 DPI and a 16M pixel cap.
  - Reason for the pixel cap (code comment): it matches the image limit.
  - The other limit values: reason: ask owner.
- New `text/ocr.py` (shared OCR/QR helpers) and `text/chunking.py` (semantic chunks
  ≤5,000 chars that are exact substrings, so quotes stay verifiable).
- `RIDSCA_LLM_CHUNKS` (default 3, clamped 1–10).
  - Chunks with rule or URL hits are read first.
  - Default of 3: reason: ask owner.
- Parser: PDF timeout 110 s (others 50 s); `RLIMIT_AS` 3 GiB.
- Extras `[text]`, `[media]`, `[all]`; CODEOWNERS and PR template.
- CI: tests and container build green.

## 2026-10-24: `c5cd356` … `e896d9b` initial build

- `c5cd356`–`b5e8fae`:
  - config and schemas;
  - bounded parsing with OCR/QR;
  - rules, guardrails and fusion;
  - pinned local models;
  - hybrid retrieval;
  - offline URL and APK checks;
  - orchestration and chat.
- `b89c600`: Streamlit UI.
- `5329ab6`: Docker and HF deployment.
- `c0ddb3c`: tests and CI.
- `22115a8`: docs.
- `6441309`, `7c75596`, `d6fbb75`, `ac79c7e`: README rewrites. `6441309` removed the HF YAML
  block. Reason: ask owner (restored in `faa95c0`).
- `e896d9b` "no use": removed `NOTICE.md`. Reason: ask owner (restored in `faa95c0`).
- Choices made here with no reason in the code:
  - Qwen3-4B as the LLM: reason: ask owner.
  - the rule and URL weights and the 70/40 thresholds: reason: ask owner.
  - a 5-entry advisory corpus: reason: ask owner.
  - the E5 vector similarity cut-off of 0.72 in `text/retrieval.py`: reason: ask owner.
