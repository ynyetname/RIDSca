# Development log

Newest first. One entry per working session or commit. Each entry gives what
changed, why (only when the code or commit states it; otherwise
"reason: ask owner"), and what is left.

## 2026-12-27: Text-only scope; voice, video and image-authenticity code removed

The owner decided to drop voice and video, take over all the work, and continue with
text only, including "deepfake" detection for text. Why voice and video were dropped:
reason: ask owner.

Removed (last commit with this code: `271728e`):
- `ridsca/media/`, `ridsca/text/asr.py` (Whisper), `ridsca/ui/media_panel.py`.
- The image "AI or real" score. It judges the picture, not the text. OCR and QR stay.
- `AudioClip`, `Transcript`, `TranscriptSegment`, `MediaSignal`, `MediaResult` and
  `Report.media` in `core/schema.py`. The exported JSON no longer has a `media` field.
- Three pinned models (Whisper, audio detector, image detector), `faster-whisper`,
  FFmpeg in the Dockerfile, and the matching settings.
- `tests/test_contracts.py` (track isolation and media flow), CODEOWNERS and the pull
  request template, which existed for the two-person workflow.
- `requests` from `requirements.txt`: no code imports it.

Changed:
- Audio and video uploads are refused with "This file type is not supported".
- `requirements-text.txt` and `requirements-media.txt` merged into
  `requirements-models.txt`, now also the `[models]` extra. It no longer includes
  `requirements.txt`, so install both; the Dockerfile does.
- The report limitations say AI authorship is not checked. "Is this AI-generated?" in
  the chat gives that answer. The `RIDSCA-LIMITS` advisory was reworded to match.
- `docs/ROADMAP.md` rewritten for one owner. AI-generated text detection is Phase 2.

Kept: `ridsca/text/` keeps its name and layout.

Tests: 216 passed, 6 deselected (baseline mode). ruff clean. Not run: real-model tests,
Docker build.

Left: nothing detects AI-generated text yet. The roadmap assumes that is what "deepfake
detection in the textual part" means; owner to confirm. The deck, the PDFs, the gap report
and the roadmap document outside the repo still describe the old two-track plan.

## 2026-12-17: Rejected files explained in the check, summary and chat

Problem, found by running a case with one file named `invoice.pdf` whose bytes are
a Windows program (`MZ`):
- the failed Check said only "File unsupported, invalid, over limits, or could not
  be parsed. Other inputs were still analyzed.", although there were no other inputs;
- the summary said "No supported warning indicator was found by the available
  checks", which reads as if the file had been checked;
- the chat could not see the checks, so "why did my file fail?" repeated the summary.

Changes:
1. **Reason kept** (`parsing.py`): new `UploadRejected(ValueError)` with a fixed,
   plain sentence for each case: unsupported type, empty, over 20 MB, name and
   content disagree (PDF, DOCX, PPTX, APK, image, audio/video), zip limits,
   image pixel limit, parser timeout, worker crash or output cap, worker error.
   - `service.py` shows that sentence in the failed Check. Any other exception
     stays generic.
   - The sentence never includes the file name or content (tested).
   - DOCX/PPTX/APK that are not zips, and unreadable images, now raise a
     mismatch instead of a raw `BadZipFile` or Pillow error.
2. **Honest summary** (`service.py` `_coverage_summary`): if every input was
   rejected, the summary says "Nothing in this case could be analysed…". If only
   some were, a sentence is added. The band stays Inconclusive; fusion unchanged.
3. **Chat coverage topic** (`text/guardrails.py`, `text/chat.py`): questions about
   failures, errors, rejection, "don't understand", "what does this mean",
   "inconclusive", "samajh nahi", "समझ नहीं" go to a new `coverage` reply. It
   lists failed, then unavailable, then partial checks (6 at most). A "findings"
   reply for a case with no findings gives the same explanation.
   - Routed by keywords only. Letting Qwen choose it needs `coverage` in
     `ChatSelection.topic`, which is a `contract` change. Not done.

Tests: `tests/test_upload_feedback.py`, 33 tests. Offline suite: 215 passed,
7 deselected. ruff clean.

Left: a "disguised program" finding (e.g. `MZ` content named `.pdf`) was proposed
at weight 55 but not built; the weight is the owner's call.

## 2026-12-17: Indian scam rules in English, Hindi and Hinglish (`text/rules.py`)

- New `HINDI_PATTERNS` for the six existing categories (no new categories):
  - romanised Hinglish, e.g. "OTP bata do", "account freeze ho jayega",
    "AnyDesk download karo", "registration fee jama karo", "paisa double";
  - more Devanagari phrasings;
  - "digital arrest" and "giraftar"/"गिरफ्तार" counted as urgency.
- The existing Devanagari parts moved from `PATTERNS` into `HINDI_PATTERNS`.
- Negation is now also checked inside the match for these patterns, because Hindi
  puts it between object and verb ("OTP kisi ko mat batao").
  - Bug fixed: the old rules flagged "ओटीपी किसी को मत बताओ" (Hindi safety advice)
    as a credentials request.
- "pin code" (postal) is not treated as a secret.
- At most one finding per category: the English pattern first, then Hindi.
- Indian set (80 rows):
  - every scam in Hinglish or Devanagari now trips a rule except one family money
    request;
  - no genuine message trips a rule.
  - The set was used while writing the rules, so it no longer counts as held out.
- Fast scan: with the UCI-only head, Indian scams that would skip the LLM went from
  4 to 0. Still not shipped (see FAST_SCAN.md).
- English patterns widened, in the same six categories:
  - **credentials:** `-ing` verbs; card number and card details; "pin code" excluded.
  - **urgency:** SIM, card, wallet and electricity disconnection; arrest threats
    ("digital arrest", "avoid arrest", "police will call"); parcels with illegal
    items; private-video extortion. The category title is now "Urgency, blocking
    or threat pressure".
  - **remote_access:** QuickSupport, RustDesk, AirDroid.
  - **advance_fee:** "send"; processing, file, security, clearance, redelivery and
    service fees, charges, deposits and taxes; "release the amount".
  - **guaranteed_returns:** plural "returns"; "N% daily/weekly/monthly returns".
- Result: 15 of the 16 English scams in the Indian set that were missed are now
  caught. The genuine messages still trip none.
- New category `money_request`, "Unexpected money request", weight 55
  (weight set by the owner). It covers:
  - approving a UPI collect, payment or money request;
  - "new number / phone broke" followed by a request to send money;
  - Hinglish ("naya number … bhej do", "collect request accept karo") and
    Devanagari forms.
- A new number or a request without money is not flagged.
- Every scam in the Indian set now trips at least one rule; no genuine message does.
- The LLM can't output `money_request`: its category list is fixed in
  `core/schema.py`, so adding it needs a `contract` issue.
- Smoke evaluation (12 rows) is unchanged: all scams flagged, no false alarms.
- Tests: `tests/test_rules_india.py` (59), including 15 ordinary messages that must
  not be flagged. Suite: 182 passed; ruff clean.

## 2026-12-17: fast scan switched from DeBERTa-v3-small to E5 + logistic head

- The fast scan is now a logistic-regression head over the `multilingual-e5-small`
  vectors that retrieval already uses, instead of a fine-tuned DeBERTa-v3-small.
  - Reason (owner decision): no extra model in memory; the embeddings are
    multilingual; it trains on a CPU in minutes, with no Colab or Hub upload.
  - The DeBERTa version was never committed.
- `TextModels.fast_scan` loads a JSON head (`RIDSCA_FAST_SCAN_HEAD`, which replaces
  `RIDSCA_FAST_SCAN_MODEL`). It refuses a head if:
  - it was trained on another embedding model or revision;
  - its label is not `risky`;
  - it has bad weights or a threshold outside 0–1.
- `scripts/train_fast_scan.py`:
  - embeds the data with the runtime `embed()` call;
  - fits the head by Newton's method with balanced class weights;
  - picks L2 on validation ROC-AUC and the threshold at 99% recall;
  - writes `data/fast_scan_head.json`;
  - `--mendeley` is now optional.
  - The `download_models.py` change for the DeBERTa model was reverted.
- `data/fast_scan_india.jsonl`: added 10 scam and 10 genuine Devanagari messages
  (80 rows), reported separately.
- First real run, UCI only, 4.4 min on CPU:
  - UCI test ROC-AUC 0.9985;
  - Indian Latin 0.74; Devanagari 0.87 (20 rows).
  - Four Indian scams with no rule hit would have skipped the LLM, so **no head is
    shipped** and the fast scan stays off.
  - Those misses also show rule gaps for Hinglish, e.g. "OTP bata do".
- The Latin-script rule is kept until the Devanagari check supports dropping it.
- Tests: `tests/test_fast_scan.py` has 25 tests: the gate, head loading and refusal,
  the fit, and India set balance per script.
- Docs: FAST_SCAN.md rewritten; MODELS, NOTICE, FEATURE_TRACKER and ROADMAP updated.
- The architecture deck slide still says DeBERTa-v3-small.

## 2026-12-17: chat guard fix (`text/chat.py`)

- In local mode, follow-up chat no longer withholds a question when the DeBERTa
  guard flags it. It answers from the checked report and adds a note that the
  classifier flagged the question. This matches analysis since `3c95601`.
  Reason: the guard flags ordinary OTP questions such as "Why was the OTP request
  flagged?".
- If the guard model is unavailable, chat still answers. Before, it fell back to
  the generic "could not provide a checked reply".
- Still blocking: the regex injection guard and the misuse guard (`chat.allowed`),
  and unknown finding ids from the router.
- Tests (`tests/test_core.py`):
  - flagged OTP question answered;
  - guard unavailable;
  - regex injection still refused.
- The first two fail on the old code. Suite: 115 passed, 7 deselected; ruff clean.
- Docs: FEATURE_TRACKER chat row → Done, known issue removed; ROADMAP item ticked.

## 2026-12-16: roadmap ticks brought up to date (docs only)

- `docs/ROADMAP.md`, text and shared items, checked against the code:
  - Phase 0: defects, restructure, contracts, extras, CODEOWNERS and PR template
    ticked.
  - The ruleset, Projects board and collaborator are GitHub settings that can't be
    seen from the code; left open with "ask owner".
  - Phase 1: the chat-guard fix is added as its own open item, and Whisper is noted
    as partial.
  - Phase 2: the fast scan note now says what it trains on (UCI + Mendeley +
    Indian set), since the text eval set doesn't exist yet.
  - Removed the outdated "restructure before Priyanshu starts" text.
- CLAUDE.md: the docs are now updated without asking after any change or commit,
  and a session starts by catching up on commits newer than this log.
  Reason: owner request.
- Media ticks left for Priyanshu.

## 2026-12-11: DeBERTa-v3-small fast scan (code only), parser UTF-8 fix

- Fast scan gate (`text/semantic.fast_scan_gate`). It skips the LLM only when all of
  these hold:
  - the case has no rule, link, PDF or APK warning sign;
  - the text is ≤1,000 chars and mostly Latin script;
  - the score is below the trained threshold.
  The skip is shown as a Check. It never adds findings or risk. It is off unless
  `RIDSCA_FAST_SCAN_MODEL` is set.
  Decisions by owner this session:
  - gate + Check only;
  - train on Mendeley SMS Phishing + UCI SMS Spam (CC BY 4.0);
  - train on Colab/Kaggle; weights go to the HF Hub.
- `scripts/train_fast_scan.py`:
  - de-duplicates the two overlapping sets;
  - stratified split;
  - threshold at ≥99% risky recall on validation;
  - model card with credits;
  - optional push to the Hub.
  CPU smoke run on a UCI subset passed.
  `data/fast_scan_india.jsonl` (60 synthetic messages) is a held-out check only.
- Values with no stated reason:
  - the 1,000-char limit: reason: ask owner (set to roughly the 128-token training length);
  - the 0.9 Latin share: reason: ask owner;
  - the 99% recall: reason: ask owner.
- Fixed: on Windows the parser worker wrote JSON in the console code page. OCR page labels
  (`·`) and Hindi text then failed to parse. The worker now writes UTF-8, and a regression
  test was added.
- Left: train on Colab, pin the model, check the Indian-set numbers, then turn it on.

## 2026-12-11: `0d6ff0c` project docs for agent sessions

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
