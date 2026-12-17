# RIDSca team roadmap

Two contributors, two tracks, one repository. The pitch deck is the target
architecture. The current code is the starting point.

| Track | Owner | Scope |
|---|---|---|
| **Text** | Ayyan (`@ynyetname`) | Messages, documents, OCR/QR text, speech-to-text and transcript analysis, rules, retrieval, LLM reasoning, guardrails, URL and APK checks, deployment and configuration |
| **Media** | Priyanshu (`@1Priyanshu18`) | Audio and video decoding, quality checks, voice-activity detection, audio/video/image deepfake detection |
| **Shared** | Both | Data contracts, orchestration, fusion, UI shell, CI, docs |

### Decisions

| Question | Decision |
|---|---|
| Who owns Whisper / speech-to-text? | **Ayyan.** Priyanshu supplies the decoded audio (`AudioClip`); Ayyan turns it into a `Transcript` and analyses it |
| Who owns image deepfake detection? | **Priyanshu** |
| Who owns URL and APK checks? | **Ayyan** |
| Collaborator or fork? | **Collaborator** |
| Git workflow | **Ayyan** commits straight to `main`. **Priyanshu** works on his own branches and merges through pull requests that Ayyan reviews |
| Deployment, APIs and keys | **Ayyan** leads; Priyanshu supplies the media models' hardware and latency requirements. Details to be discussed separately |

---

## 1. How we work together

### Repository access (collaborator)

1. **Ayyan:** on `ynyetname/RIDSca`, go to Settings → Collaborators → Add
   people → `1Priyanshu18`.
2. **Priyanshu:** accept the invitation (GitHub notification or email), then:

```bash
git clone https://github.com/ynyetname/RIDSca.git
cd RIDSca
conda create -n ridsca python=3.11 -y
conda activate ridsca
pip install -e ".[media]"
```

**Ayyan's daily flow (straight to `main`):**

```bash
git switch main
git pull --rebase                 # pick up Priyanshu's merged pull requests
# ... work ...
python -m ruff check .
python -m pytest -q -m "not models"
git commit -m "feat: ..."
git push
```

CI runs after the push, not before, so run ruff and the offline tests locally
first. A red `main` also blocks Priyanshu's pull requests.

**Priyanshu's daily flow (branch + pull request):**

```bash
git switch main
git pull --rebase
git switch -c media/<feature-name>
# ... work, commit ...
git push -u origin media/<feature-name>
# open a pull request into main on GitHub
```

Ayyan pushes to `main` often, so rebase before asking for review and again if
the pull request falls behind:

```bash
git fetch origin
git rebase origin/main
git push --force-with-lease
```

### Branches and pull requests

- `main` is always working.
- **Ayyan** commits directly to `main`. Keep commits small and focused, and
  never push a commit that fails ruff or the offline tests.
- **Priyanshu** never pushes to `main`. Each change goes on a branch named
  `media/<feature>` (or `shared/<topic>` for orchestration, fusion, UI shell,
  CI or docs) and merges through a pull request.
- Keep pull requests small: one feature or fix each, ideally under about
  400 changed lines.
- **Ayyan reviews every pull request** and squash-merges it once CI passes.
- Because Ayyan's commits are not reviewed, **Priyanshu reads the `main`
  history at least weekly** (`git log --oneline origin/main`) and raises
  questions in an issue. This is how he keeps up with the text track.
- Commit messages and pull request titles use prefixes: `feat: …`,
  `fix: …`, `test: …`, `docs: …`, `refactor: …`.

### Protecting `main`

Set this up once, in Settings → Rules → Rulesets → New branch ruleset:

- **Target:** the default branch (`main`).
- **Bypass list:** add **Repository admin**. Ayyan owns the repository, so he
  can push directly; Priyanshu, as a collaborator with write access, cannot.
- **Rules:** restrict deletions; block force pushes; require a pull request
  before merging, with 1 approval and review from Code Owners; require the
  `tests` status check (the CI job) to pass.

### File ownership

`.github/CODEOWNERS` names Ayyan (`@ynyetname`) as the owner of every path,
so GitHub requests his review on each of Priyanshu's pull requests and the
ruleset requires it. Track ownership itself is the table at the top of this
document.

**Rule for shared files:** a change to a data contract (`ridsca/core/schema.py`)
starts as a GitHub issue labelled `contract` and is agreed before any code
depends on it. This applies to **both** of you: Ayyan does not push a contract
change to `main` until Priyanshu has agreed to it in the issue. Contract
changes go in their own commit or pull request, before the feature work that
uses them.

### Communication

- **Weekly 30-minute sync:** what merged, what's blocked, and any contract
  changes coming up.
- **GitHub Projects board** with Backlog → In progress → In review → Done.
  Every task is an issue labelled `text`, `media` or `shared`.
- Questions about the other track go in the issue or pull request, not in
  private chat, so the answer stays on record.

### Environment

- Both use **Python 3.11** in a conda environment named `ridsca`, so
  dependency resolution matches.
- Model weights, datasets and large media never go into Git. Keep them in
  `local_data/` (already ignored) or the Hugging Face cache.
- Test fixtures must be small (under about 1 MB each) and synthetic or
  properly licensed.

---

## 2. Code structure (Phase 0)

**Done in `faa95c0`.** Before it, `models.py`, `media.py`, `parser_worker.py`
and `service.py` mixed both tracks. Files marked with a phase below do not exist yet.

```
ridsca/
  core/                 # SHARED: both review
    schema.py           # Finding, Check, AudioClip, Transcript, MediaSignal, MediaResult, Report
    config.py
  text/                 # TEXT TRACK (Ayyan)
    documents.py        # DOCX/PPTX/HTML/TXT extraction, image OCR/QR
    pdf.py              # PDF text, scanned-page OCR, structure and link findings
    ocr.py              # shared Tesseract OCR and QR decoding
    chunking.py         # semantic chunking for the LLM
    asr.py              # Whisper: AudioClip -> Transcript
    transcripts.py      # transcript analysis, timestamped findings (Phase 1)
    rules.py
    guardrails.py
    retrieval.py        # hybrid retrieval, reranking, sufficiency grading
    semantic.py         # per-text analysis: rules, URLs, guarded LLM + evidence audit
    chat.py             # follow-up chat
    urls.py
    apk.py
    models.py           # LLM, guard, embedding, reranker, Whisper loaders
  media/                # MEDIA TRACK (Priyanshu)
    decode.py           # ffprobe/ffmpeg -> AudioClip, frame extraction (used by both tracks)
    quality.py          # SNR, clipping, codec, bitrate, speech ratio
    vad.py              # voice-activity detection, windowing
    audio.py            # spoof detection
    video.py            # face alignment, frame scoring, lip-sync
    image.py            # image manipulation detection
    models.py           # detector loaders
  parser_worker.py      # shared entry point; routes to text/ or media/ parsers
  fusion.py             # SHARED
  service.py            # SHARED orchestrator
  ui/
    evidence.py         # text track: findings, transcript, references, chat panel
    media_panel.py      # media track: media evidence panel
app.py                  # SHARED shell, calls the ui/ panels
```

Dependencies split the same way, as optional extras in `pyproject.toml`:

```bash
pip install -e ".[text]"     # Ayyan (includes faster-whisper)
pip install -e ".[media]"    # Priyanshu
pip install -e ".[all]"      # integration testing / Docker
```

### The contracts between the tracks

These are the only places where the two tracks connect. Agree on them in
Phase 0 and change them only through a `contract` issue.

```python
# ridsca/core/schema.py (summary; the file is the source of truth)

@dataclass(frozen=True)
class AudioClip:                       # Priyanshu -> Ayyan (in memory)
    source: str                        # e.g. "attachment-2"
    samples: np.ndarray                # float32, mono, 16 kHz
    duration: float                    # seconds
    quality: dict                      # today: rms, clipping, near_silent; Phase 1 adds snr_db, codec, ...
    speech: list[tuple[float, float]] = []   # voice-activity regions, filled in Phase 1
    sample_rate: int = 16000
    usable: bool  (property)           # False when near-silent: skip ASR and spoof scoring

class TranscriptSegment(Strict):       # Ayyan
    start: float                       # seconds, same clock as AudioClip
    end: float
    text: str
    confidence: float | None = None

class Transcript(Strict):              # Ayyan
    source: str
    language: str | None = None
    segments: list[TranscriptSegment]

class MediaSignal(Strict):             # Priyanshu, extends today's version
    source: str
    modality: Literal["audio", "image", "video_frame", "av_sync"]
    model: str
    raw_score: float                   # 0–1, higher = more likely manipulated
    start: float | None = None
    end: float | None = None
    reliability: float | None = None   # quality-weighted, 0–1
    reason: str | None = None          # "TTS suspected", "lip-sync mismatch", ...
    calibrated: bool = False

class MediaResult(Strict):             # Priyanshu
    signals: list[MediaSignal]
    checks: list[Check]
```

| Handoff | From → to | Contract |
|---|---|---|
| Decoded audio of a voice note or video | Media → Text | `AudioClip`: 16 kHz mono samples, speech regions, quality |
| Transcript | Text → Report / Fusion | `Transcript` with timestamped segments |
| Deepfake evidence | Media → Fusion / UI | `MediaSignal` list |
| Coverage and failures | Both → Report | `Check` |
| Findings from a transcript | Text → Report | `Finding` with optional `start`/`end` so the UI can show *"at 0:12–0:16 the caller asks for your OTP"* |

The orchestrator (`service.py`) calls them in this order:

```python
# ridsca/service.py, Analyzer._media()
clip, checks = media.prepare_audio(path, parsed)                  # Priyanshu: decode + quality
if clip is not None and clip.usable:
    transcript, checks = asr.transcribe(clip, text_models)        # Ayyan: Whisper on the same clip
result = media.analyze(path, clip, parsed, media_models)          # Priyanshu: spoof windows, frames
# the rendered transcript then goes through text.semantic.analyze_text()  (Ayyan)
```

**One clock.** Every timestamp is seconds from the start of the same
`AudioClip`. Fusion can then line up *"caller asks for the OTP at 0:12"*
with *"synthetic voice suspected at 0:10–0:14"*, which is the strongest
evidence in the deck's threat scenario.

**Testing without each other's models.** Text tests use a small synthetic
`AudioClip` and a fixture `Transcript`, so they never need Priyanshu's
detectors. Media tests never need the LLM or Whisper. Tests that run real
models (including Whisper) are marked `@pytest.mark.models`. The `FakeModels`
pattern in `tests/test_core.py` already works this way and should be extended.

---

## 3. Roadmap

Phases run in parallel across the two tracks. Each phase ends with a merged,
working `main` and a short demo to each other.

Text and shared ticks checked against the code on 2026-12-17 (after `0d6ff0c`).
Media ticks are Priyanshu's to update.

### Phase 0: Setup (Ayyan first, then Priyanshu joins)

**Ayyan**
- [x] Fix existing defects:
  - Restore the Hugging Face YAML block at the top of `README.md` (removed in `6441309`).
  - Restore `NOTICE.md` (removed in `e896d9b`; still linked from the README and `deploy_hf.py`).
  - Remove unused `rank-bm25` from `requirements.txt`.
  - Remove unused `has_text` from `fusion.fuse()`.
- [x] Restructure into `core/`, `text/`, `media/`, `ui/` (section 2). Keep
      behaviour identical and all tests green. (`faa95c0`)
- [x] Add the contracts from section 2 to `core/schema.py`.
- [x] Split dependencies into `[text]`, `[media]`, `[all]` extras.
- [x] Add CODEOWNERS and a pull request template.
- [ ] Add the `main` ruleset (with admin bypass) and the Projects board; add
      Priyanshu as a collaborator. (GitHub settings, not visible in the code: ask owner.)

**Priyanshu (in parallel)**
- [ ] Accept the invitation, clone, set up the environment, run the test suite.
- [ ] Survey pretrained checkpoints named in deck slide 5 and record the
      **license** of each: XLS-R/WavLM + AASIST (audio), BEATs, NPR (image
      forensics), CLIP/DINOv2, SyncNet (lip-sync), MediaPipe (face landmarks).
- [ ] Assemble a small media test set: genuine and spoofed voice notes
      (including WhatsApp-style Opus/AMR re-encoding), real and manipulated
      short videos, real and AI-generated images. Store it outside Git.

### Phase 1: Foundations

Priyanshu's `decode_audio` is the first media deliverable, because Ayyan's
speech-to-text depends on it. Until it merges, Ayyan writes the ASR against
the `AudioClip` contract using the current ffmpeg decoding.

**Text track (Ayyan)**
- [x] Fix the guard bug: today the DeBERTa injection model flags ordinary
      "send your OTP" messages, which skips LLM analysis on the most common
      scam. The model guard should warn, not block; the regex guard still blocks.
      (`3c95601`, analysis only.)
- [x] Same fix in follow-up chat (`text/chat.py`): the DeBERTa guard adds a
      note to the reply instead of withholding the question.
- [x] Explain rejected files: the failed Check gives the real reason (e.g. the
      name ends in .pdf but the content is not a PDF), the summary says when
      nothing could be read, and the chat answers "why did my file fail?".
- [ ] **Whisper speech-to-text** (`text/asr.py`): `AudioClip` → `Transcript`,
      using the clip's speech regions; check Hindi, English and mixed Hinglish;
      compare Whisper sizes for accuracy vs. CPU time.
      Partial: `text/asr.py` turns an `AudioClip` into a timestamped `Transcript`
      with Whisper small; speech regions, the Hinglish check and the size
      comparison are not done.
- [ ] Transcript analysis: run rules and the LLM on transcript segments and
      attach timestamps to findings.
- [x] Semantic chunker for long documents (deck slide 12, Smart Parser).
- [x] Scanned-PDF OCR, PDF structure findings and link-target checks.
- [ ] Switch reranking to **FlashRank** (deck slide 12).
- [ ] Expand `data/advisories.json` from 5 to 50–80 curated entries (RBI,
      I4C, NPCI/UPI, CERT-In, SEBI, Sanchar Saathi/Chakshu).
- [x] Rules for common Indian scams in English, Hindi (Devanagari) and Hinglish,
      e.g. "OTP bata do", processing charges, digital arrest (`text/rules.py`).
- [ ] URL lookalike-domain detection against real bank, UPI and government domains.
- [ ] APK impersonation check: app label vs. official package name.
- [ ] **Text evaluation set**: 200–500 labelled scam and genuine messages
      from the deck's datasets, grouped so near-duplicates stay in the same
      split, plus a few transcribed voice-note scams.

**Media track (Priyanshu)**
- [ ] **`decode_audio` → `AudioClip`** (first deliverable): resample to 16 kHz
      mono, normalize, trim; audio track extracted from video too (slide 5, step 01).
- [ ] Quality metrics: SNR, clipping, codec, bitrate, speech ratio (slide 5, step 01).
- [ ] Voice-activity detection and 4 s / 2 s windowing (slide 5, step 02).
- [ ] Replace the current Wav2Vec2 classifier with a pretrained
      **SSL (XLS-R) + AASIST** spoof detector (slide 5, steps 03–04), with
      explicit label-mapping tests.
- [ ] Per-window scores → **suspicious timestamps** and a `reason`
      (TTS or voice conversion suspected).
- [ ] **Media evaluation set**: ASVspoof 5 / FoR subsets plus real phone
      recordings; report EER and ROC-AUC.

### Phase 2: Deck parity

**Text track (Ayyan)**
- [ ] **Evidence-sufficiency grader** (slide 12, step 4): features →
      classifier → calibration → Sufficient / Partial / Insufficient.
- [ ] **CRAG + web search fallback** (slide 12): query rewriting, web search
      using only redacted claims (never the raw message), retrieval guardrail,
      FlashRank, evidence fusion.
- [ ] **Fast scan** (slide 12 names DeBERTa-v3-small): early exit for clearly
      low-risk input. In progress, built as a logistic head over the existing
      multilingual-e5-small vectors instead (no extra model, trains on CPU).
      Trains on the UCI and Mendeley SMS sets; `data/fast_scan_india.jsonl`
      is the held-out check, because the text evaluation set does not exist
      yet. Off until a head passes the Indian check. See `docs/FAST_SCAN.md`.
- [ ] **LLM explanations + output guardrail** with a revise-and-recheck loop
      (slide 13), falling back to fixed text when the check fails.
- [ ] Guardrail adapter with the current local guard as default and an
      external guard (e.g. Jev) as an option (slides 9, 11, 13).
- [ ] URL reputation adapter (Google Safe Browsing) and APK metadata adapter
      (AndroZoo) alongside the local indexes (slide 11).
- [ ] LLM analysis for URL and APK findings (slide 11, Nodes 2 and 3).

**Media track (Priyanshu)**
- [ ] **Video** (slide 5): sample 16–32 frames, detect faces and landmarks,
      crop and align, score each frame with a visual classifier.
- [ ] **Audio-video sync** (slide 5): pretrained lip-sync model (e.g. SyncNet)
      → sync score and mismatch timestamps.
- [ ] **Image** (slide 5): add an NPR/frequency forensic branch next to the
      semantic branch; report class (Authentic / AI-generated / Edited).
- [ ] **Calibration** (slide 5, step 05): Platt or isotonic fitted on a held-out
      split, weighted by quality, producing `reliability` and `calibrated=True`.
- [ ] Media evidence panel in `ui/media_panel.py`: per-input score,
      timeline of suspicious segments, detected clues.

### Phase 3: Integration (together)

- [ ] **Fusion design** (slide 7, "Connect the evidence"): agree how media
      evidence affects the risk score. Example: a synthetic-voice signal that
      overlaps in time with a credential request raises risk, while synthetic
      media alone does not. Information repeated across inputs is counted once.
- [ ] **AI indicator** (slide 13): overall and per-input display, with the
      calibration status shown.
- [ ] **End-to-end scenario tests** for the deck's threat scenario (slide 2):
      a fake bank voice note + an urgent message + a phishing link or APK in
      one case.
- [ ] Combined evaluation: missed scams, false alarms, latency (slide 8).
- [ ] REST API (`POST /analyze`, `POST /chat`) as the shared backend for the
      web and mobile clients (slides 3, 4, 10).

### Phase 4: Deployment and pitch

Ayyan leads. Configuration (cloud provider, API keys, hosting) will be
decided in a separate discussion. Both rehearse the end-to-end demo.

**Ayyan**
- [ ] Deployment target, secrets management and the CI/CD deploy workflow (slide 10).
- [ ] API keys and adapter configuration (LLM, guard, Safe Browsing,
      AndroZoo, web search).
- [ ] Mobile client with share-to-RIDSca (slides 3, 4, 6), if in scope.
- [ ] Update the deck and `docs/FEATURES.md` so they describe what was
      built, with real evaluation numbers.

**Priyanshu**
- [ ] Package the media models: pinned revisions in `data/models.lock.json`
      and entries in `scripts/download_models.py`.
- [ ] Measure RAM, CPU/GPU needs and latency of the media models, and give
      Ayyan the hardware requirements for hosting.
- [ ] Update deck slide 5 with what was built and the real media evaluation numbers.

---

## 4. Definition of done

A task is done when:

1. It is on `main`: pushed by Ayyan after the local checks, or merged through
   a pull request that Ayyan reviewed.
2. CI passes (`ruff` + offline `pytest`).
3. New behaviour has tests; model-dependent tests are marked `@pytest.mark.models`.
4. Every new failure mode produces a visible `Check`, never a silent pass.
5. `docs/FEATURES.md` is updated if a deck item changed status.

## First steps

| Who | Next action |
|---|---|
| **Ayyan** | Fix the Phase 0 defects, restructure the package, add the contracts, add Priyanshu as a collaborator, protect `main` with an admin bypass |
| **Priyanshu** | Accept the invitation, clone, set up the environment, run the tests, start the checkpoint + license survey and the media test set |
| **Both** | Agree the contracts in section 2 in the first weekly sync |
