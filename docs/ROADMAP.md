# RIDSca roadmap

One owner (Ayyan, `@ynyetname`), one scope: **text**.

- **Scam detection** in messages, documents, screenshots and QR codes, links and APKs.
- **AI-generated text detection** ("deepfake" detection for text). Not built yet: Phase 2.

Voice, video and image-authenticity detection were removed on 2026-12-27. The last
commit that contains them is `271728e`.

The pitch deck is still the target for the text parts. Slide 5 (audio, video and
image deepfake detection) no longer applies.

Ticks were checked against the code on 2026-12-27. **[x]** = in the code and tested.

---

## 1. Workflow

- Work directly on `main`, in small commits.
- Commit prefixes: `feat:`, `fix:`, `test:`, `docs:`, `refactor:`.
- Before every push:

```bash
python -m ruff check .
RIDSCA_MODE=baseline python -m pytest -q -m "not models"
```

- Model weights and datasets never go into Git. Keep them in `local_data/` (ignored)
  or the Hugging Face cache.
- Test fixtures are small and synthetic, or properly licensed.

### Definition of done

1. On `main`, with CI green (`ruff` + offline `pytest`).
2. New behaviour has tests; tests that need real models are marked `@pytest.mark.models`.
3. Every new failure mode produces a visible `Check`, never a silent pass.
4. The tracker, the log and any doc that describes the code are updated.

---

## 2. Phases

### Phase 0: Setup

- [x] Repair the README front matter and `NOTICE.md`; remove unused dependencies.
- [x] Split the package into `core/`, `text/` and `ui/`. (`faa95c0`)
- [x] CI: ruff, offline tests, container build.
- [x] Remove voice, video and image-authenticity code; one dependency file for models.
- [ ] GitHub settings, not visible in the code (ask owner): remove the collaborator, and
      drop the review requirement from the `main` ruleset, if either was ever set up.

### Phase 1: Scam detection foundations

- [x] Injection guard model warns instead of blocking, in analysis (`3c95601`) and in chat.
- [x] Semantic chunker for long documents (slide 12).
- [x] Scanned-PDF OCR, PDF structure findings and link-target checks.
- [x] Rules for common Indian scams in English, Hindi and Hinglish.
- [x] Rejected files explained in the check, the summary and the chat.
- [ ] **Text evaluation set**: 200–500 labelled scam and genuine messages, grouped so
      near-duplicates stay in the same split. The accuracy work in every later phase needs it.
- [ ] Expand `data/advisories.json` from 5 to 50–80 curated entries (RBI, I4C,
      NPCI/UPI, CERT-In, SEBI, Sanchar Saathi/Chakshu).
- [ ] URL lookalike-domain detection against real bank, UPI and government domains.
- [ ] APK impersonation check: app label against the official package name.
- [ ] Switch reranking to FlashRank (slide 12).

### Phase 2: AI-generated text detection (new)

Working assumption: this means "was this text written by an AI model?".

- [ ] Survey pretrained detectors. Record licence, languages, minimum text length and
      published false-positive rate for each.
- [ ] Build a labelled test set of human-written and AI-written messages in English, Hindi
      and Hinglish, including AI text that was edited or paraphrased afterwards.
- [ ] Add the detector: loaded through `ModelCache`, pinned in `data/models.lock.json`,
      label looked up by name, `unavailable` Check in baseline mode.
- [ ] Set a minimum length. Shorter text gets a `skipped` Check, not a guess. Many scam
      messages are one or two sentences, so this limit matters.
- [ ] Show the result separately from the risk score: a genuine bank can use AI to write,
      and a scammer can write by hand. Changing this rule is the owner's call.
- [ ] Add it to the report, the UI and the chat. Today the limitations and the chat say that
      AI authorship is not checked.
- [ ] Measure false positives first, per language, then calibrate on a held-out split.

### Phase 3: Deck parity for text

- [ ] **Fast scan** (slide 12 names DeBERTa-v3-small): early exit for clearly low-risk
      input. In progress: a logistic head over the existing multilingual-e5-small vectors.
      The gate, loader, training script and tests are done. Off until a head passes the
      check in `data/fast_scan_india.jsonl`. See [FAST_SCAN.md](FAST_SCAN.md).
- [ ] **Evidence-sufficiency grader** (slide 12, step 4): Sufficient / Partial / Insufficient.
- [ ] **CRAG + web search fallback** (slide 12): search only with redacted claims, never the
      raw message.
- [ ] **LLM explanations + output guardrail** with a revise-and-recheck loop (slide 13).
- [ ] Guardrail adapter: local guard by default, external guard optional (slides 9, 11, 13).
- [ ] URL reputation adapter (Google Safe Browsing) and APK metadata adapter (AndroZoo)
      (slide 11).
- [ ] LLM analysis for URL and APK findings (slide 11, Nodes 2 and 3).

### Phase 4: Evaluation and API

- [ ] End-to-end scenario tests: an urgent bank message with a phishing link or an APK, in
      one case (from slide 2).
- [ ] Evaluation report: missed scams, false alarms, latency (slide 8).
- [ ] REST API (`POST /analyze`, `POST /chat`) for web and mobile clients (slides 3, 4, 10).

### Phase 5: Deployment and pitch

- [ ] Deployment target and secrets management (slide 10).
- [ ] API keys and adapter configuration (LLM, guard, Safe Browsing, AndroZoo, web search).
- [ ] Mobile client with share-to-RIDSca (slides 3, 4, 6), if in scope.
- [ ] Update the deck to the text-only scope, with real evaluation numbers.

---

## 3. Next steps, in order

1. Text evaluation set (Phase 1): accuracy cannot be measured without it.
2. Detector survey and test set for AI-generated text (Phase 2).
3. Lookalike domains and more advisories (Phase 1): they do not depend on the first two.
