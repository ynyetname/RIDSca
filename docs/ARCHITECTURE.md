# Architecture and contracts

```mermaid
flowchart TD
  UI["Streamlit case + consent"] --> V["Size/type validation"]
  V --> P["Bounded parser subprocess"]
  P --> C["Content + guarded local Qwen"]
  P --> U["Offline URL checks"]
  P --> A["Static APK checks"]
  P --> M["Experimental media models"]
  R["Curated references + hybrid retrieval"] --> C
  C --> F["Evidence deduplication + risk rules"]
  U --> F
  A --> F
  M --> O["Separate media evidence"]
  F --> O
  O --> Q["Report + bounded follow-up chat"]
```

`Analyzer` has immutable public references, lazy model objects and one lock.
It does not store a case. The Streamlit session owns its `Report`, uploads and
chat. `st.cache_resource` caches the shared analyzer only, never analysis results.
Each case receives a UUID; no history survives process restart.

## Code layout

The package has two tracks that never import each other (enforced by
`tests/test_contracts.py`): `ridsca/text/` (documents, OCR/QR, speech-to-text,
rules, retrieval, LLM, guardrails, chat, URLs, APKs) and `ridsca/media/`
(decoding, quality, windowing, audio/video/image detectors). They exchange data
only through `ridsca/core/schema.py`. For a voice note or video, the media track
decodes one `AudioClip`; the text track transcribes that same clip and the media
track spoof-scores it, so transcript timestamps and detector windows share one
clock. `ridsca/service.py` orchestrates both. Ownership and workflow are in
[ROADMAP.md](ROADMAP.md).

## Execution and limits

- At most 5 files, 20 MiB each, 40 MiB combined; 16,000 typed characters.
- At most 16,000 extracted characters per document and 48,000 per case.
- PDF: 20 pages. PPTX: 30 slides. Image: 16 million pixels.
- Scanned PDF pages (under 30 characters in the text layer): rendered with
  pypdfium2 in the parser process at 200 DPI grayscale, lowered to fit 16 million
  pixels and skipped below 100 DPI; forms are not initialised and no scripts run.
  At most 5 pages and 60 seconds of OCR per PDF; skipped and low-confidence
  pages get partial checks. QR codes on scanned pages are decoded.
- PDF structure scan (`text/pdf.py`): every reachable object is checked for
  JavaScript, launch, form-submit and auto-open actions and for attached files,
  which become findings. Nothing is run or extracted. Clickable link targets go
  through the URL checks; link text that names a different host is a finding.
  Owner-password-only PDFs are read; password-locked PDFs give an
  "unavailable" check.
- LLM reading: long text is split into chunks of at most 5,000 characters at
  paragraph/sentence boundaries, and at topic shifts when the embedding model is
  available (`text/chunking.py`). Up to `RIDSCA_LLM_CHUNKS` chunks are read,
  those with rule or link hits first; the check reports what was not read.
- Archive expansion: 80 MiB, 5,000 members, compression-ratio check.
- Media container must be locally decodable; first 120 seconds analyzed.
- Parser process: 50-second wall limit (110 seconds for PDFs), Linux CPU,
  file-size, descriptor and 3 GiB address-space limits.
- OCR: 15 seconds; media decoder: bounded stream/duration and subprocess timeout.
- Qwen: 8,192-token context; bounded input, 500 output tokens, 90-second
  token-generation stopping condition. Model loading and prompt prefill are not
  hard-cancelled by that token condition.
- One active analysis per process. Concurrent users receive busy/retry status.
  UI has a 5-second submission debounce, not an abuse-resistant rate limiter.

Model downloads and ASR/classifier inference do not have a process-wide hard
wall-time limit. For an adversarial public service, move all heavy jobs into
separate resource-constrained workers behind a queue and authentication. The
current implementation is intended for a private pilot.

## Fusion

Each warning category has a fixed hand-selected weight. The maximum weight per
category is added once across inputs, capped at 100. Separate sources remain in
the evidence list. The output labels are proposal thresholds, not calibrated
probabilities. Without supported positive indicators, the result is inconclusive.
Model-generated media scores do not modify financial scam risk.

## Grounded output

The semantic model has six predefined categories. Quotes must exactly occur in
its bounded input; a separate audit can reject them. Common follow-up intents are routed deterministically. Qwen routes other
questions to existing finding IDs or one of six topics. Questions about failed or
missing checks ("why did my file fail?") are routed by keywords to a seventh topic,
coverage, which lists the checks that did not fully run. The renderer releases fixed
text and checked evidence, rather than free-form LLM claims. This reduces output
attack surface but limits conversational flexibility.
