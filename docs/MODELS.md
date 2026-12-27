# Model decisions, rights and replacement points

Checked against publisher model cards on 2026-10-23. Model weights are separate
from the MIT application code. Check their current terms before redistribution.
Repository revisions are recorded in `data/models.lock.json` and used by loaders
for the default models. Custom models require compatible output labels/schemas.

| Model | License stated by publisher | Role |
|---|---|---|
| [Qwen/Qwen3-4B-GGUF](https://huggingface.co/Qwen/Qwen3-4B-GGUF) | Apache-2.0 | Contextual classifications, structured audit, chat routing |
| [ProtectAI/deberta-v3-base-prompt-injection-v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) | Apache-2.0 | Input and retrieved-reference injection screening |
| [intfloat/multilingual-e5-small](https://huggingface.co/intfloat/multilingual-e5-small) | MIT | Dense retrieval |
| [cross-encoder/mmarco-mMiniLMv2-L12-H384-v1](https://huggingface.co/cross-encoder/mmarco-mMiniLMv2-L12-H384-v1) | Apache-2.0 | Reranking |
| Fast-scan head over multilingual-e5-small, made by `scripts/train_fast_scan.py` (optional, off by default; a JSON file, no extra model) | training data CC BY 4.0 | Triage that may skip the LLM; see [FAST_SCAN.md](FAST_SCAN.md) |

The code loads Hugging Face neural checkpoints with safetensors and remote custom
code disabled. Llama.cpp loads the official quantized GGUF. No hosted inference
provider is contacted. Hugging Face receives model-download requests; your case
text is not included in those requests.

## Why not claim “best”?

“Best” depends on language, operating cost, hardware, latency, and the exact
scam distribution. There is no benchmark on RIDSca's intended users.
The defaults are CPU-feasible choices under a permissive-license constraint.
A larger Qwen model can improve reasoning but needs more memory and time.
That does not prove better fraud detection without testing.

All content/link/APK data reaches one evidence system; numeric URL parsing,
hashes, archive checks and permissions are handled by code rather than asking
an LLM to invent facts. Qwen is used where semantic judgments are useful, and
can only emit defined categories, verbatim evidence or existing IDs.

## Jev replacement

[TypeSafe's model documentation](https://docs.typesafe.ai/models) lists Jev as
charging for input tokens. This project has no Jev client and no paid API call.
Its replacement is a layered workflow, not a claim of identical speed,
calibration or accuracy:

- DeBERTa + conservative rules screen text/references for prompt injection.
- A strict JSON grammar and Pydantic reject unknown fields and categories.
- Exact supporting quotes are required for semantic findings.
- A second structured Qwen pass audits support; rejected results are withheld.
- Risk scores and final advice are produced by backend rules.
- Chat returns existing evidence and vetted templates; the model cannot output
  arbitrary links, contact numbers, claims or action instructions.

The Protect AI project is archived, and the model card states English-focused
coverage and no general jailbreak detection. It is one defense, not a security
boundary. Hindi/other-language attacks may be missed. The smoke tests also observed false positives on ordinary OTP-request text; so
it only adds a warning and the LLM still runs. The regex guard is what blocks the LLM.
A separate guard model, held-out multilingual red-team set, and sandbox hardening remain necessary for
public deployment. Reusing Qwen for generation and audit can repeat the same
mistake. Exact quote validation does not establish semantic truth.

## Classifier labels

The application looks up classifier labels by name and refuses unknown `LABEL_0`-style
mappings. Never hardcode a label index. The same rule applies to any future
AI-generated text detector. Published in-domain accuracy numbers are not RIDSca performance.

## Reproducibility

`data/models.lock.json` records publisher revisions. Application package versions
are pinned in requirements files; transitive dependencies and OS images are not
fully locked, so this is not a bit-for-bit reproducible build. Review updates and
run CI/model smoke tests before changing any model revision or package version.
