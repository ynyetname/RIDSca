# Fast scan (multilingual-e5-small + logistic regression)

Deck slide 12 names a DeBERTa-v3-small fast scan. RIDSca uses a different design:
a small logistic-regression classifier ("head") on top of the
`intfloat/multilingual-e5-small` vectors that retrieval already computes.

| | DeBERTa-v3-small (deck) | E5 + head (built) |
|---|---|---|
| Extra model in memory | yes, about 140M parameters | none, E5 is already loaded |
| Languages | mostly English | multilingual (Hindi, Hinglish untested at scale) |
| Training | GPU (Colab), upload to the Hub, pin | CPU, about 5 minutes |
| What ships | model weights on the Hub | one JSON file of 384 numbers |

It lets clearly low-risk short messages skip the slow LLM step. It is **off**
until a trained head is configured.

## What it may do

Code: `fast_scan_gate` in `ridsca/text/semantic.py`; loader: `TextModels.fast_scan`.

The LLM is skipped only when **all** of these hold:

- `RIDSCA_MODE=local` and `RIDSCA_FAST_SCAN_HEAD` is set;
- the regex injection guard did not match (that path is reported separately);
- no input in the case has a rule hit, a link, or a PDF/APK finding;
- the text is at most 1,000 characters and at least 90% Latin-script letters.
  The head is trained on English SMS, so Devanagari text always goes to the LLM. E5
  itself is multilingual, so this rule can be dropped once the Devanagari rows of the
  Indian set show the exit is safe there;
- the score is below the threshold chosen at training time.

The skip is shown as a `Semantic analysis: skipped` Check with the score. The
fast scan never creates a finding and never changes the risk score. With no
findings the case stays **Inconclusive**, never "safe". If the head can't be used,
the LLM runs as before and a `Fast scan: unavailable` Check is shown.

The loader refuses a head if:

- it was trained on a different embedding model or revision than the one pinned in
  `data/models.lock.json`;
- its output label is not `risky`, or it doesn't use the `query: ` prefix;
- its weights are not finite, its threshold is outside 0–1, or its size doesn't match
  the embedding.

The head is plain JSON, never a pickle.

## Data

| Set | Use | Licence |
|---|---|---|
| Mishra & Soni (2022), [SMS Phishing Dataset](https://data.mendeley.com/datasets/f45bkkt8pr), 5,971 messages (ham / spam / smishing) | train / val / test | CC BY 4.0 |
| Almeida & Hidalgo (2011), [SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection), 5,574 messages | train / val / test | CC BY 4.0 |
| `data/fast_scan_india.jsonl`: 40 scam and 40 genuine messages (30 + 30 Latin script incl. Hinglish, 10 + 10 Devanagari), hand-written, synthetic | held-out check only | this repo (MIT) |

How the data is prepared:

- Spam and smishing become `risky`; ham becomes `genuine`.
- Both sets overlap (Mendeley reuses UCI messages). Texts are de-duplicated after
  normalising case, digits, URLs and punctuation, so near-copies can't land in both
  train and test. Texts labelled both ways are dropped.
- The regularisation strength is picked on the validation split (ROC-AUC).
- The exit threshold keeps at least 99% of risky validation messages at or above it
  (`--recall`).

Neither public dataset is Indian, which is why the exit is limited as listed above
and the Indian set is reported separately.

## Train (CPU)

1. Download `Dataset_5971.zip` from the Mendeley page in a browser. Mendeley blocks
   scripted downloads.
2. With the model requirements installed (see CLAUDE.md), run:

```bash
python scripts/train_fast_scan.py --mendeley path/to/Dataset_5971.zip
```

The script:

- downloads the UCI set, and the pinned E5 model if it isn't cached;
- embeds every message exactly as RIDSca does at runtime;
- writes `data/fast_scan_head.json`, which includes the dataset credits that CC BY
  requires, the metrics and the data hashes;
- prints validation, test, Indian Latin and Indian Devanagari numbers, and lists any
  Indian scam that falls below the threshold.

Without `--mendeley` it trains on UCI only and warns.

## Turn it on

Set `RIDSCA_FAST_SCAN_HEAD=data/fast_scan_head.json` in `.env`, and on the Space. To
deploy it, commit the JSON file.

## First result (2026-12-17, UCI only, not shipped)

A UCI-only run took 4.4 minutes on the dev laptop CPU.

| Set | ROC-AUC | Risky kept for the LLM | Genuine that may exit |
|---|---|---|---|
| UCI test (510) | 0.9985 | 96.7% | 96.4% |
| Indian, Latin script (60) | 0.74 | 83.3% | 50% |
| Indian, Devanagari (20) | 0.87 | 100% | 60% |

**Don't turn on a head like this.** Four Indian scams would have skipped the LLM,
because no rule fired for them:

- the Hinglish OTP and KYC messages;
- the "CBI digital arrest" message;
- the Hinglish electricity-bill message.

It needs Indian training data, or at least Mendeley plus a check of the Indian
numbers, before it is used.

The same day, Hindi and Hinglish rules were added to `text/rules.py`. All four of
those scams now trip a rule, so the fast scan can't apply to them, and with the same
head no Indian scam would skip the LLM.

This doesn't make the head safe. The rules were written while looking at this
Indian set, so it is no longer a fair held-out check. New, unseen Indian messages
are needed before turning the fast scan on.

## Before relying on it

- Read the Indian-set numbers. **No Indian scam should exit.**
- For any missed scam, check whether the rules flag it:
  `python scripts/analyze.py --text "..." --consent`. If the rules flag it, the exit
  can't apply to it.
- The scores are not calibrated, and the synthetic sets are behaviour checks, not
  accuracy evidence.
