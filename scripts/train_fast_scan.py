"""Train RIDSca's fast scan: a logistic-regression head over multilingual-e5-small
embeddings that triages short messages as genuine or risky (risky = spam or smishing).
It reuses the E5 model RIDSca already loads for retrieval, so it runs on a CPU in a few
minutes; see docs/FAST_SCAN.md.

Training data, both CC BY 4.0 (credited in NOTICE.md and in the output file):
- Mishra & Soni (2022), "SMS Phishing Dataset for Machine Learning and Pattern Recognition",
  Mendeley Data, doi:10.17632/f45bkkt8pr.1. Mendeley blocks scripted downloads: download
  Dataset_5971.zip in a browser and pass it with --mendeley.
- Almeida & Hidalgo (2011), "SMS Spam Collection", UCI Machine Learning Repository,
  https://archive.ics.uci.edu/dataset/228/sms+spam+collection. Downloaded by this script.
The Mendeley set reuses UCI messages, so texts are de-duplicated after normalisation
(case, digits, URLs, punctuation) before the split; a message and its near-copies can
never land in both train and test.

data/fast_scan_india.jsonl (hand-written, synthetic Indian messages, Latin and Devanagari
script) is a held-out test only. It is never trained on.

The exit threshold is set on the validation split so that at least --recall of risky
messages score at or above it; messages below it may skip the LLM in RIDSca."""

import argparse
import csv
import hashlib
import io
import json
import os
import random
import re
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

UCI_URL = "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
UCI_SHA256 = "1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3"
# From the Mendeley Data API listing; not yet checked against a browser download.
MENDELEY_SHA256 = "9bbf3188fdad81495d8e82825648b9b63b53fc86841a3d26c02629990b233cc3"
LABELS = {"ham": "genuine", "spam": "risky", "smishing": "risky", "genuine": "genuine", "scam": "risky"}
INDIA_SET = ROOT / "data/fast_scan_india.jsonl"
L2_GRID = (0.1, 1.0, 10.0, 100.0)  # tried on standardised features; best validation ROC-AUC wins


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _checked(data, expected, name, strict=True):
    actual = sha256(data)
    if actual != expected:
        message = f"{name}: SHA-256 {actual} differs from the expected {expected}."
        if strict:
            raise SystemExit(message + " Re-download the original file.")
        print("WARNING:", message, "Continuing; the hash is recorded in ridsca_fast_scan.json.")
    return data


def load_uci(data):
    """Rows from the UCI zip: SMSSpamCollection is 'label<TAB>text' per line."""
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        lines = zf.read("SMSSpamCollection").decode("utf-8", errors="replace").splitlines()
    rows = []
    for line in lines:
        label, _, text = line.partition("\t")
        if text.strip():
            rows.append({"text": text.strip(), "label": LABELS[label.strip().lower()], "source": "uci"})
    return rows


def load_mendeley(data):
    """Rows from Dataset_5971.zip: a CSV with LABEL and TEXT columns (ham / spam / smishing)."""
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        name = next((n for n in zf.namelist() if n.lower().endswith(".csv")), None)
        if name is None:
            raise SystemExit("No CSV file inside the Mendeley zip.")
        raw = zf.read(name)
    for encoding in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            content = raw.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    reader = csv.DictReader(io.StringIO(content))
    columns = {c.strip().lower(): c for c in reader.fieldnames or []}
    if "label" not in columns or "text" not in columns:
        raise SystemExit(f"Unexpected Mendeley columns: {reader.fieldnames}")
    rows, unknown = [], set()
    for row in reader:
        label = (row[columns["label"]] or "").strip().lower()
        text = (row[columns["text"]] or "").strip()
        if label not in LABELS:
            unknown.add(label)
            continue
        if text:
            rows.append({"text": text, "label": LABELS[label], "source": "mendeley"})
    if unknown:
        print(f"Skipped Mendeley rows with unknown labels: {sorted(unknown)}")
    return rows


def load_india(path=INDIA_SET):
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            item = json.loads(line)
            rows.append({"text": item["text"], "label": LABELS[item["label"]], "source": "india-synthetic"})
    return rows


def normalize(text):
    """Key for near-duplicate detection: same template with other numbers or links collapses."""
    text = re.sub(r"(?:https?://|www\.)\S+", " url ", text.lower())
    text = re.sub(r"\d+", "0", text)
    return re.sub(r"\W+", " ", text).strip()


def dedupe(rows):
    """One row per normalised text. Texts labelled both ways are dropped, not guessed."""
    groups = {}
    for row in rows:
        groups.setdefault(normalize(row["text"]), []).append(row)
    kept, conflicts = [], 0
    for key, items in groups.items():
        if not key:
            continue
        if len({r["label"] for r in items}) > 1:
            conflicts += 1
            continue
        kept.append(items[0])
    return kept, conflicts


def split(rows, seed=13, val=0.1, test=0.1):
    """Stratified random split of de-duplicated rows into train / val / test."""
    rng = random.Random(seed)
    parts = {"train": [], "val": [], "test": []}
    for label in sorted({r["label"] for r in rows}):
        items = [r for r in rows if r["label"] == label]
        rng.shuffle(items)
        n_val, n_test = round(len(items) * val), round(len(items) * test)
        parts["val"] += items[:n_val]
        parts["test"] += items[n_val : n_val + n_test]
        parts["train"] += items[n_val + n_test :]
    for items in parts.values():
        rng.shuffle(items)
    return parts


def pick_threshold(scores, labels, recall=0.99):
    """Largest threshold that keeps at least `recall` of risky messages at or above it."""
    risky = sorted(s for s, y in zip(scores, labels) if y == "risky")
    if not risky:
        raise ValueError("No risky messages to set a threshold on")
    allowed_misses = int((1 - recall) * len(risky))
    return risky[allowed_misses]


def roc_auc(scores, labels):
    """Probability that a random risky message outscores a random genuine one (ties count half)."""
    pos = [s for s, y in zip(scores, labels) if y == "risky"]
    neg = [s for s, y in zip(scores, labels) if y == "genuine"]
    if not pos or not neg:
        return None
    wins = sum((p > n) + 0.5 * (p == n) for p in pos for n in neg)
    return wins / (len(pos) * len(neg))


def evaluate(scores, labels, threshold):
    risky = [s for s, y in zip(scores, labels) if y == "risky"]
    genuine = [s for s, y in zip(scores, labels) if y == "genuine"]
    return {
        "messages": len(labels),
        "risky_kept_for_llm": round(sum(s >= threshold for s in risky) / len(risky), 4) if risky else None,
        "genuine_early_exit": round(sum(s < threshold for s in genuine) / len(genuine), 4) if genuine else None,
        "roc_auc": None if (auc := roc_auc(scores, labels)) is None else round(auc, 4),
    }


def devanagari(text):
    return any("\u0900" <= c <= "\u097f" for c in text)


def fit_logistic(X, y, l2=1.0, iterations=30):
    """L2-regularised logistic regression by Newton's method, with balanced class weights.

    Features are standardised for the fit, then folded back, so the returned weights and
    bias apply to raw embeddings: P(risky) = sigmoid(x @ weights + bias)."""
    X, y = np.asarray(X, dtype=np.float64), np.asarray(y, dtype=np.float64)
    mean, std = X.mean(axis=0), X.std(axis=0) + 1e-8
    Z = np.hstack([(X - mean) / std, np.ones((len(X), 1))])
    positives = y.sum()
    sample = np.where(y == 1, len(y) / (2 * positives), len(y) / (2 * (len(y) - positives)))
    penalty = np.full(Z.shape[1], l2)
    penalty[-1] = 0.0  # the bias is not regularised
    w = np.zeros(Z.shape[1])
    for _ in range(iterations):
        p = 1 / (1 + np.exp(-np.clip(Z @ w, -30, 30)))
        gradient = Z.T @ (sample * (p - y)) + penalty * w
        hessian = (Z.T * (sample * p * (1 - p))) @ Z + np.diag(penalty + 1e-9)
        step = np.linalg.solve(hessian, gradient)
        w -= step
        if np.abs(step).max() < 1e-7:
            break
    weights = w[:-1] / std
    return weights, float(w[-1] - (weights * mean).sum())


def predict(X, weights, bias):
    return (1 / (1 + np.exp(-np.clip(np.asarray(X) @ weights + bias, -30, 30)))).tolist()


def embedder():
    """The same embedding call RIDSca uses at runtime: pinned E5, "query: " prefix, normalised."""
    from ridsca.core.config import Settings
    from ridsca.text.models import TextModels

    models = TextModels(Settings(mode="local", threads=max(1, min(8, os.cpu_count() or 2))))
    model_name = models.s.embed_model

    def embed(rows):
        texts = [r["text"] for r in rows]
        return np.vstack([models.embed(texts[i : i + 256], query=True) for i in range(0, len(texts), 256)])

    return embed, model_name, models.revision(model_name)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mendeley", type=Path, help="Dataset_5971.zip downloaded from Mendeley Data (recommended)")
    parser.add_argument("--out", type=Path, default=ROOT / "data/fast_scan_head.json")
    parser.add_argument("--recall", type=float, default=0.99, help="Share of risky val messages kept for the LLM")
    parser.add_argument("--seed", type=int, default=13)
    args = parser.parse_args()

    mendeley, mendeley_hash = [], None
    if args.mendeley:
        mendeley_bytes = _checked(args.mendeley.read_bytes(), MENDELEY_SHA256, "Mendeley zip", strict=False)
        mendeley, mendeley_hash = load_mendeley(mendeley_bytes), sha256(mendeley_bytes)
    else:
        print("WARNING: no --mendeley file. UCI alone has almost no smishing; the head will be weaker.")
    print("Downloading the UCI SMS Spam Collection ...")
    with urllib.request.urlopen(UCI_URL, timeout=60) as response:
        uci = load_uci(_checked(response.read(), UCI_SHA256, "UCI zip"))
    india = load_india()
    india_keys = {normalize(r["text"]) for r in india}
    rows, conflicts = dedupe([r for r in mendeley + uci if normalize(r["text"]) not in india_keys])
    parts = split(rows, seed=args.seed)
    sizes = {k: f"{len(v)} ({sum(r['label'] == 'risky' for r in v)} risky)" for k, v in parts.items()}
    print(f"Mendeley {len(mendeley)}, UCI {len(uci)} -> {len(rows)} unique ({conflicts} conflicting dropped); {sizes}")

    embed, model_name, revision = embedder()
    start = time.time()
    india_sets = {
        "india_latin": [r for r in india if not devanagari(r["text"])],
        "india_devanagari": [r for r in india if devanagari(r["text"])],
    }
    vectors = {name: embed(items) for name, items in {**parts, **india_sets}.items() if items}
    print(f"Embedded {sum(len(v) for v in vectors.values())} messages with {model_name} in {time.time() - start:.0f}s")

    labels = {name: [r["label"] for r in items] for name, items in {**parts, **india_sets}.items()}
    y_train = [1 if label == "risky" else 0 for label in labels["train"]]
    best = None
    for l2 in L2_GRID:
        weights, bias = fit_logistic(vectors["train"], y_train, l2=l2)
        auc = roc_auc(predict(vectors["val"], weights, bias), labels["val"])
        print(f"l2 {l2}: val ROC-AUC {auc:.4f}")
        if best is None or auc > best[0]:
            best = (auc, l2, weights, bias)
    _, l2, weights, bias = best

    threshold = pick_threshold(predict(vectors["val"], weights, bias), labels["val"], args.recall)
    metrics = {"threshold": round(threshold, 4), "l2": l2}
    for name in ("val", "test", "india_latin", "india_devanagari"):
        if name in vectors:
            metrics[name] = evaluate(predict(vectors[name], weights, bias), labels[name], threshold)
    print(json.dumps(metrics, indent=2))
    for name, items in india_sets.items():
        if name not in vectors:
            continue
        scores = predict(vectors[name], weights, bias)
        missed = [r["text"] for r, s in zip(items, scores) if r["label"] == "risky" and s < threshold]
        if missed:
            print(f"WARNING: {len(missed)} synthetic Indian scam(s) in {name} fall below the threshold:")
            for text in missed:
                print("  -", text[:120])

    head = {
        "embed_model": model_name,
        "embed_revision": revision,
        "prefix": "query: ",
        "positive_label": "risky",
        "weights": [round(float(w), 8) for w in weights],
        "bias": bias,
        "threshold": threshold,
        "recall_target": args.recall,
        "metrics": metrics,
        "split": sizes,
        "data": {
            "mendeley": None
            if mendeley_hash is None
            else {
                "credit": "Mishra & Soni (2022), SMS Phishing Dataset, Mendeley Data, doi:10.17632/f45bkkt8pr.1",
                "license": "CC BY 4.0",
                "sha256": mendeley_hash,
            },
            "uci": {
                "credit": "Almeida & Hidalgo (2011), SMS Spam Collection, UCI Machine Learning Repository",
                "license": "CC BY 4.0",
                "sha256": UCI_SHA256,
            },
            "changes": "spam and smishing merged into risky; ham is genuine; near-duplicates removed; "
            f"{conflicts} texts labelled both ways dropped",
        },
        "created": time.strftime("%Y-%m-%d"),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(head, indent=1), encoding="utf-8")
    print(f"Saved to {args.out}")
    print(f"Turn it on with RIDSCA_FAST_SCAN_HEAD={args.out.relative_to(ROOT) if args.out.is_relative_to(ROOT) else args.out}")


if __name__ == "__main__":
    main()
