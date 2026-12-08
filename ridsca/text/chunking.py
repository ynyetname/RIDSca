"""Semantic chunking of long text for the local LLM.

The LLM reads at most MAX_CHARS per call on CPU, so long documents are split into pieces
instead of being cut off. Pieces end at paragraph, page or sentence boundaries; with an
embedding model, they also end where the topic shifts (largest distances between
neighbouring paragraphs). Every chunk is an exact substring of the input, so model
quotes can still be checked verbatim.
"""

import re

import numpy as np

MAX_CHARS = 5000  # per LLM call; matches the cap in TextModels.semantic
MIN_CHARS = 1200  # a topic shift does not start a new chunk before this size
UNIT_CHARS = 1000  # paragraphs longer than this are split at sentences
BREAK_QUANTILE = 0.8  # topic shifts = the largest 20% of neighbour distances
MAX_UNITS = 300  # above this, skip embeddings and use structural boundaries only

PARAGRAPH = re.compile(r"\n\s*\n|\n(?=\[(?:Page|Slide) \d+)")
SENTENCE = re.compile(r"[.!?।]\s+|\n")


def units(text):
    """(start, end) spans of paragraphs, each at most UNIT_CHARS long."""
    spans, pos = [], 0
    for m in PARAGRAPH.finditer(text):
        spans.append((pos, m.start()))
        pos = m.end()
    spans.append((pos, len(text)))
    out = []
    for s, e in spans:
        if not text[s:e].strip():
            continue
        if e - s <= UNIT_CHARS:
            out.append((s, e))
            continue
        start = prev = s
        for b in [s + m.end() for m in SENTENCE.finditer(text, s, e)] + [e]:
            if b - start > UNIT_CHARS and prev > start:
                out.append((start, prev))
                start = prev
            while b - start > UNIT_CHARS:  # one very long sentence: hard split
                out.append((start, start + UNIT_CHARS))
                start += UNIT_CHARS
            prev = b
        if start < e:
            out.append((start, e))
    return out


def topic_breaks(text, spans, embed):
    """Indexes of units that start a new topic, from embedding distances to the previous unit."""
    vectors = np.asarray(embed([text[s:e] for s, e in spans]), dtype=float)
    vectors /= np.linalg.norm(vectors, axis=1, keepdims=True) + 1e-12
    distance = 1 - np.sum(vectors[:-1] * vectors[1:], axis=1)
    cut = np.quantile(distance, BREAK_QUANTILE)
    return {i + 1 for i, d in enumerate(distance) if d >= cut and d > 1e-6}


def chunk(text, embed=None):
    """Returns (chunks, method). method is "single", "semantic" or "paragraph"."""
    if len(text) <= MAX_CHARS:
        return [text], "single"
    spans = units(text)
    breaks, method = set(), "paragraph"
    if embed is not None and 2 < len(spans) <= MAX_UNITS:
        try:
            breaks, method = topic_breaks(text, spans, embed), "semantic"
        except Exception:
            pass  # embedding model unavailable: structural boundaries only
    chunks, start, end = [], spans[0][0], spans[0][1]
    for i in range(1, len(spans)):
        s, e = spans[i]
        if e - start > MAX_CHARS or (i in breaks and end - start >= MIN_CHARS):
            chunks.append(text[start:end])
            start = s
        end = e
    chunks.append(text[start:end])
    return chunks, method
