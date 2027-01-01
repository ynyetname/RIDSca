"""Finds official advisories that fit a case, and grades how well they fit (corrective retrieval).

Each advisory in data/advisories.json carries topic words in English, Hinglish and Hindi. The
grade counts how many different topic words of one advisory appear in the case:
sufficient (2 or more), partial (1) or insufficient (none). Advisories with no match are left
out instead of being shown as if they fitted. When the grade is below sufficient, an optional
web search looks for official pages on the same topic (web_search.py).

The grade is about the references, never about risk: it adds no finding and no score."""

import json
import math
import re

from pydantic import Field

from ridsca.core.config import ROOT
from ridsca.core.schema import Check, Reference
from .guardrails import has_injection
from .rules import normalize

ENOUGH = 2  # different topic words of one advisory; hand-set
WORD = r"\w\u0900-\u097F"  # \w alone breaks Hindi words at their vowel signs


class Advisory(Reference):
    keywords: list[str] = Field(default_factory=list)  # used for matching only, never exported


def topic_pattern(keywords):
    """One pattern for all words of a topic. "bata*" also matches longer forms such as "batao".
    Longer phrases come first, so "electricity bill" is one match, not two."""
    parts = []
    for word in sorted(keywords, key=len, reverse=True):
        stem = re.escape(normalize(word).casefold().rstrip("*"))
        parts.append(stem if word.endswith("*") else rf"{stem}(?![{WORD}])")
    return re.compile(rf"(?<![{WORD}])(?:{'|'.join(parts)})") if parts else None


def matched_words(pattern, text):
    return set(pattern.findall(text)) if pattern else set()


def grade(count):
    return "sufficient" if count >= ENOUGH else "partial" if count else "insufficient"


def tokens(text):
    return re.findall(r"\w+", text.casefold())


def bm25(query, documents):
    """Small dependency-free BM25 implementation for the bundled reference corpus."""
    corpus = [tokens(d) for d in documents]
    q = set(tokens(query))
    n = len(corpus)
    avg = sum(map(len, corpus)) / max(n, 1) or 1
    scores = []
    for doc in corpus:
        score = 0.0
        for word in q:
            df = sum(word in d for d in corpus)
            freq = doc.count(word)
            idf = math.log(1 + (n - df + 0.5) / (df + 0.5))
            score += idf * (freq * 2.5) / (freq + 1.5 * (0.25 + 0.75 * len(doc) / avg))
        scores.append(score)
    return scores


class Retriever:
    def __init__(self, models, path=None, web=None):
        self.models = models
        self.web = web  # WebSearch, or None when it is off
        path = path or ROOT / "data" / "advisories.json"
        self.docs = [Advisory.model_validate(d) for d in json.loads(path.read_text(encoding="utf-8"))]
        self.patterns = {d.id: topic_pattern(d.keywords) for d in self.docs}
        topics = json.loads((ROOT / "data" / "search_topics.json").read_text(encoding="utf-8"))
        self.topics = [(t["topic"], topic_pattern(t["keywords"])) for t in topics]
        self.dense = None

    def search(self, text):
        """(references, checks) for the whole text of a case."""
        checks = []
        query = text[:4000]  # word matching below reads everything; the ranking models only this
        # Documents are operator-curated, never uploaded into the trusted reference corpus.
        safe = [d for d in self.docs if not has_injection(d.text)]
        if not safe or not query.strip():
            return [], [
                Check(
                    component="Retrieval", status="partial", detail="No usable query or trusted references."
                )
            ]
        plain = normalize(text).casefold()
        hits = [len(matched_words(self.patterns[d.id], plain)) for d in safe]
        scores = bm25(query, [d.text + " " + d.title for d in safe])
        sparse = sorted(range(len(safe)), key=lambda i: (hits[i], scores[i]), reverse=True)
        rrf = {i: 1 / (60 + rank) for rank, i in enumerate(sparse, 1) if hits[i]}
        if self.models.s.mode == "local" and rrf:
            try:
                if self.dense is None:
                    self.dense = self.models.embed([d.text for d in safe])
                vector = self.models.embed([query[:2000]], query=True)[0]
                similarities = self.dense @ vector
                # E5 only re-orders advisories that share topic words with the case. Its similarity is
                # high for every advisory (0.78 to 0.87 for the best one, fitting or not), so no
                # cutoff could decide which advisories fit.
                for rank, i in enumerate(sorted(rrf, key=lambda i: float(similarities[i]), reverse=True), 1):
                    rrf[i] += 1 / (60 + rank)
                checks.append(
                    Check(
                        component="Hybrid retrieval",
                        status="complete",
                        detail="Topic words choose the advisories; BM25 and multilingual E5 order them "
                        "(reciprocal-rank fusion).",
                    )
                )
            except Exception:
                checks.append(
                    Check(
                        component="Dense retrieval",
                        status="unavailable",
                        detail="Embedding model unavailable; topic words and BM25 used.",
                    )
                )
        elif self.models.s.mode != "local":
            checks.append(
                Check(
                    component="Dense retrieval", status="skipped", detail="Baseline mode: topic words and BM25 only."
                )
            )
        candidates = sorted(rrf, key=rrf.get, reverse=True)[:15]
        if self.models.s.mode == "local" and candidates:
            try:
                ranked = self.models.rerank(query, [safe[i].text for i in candidates])
                candidates = [i for _, i in sorted(zip(ranked, candidates), reverse=True)]
                checks.append(
                    Check(
                        component="Reranking",
                        status="complete",
                        detail="Local multilingual cross-encoder reordered candidates.",
                    )
                )
            except Exception:
                checks.append(
                    Check(
                        component="Reranking",
                        status="unavailable",
                        detail="Cross-encoder unavailable; fused ranking retained.",
                    )
                )
        chosen = candidates[:3]
        references = [
            Reference(**safe[i].model_dump(exclude={"keywords", "score"}), score=round(rrf[i], 5)) for i in chosen
        ]
        best = max(chosen, key=lambda i: hits[i], default=None)
        level = grade(hits[best] if chosen else 0)
        checks.append(sufficiency_check(level))
        if level != "sufficient":
            found, check = self._search_web(plain, safe[best] if chosen else None)
            references += found
            checks.append(check)
        return references, checks

    def _search_web(self, plain, advisory):
        """Only a topic name from our own files leaves the computer: one from data/search_topics.json
        whose words appear in the case, otherwise the title of the best advisory."""
        name = "Web search for official advisories"
        if self.web is None:
            return [], Check(component=name, status="skipped", detail="Not switched on, so nothing was searched.")
        topic, pattern = max(self.topics, key=lambda t: len(matched_words(t[1], plain)))
        if not matched_words(pattern, plain):
            topic, pattern = (advisory.title, self.patterns[advisory.id]) if advisory else (None, None)
        if not topic:
            detail = "The case matched no topic on our list, so nothing was sent or searched."
            return [], Check(component=name, status="skipped", detail=detail)
        try:
            found = self.web.find(topic, pattern)
        except Exception:
            detail = "The search service could not be reached or refused the request."
            return [], Check(component=name, status="unavailable", detail=detail)
        sent = f'Searched official Indian websites for "{topic}". Nothing from the case was sent.'
        if not found:
            return [], Check(component=name, status="partial", detail=f"{sent} No page found there warns about fraud on this topic, so none is shown.")
        detail = (
            f"{sent} {len(found)} page(s) that warn about fraud on this topic added. "
            "RIDSca did not open or review them."
        )
        return found, Check(component=name, status="complete", detail=detail)


def sufficiency_check(level):
    detail = {
        "sufficient": "Sufficient: at least one advisory clearly covers the topic of this case.",
        "partial": "Partial: the advisories shown match the topic only loosely.",
        "insufficient": "Insufficient: no advisory matches this case.",
    }[level]
    return Check(
        component="Evidence sufficiency",
        status="complete" if level == "sufficient" else "partial",
        detail=f"{detail} This is about the references, not the risk. They explain general patterns and do not "
        "verify the sender, transactions or links.",
    )
