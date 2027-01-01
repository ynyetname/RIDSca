"""Optional web search for official advisories, used when the bundled ones do not fit a case well.

Off unless RIDSCA_WEB_SEARCH_KEY is set. Nothing from the case is ever sent: the query is built
only from topic names written in our own data files, so the search service sees "fake traffic
challan messages", never the message, its links, names or numbers. Results are limited to
official Indian sites, are not opened here, and are treated as untrusted text.

Official is not enough: a real "complete your KYC" notice next to a fake KYC message would make
the message look genuine. A page is kept only if a short passage of it names the topic and
speaks of fraud, and that passage is what the report shows.
https://docs.tavily.com/documentation/api-reference/endpoint/search"""

import hashlib
import json
import re
import time
import urllib.parse
import urllib.request

from ridsca.core.schema import Reference
from .guardrails import has_injection
from .rules import normalize

ENDPOINT = "https://api.tavily.com/search"
MAX_RESULTS = 2
MAX_EXCERPT = 400
CACHE_SECONDS = 24 * 3600
# Two different fraud words are needed, one of them clear. With one word, "beware of rumours" and
# "bogus ration cards were cancelled" passed on real results. Hand-set.
CLEAR_FRAUD = re.compile(r"\b(fraud|scam|phish|cheat|dup(?:ed|ing)\b|impersonat|impost[eo]r)|(धोखा|ठग)", re.I)
OTHER_FRAUD = re.compile(r"\b(fake|beware|spurious|fictitious|bogus|misleading)|(फर्जी|सावधान)", re.I)
# A result is dropped unless its host is one of these or a subdomain of one.
OFFICIAL = (
    "gov.in",
    "nic.in",
    "rbi.org.in",
    "npci.org.in",
    "cert-in.org.in",
)
# The service needs full site names, so the main ones are listed for the request itself.
SITES = [
    "rbi.org.in",
    "npci.org.in",
    "cert-in.org.in",
    "pib.gov.in",
    "i4c.mha.gov.in",
    "cybercrime.gov.in",
    "sancharsaathi.gov.in",
    "dot.gov.in",
    "trai.gov.in",
    "sebi.gov.in",
    "irdai.gov.in",
    "policyholder.gov.in",
    "uidai.gov.in",
    "incometax.gov.in",
    "cbic.gov.in",
    "epfindia.gov.in",
    "indiapost.gov.in",
    "mea.gov.in",
    "morth.nic.in",
    "consumeraffairs.nic.in",
    "cyber.delhipolice.gov.in",
]
NOTICE = (
    "If the built-in advisories do not fit a case well, RIDSca searches official Indian websites through "
    "Tavily. Only a general topic name from our own list is sent (for example, \"fake traffic challan "
    "messages\"), never your message, links or files."
)


def official(url):
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
        plain = parts.scheme == "https" and not parts.username and parts.port in (None, 443)
    except ValueError:
        return False
    return plain and any(host == site or host.endswith("." + site) for site in OFFICIAL)


def clean(text, limit):
    """One plain line: no control or invisible characters, no Markdown or HTML left to render."""
    text = "".join(c if c.isprintable() else " " for c in str(text))
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]*>|[*_`#|<>\[\]\\]+", " ", text)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "…"


def passages(text):
    """Runs of up to 3 sentences, at most MAX_EXCERPT characters. "[...]" separates page parts."""
    for part in re.split(r"\[(?:\.{3}|…)\]", text):
        sentences = [clean(s, MAX_EXCERPT) for s in re.split(r"(?<=[.!?।])\s+|\n+", part)]
        sentences = [s for s in sentences if s]
        for i in range(len(sentences)):
            run = sentences[i]
            for sentence in sentences[i + 1 : i + 3]:
                if len(run) + 1 + len(sentence) > MAX_EXCERPT:
                    break
                run += " " + sentence
            yield run


def fraud_passage(text, pattern):
    """The passage that names the topic (`pattern`) and speaks of fraud most clearly, or None."""
    best, best_score = None, (0, 0)
    for passage in passages(text):
        clear = {"".join(m).lower() for m in CLEAR_FRAUD.findall(passage)}
        words = clear | {"".join(m).lower() for m in OTHER_FRAUD.findall(passage)}
        topic = set(pattern.findall(normalize(passage).casefold()))
        score = (len(words), len(topic))
        if clear and len(words) >= 2 and topic and score > best_score:
            best, best_score = passage, score
    return best


def page_key(url):
    """The same press release is served at several addresses with one PRID."""
    query = {k.lower(): v for k, v in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query)}
    return query.get("prid") or url


class WebSearch:
    def __init__(self, key, fetch=None):
        self.key = key
        self.fetch = fetch or self._fetch
        self.cache = {}  # topic -> (expires, references); topics come from our own files

    def _fetch(self, query):
        body = {
            "query": query,
            "search_depth": "basic",
            "max_results": 10,
            "include_domains": SITES,
            "include_answer": False,
        }
        # The key goes in a header so that it cannot appear in a logged address.
        request = urllib.request.Request(
            ENDPOINT,
            data=json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=8) as response:
            return json.loads(response.read(2_000_000))

    def find(self, topic, pattern):
        """References for one topic. `topic` must come from our data files, never from a case;
        `pattern` holds the words of that topic and is only used here, on the results."""
        expires, found = self.cache.get(topic, (0, []))
        if expires > time.time():
            return found
        reply = self.fetch(f"{topic} fraud advisory India")
        found = []
        for row in reply["results"]:
            url, raw = str(row.get("url", "")), f"{row.get('title', '')} {row.get('content', '')}"
            title = clean(row.get("title", ""), 150)
            if not (title and official(url)) or page_key(url) in {page_key(ref.url) for ref in found}:
                continue
            text = fraud_passage(str(row.get("content", "")), pattern)
            if not text or has_injection(raw) or has_injection(f"{title} {text}"):
                continue
            if title.startswith("http"):  # files without a title carry their address
                title = "Document on " + urllib.parse.urlsplit(url).hostname
            found.append(
                Reference(
                    id="WEB-" + hashlib.sha256(url.encode()).hexdigest()[:8],
                    title=title,
                    text=text,
                    url=url,
                    reviewed_on="not reviewed",
                )
            )
        found = found[:MAX_RESULTS]
        self.cache[topic] = (time.time() + CACHE_SECONDS, found)
        return found
