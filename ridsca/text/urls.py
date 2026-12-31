"""Lexical and exact local-index URL checks. Never resolve or visit submitted URLs."""

import csv
import hashlib
import ipaddress
from pathlib import Path
import re
from urllib.parse import urlsplit, urlunsplit
from ridsca.core.schema import Check, Finding
from .lookalike import find_lookalike


# Links are often typed without http:// or www. ("sbi-kyc.xyz/login"). These endings, chosen by hand, are
# accepted then; others are not noticed. Endings that are also file types (zip, py, md) are left out.
ENDINGS = "com net org info biz xyz top icu cyou sbs cfd vip buzz mobi tk ml ga cf gq pw cc ws co io dev ru cn uk".split()
# Also ordinary words, so "blocked.click here" or "call HDFC.in case of doubt" may only miss a space.
WORD_ENDINGS = (
    "in me ai sbi online site website shop store live club link click loan app help support today world life win cash "
    "money work space fun pro tech page center services email news team chat digital cloud bank finance credit "
    "best one group care zone host press asia"
).split()
# Accepted only with something after the address, as in cutt.ly/abc.
PATH_ENDINGS = "ly gl gd gg gy to so is it at be am us la id eu de fr cl li do st sh im su nu pk bd np lk ae sg my".split()


def _either(words, *forms):
    return "|".join(form(w) for w in words for form in forms)


_LETTER = r"A-Za-z0-9\u00c0-\u024f\u0370-\u052f"  # with Greek and Cyrillic, used to imitate Latin letters
_ANY = _either([*ENDINGS, *WORD_ENDINGS, *PATH_ENDINGS], str.lower, str.upper, str.title)
# Without a path, "In" with a capital starts a new sentence, so word endings must be all small or all capital.
_ALONE = _either(ENDINGS, str.lower, str.upper, str.title) + "|" + _either(WORD_ENDINGS, str.lower, str.upper)
BARE_LINK = re.compile(
    # Not in the middle of a word, an email address or a file path; "here...sbi-kyc.xyz" is fine.
    rf"(?:(?<![{_LETTER}_.@/\\-])|(?<=\.\.))"
    rf"(?P<name>(?:[{_LETTER}][{_LETTER}-]{{0,62}}\.){{1,10}})"
    rf"(?:(?:{_ANY})(?P<path>(?::\d{{2,5}})?[/?#][^\s<>\"']*)"
    rf"|(?P<end>{_ALONE})(?![{_LETTER}_@-]|\.[a-z0-9]|[{_LETTER}_.-]*@))"
)
# A word before the address that says a link follows, in English or Hinglish.
LINK_CUE = re.compile(
    r"(?:\b(?:visit|at|on|click|link|open|to|from|via|site|website|login|here|go|see|check|using|url|par|pe)\b\W*|[:>=-]\s*)$", re.I
)
SENTENCE_END = re.compile(r"\s*(?:$|[.,;!?)\]।\n])")


def _bare_links(text):
    for m in BARE_LINK.finditer(text):
        labels = m["name"].rstrip(".").split(".")
        if len(labels) == 1 and len(labels[0]) == 1 and (not m["path"] or m[0][2].isupper()):
            continue  # B.Com, M.COM/MBA
        if m["end"] and m["end"].lower() in WORD_ENDINGS and len(labels) == 1 and "-" not in labels[0]:
            if not LINK_CUE.search(text, max(0, m.start() - 20), m.start()) and not SENTENCE_END.match(text, m.end()):
                continue
        yield m[0]


def extract_urls(text):
    """Links as written in the text, at most 30; the ones with http:// or www. come first."""
    marked = r"(?:https?://|www\.)[^\s<>\"']+"
    urls = re.findall(marked, text, re.I) + list(_bare_links(re.sub(marked, " ", text, flags=re.I)))
    return list(dict.fromkeys(u.rstrip(".,;!?)。।") for u in urls))[:30]


def has_scheme(raw):
    return not (raw.lower().startswith("www.") or BARE_LINK.fullmatch(raw))


def canonical_url(raw):
    if not has_scheme(raw):
        raw = "https://" + raw
    p = urlsplit(raw)
    if p.scheme.lower() not in {"http", "https"} or not p.hostname:
        raise ValueError("Only HTTP(S) URLs with a host can be checked")
    if len(raw) > 2048 or any(ord(c) < 32 for c in raw):
        raise ValueError("Invalid URL length or control character")
    host = p.hostname.encode("idna").decode().lower()
    port = p.port
    netloc = f"[{host}]" if ":" in host else host
    if port and not (
        p.scheme.lower() == "https" and port == 443 or p.scheme.lower() == "http" and port == 80
    ):
        netloc += f":{port}"
    # Preserve credentials for exact lookup rather than conflating with benign URL.
    if p.username is not None:
        netloc = p.netloc.rsplit("@", 1)[0] + "@" + netloc
    return urlunsplit((p.scheme.lower(), netloc, p.path or "/", p.query, ""))


def analyze_url(raw, source, index_path):
    findings, checks = [], []

    def add(category, title, detail, weight):
        ident = hashlib.sha256(f"{raw}:{category}".encode()).hexdigest()[:12]
        findings.append(
            Finding(
                id="F-" + ident,
                category=category,
                source=source,
                title=title,
                detail=detail,
                excerpt=raw[:350],
                weight=weight,
            )
        )

    try:
        url = canonical_url(raw)
        p = urlsplit(url)
    except (ValueError, UnicodeError):
        return [], [
            Check(
                component="URL parser", status="failed", detail="Malformed URL; not visited.", source=source
            )
        ]
    host = p.hostname
    if p.username is not None:
        add(
            "url_deception",
            "URL contains user information",
            "Text before @ can disguise the actual destination host.",
            35,
        )
    fake = find_lookalike(host)
    if fake:
        site, reason, strong = fake
        add(
            "url_lookalike",
            f"Link may be pretending to be {site['name']}" if strong else f"Link uses the name of {site['name']}",
            f"{reason} It is not one of the {site['name']} websites RIDSca knows, such as {site['domains'][0]}. "
            "Do not enter any details there. Open the official app, or type the official address yourself.",
            60 if strong else 30,
        )
    if "xn--" in host:
        add(
            "url_deception",
            "Internationalized hostname",
            "Punycode can be legitimate, but visually similar characters need review.",
            15,
        )
    try:
        address = ipaddress.ip_address(host)
        add(
            "url_address",
            "IP-address destination",
            "A numeric destination does not establish the sender's identity.",
            15,
        )
        if not address.is_global:
            checks.append(
                Check(
                    component="URL network",
                    status="skipped",
                    detail="Private/local address; never fetched.",
                    source=source,
                )
            )
    except ValueError:
        pass
    if host in {"bit.ly", "tinyurl.com", "t.co", "shorturl.at"}:
        add(
            "url_shortener",
            "Shortened link",
            "The final destination is hidden and has not been expanded.",
            15,
        )
    if p.scheme == "http":
        add("url_transport", "Unencrypted URL", "HTTP does not protect submitted information in transit.", 10)
    if p.path.lower().endswith(".apk"):
        add(
            "apk_install",
            "Link to an Android package",
            "An APK download should be verified independently before installation.",
            45,
        )
    index = Path(index_path)
    if index.is_file():
        match = None
        # A link typed without http:// may be listed either way.
        wanted = {url} if has_scheme(raw) else {url, url.replace("https", "http", 1)}
        with index.open(encoding="utf-8", newline="") as handle:
            for n, row in enumerate(csv.DictReader(handle)):
                if n >= 100000:
                    checks.append(
                        Check(
                            component="URL reputation",
                            status="partial",
                            detail="Index scan capped at 100,000 rows.",
                            source=source,
                        )
                    )
                    break
                try:
                    if canonical_url(row.get("url", "")) in wanted:
                        match = row
                        break
                except (ValueError, UnicodeError):
                    continue
        if match and match.get("verdict", "").lower() == "malicious":
            add(
                "known_threat",
                "Local threat-index match",
                "Exact URL matched a locally supplied record; review its date and source.",
                90,
            )
            checks.append(
                Check(
                    component="URL reputation",
                    status="complete",
                    detail=f"Local record: {match.get('source', 'unspecified')}; observed {match.get('observed_at', 'unknown')}.",
                    source=source,
                )
            )
        else:
            checks.append(
                Check(
                    component="URL reputation",
                    status="partial",
                    detail="No malicious exact match in local index. Absence is not evidence of safety.",
                    source=source,
                )
            )
    else:
        checks.append(
            Check(
                component="URL reputation",
                status="unavailable",
                detail="No local reputation index configured; lexical checks only.",
                source=source,
            )
        )
    checks.append(
        Check(
            component="URL lexical analysis",
            status="complete",
            detail="URL parsed offline and compared with known Indian bank, payment and government names; destination, redirects, TLS and page content not verified.",
            source=source,
        )
    )
    return findings, checks
