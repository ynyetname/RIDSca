"""Optional live check of links against Google Safe Browsing (v5 `hashes.search`).

Off unless RIDSCA_SAFE_BROWSING_KEY is set. The link itself is never opened and never sent:
each link is hashed here, Google receives only the first 4 bytes of each hash, and the full
hashes it returns are compared here. Free for non-commercial use only; Google's terms also
require the attribution and the "not perfect" notice below.
https://developers.google.com/safe-browsing/reference"""

import base64
import hashlib
import json
import re
import time
import urllib.parse
import urllib.request

from ridsca.core.schema import Check, Finding
from .urls import has_scheme

ENDPOINT = "https://safebrowsing.googleapis.com/v5/hashes:search"
MAX_LINKS = 50
BATCH = 200  # prefixes per request; Google allows 1,000, but the request line would be very long
FRESH_SECONDS = 1800  # Google's terms: a match may be shown for at most 30 minutes
THREATS = {
    "MALWARE": "may contain harmful software",
    "SOCIAL_ENGINEERING": "may be a phishing or deceptive site",
    "UNWANTED_SOFTWARE": "may contain unwanted programs",
    "POTENTIALLY_HARMFUL_APPLICATION": "may offer harmful Android apps",
}
NOTICE = (
    "Links are also compared with Google Safe Browsing. Google receives only a short piece of each link's "
    "fingerprint (hash), never the link itself. This protection is not perfect: safe sites can be flagged by "
    "mistake, and risky sites can be missed."
)


def ipv4(host):
    """Dotted form of any legal IPv4 spelling (hex, octal, fewer parts), or None."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    numbers = []
    for part in parts:
        if re.fullmatch(r"0x[0-9a-f]+", part):
            numbers.append(int(part, 16))
        elif re.fullmatch(r"0[0-7]*", part):
            numbers.append(int(part, 8))
        elif re.fullmatch(r"[1-9]\d{0,10}", part):
            numbers.append(int(part))
        else:
            return None
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    value = numbers[-1] + sum(n << (24 - 8 * i) for i, n in enumerate(numbers[:-1]))
    return ".".join(str(value >> shift & 255) for shift in (24, 16, 8, 0))


def escape(data):
    return "".join(chr(b) if 32 < b < 127 and b not in b"#%" else f"%{b:02X}" for b in data)


def expressions(raw):
    """The host/path combinations Google defines for one link (at most 30)."""
    if not has_scheme(raw):
        raw = "http://" + raw
    data = re.sub(r"[\t\r\n]", "", raw).split("#", 1)[0].encode("utf-8")
    while (decoded := urllib.parse.unquote_to_bytes(data)) != data:
        data = decoded
    match = re.match(rb"(?is)https?://([^/?]*)([^?]*)(\?.*)?$", data)
    if not match:
        raise ValueError("not a web link")
    host = match[1].rsplit(b"@", 1)[-1].decode("utf-8", "replace")
    host = re.sub(r":\d*$", "", host) if not host.endswith("]") else host
    host = re.sub(r"\.{2,}", ".", host.strip(".")).lower()
    if not host:
        raise ValueError("no host")
    if not host.isascii():
        host = host.encode("idna").decode("ascii")
    address = ipv4(host)
    host = escape((address or host).encode("utf-8"))

    segments, path = [], match[2] or b"/"
    for segment in path.split(b"/"):
        if segment == b"..":
            segments = segments[:-1]
        elif segment not in (b"", b"."):
            segments.append(segment)
    folder = not segments or path.endswith((b"/", b"/.", b"/.."))
    names = [escape(s) for s in segments]
    full = "/" + "/".join(names) + ("/" if folder and names else "")
    paths = [full + escape(match[3])] if match[3] else []
    parents = ["/" + "".join(n + "/" for n in names[:i]) for i in range(min(4, len(names) + folder))]
    paths += [full, *parents]

    hosts = [host]
    if not address and not host.startswith("["):
        labels = host.split(".")
        hosts += [".".join(labels[-n:]) for n in range(min(5, len(labels) - 1), 1, -1)]
    return list(dict.fromkeys(h + p for h in hosts for p in paths))


def seconds(value):
    try:
        return max(0.0, float(str(value).rstrip("s")))
    except ValueError:
        return 0.0


class SafeBrowsing:
    def __init__(self, key, fetch=None):
        self.key = key
        self.fetch = fetch or self._fetch
        self.cache = {}  # 4-byte prefix -> (expires, {full hash: threat types}); no links are kept

    def _fetch(self, prefixes):
        query = urllib.parse.urlencode(
            [("alt", "json")] + [("hashPrefixes", base64.b64encode(p).decode()) for p in prefixes]
        )
        # The key goes in a header so that it cannot appear in a logged address.
        request = urllib.request.Request(f"{ENDPOINT}?{query}", headers={"X-Goog-Api-Key": self.key})
        with urllib.request.urlopen(request, timeout=5) as response:
            return json.loads(response.read(2_000_000))

    def _load(self, prefixes):
        now = time.time()
        self.cache = {p: entry for p, entry in self.cache.items() if entry[0] > now}
        missing = [p for p in prefixes if p not in self.cache]
        for i in range(0, len(missing), BATCH):
            batch = missing[i : i + BATCH]
            reply = self.fetch(batch)
            found = {p: {} for p in batch}
            for row in reply.get("fullHashes", []):
                full = base64.b64decode(row["fullHash"])
                # Unknown types or any attribute (test-only, frame-only) must not be used as a warning.
                kinds = {
                    d.get("threatType")
                    for d in row.get("fullHashDetails", [])
                    if d.get("threatType") in THREATS and not d.get("attributes")
                }
                if kinds and full[:4] in found:
                    found[full[:4]][full] = kinds
            expires = time.time() + min(seconds(reply.get("cacheDuration", "0s")), FRESH_SECONDS)
            self.cache.update({p: (expires, hashes) for p, hashes in found.items()})

    def lookup(self, urls):
        """{link: threat types} for the links on Google's lists."""
        hashes = {url: [hashlib.sha256(e.encode()).digest() for e in expressions(url)] for url in urls}
        self._load(list(dict.fromkeys(h[:4] for hs in hashes.values() for h in hs)))
        matches = {}
        for url, hs in hashes.items():
            kinds = set().union(*(self.cache[h[:4]][1].get(h, set()) for h in hs))
            if kinds:
                matches[url] = kinds
        return matches


def check_links(links, client):
    """(findings, checks) for `links`, a list of (source, link). `client` is None when it is off."""
    name = "Google Safe Browsing"
    if not links:
        return [], []
    if client is None:
        detail = "Not switched on, so links were not compared with Google's list of dangerous sites."
        return [], [Check(component=name, status="skipped", detail=detail)]
    valid = []
    for url in dict.fromkeys(url for _, url in links):
        try:
            expressions(url)
            valid.append(url)
        except (ValueError, UnicodeError):
            pass  # malformed links already get a "URL parser" check
    unread = len({url for _, url in links}) - len(valid[:MAX_LINKS])
    valid = valid[:MAX_LINKS]
    if not valid:
        return [], [Check(component=name, status="partial", detail="No link could be read well enough to compare.")]
    try:
        matches = client.lookup(valid)
    except Exception:
        detail = "Google could not be reached or refused the request, so links were not compared with its list."
        return [], [Check(component=name, status="unavailable", detail=detail)]
    findings = [
        Finding(
            id="F-" + hashlib.sha256(f"{source}:{url}:safe-browsing".encode()).hexdigest()[:12],
            category="known_threat",
            source=source,
            title="Link is on Google's list of suspected dangerous sites",
            detail=f"This site {' and '.join(THREATS[k] for k in sorted(matches[url]))}. Do not open it or enter any "
            "details. The list is not perfect and can be wrong. Advisory provided by Google: "
            "https://developers.google.com/safe-browsing/v4/advisory. Learn more: https://www.antiphishing.org",
            excerpt=url[:350],
            weight=90,
            method="google-safe-browsing",
        )
        for source, url in dict.fromkeys(links)
        if url in matches
    ]
    detail = (
        f"{len(valid)} link(s) compared with Google's list. Google received only short pieces of their "
        "fingerprints, never the links. A link that is not listed can still be dangerous."
    )
    if unread:
        detail += f" {unread} link(s) were not compared."
    return findings, [Check(component=name, status="partial" if unread else "complete", detail=detail)]
