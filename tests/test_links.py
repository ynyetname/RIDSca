"""Fake-address detection and the optional Google Safe Browsing check. No test uses the network."""

import base64
import hashlib

import pytest

from ridsca.core.config import Settings
from ridsca.service import Analyzer
from ridsca.text.lookalike import find_lookalike, sites
from ridsca.text.safe_browsing import SafeBrowsing, check_links, expressions
from ridsca.text.urls import analyze_url, extract_urls


@pytest.fixture
def engine(tmp_path):
    return Analyzer(Settings(url_index=str(tmp_path / "urls.csv"), apk_index=str(tmp_path / "apk.sqlite")))


# ---------------------------------------------------------------- fake addresses


@pytest.mark.parametrize(
    "host,name",
    [
        ("www.sbi.co.in.evil.example", "State Bank of India"),  # real address inside another one
        ("sbi-co-in.top", "State Bank of India"),
        ("sbi-kyc-update.com", "State Bank of India"),  # name + lure words
        ("sbikyc.in", "State Bank of India"),
        ("sbi.online", "State Bank of India"),
        ("secure.sbi.login-verify.com", "State Bank of India"),
        ("icicibank-login.web.app", "ICICI Bank"),
        ("parivahan-echallan.com", "Parivahan (traffic challans)"),
        ("indiapost-redelivery.top", "India Post"),
        ("hdfcbank.top", "HDFC Bank"),  # same name, other ending
        ("hdfcbnak.com", "HDFC Bank"),  # misspelt
        ("0nlinesbi.com", "State Bank of India"),
        ("paytrn.com", "Paytm"),
        ("p\u0430ytm.com", "Paytm"),  # Cyrillic a
    ],
)
def test_fake_addresses(host, name):
    site, reason, strong = find_lookalike(host.encode("idna").decode())
    assert site["name"] == name and strong and reason


@pytest.mark.parametrize(
    "host",
    [
        "netbanking.hdfcbank.com", "retail.onlinesbi.sbi", "onlinesbi.sbi.bank.in", "newbank.bank.in",
        "cybercrime.gov.in", "mail.google.com", "p.paytm.me", "axis.com", "jiosaavn.com", "licensing.com",
        "sbi.co.jp", "axosbank.com", "bank.example", "example.com", "192.0.2.1", "localhost", "",
    ],
)  # fmt: skip
def test_genuine_addresses_are_not_flagged(host):
    assert find_lookalike(host) is None


def test_every_listed_official_site_is_accepted():
    for site in sites():
        assert site["domains"] and site["words"] + site["short"]
        for domain in site["domains"]:
            assert find_lookalike(domain) is None and find_lookalike("www." + domain) is None


def test_name_alone_is_a_weaker_sign():
    _, _, strong = find_lookalike("flipkart-stories.example")
    assert not strong


def test_fake_bank_link_in_a_report(engine):
    r = engine.analyze("Visit https://sbi-kyc-update.com/form", consent=True)
    finding = next(f for f in r.findings if f.category == "url_lookalike")
    assert finding.weight == 60 and "State Bank of India" in finding.title and "sbi.bank.in" in finding.detail
    assert r.risk_band == "Suspicious"


# ---------------------------------------------------------------- links without http:// or www.


@pytest.mark.parametrize(
    "text,links",
    [
        ("Update KYC at sbi-kyc.xyz/login", ["sbi-kyc.xyz/login"]),
        ("visit sbi-kyc.xyz.Do it now", ["sbi-kyc.xyz"]),  # no space after the full stop
        ("click here...sbi-kyc.xyz", ["sbi-kyc.xyz"]),
        ("KYC: SBI-KYC.IN", ["SBI-KYC.IN"]),
        ("go to hdfckyc.in now", ["hdfckyc.in"]),
        ("(paytm-refund.online)", ["paytm-refund.online"]),
        ("लिंक sbi-kyc.xyz/a। धन्यवाद", ["sbi-kyc.xyz/a"]),
        ("cutt.ly/abc", ["cutt.ly/abc"]),
        ("p\u0430ytm.com", ["p\u0430ytm.com"]),  # Cyrillic a
        ("shop.example.com and https://a.com/x.com/y", ["https://a.com/x.com/y", "shop.example.com"]),
    ],
)
def test_links_without_http_are_found(text, links):
    assert extract_urls(text) == links


@pytest.mark.parametrize(
    "text",
    [
        "B.Com degree, M.COM/MBA", "mail help@sbi.co.in", "a.sbi@gmail.com", "first.in.Last@gmail.com",
        "pay sbi.kyc@okaxis", "report.pdf x.zip main.py README.md", "Rs.500/month w.e.f. 1.2.2026",
        "Please call HDFC.in case of doubt", "Your card is from HDFC.In case of doubt", "KYC expired.click here",
        "C:\\files\\b.com src/app.co",
    ],
)  # fmt: skip
def test_ordinary_text_is_not_a_link(text):
    assert extract_urls(text) == []


def test_link_without_http_gets_every_check(engine):
    engine.safe_browsing = SafeBrowsing("k", FakeGoogle(["sbi-kyc.xyz/"]))
    r = engine.analyze("Update KYC at sbi-kyc.xyz/login", consent=True)
    # It was never written with http://, so "Unencrypted URL" would be a made-up warning.
    assert {f.category for f in r.findings} == {"url_lookalike", "known_threat"}
    assert all(f.excerpt == "sbi-kyc.xyz/login" for f in r.findings)


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_link_without_http_matches_either_form_in_the_local_list(tmp_path, scheme):
    index = tmp_path / "urls.csv"
    index.write_text(f"url,verdict\n{scheme}://bad.example.com/a,malicious\n", encoding="utf-8")
    findings, _ = analyze_url("bad.example.com/a", "message", str(index))
    assert [f.category for f in findings] == ["known_threat"]


# ---------------------------------------------------------------- Google Safe Browsing


@pytest.mark.parametrize(
    "url,expected",
    [  # examples from Google's documentation
        (
            "http://a.b.com/1/2.html?param=1",
            {
                "a.b.com/1/2.html?param=1", "a.b.com/1/2.html", "a.b.com/", "a.b.com/1/",
                "b.com/1/2.html?param=1", "b.com/1/2.html", "b.com/", "b.com/1/",
            },
        ),
        (
            "http://a.b.c.d.e.f.com/1.html",
            {
                "a.b.c.d.e.f.com/1.html", "a.b.c.d.e.f.com/", "c.d.e.f.com/1.html", "c.d.e.f.com/",
                "d.e.f.com/1.html", "d.e.f.com/", "e.f.com/1.html", "e.f.com/", "f.com/1.html", "f.com/",
            },
        ),
        ("http://1.2.3.4/1/", {"1.2.3.4/1/", "1.2.3.4/"}),
    ],
)  # fmt: skip
def test_expressions_match_googles_examples(url, expected):
    assert set(expressions(url)) == expected


@pytest.mark.parametrize(
    "url,first",
    [
        ("http://host/%25%32%35", "host/%25"),
        ("http://www.google.com/blah/..", "www.google.com/"),
        ("http://user:pw@EXAMPLE.com:8080/a//b/./c#frag", "example.com/a/b/c"),
        ("http://3279880203/blah", "195.127.0.11/blah"),
        ("www.example.com", "www.example.com/"),
        ("http://example.com/a b?q=%41", "example.com/a%20b?q=A"),
    ],
)
def test_links_are_normalised(url, first):
    assert expressions(url)[0] == first


def sha(text):
    return hashlib.sha256(text.encode()).digest()


class FakeGoogle:
    """Answers like hashes.search and records what it was sent."""

    def __init__(self, listed, details=None, duration="300s"):
        self.listed, self.duration, self.calls = listed, duration, []
        self.details = details or [{"threatType": "SOCIAL_ENGINEERING"}]

    def __call__(self, prefixes):
        self.calls.append(prefixes)
        rows = [
            {"fullHash": base64.b64encode(sha(e)).decode(), "fullHashDetails": self.details}
            for e in self.listed
            if sha(e)[:4] in prefixes
        ]
        return {"fullHashes": rows, "cacheDuration": self.duration}


def test_listed_link_is_a_warning(engine):
    google = FakeGoogle(["evil.example/"])
    engine.safe_browsing = SafeBrowsing("k", google)
    r = engine.analyze("See https://evil.example/login", consent=True)
    finding = next(f for f in r.findings if f.method == "google-safe-browsing")
    assert finding.weight == 90 and r.risk_band == "High risk"
    assert "Advisory provided by Google" in finding.detail and "may be" in finding.detail


def test_google_receives_only_four_byte_prefixes(engine):
    google = FakeGoogle([])
    engine.safe_browsing = SafeBrowsing("k", google)
    r = engine.analyze("See https://private.example/token-123", consent=True)
    sent = [p for call in google.calls for p in call]
    assert sent and all(isinstance(p, bytes) and len(p) == 4 for p in sent)
    check = next(c for c in r.checks if c.component == "Google Safe Browsing")
    assert check.status == "complete" and "can still be dangerous" in check.detail
    assert r.risk_band == "Inconclusive"


def test_same_prefix_but_other_hash_is_not_a_match():
    def fetch(prefixes):
        rows = [
            {"fullHash": base64.b64encode(p + bytes(28)).decode(), "fullHashDetails": [{"threatType": "MALWARE"}]}
            for p in prefixes
        ]
        return {"fullHashes": rows, "cacheDuration": "300s"}

    assert SafeBrowsing("k", fetch).lookup(["https://ok.example/"]) == {}


@pytest.mark.parametrize("detail", [{"threatType": "NEW_TYPE"}, {"threatType": "MALWARE", "attributes": ["CANARY"]}])
def test_unknown_or_test_only_entries_are_ignored(detail):
    client = SafeBrowsing("k", FakeGoogle(["evil.example/"], [detail]))
    assert client.lookup(["https://evil.example/"]) == {}


def test_answers_are_reused_then_expire(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr("ridsca.text.safe_browsing.time.time", lambda: now[0])
    google = FakeGoogle(["evil.example/"], duration="90000s")
    client = SafeBrowsing("k", google)
    client.lookup(["https://evil.example/"])
    now[0] += 1700
    assert client.lookup(["https://evil.example/"]) and len(google.calls) == 1
    now[0] += 200  # past Google's 30-minute limit
    client.lookup(["https://evil.example/"])
    assert len(google.calls) == 2


def test_off_and_failure_are_visible_and_never_leak_the_key():
    _, checks = check_links([("message", "https://a.example/")], None)
    assert checks[0].status == "skipped"

    def broken(prefixes):
        raise OSError("SECRET-KEY refused")

    findings, checks = check_links([("message", "https://a.example/")], SafeBrowsing("SECRET-KEY", broken))
    assert not findings and checks[0].status == "unavailable" and "SECRET" not in checks[0].detail
    assert "SECRET-KEY" not in repr(Settings(safe_browsing_key="SECRET-KEY"))
    assert check_links([], None) == ([], [])


def test_malformed_and_extra_links_are_reported():
    links = [("message", f"https://a{i}.example/") for i in range(55)] + [("message", "https://")]
    _, checks = check_links(links, SafeBrowsing("k", FakeGoogle([])))
    assert checks[0].status == "partial" and "6 link(s) were not compared" in checks[0].detail


def test_key_goes_in_a_header_to_google_only(monkeypatch):
    seen = {}

    class Reply:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def read(self, limit):
            return b"{}"

    def urlopen(request, timeout):
        seen.update(url=request.full_url, key=request.get_header("X-goog-api-key"))
        return Reply()

    monkeypatch.setattr("ridsca.text.safe_browsing.urllib.request.urlopen", urlopen)
    SafeBrowsing("K1").lookup(["https://private.example/x"])
    assert seen["url"].startswith("https://safebrowsing.googleapis.com/v5/hashes:search?alt=json")
    assert seen["key"] == "K1" and "K1" not in seen["url"] and "private" not in seen["url"]


def test_app_shows_the_notice_only_when_on(monkeypatch):
    from pathlib import Path
    from streamlit.testing.v1 import AppTest

    app = str(Path(__file__).resolve().parents[1] / "app.py")
    monkeypatch.setenv("RIDSCA_MODE", "baseline")
    for key, shown in [("", False), ("test-key", True)]:
        monkeypatch.setenv("RIDSCA_SAFE_BROWSING_KEY", key)
        at = AppTest.from_file(app, default_timeout=20).run()
        assert not at.exception
        assert any("Google Safe Browsing" in c.value for c in at.caption) is shown
