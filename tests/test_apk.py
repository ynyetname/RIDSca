"""APK manifest reader, the known-harmful list, and the lookup. Every APK here is built in the test."""

import io
import json
import sqlite3
import struct
from types import SimpleNamespace
import zipfile

import pytest

from ridsca.core.config import ROOT, Settings
from ridsca.core.schema import ParsedInput
from ridsca.service import Analyzer
from ridsca.text import apk, apk_manifest
from ridsca.text.app_names import find_imitation
from ridsca.text.lookalike import sites
from scripts import update_apk_list
from scripts.import_apk_metadata import build_index
from scripts.update_apk_list import download, save

SMS = "android.permission.READ_SMS"
INTERNET = "android.permission.INTERNET"
SHA = "ab" * 32


def string_pool(strings, utf8=False):
    pool, offsets = b"", []
    for s in strings:
        offsets.append(len(pool))
        if utf8:
            raw = s.encode()
            size = bytes([len(raw)]) if len(raw) < 128 else bytes([0x80 | len(raw) >> 8, len(raw) & 0xFF])
            pool += size + size + raw + b"\0"
        else:
            pool += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\0\0"
    pool += b"\0" * (-len(pool) % 4)
    start = 28 + 4 * len(strings)
    head = struct.pack("<HHI5I", 1, 28, start + len(pool), len(strings), 0, 0x100 if utf8 else 0, start, 0)
    return head + struct.pack(f"<{len(strings)}I", *offsets) + pool


def manifest(
    permissions=(SMS,),
    utf8=False,
    attribute="name",
    tag="uses-permission",
    package="com.example.bank",
    name="My notes",
    icon_name=None,
    accessibility=False,
):
    """A minimal binary AndroidManifest.xml. `name` is a text, or a number that resources.arsc explains."""
    names = [attribute, "versionName", "label", "permission", "package", "manifest", tag, "application"]
    names += ["activity", "category", "service", package, "1.2", *permissions]
    names += [apk_manifest.LAUNCHER, apk_manifest.ACCESSIBILITY, name if isinstance(name, str) else "", icon_name or ""]
    body = string_pool(names, utf8)
    body += struct.pack("<HHI4I", 0x0180, 8, 24, 0x01010003, 0x0101021C, 0x01010001, 0x01010006)

    def element(name, attributes):
        table = b"".join(
            struct.pack("<iiiHBBI", -1, key, -1, 8, 0, 1, value - (1 << 40))
            if value >= 1 << 40
            else struct.pack("<iiiHBBI", -1, key, value, 8, 0, 3, value)
            for key, value in attributes
        )
        head = struct.pack("<HHIIiii6H", 0x0102, 16, 36 + len(table), 1, -1, -1, name, 20, 20, len(attributes), 0, 0, 0)
        return head + table

    end = 13 + len(permissions)
    body += element(5, [(1, 12), (4, 11)])
    for i in range(len(permissions)):
        body += element(6, [(0, 13 + i)])
    body += element(7, [(2, end + 2 if isinstance(name, str) else name + (1 << 40))])
    if icon_name:
        body += element(8, [(2, end + 3)]) + element(9, [(0, end)])
    if accessibility:
        body += element(10, [(3, end + 1)])
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


def resources(values):
    """A minimal resources.arsc. values = {language: text, or a number for a reference}; entry 0 of
    type 1 in package 0x7f. Entry 1 is the text "SBI KYC"."""
    texts = [v for v in values.values() if isinstance(v, str)] + ["SBI KYC"]
    types = b""
    for language, value in values.items():
        first = (3, texts.index(value)) if isinstance(value, str) else (1, value)
        entries = b"".join(struct.pack("<HHIHBBI", 8, 0, 0, 8, 0, *v) for v in (first, (3, len(texts) - 1)))
        config = struct.pack("<II2s2sI", 28, 0, language, b"\0\0", 0) + b"\0" * 12
        body = struct.pack("<BBHII", 1, 0, 0, 2, 20 + 28 + 8) + config + struct.pack("<2I", 0, 16) + entries
        types += struct.pack("<HHI", 0x0201, 20 + 28, 8 + len(body)) + body
    package = struct.pack("<HHII", 0x0200, 288, 288 + len(types), 0x7F) + b"\0" * 276 + types
    body = string_pool(texts) + package
    return struct.pack("<HHII", 2, 12, 12 + len(body), 1) + body


def apk_file(content, table=None):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("AndroidManifest.xml", content)
        if table:
            z.writestr("resources.arsc", table)
    return b.getvalue()


@pytest.fixture
def index(tmp_path):
    return tmp_path / "apk.sqlite"


@pytest.fixture
def engine(tmp_path, index):
    return Analyzer(Settings(url_index=str(tmp_path / "urls.csv"), apk_index=str(index)))


@pytest.fixture
def no_aapt(monkeypatch):
    def missing(path):
        raise FileNotFoundError("aapt")

    monkeypatch.setattr(apk, "read_with_aapt", missing)


@pytest.mark.parametrize("utf8", [False, True])
def test_reads_manifest(utf8):
    long = "com.example." + "x" * 150
    assert apk_manifest.parse(manifest((SMS, long), utf8=utf8)) == {
        "package": "com.example.bank",
        "version": "1.2",
        "permissions": [SMS, long],
        "names": ["My notes"],
    }


def test_renamed_attribute_does_not_hide_a_permission():
    assert apk_manifest.parse(manifest(attribute=""))["permissions"] == [SMS]


def test_reads_newer_permission_tag():
    assert apk_manifest.parse(manifest(tag="uses-permission-sdk-23"))["permissions"] == [SMS]


def test_damaged_manifest_never_hangs_and_raises_ordinary_errors():
    good = manifest()
    for i in range(len(good)):
        for bad in (good[:i], good[:i] + b"\xff" + good[i + 1 :]):
            try:
                apk_manifest.parse(bad)
            except (ValueError, IndexError, struct.error):
                pass


LABEL = 0x7F010000


@pytest.mark.parametrize(
    "values,expected",
    [
        ({b"\0\0": "Notes"}, ["Notes"]),
        ({b"\0\0": "Notes", b"hi": "SBI", b"fr": "Autre"}, ["Notes", "SBI"]),
        ({b"fr": "Autre"}, ["Autre"]),
        ({b"\0\0": LABEL + 1}, ["SBI KYC"]),
        ({b"\0\0": LABEL}, []),  # points at itself
    ],
)
def test_name_from_resources(values, expected):
    assert apk_manifest.resolve(resources(values), LABEL) == expected


def test_damaged_resources_do_not_hide_the_permissions(tmp_path):
    path = tmp_path / "a.apk"
    path.write_bytes(apk_file(manifest(name=LABEL), b"broken"))
    facts = apk_manifest.read(path)
    assert facts["permissions"] == [SMS] and facts["names"] == []


@pytest.mark.parametrize(
    "name", ["SBI KYC", "SBI", "YONO SBI", "PNB ONE", "mParivahan.gov(12)", "RTO Challan", "SBICardDepartment",
             "ЅВІ KYC", "S\u200bBI Rewardz", "State Bank of India"],
)  # fmt: skip
def test_name_of_a_bank_or_service_is_strong(name):
    assert find_imitation(name, "com.example.app")[1] is True


@pytest.mark.parametrize(
    "name", ["SBI PO Exam Prep", "RBI Assistant Exam Prep", "Stickers for WhatsApp", "BHIM UCO UPI", "Bob the Builder",
             "Axis Football", "My notes", "Income Tax Form Generator", "Kotak Neo", "RTO Vehicle Information", ""],
)  # fmt: skip
def test_ordinary_names_are_not_flagged(name):
    assert find_imitation(name, "com.example.app") is None


def test_mixed_name_is_weak():
    assert find_imitation("Parcel Tracker - Blue Dart", "com.example.app") == ("Blue Dart", False)


def test_official_apps_are_never_flagged():
    data = json.loads((ROOT / "data" / "official_apps.json").read_text(encoding="utf-8"))
    assert set(data) <= {s["name"] for s in sites()}
    assert not [i for apps in data.values() for i, title in apps.items() if find_imitation(title, i)]


@pytest.mark.parametrize(
    "app",
    [
        apk_file(manifest((INTERNET,), name="SBI KYC")),
        apk_file(manifest((INTERNET,), name=LABEL), resources({b"\0\0": "Notes", b"en": "SBI KYC"})),
        apk_file(manifest((INTERNET,), icon_name="SBI KYC")),
    ],
)
def test_fake_bank_app_end_to_end(engine, app):
    r = engine.analyze("", [("update.apk", app)], consent=True)
    assert (r.risk_score, r.risk_band) == (60, "Suspicious")
    assert r.findings[0].title == "App may be pretending to be State Bank of India"
    assert "SBI KYC" in r.findings[0].detail and r.findings[0].excerpt == "com.example.bank"


def test_official_id_is_not_called_genuine(engine):
    app = apk_file(manifest((INTERNET,), name="YONO SBI", package="com.sbi.lotusintouch"))
    r = engine.analyze("", [("yono.apk", app)], consent=True)
    name = next(c for c in r.checks if c.component == "App name")
    assert not r.findings and name.status == "partial" and "can copy an ID" in name.detail


def test_accessibility_service_is_reported(engine):
    r = engine.analyze("", [("a.apk", apk_file(manifest((INTERNET,), accessibility=True)))], consent=True)
    assert r.risk_score == 25 and "BIND_ACCESSIBILITY_SERVICE" in r.findings[0].detail


def test_app_name_cannot_format_the_report():
    assert apk.readable("[SBI](http://evil)\n**safe**" + "x" * 99)[:21] == "SBI http: evil safe x"


def test_aapt_is_used_when_the_reader_fails(tmp_path, monkeypatch):
    output = (
        "package: name='com.example.x' versionCode='1' versionName='2.0'\nuses-permission: name='android.permission.READ_SMS'\n"
        "application-label:'SBI KYC'\nprovides-component:'accessibility'\n"
    )
    monkeypatch.setattr(apk.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=output.encode()))
    path = tmp_path / "a.apk"
    path.write_bytes(apk_file(b"odd"))
    parsed = ParsedInput(source="a", kind="document")
    apk.inspect_package(path, parsed)
    assert parsed.metadata["names"] == ["SBI KYC"] and parsed.metadata["package"] == "com.example.x"
    assert parsed.metadata["permissions"] == [apk_manifest.ACCESSIBILITY, SMS]


def test_reader_works_without_aapt(tmp_path, no_aapt):
    path = tmp_path / "a.apk"
    path.write_bytes(apk_file(manifest((*(f"a.junk{i}" for i in range(300)), SMS, SMS))))
    parsed = ParsedInput(source="a", kind="document")
    apk.inspect_package(path, parsed)
    assert parsed.metadata["package"] == "com.example.bank"
    assert parsed.metadata["permissions"][0] == SMS and len(parsed.metadata["permissions"]) == 200
    assert parsed.checks[0].status == "complete"


def test_unreadable_manifest_is_reported(tmp_path, no_aapt):
    path = tmp_path / "a.apk"
    path.write_bytes(apk_file(b"not a manifest"))
    parsed = ParsedInput(source="a", kind="document")
    apk.inspect_package(path, parsed)
    assert len(parsed.metadata["sha256"]) == 64 and parsed.checks[0].status == "unavailable"


def test_sms_permission_raises_score_end_to_end(engine):
    r = engine.analyze("", [("bank.apk", apk_file(manifest((INTERNET, SMS))))], consent=True)
    assert r.risk_score == 25 and SMS in r.findings[0].detail and INTERNET not in r.findings[0].detail


def full_list(*rows, header='# "first_seen_utc","sha256_hash","file_type_guess","signature"'):
    """The zipped CSV in MalwareBazaar's format: comments, then quoted values with spaces between."""
    lines = ["# MalwareBazaar full malware samples (CSV)", "#", header]
    lines += [f'"2026-12-01 10:00:00", "{sha}", "{kind}", "{family}"' for sha, kind, family in rows]
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("full.csv", "\r\n".join([*lines, "# Number of entries: 1"]))
    b.seek(0)
    return b


ANATSA = (SHA, "apk", "Anatsa")


def reputation(checks):
    return next(c for c in checks if c.component == "APK reputation")


def look_up(index, sha=SHA):
    return apk.analyze_apk(ParsedInput(source="a", kind="apk", metadata={"sha256": sha}), index)


def test_known_harmful_app_is_flagged(index):
    assert save(full_list(("ef" * 32, "exe", "Other"), ANATSA), index) == 1
    findings, _ = look_up(index)
    assert [(f.category, f.weight, f.title) for f in findings] == [("known_threat", 85, "Known harmful app")]
    assert "Anatsa" in findings[0].detail


def test_app_not_in_list_is_not_called_safe(index):
    save(full_list(ANATSA), index)
    findings, checks = look_up(index, "cd" * 32)
    listed = reputation(checks)
    assert not findings and listed.status == "partial" and "does not mean it is safe" in listed.detail


def test_update_replaces_the_list(index):
    save(full_list(ANATSA), index)
    assert save(full_list(("CD" * 32, "apk", "n/a")), index) == 1
    assert not look_up(index)[0]
    assert "not named" in look_up(index, "cd" * 32)[0][0].detail


@pytest.mark.parametrize(
    "bad",
    [
        full_list(),
        full_list((SHA, "exe", "Other")),
        full_list(("zz", "apk", "Other")),
        full_list(ANATSA, header='# "something","else"'),
        io.BytesIO(b"not a zip"),
    ],
)
def test_bad_download_keeps_the_old_list(index, bad):
    save(full_list(ANATSA), index)
    with pytest.raises((ValueError, zipfile.BadZipFile)):
        save(bad, index)
    assert look_up(index)[0]


class Reply(io.BytesIO):
    def __init__(self, data, status, **headers):
        super().__init__(data)
        self.status, self.headers = status, headers


def server(content, piece, renew_at=None):
    """Sends at most `piece` bytes per request, like a connection that is cut off."""
    calls = []

    def fetch(request, timeout):
        calls.append(request)
        data, tag = (content[::-1], "new") if renew_at and len(calls) > renew_at else (content, "old")
        start = int((request.get_header("Range") or "bytes=0-")[6:-1])
        if start and request.get_header("If-range") == tag:
            return Reply(data[start : start + piece], 206)
        return Reply(data[:piece], 200, **{"Content-Length": str(len(data)), "ETag": tag})

    fetch.calls = calls
    return fetch


def test_download_goes_on_after_a_cut(tmp_path):
    fetch = server(b"0123456789", 4)
    download("key", tmp_path / "f", fetch)
    assert (tmp_path / "f").read_bytes() == b"0123456789" and len(fetch.calls) == 3


def test_download_starts_again_when_the_list_is_renewed(tmp_path):
    download("key", tmp_path / "f", server(b"0123456789", 4, renew_at=1))
    assert (tmp_path / "f").read_bytes() == b"9876543210"


def test_download_gives_up_when_nothing_arrives(tmp_path, monkeypatch):
    monkeypatch.setattr(update_apk_list.time, "sleep", lambda seconds: None)
    with pytest.raises(ValueError, match="keeps stopping"):
        download("key", tmp_path / "f", server(b"0123456789", 0))


def test_family_name_is_cleaned(index):
    save(full_list((SHA, "apk", "[x](http://evil)<b>")), index)
    assert not set("[]()<>/") & set(reputation(look_up(index)[1]).detail)


def test_both_lists_share_one_file(tmp_path, index):
    source = tmp_path / "zoo.csv"
    source.write_text(f"sha256,pkg_name,vt_detection,vt_scan_date\n{'cd' * 32},com.zoo,4,2026-01-01\n", encoding="utf-8")
    build_index(source, index)
    save(full_list(ANATSA), index)
    assert look_up(index)[0][0].title == "Known harmful app"
    findings, checks = look_up(index, "cd" * 32)
    assert findings[0].weight == 85 and "com.zoo" in reputation(checks).detail


def test_wrong_database_is_reported(index):
    sqlite3.connect(index).close()
    with sqlite3.connect(index) as db:
        db.execute("CREATE TABLE other (x)")
    assert reputation(look_up(index)[1]).status == "failed"
