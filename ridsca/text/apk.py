"""APK checks: hashing, static manifest inspection and local reputation lookup.
Uploaded APKs are never installed or executed."""

import hashlib
from pathlib import Path
import re
import sqlite3
import subprocess
from ridsca.core.schema import Check, Finding
from . import apk_manifest
from .app_names import find_imitation, official
from .rules import normalize

DANGEROUS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
}


def read_with_aapt(path):
    """Same facts as apk_manifest.read, for a manifest the built-in reader cannot follow."""
    proc = subprocess.run(["aapt", "dump", "badging", str(path)], capture_output=True, timeout=15, check=True)
    output = proc.stdout.decode("utf-8", errors="replace")[:100000]
    package = re.search(r"package: name='([^']+)'", output)
    version = re.search(r"versionName='([^']+)'", output)
    permissions = re.findall(r"uses-permission(?:-sdk-\d+)?: name='([^']+)'", output)
    if not package:
        raise ValueError("aapt printed no package")
    if "provides-component:'accessibility'" in output:
        permissions.append(apk_manifest.ACCESSIBILITY)
    names = re.findall(r"^application-label(?:-en|-hi)?:'(.+)'$", output, re.M)
    names += re.findall(r"^launchable-activity:.* label='([^']+)'", output, re.M)
    return {
        "package": package.group(1),
        "version": version.group(1) if version else "unknown",
        "permissions": permissions,
        "names": list(dict.fromkeys(names)),
    }


def readable(name):
    """An app chooses its own name, so keep it short and without characters that could format the report."""
    return " ".join(re.sub(r"[\[\]()<>{}*_`#|\\/~$]", " ", normalize(name)).split())[:60]


def inspect_package(path, parsed):
    """Parser-worker step: hash the APK and read its manifest with the built-in reader, or with aapt
    (if installed) when that fails. No code is executed."""
    parsed.kind = "apk"
    parsed.metadata["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    try:
        try:
            facts = apk_manifest.read(path)
        except Exception:
            facts = read_with_aapt(path)
    except Exception:
        parsed.add_check(
            "APK metadata",
            "unavailable",
            "This app's manifest could not be read, so its permissions were not checked. "
            "Its fingerprint (SHA-256) was still checked.",
        )
        return
    # Sensitive permissions first, so a long list of harmless ones cannot push them past the cut.
    ordered = sorted(set(facts["permissions"]), key=lambda p: (p not in DANGEROUS, p))
    parsed.metadata.update(
        package=facts["package"][:255],
        version=facts["version"][:100],
        names=[n for n in map(readable, facts["names"]) if n][:5],
        permissions=[p[:255] for p in ordered[:200]],
    )
    parsed.add_check(
        "APK metadata", "complete", "App ID, version and permissions read from the manifest; no app code was run."
    )


def lookup(path, digest):
    """Returns (known-malware record, scanner-count record), each None when absent."""
    # `with` on a sqlite3 connection does not close it, and an open file cannot be replaced on Windows.
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not tables & {"known_malware", "apk_metadata"}:
            raise sqlite3.DatabaseError("Not an APK index")
        known = record = None
        if "known_malware" in tables:
            query = "SELECT family, first_seen FROM known_malware WHERE sha256 = ?"
            known = db.execute(query, (digest,)).fetchone()
        if "apk_metadata" in tables:
            query = "SELECT package_name, vt_detection, observed_at FROM apk_metadata WHERE sha256 = ?"
            record = db.execute(query, (digest,)).fetchone()
        return known, record
    finally:
        db.close()


def check_name(parsed, digest):
    """Is the app named after a known organisation without being one of its official apps?"""
    names, app_id = parsed.metadata.get("names"), parsed.metadata.get("package", "unknown")

    def check(status, detail):
        return [Check(component="App name", status=status, source=parsed.source, detail=detail)]

    if not names:
        return [], check("unavailable", "The app's name could not be read, so it was not compared with known names.")
    if app_id in official()[0]:
        return [], check(
            "partial",
            "The app ID matches an official app. A fake app can copy an ID, and the app's signature was not checked.",
        )
    matches = [(name, *match) for name in names if (match := find_imitation(name, app_id))]
    if not matches:
        return [], check(
            "complete", "The app's name does not imitate one of the organisations RIDSca knows. It may still be fake."
        )
    name, organisation, strong = max(matches, key=lambda match: match[2])
    finding = Finding(
        id="F-" + hashlib.sha256((digest + "name").encode()).hexdigest()[:12],
        category="app_imitation",
        source=parsed.source,
        title=f"App may be pretending to be {organisation}" if strong else f"App uses the name of {organisation}",
        detail=f'The app calls itself "{name}", but its app ID is not one of the official ones RIDSca knows. '
        "RIDSca's list can miss a genuine app. Do not install it from a message; "
        "get the official app from Google Play instead.",
        excerpt=re.sub(r"[^\w.]", "", app_id)[:150],
        weight=60 if strong else 30,
        method="app-name",
    )
    return [finding], check("complete", f"The app's name matches {organisation}; see the warning sign.")


def analyze_apk(parsed, index_path):
    findings, checks = [], []
    meta = parsed.metadata
    digest = meta.get("sha256", "")
    if len(digest) != 64:
        return findings, [
            Check(component="APK hash", status="failed", detail="SHA-256 unavailable.", source=parsed.source)
        ]
    permissions = set(meta.get("permissions", [])) & DANGEROUS
    if permissions:
        findings.append(
            Finding(
                id="F-" + hashlib.sha256((digest + "permissions").encode()).hexdigest()[:12],
                category="apk_permissions",
                source=parsed.source,
                title="Sensitive permissions declared",
                detail="Permissions are capabilities, not proof of malware: "
                + ", ".join(sorted(permissions)),
                weight=25,
            )
        )
    fs, cs = check_name(parsed, digest)
    findings += fs
    checks += cs
    path = Path(index_path)
    if not path.is_file():
        checks.append(
            Check(
                component="APK reputation",
                status="unavailable",
                source=parsed.source,
                detail="No local list of known apps is set up, so this app was not looked up. "
                "That does not mean it is safe.",
            )
        )
    else:
        try:
            known, row = lookup(path, digest.lower())
            if known:
                checks.append(
                    Check(
                        component="APK reputation",
                        status="complete",
                        source=parsed.source,
                        detail=f"On the local copy of MalwareBazaar's list: family={known[0]}, first seen={known[1]}.",
                    )
                )
                findings.append(
                    Finding(
                        id="F-" + digest[:12],
                        category="known_threat",
                        source=parsed.source,
                        title="Known harmful app",
                        detail="This exact file is on MalwareBazaar's list of malware samples "
                        f"(family: {known[0]}, first seen {known[1]}). Do not install it.",
                        weight=85,
                    )
                )
            elif row:
                checks.append(
                    Check(
                        component="APK reputation",
                        status="complete",
                        source=parsed.source,
                        detail=f"Local hash record: package={row[0]}, detections={row[1]}, observed={row[2]}. May be stale.",
                    )
                )
                if row[1] is not None and int(row[1]) > 0:
                    findings.append(
                        Finding(
                            id="F-" + digest[:12],
                            category="known_threat",
                            source=parsed.source,
                            title="APK hash has recorded detections",
                            detail="A locally imported scanner-count record flags this hash. Review source/date; no current scan was performed.",
                            weight=85,
                        )
                    )
            else:
                checks.append(
                    Check(
                        component="APK reputation",
                        status="partial",
                        source=parsed.source,
                        detail="This app is not in the local list of known apps. That does not mean it is safe.",
                    )
                )
        except (sqlite3.Error, ValueError):
            checks.append(
                Check(
                    component="APK reputation",
                    status="failed",
                    source=parsed.source,
                    detail="Local index could not be read.",
                )
            )
    checks.append(
        Check(
            component="APK behavior",
            status="skipped",
            source=parsed.source,
            detail="No installation, execution, dynamic analysis, or certificate-trust verification.",
        )
    )
    return findings, checks
