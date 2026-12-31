"""Fill the local APK index with every Android sample on MalwareBazaar's list (abuse.ch).

Only the list is downloaded (hashes, names, dates; about 240 MB), never an app, and nothing about
the files users check is sent. The big file is deleted afterwards. Run it about once a week; the
service allows at most one download an hour. Needs a free key: https://auth.abuse.ch/
https://bazaar.abuse.ch/export/ - free under fair use; commercial use may need a paid plan."""

import argparse
import csv
import http.client
import io
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from dotenv import load_dotenv

# The service wants the key inside the address, so this address must never be printed.
EXPORT = "https://mb-api.abuse.ch/v2/files/exports/{key}/full.csv.zip"


def download(key, target, fetch=urllib.request.urlopen):
    """The service closes slow connections after about 30 seconds, so keep asking for the rest.
    If the list is renewed meanwhile, the service sends it from the start again."""
    address = EXPORT.format(key=urllib.parse.quote(key, safe=""))
    done, total, version, stuck = 0, None, None, 0
    with open(target, "wb") as f:
        while total is None or done < total:
            headers = {"Range": f"bytes={done}-", "If-Range": version} if done and version else {}
            before = done
            try:
                with fetch(urllib.request.Request(address, headers=headers), timeout=60) as response:
                    if response.status != 206:
                        done = 0
                        f.seek(0)
                        f.truncate()
                        total, version = int(response.headers["Content-Length"]), response.headers.get("ETag")
                    while block := response.read(256 * 1024):
                        f.write(block)
                        done += len(block)
            except urllib.error.HTTPError:
                raise
            except (OSError, http.client.HTTPException):
                pass  # cut off: go on from what was saved
            stuck = 0 if done > before else stuck + 1
            if stuck == 5:
                raise ValueError("the download keeps stopping; try again later")
            if total:
                print(f"\r{done / 1e6:.0f} of {total / 1e6:.0f} MB", end="", flush=True)
            if stuck:
                time.sleep(2)
    print()


def clean(value, default):
    """Names come from the people who upload samples: keep plain characters only."""
    value = "" if value in (None, "n/a") else str(value)
    return re.sub(r"[^\w .:-]", "", value)[:60].strip() or default


def android_rows(archive):
    """Yields (hash, family, first seen) for each Android app in the zipped list."""
    with zipfile.ZipFile(archive) as z:
        name = next((n for n in z.namelist() if n.lower().endswith(".csv")), None)
        if name is None:
            raise ValueError("no CSV file in the download")
        with z.open(name) as raw:
            lines = io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="")
            columns = None
            for line in lines:  # the column names are in the last comment line
                if not line.startswith("#"):
                    break
                if "sha256_hash" in line:
                    columns = next(csv.reader([line.lstrip("# ")], skipinitialspace=True))
            else:
                line = ""
            if not columns or not {"sha256_hash", "file_type_guess", "signature", "first_seen_utc"} <= set(columns):
                raise ValueError("the list has a new format")
            sha, kind, family, seen = (
                columns.index(c) for c in ("sha256_hash", "file_type_guess", "signature", "first_seen_utc")
            )
            for source in ([line], lines):
                for row in csv.reader(source, skipinitialspace=True):
                    if len(row) == len(columns) and row[kind] == "apk" and re.fullmatch(r"[a-fA-F0-9]{64}", row[sha]):
                        yield row[sha].lower(), clean(row[family], "not named"), clean(row[seen], "unknown")


def save(archive, destination):
    """Replaces the list in one step, so apps MalwareBazaar has removed go too, and a failed
    download leaves the old list as it was. Returns the number of apps."""
    Path(destination).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(destination)
    try:
        with db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS known_malware (sha256 TEXT PRIMARY KEY, family TEXT, first_seen TEXT)"
            )
            db.execute("DELETE FROM known_malware")
            db.executemany("INSERT OR REPLACE INTO known_malware VALUES (?, ?, ?)", android_rows(archive))
            total = db.execute("SELECT COUNT(*) FROM known_malware").fetchone()[0]
            if not total:
                raise ValueError("no Android apps in the download")
        return total
    finally:
        db.close()


def main():
    load_dotenv()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", default=os.getenv("RIDSCA_APK_INDEX") or "local_data/apk_metadata.sqlite")
    args = parser.parse_args()
    key = os.getenv("RIDSCA_MALWAREBAZAAR_KEY", "").strip()
    if not key:
        sys.exit("Set RIDSCA_MALWAREBAZAAR_KEY in .env first. Get a free key at https://auth.abuse.ch/")
    print("Downloading MalwareBazaar's list (about 240 MB). This can take 20 minutes on a slow connection.", flush=True)
    try:
        with tempfile.TemporaryDirectory(prefix="ridsca-list-") as directory:
            archive = Path(directory) / "full.zip"
            download(key, archive)
            total = save(archive, args.output)
    except urllib.error.HTTPError as exc:
        sys.exit("The key was not accepted." if exc.code in (401, 403) else f"MalwareBazaar error {exc.code}.")
    except (OSError, ValueError, csv.Error, zipfile.BadZipFile, sqlite3.Error) as exc:
        sys.exit(f"The list was not updated: {exc}")
    print(f"Done. The list in {args.output} now has {total:,} harmful Android apps.")


if __name__ == "__main__":
    main()
