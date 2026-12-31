"""Fake-app check: does an Android app use the name of a well-known Indian bank, payment app or
government service without having one of its official app IDs?

The names are those of the fake-address check (data/official_sites.json); official IDs and names,
read from Google Play on 2026-12-31, are in data/official_apps.json. A fake app can also copy an
official ID, so a matching ID proves nothing."""

from functools import lru_cache
import json
import re

from ridsca.core.config import ROOT

from .lookalike import lure_only, name_in, plain, sites
from .rules import normalize

# Words that add nothing to a name: "SBI App for India" is still just "SBI".
FILLER = set("a and app apps by for gov govt in india latest my new of official the v your version".split())
APP_LURES = {"apply", "department", "form", "increase", "instant", "limit", "rewardz"}
# Names real scam apps use for traffic fines. Other apps show vehicle details, so only the exact name counts.
CHALLAN = {"rtochallan", "rtoechallan", "vehiclechallan", "vehicleechallan", "trafficchallan", "trafficechallan"}
# Also everyday topics: every bank may call its app "BHIM <bank> UPI", and many honest apps help with
# income tax. These count only when the name says nothing else.
TOPICS = {"bhim", "incometax", "aadhaar", "aadhar", "epf"}
PARIVAHAN = "Parivahan (traffic challans)"
# Capital letters from other alphabets that look like Latin ones; lookalike.py has the small ones.
CAPITALS = str.maketrans("АВЕКМНОРСТХІЅЈΑΒΕΗΙΚΜΝΟΡΤΧ", "ABEKMHOPCTXISJABEHIKMNOPTX")


def words_of(name):
    name = normalize(name).translate(CAPITALS)
    name = re.sub(r"(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", name)  # "SBICard" is "SBI Card"
    return [w for w in re.split(r"[\W_]+", plain(name.casefold())) if w]


@lru_cache(maxsize=1)
def official():
    """(official app IDs, {official app name: organisation}) for names that contain a listed name."""
    data = json.loads((ROOT / "data" / "official_apps.json").read_text(encoding="utf-8"))
    names = {}
    for organisation, apps in data.items():
        known = [w for s in sites() if s["name"] == organisation for w in [*s["words"], *s["short"]]]
        for title in apps.values():
            joined = "".join(words_of(re.split(r":| - ", title)[0]))
            if len(joined) > 3 and any(word in joined for word in known):
                names[joined] = organisation
    return {i for apps in data.values() for i in apps}, names


def harmless(word):
    return word.isdigit() or word in FILLER


def tempting(word):
    return word in APP_LURES or lure_only(word)


def find_imitation(name, app_id):
    """(organisation, strong) if the app uses a listed organisation's name under another ID, else None.
    Strong: the name says nothing else, apart from words such as "KYC", "rewards" or "bank"."""
    ids, titles = official()
    if app_id in ids:
        return None
    words = words_of(name)
    joined = "".join(w for w in words if not w.isdigit())
    if joined in titles:
        return titles[joined], True
    if joined in CHALLAN:
        return PARIVAHAN, True
    # Longest first, so "State Bank of India" is not reported as Bank of India.
    listed = sorted(((w, s["name"]) for s in sites() for w in [*s["words"], *s["short"]]), key=lambda x: -len(x[0]))
    for listed_word, organisation in listed:
        for i in range(len(words)):
            for j in range(i + 1, min(len(words), i + 5) + 1):
                found, attached = name_in("".join(words[i:j]), listed_word)
                if not found:
                    continue
                rest = [w for w in words[:i] + words[j:] if not harmless(w)]
                if all(tempting(w) for w in rest):
                    return organisation, True
                # "SBI PO Exam Prep" is only about SBI.
                if (attached or any(tempting(w) for w in rest)) and listed_word not in TOPICS:
                    return organisation, False
                return None
    return None
