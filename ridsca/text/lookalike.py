"""Fake-address check: does a link use a well-known Indian name without being that
organisation's site? Works on the address text only; nothing is opened, resolved or sent.

Official sites are in data/official_sites.json. `words` are names distinctive enough to
judge alone; `short` ones (sbi, axis, jio…) also occur in unrelated addresses, so they need a
second sign such as "kyc" or "refund". Not matching proves nothing about a link."""

from functools import lru_cache
import json
import re
import unicodedata

from ridsca.core.config import ROOT

# Only banks and government bodies can register under these.
RESERVED = ("bank.in", "gov.in", "nic.in")
SECOND_LEVEL = {"ac", "co", "com", "edu", "firm", "gen", "gov", "ind", "net", "nic", "org", "res"}
# Country endings that are open to anyone; the same name under another country's ending may be a real company.
OPEN_ENDINGS = {"in", "co", "cc", "me", "tk", "ml", "ga", "cf", "gq", "pw", "ws"}
LURES = set(
    "account accounts activate active alert alerts apk app bank banking bill block blocked bonus care card "
    "cards cashback challan claim credit customer customercare debit delivery download echallan ekyc fine "
    "gift help helpdesk helpline kyc loan loans login mobile net netbanking offer offers official online otp "
    "pan pancard parcel pay payment payments points portal prize reactivate recharge redeem redelivery refund "
    "reward rewards secure security service services signin support track tracking unblock update updates upi "
    "user verification verify wallet yono".split()
)
# Letters from other alphabets that look like Latin ones.
CONFUSABLE = str.maketrans("аеорсухіјѕԁһӏոαορνικτ", "aeopcyxijsdhlnaopvikt")
LOOKS_LIKE = [str.maketrans("013458", "oleasb"), str.maketrans("013458", "oieasb")]


@lru_cache(maxsize=1)
def sites():
    return json.loads((ROOT / "data" / "official_sites.json").read_text(encoding="utf-8"))


def under(host, domain):
    return host == domain or host.endswith("." + domain)


# Genuine sites that happen to resemble a listed name.
UNRELATED = ("axosbank.com", "axissecurity.com", "axiscare.com", "resbank.co.za", "indiahost.co")


def is_official(host):
    return any(under(host, d) for d in (*RESERVED, *UNRELATED)) or any(under(host, d) for s in sites() for d in s["domains"])


def split_host(host):
    """("www", "sbi-kyc", "co.in") for www.sbi-kyc.co.in."""
    labels = host.split(".")
    n = 2 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL else 1
    rest = labels[:-n]
    return rest[:-1], (rest[-1] if rest else ""), ".".join(labels[-n:])


def readable(label):
    """An xn-- label as the letters the user sees; other labels unchanged."""
    if not label.startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna")
    except UnicodeError:
        return label


def plain(label):
    """`label` with look-alike letters and accents turned into Latin ones."""
    text = unicodedata.normalize("NFKD", label.translate(CONFUSABLE))
    return "".join(c for c in text if not unicodedata.combining(c))


def lure_only(text):
    """True if text is nothing but lure words, e.g. "kycupdate"."""
    reach = {0}
    for end in range(1, len(text) + 1):
        if any(start in reach and text[start:end] in LURES for start in range(max(0, end - 13), end)):
            reach.add(end)
    return len(text) in reach


def one_typo(a, b):
    """One letter added, dropped, changed or swapped with its neighbour."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        return a[i + 1 :] == b[i + 1 :] or (a[i : i + 2] == b[i : i + 2][::-1] and a[i + 2 :] == b[i + 2 :])
    longer, shorter = (a, b) if len(a) > len(b) else (b, a)
    return longer[i + 1 :] == shorter[i:]


def name_in(part, word):
    """(name found, lure word attached) for one hyphen-free part of an address."""
    trimmed = part.strip("0123456789")
    if trimmed == word:
        return True, False
    if trimmed.startswith(word) and lure_only(trimmed[len(word) :]):
        return True, True
    if trimmed.endswith(word) and lure_only(trimmed[: -len(word)]):
        return True, True
    return False, False


def find_lookalike(host):
    """(site, reason, strong) if `host` imitates a listed site, else None."""
    host = host.lower().strip(".")
    if not host or ":" in host or re.fullmatch(r"[\d.]+", host) or is_official(host):
        return None
    sub, name, ending = split_host(host)
    shown = [readable(label) for label in [*sub, name]]
    labels = [plain(label) for label in shown]
    foreign = any(a != b for a, b in zip(shown, labels))
    parts = [p for label in labels for p in label.split("-") if p]
    lure = any(lure_only(p.strip("0123456789")) for p in [*parts, ending] if p.strip("0123456789"))

    padded = "." + ".".join(labels) + "."
    for site in sites():
        for domain in site["domains"]:
            if "." in domain and (f".{domain}." in padded or f"-{domain.replace('.', '-')}-" in f"-{'-'.join(labels)}-"):
                return site, f"It puts the real address {domain} inside a longer, different address.", True

    names = [(site, word, word in site["words"]) for site in sites() for word in [*site["words"], *site["short"]]]
    weak = None
    for site, word, distinctive in names:
        matches = [attached for found, attached in (name_in(p, word) for p in parts) if found]
        if not matches:
            continue
        if foreign:
            return site, f'It uses look-alike letters to spell "{word}".', True
        if lure or any(matches):
            return site, f'It mixes the name "{word}" with words scammers often use, such as KYC, login or refund.', True
        if distinctive and labels[-1] == word and (len(ending) != 2 or ending in OPEN_ENDINGS):
            return site, f'It uses the name "{word}" with a different ending.', True
        if distinctive:
            weak = weak or (site, f'It contains the name "{word}".', False)
    if weak:
        return weak
    # Misspellings last, so a real name is never reported as a typo of another one.
    for site, word, distinctive in names:
        for part in parts:
            swapped = {part.translate(t) for t in LOOKS_LIKE} | {part.replace("rn", "m").replace("vv", "w")}
            if any(p != part and any(name_in(p, word)) for p in swapped) and (distinctive or lure):
                return site, f'It spells "{word}" with look-alike characters.', True
            if distinctive and len(word) >= 6 and one_typo(part, word):
                return site, f'It is one letter away from "{word}".', True
    return None
