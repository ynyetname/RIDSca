"""Transparent, deliberately uncalibrated indicators. Never trained probabilities."""

import hashlib
import re
import unicodedata
from ridsca.core.schema import Finding

CATALOG = {
    "credentials": (
        70,
        "Request for a secret",
        "The content appears to request an OTP, PIN, password, card number, or card security code.",
    ),
    "urgency": (
        20,
        "Urgency, blocking or threat pressure",
        "A deadline, a blocking or disconnection claim, or a threat (arrest, exposure) can pressure a recipient "
        "to act before verifying.",
    ),
    "remote_access": (
        55,
        "Remote access request",
        "Remote control or screen-sharing requests can expose device activity and credentials.",
    ),
    "advance_fee": (
        55,
        "Advance payment request",
        "An upfront payment tied to a reward, loan, or job needs independent verification.",
    ),
    "guaranteed_returns": (
        45,
        "Guaranteed-return claim",
        "Guaranteed or unusually rapid returns are a warning sign requiring independent verification.",
    ),
    "money_request": (
        55,
        "Unexpected money request",
        "A request to approve a UPI collect request or to send money to a new number can move money "
        "to a scammer; confirm by calling the person on a number you already know.",
    ),
    "apk_install": (
        45,
        "Application installation request",
        "An unsolicited APK or app installation request can expose a device to harm.",
    ),
    # Raised by the injection guard (guardrails.py), not by the patterns below.
    "ai_manipulation": (
        40,
        "Tries to trick an AI checker",
        "The content has wording that tells an AI to ignore its instructions or call the message safe. "
        "Real banks and companies have no reason to write this. Text that only discusses AI can also use these words.",
    ),
}
PATTERNS = {
    "credentials": r"\b(?:share|send|tell|provide|give|enter|verify|confirm)(?:ing)?\b.{0,65}"
    r"\b(?:otp|m?pin(?!\s*code)|password|cvv|card (?:details|number|no))\b",
    "urgency": r"\b(?:(?:account|sim|card|wallet|connection|electricity|power supply).{0,35}"
    r"(?:block|suspend|deactivat|disconnect|cut off|terminat)|urgent|immediately|within \d+ (?:minute|hour))"
    r"|\b(?:digital arrest|arrest warrant|avoid (?:an? |your )?arrest|police will (?:call|arrest|come))\b"
    r"|\b(?:parcel|package|courier|consignment)\b.{0,40}\b(?:illegal|drugs|contraband|narcotics)\b"
    r"|\b(?:private|intimate|nude|personal) (?:video|photo|picture)s?\b.{0,60}\b(?:pay|send|contacts|leak|viral)\b"
    r"|\bsent to (?:all )?your contacts\b",
    "remote_access": r"\b(?:install|download|open|enable|start)\b.{0,55}"
    r"\b(?:any ?desk|team ?viewer|quick ?support|rust ?desk|airdroid|remote access|screen shar\w*)\b",
    "advance_fee": r"\b(?:pay|deposit|transfer|send)\b.{0,60}\b(?:(?:processing|registration|file|security|service|"
    r"clearance|redelivery|customs|activation|verification|joining|gst) (?:fees?|charges?|deposit|tax|amount)"
    r"|registration|release.{0,15}(?:prize|loan|amount|bonus|parcel)|claim.{0,15}(?:prize|reward|amount))\b",
    "guaranteed_returns": r"\b(?:guaranteed.{0,25}(?:returns?|profits?)|double your money|"
    r"risk.free.{0,20}(?:profits?|returns?)|\d+ ?% (?:daily|weekly|monthly) (?:returns?|profits?))\b",
    "money_request": r"\b(?:approve|accept)\b.{0,40}\b(?:collect|payment|upi|money) request\b"
    r"|\b(?:new number|(?:phone|mobile) (?:broke|is broken|got broken|was stolen|is lost|got lost))\b.{0,120}"
    r"\b(?:send|transfer|need)\b.{0,40}(?:\brs\b|₹|\binr\b|\bmoney\b|\bupi\b|\d{3,})",
    "apk_install": r"\b(?:install|download)\b.{0,70}(?:\.apk\b|\bapk\b)|\b(?:install|download).{0,35}app.{0,30}(?:kyc|verif)",
}
NEGATION = re.compile(r"\b(?:never|don't|do not|not to|avoid)\b|(?:मत|कभी न)", re.I)

# Hindi in Devanagari and romanised Hinglish. Hindi puts the object before the verb
# ("OTP bata do") and the negation in between ("OTP kisi ko mat batao"), so for these
# patterns the negation is also looked for inside the match, not only before it.
# Devanagari has no reliable \b (vowel signs are not word characters), so those parts
# use none. "pin code" (a postal code) is not a secret.
_KARO = r"\s*(?:karo|kar lo|kar do|kariye|karein|karen|kijiye)\b"
HINDI_PATTERNS = {
    "credentials": r"\b(?:otp|m?pin(?!\s*code)|password|cvv)\b.{0,30}\b(?:bata|batao|bata do|batado|bataiye|batayein|"
    r"bhejo|bhej do|bhejiye|bhejein|share" + _KARO + r"|send" + _KARO + r"|de do|dedo|dijiye|daalo|dalo|daal do|"
    r"enter" + _KARO + r"|likho|likh do)\b"
    r"|(?:ओटीपी|otp|पासवर्ड|पिन(?! कोड)|cvv).{0,25}(?:बताओ|बताएं|बताएँ|बताइए|बता दो|भेजो|भेजें|भेज दो|साझा|शेयर कर|दे दो|डालें|डालो|डालकर|डाल दो|दर्ज कर)",
    "urgency": r"\baccount\b.{0,30}\b(?:band|bandh|block|freeze|suspend)\b.{0,15}\b(?:ho jayega|ho jaega|ho jayegi|"
    r"kar diya jayega|kar denge|hoga)\b|\bwarna\b.{0,30}\b(?:band|block|freeze|suspend|cut|kat)\b"
    r"|\b(?:connection|bijli|light|sim|gas)\b.{0,25}\b(?:cut|kat|band)\b.{0,10}\b(?:ho jayega|ho jaega|ho jayegi|"
    r"kar diya jayega|kar denge)\b|\bturant\b|\babhi ke abhi\b|\bgiraftar\w*"
    r"|खाता.{0,20}बंद|तुरंत|(?:बिजली|कनेक्शन|सिम).{0,30}(?:काट|कट|बंद)|गिरफ्तार",
    "remote_access": r"\b(?:anydesk|any desk|teamviewer|team viewer|quick ?support|rustdesk|screen shar\w*)\b.{0,40}"
    r"\b(?:download|install|open|on|chalu|start)" + _KARO + r"|(?:anydesk|teamviewer|एनीडेस्क|स्क्रीन शेयर)"
    r".{0,40}(?:डाउनलोड|इंस्टॉल|इंस्टाल|चालू)",
    "advance_fee": r"\b(?:registration|processing|file|security|service|clearance)\s+(?:fee|fees|charge|charges|amount)\b"
    r".{0,30}\b(?:bhejo|bhej do|jama" + _KARO + r"|pay" + _KARO + r"|bharo|de do|dijiye)"
    r"|(?:रजिस्ट्रेशन|प्रोसेसिंग)\s*(?:फीस|शुल्क).{0,30}(?:भेजें|भेजो|जमा कर|दें)",
    "guaranteed_returns": r"\b(?:paisa|paise)\s+double\b|\bdouble\s+(?:ho jayega|ho jaega|kar denge)\b"
    r"|\b(?:pakka|guarantee|guaranteed)\s+(?:munafa|profit|return|returns|kamai)\b"
    r"|(?:पैसा|पैसे)\s*(?:डबल|दोगुना)|(?:गारंटी|पक्का)\s*(?:मुनाफा|रिटर्न|कमाई)",
    "money_request": r"\bcollect request\b.{0,30}\b(?:accept|approve)" + _KARO
    + r"|\bnaya number\b.{0,100}\b(?:bhejo|bhej do|bhejna|transfer" + _KARO + r"|chahiye)\b"
    r"|कलेक्ट रिक्वेस्ट.{0,30}(?:स्वीकार|अप्रूव)|नया नंबर.{0,100}(?:भेज|ट्रांसफर)",
    "apk_install": r"\bapk\b.{0,40}\b(?:download|install)" + _KARO + r"|(?:apk|एपीके).{0,40}(?:डाउनलोड|इंस्टॉल)",
}
HINDI_NEGATION = re.compile(
    r"\b(?:never|don't|do not|not to|avoid|mat|nahi|nahin|kabhi na|kabhi nahi|"
    r"na (?:karein|karen|kare|den|dein|batayein|bataye|bhejein))\b|मत|कभी न|नहीं|न करें|न दें|न बताएं",
    re.I,
)


def normalize(text):
    text = unicodedata.normalize("NFKC", text)
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def finding(category, source, excerpt="", method="rule"):
    weight, title, detail = CATALOG[category]
    key = hashlib.sha256(f"{source}:{category}:{excerpt}".encode()).hexdigest()[:12]
    return Finding(
        id="F-" + key,
        category=category,
        source=source,
        title=title,
        detail=detail,
        excerpt=excerpt[:350],
        weight=weight,
        method=method,
    )


def _first(pattern, text, negation, inside):
    """First match not negated in the 28 characters before it (and, if inside, within it)."""
    for match in re.finditer(pattern, text, re.I):
        prefix = text[max(0, match.start() - 28) : match.start()]
        if negation.search(prefix) or (inside and negation.search(match.group())):
            continue
        return match.group()
    return None


def scan(text, source):
    """At most one finding per category: the English pattern first, then Hindi/Hinglish."""
    text = normalize(text)
    found = []
    for category in PATTERNS:
        excerpt = _first(PATTERNS[category], text, NEGATION, inside=False) or _first(
            HINDI_PATTERNS[category], text, HINDI_NEGATION, inside=True
        )
        if excerpt:
            found.append(finding(category, source, excerpt))
    return found
