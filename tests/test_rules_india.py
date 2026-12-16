"""Rules for common Indian scams in text/rules.py: English, Hindi (Devanagari) and Hinglish."""

import json

import pytest

from ridsca.core.config import ROOT
from ridsca.text.rules import scan


def categories(text):
    return {f.category for f in scan(text, "message")}


@pytest.mark.parametrize(
    "text,category",
    [
        ("Sir aapka account freeze ho jayega, abhi OTP bata do verification ke liye.", "credentials"),
        ("Sir aapka account freeze ho jayega, abhi OTP bata do verification ke liye.", "urgency"),
        ("Apna UPI pin bhej do, refund turant aayega.", "credentials"),
        ("Verification ke liye OTP share karo.", "credentials"),
        ("KYC update karo warna account band.", "urgency"),
        ("Aaj raat bijli connection cut ho jayega.", "urgency"),
        ("AnyDesk download karo, main aapka refund theek kar dunga.", "remote_access"),
        ("Job confirm hai, registration fee 500 jama karo aaj.", "advance_fee"),
        ("Is scheme mein paisa double 15 din mein.", "guaranteed_returns"),
        ("Ye KYC apk download karo abhi.", "apk_install"),
        ("आपका UPI पिन डालकर अनुरोध स्वीकार करें।", "credentials"),
        ("अपना OTP हमारे अधिकारी को बताएं।", "credentials"),
        ("घर बैठे कमाएं, ₹500 रजिस्ट्रेशन फीस भेजें।", "advance_fee"),
    ],
)
def test_hinglish_and_hindi_scams_are_flagged(text, category):
    assert category in categories(text)


@pytest.mark.parametrize(
    "text",
    [
        "Apna OTP kisi ko mat batao.",  # negation inside the match
        "Bank kabhi OTP nahi maangta, kisi ko na batayein.",
        "Mujhe OTP nahi aaya, dobara bhejo.",
        "Apna pin code bata do, parcel bhejna hai.",  # postal code, not a secret
        "ओटीपी किसी को मत बताओ।",  # was flagged before the inside-match negation check
        "Kal subah 10 baje college ke gate pe milte hain.",
        "Happy birthday beta! Jaldi ghar aao.",
    ],
)
def test_safety_advice_and_chat_are_not_flagged(text):
    assert categories(text) == set()


def test_no_genuine_india_message_trips_a_rule():
    rows = [json.loads(line) for line in (ROOT / "data/fast_scan_india.jsonl").read_text(encoding="utf-8").splitlines()]
    flagged = [r["id"] for r in rows if r["label"] == "genuine" and scan(r["text"], "message")]
    assert flagged == []


def test_one_finding_per_category_across_languages():
    found = scan("Share your OTP now. Apna OTP bata do.", "message")
    assert [f.category for f in found].count("credentials") == 1


@pytest.mark.parametrize(
    "text,category",
    [
        ("Customer care here. Download QuickSupport app so I can fix your refund.", "remote_access"),
        ("Part time job: earn Rs 3,000 daily. Pay Rs 500 registration to start today.", "advance_fee"),
        ("You are selected. Pay a refundable security deposit of Rs 1,999 to join.", "advance_fee"),
        ("You won 1 crore in the lucky draw. Send processing charges to claim.", "advance_fee"),
        ("Pre-approved loan at 0% interest. Pay Rs 1,200 file charge today.", "advance_fee"),
        ("Gift parcel held. Pay clearance charge Rs 35,000 to receive it.", "advance_fee"),
        ("Policy bonus ready. Deposit Rs 4,000 service tax to release the amount.", "advance_fee"),
        ("Join our VIP trading group, guaranteed 30% monthly returns.", "guaranteed_returns"),
        ("Earn 5% daily profit on your investment.", "guaranteed_returns"),
        ("Income tax refund approved. Verify your bank account and card number to receive it.", "credentials"),
        ("Redeem now by entering card details and CVV.", "credentials"),
        ("Your SIM card will be deactivated in 2 hours due to e-KYC failure.", "urgency"),
        ("Your electricity will be disconnected tonight at 9.30 pm.", "urgency"),
        ("Your FedEx parcel contains illegal items.", "urgency"),
        ("Mumbai police will call you. Pay the fine to avoid arrest.", "urgency"),
        ("You are under digital arrest, do not disconnect.", "urgency"),
        ("We have your private video. Pay Rs 50,000 or it will be sent to all your contacts.", "urgency"),
    ],
)
def test_english_indian_scams_are_flagged(text, category):
    assert category in categories(text)


@pytest.mark.parametrize(
    "text",
    [
        "Never share your card number or CVV with anyone.",
        "Your card ending 4521 was used for Rs 2,340 at Swiggy.",
        "Delivery expected within 2 days.",
        "Guaranteed delivery by Friday.",
        "Thank you for your payment of Rs 599.",
        "Pay via the official app or website before the due date.",
        "Police verification for your passport is scheduled on Monday.",
        "Your fixed deposit earns 7% annual returns.",
        "Your parcel is out for delivery today.",
        "I sent the trip photos to your email.",
        "Please share the meeting notes with the team.",
    ],
)
def test_ordinary_english_messages_are_not_flagged(text):
    assert categories(text) == set()


@pytest.mark.parametrize(
    "text",
    [
        "I sent 10,000 by mistake to your number, please approve the collect request to return it.",
        "Hi mom, this is my new number, my phone broke. Urgently need Rs 20,000, please send to this UPI ID.",
        "Papa ye mera naya number hai, 5000 abhi bhej do.",
        "Galti se paise chale gaye, collect request accept karo please.",
        "पापा, यह नया नंबर है। अभी इस नंबर पर ₹10,000 भेज दो।",
    ],
)
def test_unexpected_money_requests_are_flagged(text):
    found = [f for f in scan(text, "message") if f.category == "money_request"]
    assert found and found[0].weight == 55


@pytest.mark.parametrize(
    "text",
    [
        "This is my new number, please save it.",
        "Please approve the leave request by today.",
        "Mera naya number save kar lo.",
        "My new number is active now, call me after 6.",
    ],
)
def test_new_number_and_requests_without_money_are_not_flagged(text):
    assert categories(text) == set()
