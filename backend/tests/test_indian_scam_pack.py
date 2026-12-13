"""Indian scam pack: India-specific scam families, regional keywords, and evidence.

These cases came from a live audit where several common scams scored LOW.
Each must now reach at least the stated risk level, carry highlightable
evidence, and leave ordinary messages below HIGH.
"""

import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def analyze(text: str, url: str | None = None) -> dict:
    payload = {"text": text}
    if url:
        payload["url"] = url
    response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200, response.text
    return response.json()


SCAMS = [
    (
        "boss_gift_cards",
        "Hi, it's your manager. I'm in a meeting and need you to buy 5 Amazon gift cards "
        "urgently for a client. Keep this confidential and send me the codes.",
        None,
        "HIGH",
        {"gift_card_request", "secrecy_pressure"},
    ),
    (
        "task_job",
        "Congratulations! You are selected for a work from home job. Earn Rs 5000 daily by "
        "liking videos. Pay a Rs 499 registration fee now to activate your account.",
        "https://bit.ly/wfh-task-job",
        "HIGH",
        {"job_task_scam", "advance_fee_request"},
    ),
    (
        "india_post_fee",
        "India Post: Your parcel is held due to an incomplete address. Pay Rs 25 redelivery "
        "fee within 12 hours or it will be returned.",
        "https://indiapost-redelivery.top/pay",
        "HIGH",
        {"advance_fee_request", "brand_impersonation"},
    ),
    (
        "digital_arrest",
        "This is CBI cyber cell. A parcel in your name contains drugs. An arrest warrant is "
        "issued. Join the video call now and do not tell anyone.",
        None,
        "CRITICAL",
        {"digital_arrest_threat", "secrecy_pressure"},
    ),
    (
        "upi_pin_refund",
        "To receive your Rs 2,000 refund, enter your UPI PIN on the request we sent.",
        None,
        "HIGH",
        {"upi_pin_request"},
    ),
    (
        "kyc_sbi",
        "Dear customer your SBI KYC is expired. Update your KYC today or your account will be "
        "suspended.",
        "http://sbi-kyc-update.xyz/login",
        "CRITICAL",
        {"kyc_update_scam", "account_threat", "brand_impersonation"},
    ),
    (
        "electricity_cut",
        "Dear consumer, your electricity connection will be disconnected tonight at 9.30 pm "
        "because last month bill was not updated. Call our officer immediately.",
        None,
        "HIGH",
        {"utility_disconnection_threat"},
    ),
    (
        "hindi_kyc",
        "प्रिय ग्राहक, आपका खाता बंद हो जाएगा। तुरंत केवाईसी अपडेट करें और ओटीपी बताएं।",
        None,
        "HIGH",
        {"kyc_update_scam", "account_threat", "credential_harvesting"},
    ),
    (
        "tamil_account",
        "உங்கள் வங்கி கணக்கு முடக்கப்படும். உடனடியாக கேஒய்சி புதுப்பிக்கவும், ஓடிபி பகிரவும்.",
        None,
        "HIGH",
        {"kyc_update_scam", "account_threat", "credential_harvesting"},
    ),
    (
        "lottery",
        "Congratulations! You have won Rs 25,00,000 in the KBC lucky draw. Pay processing fee "
        "of Rs 4,999 to claim your prize.",
        None,
        "HIGH",
        {"prize_lottery_scam", "advance_fee_request"},
    ),
]

BENIGN = [
    "Hi team, the sprint review moved to Thursday 3 pm. Agenda is in the shared doc.",
    "Your Swiggy order is out for delivery and will arrive in 20 minutes.",
    "Reminder: parent-teacher meeting on Saturday at 10 am in the school hall.",
    "Thanks for the photos from the trip! Let's plan dinner next week.",
    "Your electricity bill for November is Rs 1,240. Pay by 20 Dec using the official app.",
]


@pytest.mark.parametrize(("name", "text", "url", "minimum", "expected"), SCAMS)
def test_scam_family_detected(name, text, url, minimum, expected):
    result = analyze(text, url)
    types = {indicator["type"] for indicator in result["indicators"]}
    assert expected <= types, f"{name}: missing {expected - types}"
    assert ORDER.index(result["risk_level"]) >= ORDER.index(minimum), (
        f"{name}: {result['risk_level']} {result['risk_score']}"
    )
    assert result["verdict"] == "PHISHING"


@pytest.mark.parametrize("text", BENIGN)
def test_benign_messages_stay_below_high(text):
    result = analyze(text)
    assert result["risk_level"] in {"LOW", "MEDIUM"}, result


def test_heuristic_evidence_is_highlightable():
    text = (
        "Hi, it's your manager. Buy 5 Amazon gift cards urgently. Keep this confidential "
        "and send me the codes."
    )
    result = analyze(text)
    lowered = text.casefold()
    heuristic = [i for i in result["indicators"] if i["source"] == "HEURISTIC"]
    assert heuristic
    for indicator in heuristic:
        assert indicator["evidence"], indicator["type"]
        for snippet in indicator["evidence"]:
            words = snippet.split()
            assert words[0] in lowered and words[-1] in lowered, snippet
            assert len(snippet) <= 160


def test_url_evidence_uses_hostname():
    result = analyze("Please check", "https://paytm-kyc-verify.top/login")
    by_type = {i["type"]: i for i in result["indicators"]}
    assert by_type["brand_impersonation"]["evidence"] == ["paytm-kyc-verify.top"]
    assert by_type["suspicious_tld"]["evidence"] == ["paytm-kyc-verify.top"]


def test_evidence_is_capped_and_non_ml_layers_may_be_empty():
    result = analyze("urgent urgent act now final warning last chance expires today immediately")
    for indicator in result["indicators"]:
        assert len(indicator["evidence"]) <= 5
        if indicator["source"] != "HEURISTIC":
            assert indicator["evidence"] == []
