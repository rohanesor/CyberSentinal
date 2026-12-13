"""Deterministic social-engineering rules for normalized message text."""

import re
from collections.abc import Iterable

from app.detection.scoring import heuristic_indicator
from app.models import Indicator

_URGENCY_STRONG = (
    r"\bact now\b",
    r"\baction required\b",
    r"\bwithin (?:an? |\d+ )?(?:hour|hours|day|days)\b",
    r"\bexpires? today\b",
    r"\bfinal warning\b",
    r"\blast chance\b",
    r"\b(?:will be|to be|gets?) (?:disconnected|blocked|suspended|cut|deactivated) (?:today|tonight)\b",
)
_URGENCY_WORDS = (r"\burgent\b", r"\bimmediately\b")
_ACTION_CONTEXT = re.compile(
    r"\b(?:act|call|click|confirm|enter|pay|provide|respond|restore|verify|account|payment)\b"
)
_CREDENTIAL_PATTERNS = (
    r"\b(?:enter|verify|confirm|provide|share|send) (?:your )?password\b",
    r"\b(?:enter|provide|share|send) (?:your )?(?:pin|otp)\b",
    r"\b(?:provide|share|send|enter) (?:your )?verification code\b",
    r"\b(?:enter|provide|confirm) (?:your )?(?:login|account) credentials\b",
    r"\bverify (?:your )?identity\b",
    r"\bconfirm (?:your )?account\b",
)
_FINANCIAL_PATTERNS = (
    r"\b(?:enter|provide|confirm|update|verify|send|share) (?:your )?(?:credit card|card number|card details|bank account|bank details|payment information|billing information|upi)\b",
    r"\b(?:payment|transaction|bank).{0,30}\b(?:enter|provide|share|send) (?:your )?otp\b",
    r"\b(?:enter|provide|share|send) (?:your )?otp.{0,30}\b(?:payment|transaction|bank)\b",
    r"\b(?:wire transfer|transaction verification) (?:is )?(?:required|needed|pending)\b",
    r"\bpayment (?:has )?failed\b",
)
_ACCOUNT_THREAT_PATTERNS = (
    r"\byour account (?:will be|has been|is) (?:suspended|locked|terminated|disabled)\b",
    r"\baccount (?:has been|is) locked\b",
    r"\bsecurity alert\b",
    r"\bunusual activity\b",
    r"\bunauthorized (?:login|access)\b",
    r"\bverify (?:your )?account\b",
    r"\brestore (?:your )?access\b",
)
_AUTHORITY_TERMS = (
    "bank",
    "paypal",
    "microsoft",
    "google",
    "apple",
    "amazon",
    "meta",
    "netflix",
    "government",
    "tax department",
    "it department",
    "hr",
    "administrator",
    "security team",
    "support team",
    # India-specific institutions and brands frequently impersonated.
    "sbi",
    "hdfc",
    "icici",
    "axis bank",
    "paytm",
    "phonepe",
    "google pay",
    "india post",
    "income tax",
    "uidai",
    "rbi",
    "trai",
    "cbi",
    "police",
    "customs",
    "fedex",
    "dhl",
    "electricity board",
)

# Regional keywords (Hindi, Tamil, Hinglish). Non-Latin scripts are matched
# without \b because word boundaries are unreliable around combining marks.
_REGIONAL_URGENCY = ("तुरंत", "जल्दी", "உடனடியாக", "உடனே", r"\bturant\b", r"\bjaldi\b")
_REGIONAL_ACCOUNT_THREAT = (
    "खाता बंद",
    "खाता ब्लॉक",
    "अकाउंट ब्लॉक",
    "கணக்கு முடக்க",
    "கணக்கு தடை",
    r"\bkhata (?:band|block)\b",
    r"\baccount band ho\b",
)
_REGIONAL_CREDENTIALS = (
    "ओटीपी बता",
    "ओटीपी शेयर",
    "ओटीपी भेज",
    "ஓடிபி பகிர",
    "ஓடிபி சொல்",
    "ஓடிபி அனுப்ப",
    r"\botp (?:batao|bataye|batayein|bhejo|share karo)\b",
)

# India-focused scam families (the "Indian scam pack").
_KYC_PATTERNS = (
    r"\b(?:update|complete|verify|re ?verify|link) (?:your )?(?:e ?kyc|kyc|pan|aadhaar|aadhar)\b",
    r"\b(?:kyc|pan|aadhaar|aadhar)\b.{0,40}\b(?:expired?|pending|blocked|suspended|not updated|update)\b",
    "केवाईसी",
    "கேஒய்சி",
)
_UPI_PIN_PATTERNS = (
    r"\b(?:enter|share|type|send) (?:your )?(?:upi )?pin\b.{0,40}\b(?:receive|refund|cashback|credit)",
    r"\b(?:receive|refund|cashback|credit).{0,40}\b(?:enter|share|type) (?:your )?(?:upi )?pin\b",
    r"\bscan (?:this|the) qr(?: code)? to (?:receive|get|claim)\b",
    r"\b(?:approve|accept) (?:the )?collect request\b",
)
_GIFT_CARD_PATTERNS = (
    r"\b(?:buy|purchase|get|send) .{0,30}\b(?:gift ?cards?|vouchers?|itunes cards?|google play cards?|amazon cards?)\b",
    r"\b(?:gift ?card|voucher) (?:codes?|numbers?|pins?)\b",
    r"\bsend me the codes?\b",
)
_SECRECY_PATTERNS = (
    r"\bkeep (?:this|it) (?:confidential|secret|between us|private)\b",
    r"\b(?:don't|do not|dont) (?:tell|inform|share this with) (?:anyone|anybody|your family|the bank)\b",
    r"\bstrictly confidential\b",
    "किसी को मत बताना",
    "யாரிடமும் சொல்ல வேண்டாம்",
)
_ADVANCE_FEE_PATTERNS = (
    r"\b(?:pay|deposit|transfer)\b.{0,40}\b(?:registration|processing|activation|redelivery|re delivery|delivery|customs|clearance|release|verification|security|onboarding) (?:fee|charges?|amount)\b",
    r"\b(?:registration|processing|activation|redelivery|customs|clearance) (?:fee|charges?) (?:of )?(?:rs|inr|₹)",
)
_JOB_TASK_PATTERNS = (
    r"\b(?:work from home|part ?time job|online job|home based job)\b",
    r"\bearn (?:rs|inr|₹) ?[\d,]+ (?:daily|per day|a day|per hour|weekly)\b",
    r"\b(?:liking|like|rating|rate|review) (?:youtube )?(?:videos|posts|products|hotels|movies)\b",
    r"\btask[- ]based (?:job|work|income)\b",
)
_PRIZE_PATTERNS = (
    r"\byou (?:have )?won\b",
    r"\b(?:lottery|lucky draw|jackpot)\b",
    r"\bclaim your (?:prize|reward|cashback|gift)\b",
    r"\bcongratulations?\b.{0,60}\b(?:winner|won|selected|prize)\b",
    "इनाम",
    "लॉटरी",
    "பரிசு",
)
_UTILITY_PATTERNS = (
    r"\b(?:electricity|power|light|gas) (?:connection|supply|bill)\b.{0,60}\b(?:disconnect(?:ed|ion)?|cut|suspended)\b",
    r"\b(?:disconnect(?:ed|ion)?|cut)\b.{0,40}\b(?:tonight|today) at\b",
    "बिजली कनेक्शन",
    "மின் இணைப்பு துண்டிக்க",
)
_DIGITAL_ARREST_PATTERNS = (
    r"\bdigital arrest\b",
    r"\b(?:cbi|police|cyber ?cell|cyber crime|customs|narcotics|ncb|enforcement directorate|trai|court)\b.{0,80}\b(?:arrest|warrant|fir|illegal|drugs|money laundering|video call|skype|case (?:against|registered))\b",
    r"\b(?:arrest warrant|money laundering case)\b",
    r"\b(?:parcel|package|courier)\b.{0,60}\b(?:drugs|illegal items|passports|contraband)\b",
)


def _canonicalize_rule_text(text: str) -> str:
    """Undo common punctuation separators used to evade phrase matching."""
    dotted_letters = re.compile(r"\b(?:[a-z]\.){2,}[a-z]?\b")
    text = dotted_letters.sub(lambda match: match.group().replace(".", ""), text)
    text = re.sub(r"[.:\-]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _find_matches(text: str, patterns: Iterable[str]) -> list[str]:
    """Return the matched phrases (in rule-text form) for every pattern that hits."""
    found: list[str] = []
    for pattern in patterns:
        match = re.search(pattern, text)
        if match and match.group().strip():
            found.append(match.group().strip())
    return found


def _matches_any(text: str, patterns: Iterable[str]) -> bool:
    return bool(_find_matches(text, patterns))


def _mentioned_authorities(text: str) -> list[str]:
    return [term for term in _AUTHORITY_TERMS if re.search(rf"\b{re.escape(term)}\b", text)]


_SCAM_FAMILIES: tuple[tuple[str, tuple[str, ...], str], ...] = (
    (
        "digital_arrest_threat",
        _DIGITAL_ARREST_PATTERNS,
        "The message threatens police, CBI, customs or court action — a hallmark of "
        "\"digital arrest\" scams. Real agencies never demand money or video calls.",
    ),
    (
        "upi_pin_request",
        _UPI_PIN_PATTERNS,
        "You never need to enter a UPI PIN or scan a QR code to receive money.",
    ),
    (
        "gift_card_request",
        _GIFT_CARD_PATTERNS,
        "The message asks you to buy or send gift-card codes, a common untraceable payment trick.",
    ),
    (
        "advance_fee_request",
        _ADVANCE_FEE_PATTERNS,
        "The message asks for an upfront fee (registration, delivery, customs, processing) "
        "before you receive something.",
    ),
    (
        "kyc_update_scam",
        _KYC_PATTERNS,
        "The message pushes a KYC, PAN or Aadhaar update through a message or link; "
        "banks ask you to do this in their official app or branch.",
    ),
    (
        "job_task_scam",
        _JOB_TASK_PATTERNS,
        "The message promises easy income for simple online tasks, a common job/task scam pattern.",
    ),
    (
        "prize_lottery_scam",
        _PRIZE_PATTERNS,
        "The message claims you won a prize, lottery or reward you did not enter for.",
    ),
    (
        "utility_disconnection_threat",
        _UTILITY_PATTERNS,
        "The message threatens to cut your electricity or another utility to rush a payment.",
    ),
    (
        "secrecy_pressure",
        _SECRECY_PATTERNS,
        "The message asks you to keep it secret, which stops you from checking with others.",
    ),
)


def analyze_text(text: str) -> list[Indicator]:
    """Return one aggregated indicator per text evidence category.

    Each indicator carries the exact phrases that triggered it in ``evidence``.
    """
    indicators: list[Indicator] = []
    text = _canonicalize_rule_text(text)

    strong_urgency = _find_matches(text, _URGENCY_STRONG)
    urgency_words = _find_matches(text, _URGENCY_WORDS)
    regional_urgency = _find_matches(text, _REGIONAL_URGENCY)
    urgency_evidence = strong_urgency + urgency_words + regional_urgency
    has_urgency = bool(strong_urgency) or bool(regional_urgency) or len(urgency_words) > 1 or (
        len(urgency_words) == 1 and bool(_ACTION_CONTEXT.search(text))
    )
    credential_evidence = _find_matches(text, _CREDENTIAL_PATTERNS) + _find_matches(
        text, _REGIONAL_CREDENTIALS
    )
    financial_evidence = _find_matches(text, _FINANCIAL_PATTERNS)
    account_evidence = _find_matches(text, _ACCOUNT_THREAT_PATTERNS) + _find_matches(
        text, _REGIONAL_ACCOUNT_THREAT
    )

    if has_urgency:
        indicators.append(
            heuristic_indicator(
                "urgency_language",
                "The message pressures the recipient to take action quickly.",
                urgency_evidence,
            )
        )
    if credential_evidence:
        indicators.append(
            heuristic_indicator(
                "credential_harvesting",
                "The message asks for authentication credentials or verification information.",
                credential_evidence,
            )
        )
    if financial_evidence:
        indicators.append(
            heuristic_indicator(
                "financial_request",
                "The message requests sensitive payment or financial information.",
                financial_evidence,
            )
        )
    if account_evidence:
        indicators.append(
            heuristic_indicator(
                "account_threat",
                "The message uses an account warning or access threat to prompt action.",
                account_evidence,
            )
        )

    family_hits = False
    for indicator_type, patterns, explanation in _SCAM_FAMILIES:
        evidence = _find_matches(text, patterns)
        if evidence:
            family_hits = True
            indicators.append(heuristic_indicator(indicator_type, explanation, evidence))

    authorities = _mentioned_authorities(text)
    pressured = (
        has_urgency or credential_evidence or financial_evidence or account_evidence or family_hits
    )
    if authorities and pressured:
        displayed = ", ".join(authorities[:2])
        indicators.append(
            heuristic_indicator(
                "authority_impersonation",
                f"The message invokes {displayed} while requesting or pressuring action.",
                authorities[:3],
            )
        )

    return indicators
