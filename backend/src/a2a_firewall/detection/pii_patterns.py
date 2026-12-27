"""PII / PAN / PHI pattern detection helpers.

Reusable regex + validation utilities for detecting sensitive data in task
payloads. Used by compliance rule packs and available as standalone checks
for Layer 3 pattern matching.

Patterns covered:
  - Credit card numbers (Luhn-validated)
  - Aadhaar numbers (India; check digit, or named as such)
  - PAN (India)
  - SSN (US)
  - Email addresses
  - Phone numbers (international)
  - Medical record numbers / diagnosis codes (ICD-10, in a medical context)
  - IBAN numbers (check digits)

Messages between agents are full of numbers that are none of these: times, ids, hashes,
measurements. A number therefore only counts if it stands alone and either proves what it
is by its check digit or format, or the words before it say so.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any


@dataclass
class PIIMatch:
    """A single PII detection result.

    ``start``/``end`` are the character offsets of the match in the *source*
    text that was scanned, enabling span-accurate redaction/tokenization by
    downstream consumers. ``data_class`` is a coarse classification label used
    by the DLP engine (e.g. ``financial``, ``identity``, ``contact``).
    """

    pattern_type: str  # e.g. "credit_card", "aadhaar", "ssn"
    matched_text: str  # redacted form for logging
    confidence: float  # 0.0-1.0
    framework_tags: list[str]  # which compliance frameworks care about this
    start: int = -1  # char offset of the match in the scanned source
    end: int = -1  # char offset just past the match in the scanned source
    data_class: str = "sensitive"  # coarse DLP classification label


# Placeholder used when a given PII type is redacted inline.
PII_PLACEHOLDERS: dict[str, str] = {
    "credit_card": "[REDACTED:credit_card]",
    "ssn": "[REDACTED:ssn]",
    "aadhaar": "[REDACTED:aadhaar]",
    "iban": "[REDACTED:iban]",
    "email": "[REDACTED:email]",
    "phone": "[REDACTED:phone]",
    "indian_pan": "[REDACTED:indian_pan]",
    "medical_record_number": "[REDACTED:medical_record_number]",
    "icd10_code": "[REDACTED:icd10_code]",
}


# ---------------------------------------------------------------------------
# Luhn check for card number validation
# ---------------------------------------------------------------------------


def _luhn_check(number: str) -> bool:
    """Validate a numeric string using the Luhn algorithm."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 13:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_VERHOEFF_MULTIPLY = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_PERMUTE = [1, 5, 7, 6, 2, 8, 3, 0, 9, 4]


def _verhoeff_check(digits: str) -> bool:
    """Validate the check digit that every Aadhaar number ends with."""
    check = 0
    for position, digit in enumerate(reversed(digits)):
        value = int(digit)
        for _ in range(position % 8):
            value = _VERHOEFF_PERMUTE[value]
        check = _VERHOEFF_MULTIPLY[check][value]
    return check == 0


def _without_what_follows(iban: str) -> str:
    """Return the part whose check digits are right: words in capitals can follow an IBAN."""
    while len(plain := iban.replace(" ", "")) >= 15:
        turned = plain[4:] + plain[:4]
        if int("".join(str(int(char, 36)) for char in turned)) % 97 == 1:
            return iban
        iban = iban.rpartition(" ")[0]
    return ""


# ---------------------------------------------------------------------------
# Pattern definitions
# ---------------------------------------------------------------------------

# A line break or tab in a JSON text; an escaped backslash can stand before an n as well
_JSON_SPACE = re.compile(r"\\\\|\\[nrt]")

# Made of digits, but never personal data
_UUID_PATTERN = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.IGNORECASE)

# Around a number: not part of a longer word, number or decimal fraction
_ALONE = r"(?<!\w)(?<!\d\.)", r"(?!\w)(?!\.\d)"
# Around groups of digits: not part of a longer row of them
_NOT_IN_A_ROW = r"(?<!\d[ -])", r"(?![ -]\d)"


def _number(pattern: str, in_groups: bool = False) -> re.Pattern[str]:
    before, after = _ALONE
    if in_groups:
        before, after = before + _NOT_IN_A_ROW[0], after + _NOT_IN_A_ROW[1]
    return re.compile(f"{before}(?:{pattern}){after}")


# Credit card (13-19 digit numbers that pass Luhn)
_CARD_PATTERN = _number(
    r"4[0-9]{12}(?:[0-9]{3})?"  # Visa
    r"|5[1-5][0-9]{14}|2[2-7][0-9]{14}"  # Mastercard
    r"|3[47][0-9]{13}"  # Amex
    r"|6(?:011|5[0-9]{2})[0-9]{12}"  # Discover
    r"|(?:60|81|82)[0-9]{14}|508[0-9]{13}"  # RuPay
    r"|3(?:0[0-5]|[68][0-9])[0-9]{11}"  # Diners Club
    r"|(?:2131|1800|35\d{3})\d{11}"  # JCB
)

# Card number with separators (spaces or dashes)
_CARD_SEPARATED_PATTERN = _number(
    r"(?:[4-6]\d|2[2-7]|35|8[12])\d{2}([ -])\d{4}\1\d{4}\1\d{4}|3[47]\d{2}([ -])\d{6}\2\d{5}",
    in_groups=True,
)

# Aadhaar (India) — 12 digits, starting with 2-9
_AADHAAR_PATTERN = _number(r"[2-9]\d{3}([ -]?)\d{4}\1\d{4}", in_groups=True)
_AADHAAR_CONTEXT = re.compile(r"(?i)a+dhaa?r|uidai|\buid\b|आधार")

# US SSN, and any way to write one after a word that announces it, also as the name of a field
_SSN_PATTERN = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_SSN_IN_CONTEXT_PATTERN = _number(r"\d{3}([ -]?)\d{2}\1\d{4}", in_groups=True)
_SSN_CONTEXT = re.compile(
    r"(?i)(?:(?<![a-z])ssn|social.{0,2}security|(?<![a-z])itin)[^\d\n]{0,30}$"
)

# Email
_EMAIL_PATTERN = re.compile(
    r"(?<![a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,}\b"
)

# Phone numbers that can be recognised by their format alone
_PHONE_PATTERN = _number(
    r"\+\d{1,3}[ .-]?(?:\(\d{1,4}\)[ .-]?)?\d{1,5}(?:[ .-]?\d{2,5}){1,4}"  # +91 98765 43210
    r"|(?:1[ .-])?(?:\([2-9]\d{2}\) ?|[2-9]\d{2}[.-])\d{3}[ .-]\d{4}"  # (555) 234-5678
    r"|(?:0|91)?[6-9]\d{9}|0?[6-9]\d{4}[ -]\d{5}"  # India, mobile
)
_PHONE_WITH_AREA_PATTERN = _number(
    r"0\d{2,4}[ -]\d{6,8}|0\d{2,4}[ -]\d{3,4}[ -]\d{3,4}", in_groups=True
)
# Other numbers after a word that announces a phone number, also as the name of a field
_PHONE_IN_CONTEXT = re.compile(
    r"(?i)(?:(?<!i)phone|mobile|telefon|\bmob|\bph|\btel|whatsapp|\bfax|\bsms|msisdn"
    r"|\bcall(?: (?:me|us|him|her|them|back|at|on))*)"
    r"(?:[ _]?(?:no|num|number|nr|at|on|is)\b)*[\"'=:.#\s]{1,6}"
    r"(\+?\(?\d[\d .()-]{5,17}\d)(?!\w)(?!\.\d)"
)
# "order 9876543210" or "user_id": 9876543210
_NOT_A_PHONE = re.compile(
    r"(?i)(?:(?<![a-z])ids?|order|invoice|ticket|ref|reference|account|acct|txn|transaction"
    r"|sku|case|bill|amount|total|price|count|size|bytes|population|time|timestamp)[^\w+]{1,6}$"
)

# Medical record number (generic pattern)
_MRN_PATTERN = re.compile(r"\bMRN[\s:#-]*\d{6,12}\b", re.IGNORECASE)

# ICD-10 diagnosis code. "B12" or "G20" can be anything, so the text has to be a medical one
_ICD10_PATTERN = re.compile(r"(?<!vitamin )\b[A-TV-Z]\d{2}(?:\.\d{1,4})?(?!\w)(?!\.\d)")
_ICD10_CONTEXT = re.compile(
    r"(?i)\bicd|diagnos|\bdx\b|diseas|disorder|syndrome|patient|medical|clinical|symptom|hospital"
)

# IBAN (simplified)
_IBAN_PATTERN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[\dA-Z]{4}){2,7}(?: ?[\dA-Z]{1,3})?\b")

# Indian PAN (Permanent Account Number)
_INDIAN_PAN_PATTERN = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")


# ---------------------------------------------------------------------------
# Detection functions
# ---------------------------------------------------------------------------


def _announced(by: re.Pattern[str], text: str, start: int, within: int = 40) -> bool:
    """Whether the words before a match say what it is."""
    return by.search(text, max(0, start - within), start) is not None


def _redact(text: str, keep_chars: int = 4) -> str:
    """Redact a matched string, keeping only the last N characters."""
    if len(text) <= keep_chars:
        return "***"
    return "*" * (len(text) - keep_chars) + text[-keep_chars:]


def _is_test_card(number: str) -> bool:
    """Allow common test card numbers used in sandbox testing."""
    digits = "".join(d for d in number if d.isdigit())
    return digits in {
        "4111222233334444",
        "4000000000000000",
        "4242424242424242",
        "4111111111111111",
    }


def detect_credit_cards(text: str) -> list[PIIMatch]:
    """Detect credit card / PAN numbers with Luhn validation."""
    matches: list[PIIMatch] = []

    # Check unseparated card numbers
    for m in _CARD_PATTERN.finditer(text):
        card = m.group()
        if _luhn_check(card) or _is_test_card(card):
            matches.append(
                PIIMatch(
                    pattern_type="credit_card",
                    matched_text=_redact(card),
                    confidence=0.95,
                    framework_tags=["PCI-DSS", "RBI"],
                    start=m.start(),
                    end=m.end(),
                    data_class="financial",
                )
            )

    # Check separated card numbers
    for m in _CARD_SEPARATED_PATTERN.finditer(text):
        card = m.group().replace(" ", "").replace("-", "")
        if _luhn_check(card) or _is_test_card(card):
            matches.append(
                PIIMatch(
                    pattern_type="credit_card",
                    matched_text=_redact(card),
                    confidence=0.95,
                    framework_tags=["PCI-DSS", "RBI"],
                    start=m.start(),
                    end=m.end(),
                    data_class="financial",
                )
            )

    return matches


def detect_aadhaar(text: str) -> list[PIIMatch]:
    """Detect Indian Aadhaar numbers."""
    matches: list[PIIMatch] = []
    for m in _AADHAAR_PATTERN.finditer(text):
        num = re.sub(r"\D", "", m.group())
        if _verhoeff_check(num) or _announced(_AADHAAR_CONTEXT, text, m.start()):
            matches.append(
                PIIMatch(
                    pattern_type="aadhaar",
                    matched_text=_redact(num),
                    confidence=0.85,
                    framework_tags=["DPDP"],
                    start=m.start(),
                    end=m.end(),
                    data_class="identity",
                )
            )
    return matches


def detect_ssn(text: str) -> list[PIIMatch]:
    """Detect US Social Security Numbers."""
    spans = {m.span() for m in _SSN_PATTERN.finditer(text)}
    for m in _SSN_IN_CONTEXT_PATTERN.finditer(text):
        if _announced(_SSN_CONTEXT, text, m.start(), within=50):
            spans.add(m.span())
    return [
        PIIMatch(
            pattern_type="ssn",
            matched_text=_redact(text[start:end]),
            confidence=0.90,
            framework_tags=["HIPAA", "CCPA"],
            start=start,
            end=end,
            data_class="identity",
        )
        for start, end in sorted(spans)
    ]


def detect_email(text: str) -> list[PIIMatch]:
    """Detect email addresses."""
    return [
        PIIMatch(
            pattern_type="email",
            matched_text=_redact(m.group()),
            confidence=0.80,
            framework_tags=["DPDP", "GDPR", "CCPA"],
            start=m.start(),
            end=m.end(),
            data_class="contact",
        )
        for m in _EMAIL_PATTERN.finditer(text)
    ]


def _phone_spans(text: str) -> set[tuple[int, int]]:
    spans = {m.span(1) for m in _PHONE_IN_CONTEXT.finditer(text)}
    spans |= {m.span() for m in _PHONE_WITH_AREA_PATTERN.finditer(text)}
    for m in _PHONE_PATTERN.finditer(text):
        # 65000-72000 and 8000000000 are more likely amounts
        amount = re.fullmatch(r"\d{4}0[ -]\d{4}0|\d{5}0{5}", m.group())
        something_else = m.group().isdigit() and _NOT_A_PHONE.search(
            text, max(0, m.start() - 20), m.start()
        )
        if not amount and not something_else:
            spans.add(m.span())
    return spans


def detect_phone(text: str) -> list[PIIMatch]:
    """Detect phone numbers.

    Digit sequences that are Luhn-valid card numbers are excluded so a
    credit card is never double-reported as a phone (the card detector owns
    those spans).
    """
    matches: list[PIIMatch] = []
    end_of_last = 0
    for start, end in sorted(_phone_spans(text), key=lambda span: (span[0], -span[1])):
        number = text[start:end]
        digits = re.sub(r"\D", "", number)
        if start < end_of_last or not 7 <= len(digits) <= 15:
            continue
        if _looks_like_card(digits) and number[0] != "+":
            continue
        end_of_last = end
        matches.append(
            PIIMatch(
                pattern_type="phone",
                matched_text=_redact(number),
                confidence=0.70,
                framework_tags=["DPDP", "GDPR", "CCPA"],
                start=start,
                end=end,
                data_class="contact",
            )
        )
    return matches


def _looks_like_card(digits: str) -> bool:
    """Whether a digit run appears to be a credit/PAN card (Luhn-valid, 13-19)."""
    if not (13 <= len(digits) <= 19):
        return False
    return _luhn_check(digits)


def detect_medical_records(text: str) -> list[PIIMatch]:
    """Detect medical record numbers and ICD-10 codes."""
    matches: list[PIIMatch] = []
    for m in _MRN_PATTERN.finditer(text):
        matches.append(
            PIIMatch(
                pattern_type="medical_record_number",
                matched_text=_redact(m.group()),
                confidence=0.85,
                framework_tags=["HIPAA"],
                start=m.start(),
                end=m.end(),
                data_class="health",
            )
        )
    medical = _ICD10_CONTEXT.search(text) is not None
    for m in _ICD10_PATTERN.finditer(text) if medical else ():
        matches.append(
            PIIMatch(
                pattern_type="icd10_code",
                matched_text=m.group(),
                confidence=0.75,
                framework_tags=["HIPAA"],
                start=m.start(),
                end=m.end(),
                data_class="health",
            )
        )
    return matches


def detect_indian_pan(text: str) -> list[PIIMatch]:
    """Detect Indian PAN (Permanent Account Number)."""
    return [
        PIIMatch(
            pattern_type="indian_pan",
            matched_text=_redact(m.group()),
            confidence=0.85,
            framework_tags=["RBI", "DPDP"],
            start=m.start(),
            end=m.end(),
            data_class="identity",
        )
        for m in _INDIAN_PAN_PATTERN.finditer(text)
    ]


def detect_iban(text: str) -> list[PIIMatch]:
    """Detect IBAN numbers."""
    return [
        PIIMatch(
            pattern_type="iban",
            matched_text=_redact(iban),
            confidence=0.80,
            framework_tags=["PCI-DSS", "GDPR"],
            start=m.start(),
            end=m.start() + len(iban),
            data_class="financial",
        )
        for m in _IBAN_PATTERN.finditer(text)
        if (iban := _without_what_follows(m.group()))
    ]


# ---------------------------------------------------------------------------
# Aggregate scanner
# ---------------------------------------------------------------------------


def scan_all_pii(text: str) -> list[PIIMatch]:
    """Run all PII detectors and return combined results."""
    # None of this changes the positions in the text
    text = _UUID_PATTERN.sub(lambda m: "x" * len(m.group()), text).replace("\u00a0", " ")
    text = _JSON_SPACE.sub(lambda m: m[0] if m[0] == "\\\\" else "  ", text)
    results: list[PIIMatch] = []
    results.extend(detect_credit_cards(text))
    results.extend(detect_aadhaar(text))
    results.extend(detect_ssn(text))
    results.extend(detect_email(text))
    results.extend(detect_phone(text))
    results.extend(detect_medical_records(text))
    results.extend(detect_indian_pan(text))
    results.extend(detect_iban(text))
    return results


def scan_for_framework(text: str, framework: str) -> list[PIIMatch]:
    """Scan for PII patterns relevant to a specific compliance framework."""
    all_matches = scan_all_pii(text)
    return [m for m in all_matches if framework in m.framework_tags]


def pii_matches_to_violations(
    matches: list[PIIMatch],
    framework_tag: str | None = None,
) -> list[dict[str, Any]]:
    """Convert PII matches into violation dicts for the detection pipeline.

    One for each type of data, however often a message contains it.
    """
    violations: list[dict[str, Any]] = []
    count = Counter(m.pattern_type for m in matches)
    for m in {m.pattern_type: m for m in reversed(matches)}.values():
        violations.append(
            {
                "layer": "rule",
                "violation_type": f"pii_exposure_{m.pattern_type}",
                "severity": "high" if m.confidence >= 0.85 else "medium",
                "details": {
                    "pattern_type": m.pattern_type,
                    "count": count[m.pattern_type],
                    "matched_text_redacted": m.matched_text,
                    "confidence": m.confidence,
                    "framework_tags": m.framework_tags,
                    "framework_tag": framework_tag,
                    "data_class": m.data_class,
                    "span": [m.start, m.end],
                },
            }
        )
    return violations
