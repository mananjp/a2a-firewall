"""What counts as personal data, and what only looks like it."""

from __future__ import annotations

import hashlib
import json
import random
import time
import uuid
from collections.abc import Callable

import pytest

from a2a_firewall.detection.pii_patterns import (
    _VERHOEFF_MULTIPLY,
    _verhoeff_check,
    pii_matches_to_violations,
    scan_all_pii,
)


def _found(text: str) -> list[tuple[str, str]]:
    return [(m.pattern_type, text[m.start : m.end]) for m in scan_all_pii(text)]


ORDINARY: dict[str, Callable[[random.Random], str]] = {
    "time": lambda r: f'{{"created": {1_500_000_000 + r.randrange(490_000_000)}}}',
    "time with fraction": lambda r: f"t={1_500_000_000 + r.randrange(490_000_000)}.{r.randrange(10**6)}",
    "time in ms": lambda r: f"at {(1_500_000_000 + r.randrange(490_000_000)) * 1000 + r.randrange(1000)}",
    "date": lambda r: f"on 20{r.randrange(100):02}-{r.randrange(1, 13):02}-{r.randrange(1, 29):02} 10:30",
    "score": lambda r: f'{{"score": {r.random()}}}',
    "embedding": lambda r: json.dumps([r.uniform(-1, 1) for _ in range(50)]),
    "uuid": lambda r: f"task {uuid.UUID(int=r.getrandbits(128))}",
    "id without dashes": lambda r: f"trace {r.getrandbits(128):032x}",
    "hash": lambda r: hashlib.sha256(r.randbytes(8)).hexdigest(),
    "commit": lambda r: f"fixed in {r.getrandbits(36):09x}{r.choice('abcdef')}",
    "order": lambda r: f"order {r.randrange(10**9, 10**10)} was shipped",
    "id in a field": lambda r: f'{{"customer_id": {r.randrange(10**9, 10**10)}}}',
    "nine digits": lambda r: f"number {r.randrange(10**8, 10**9)}",
    "years": lambda r: f"from {2000 + r.randrange(25)} 2025 2026 2027 on",
    "table": lambda r: "\n".join(f"{r.randrange(2000, 9999)} {r.randrange(2000, 9999)}" for _ in range(5)),
    "amounts": lambda r: f"between {r.randrange(6000, 9999)}0-{r.randrange(6000, 9999)}0 rupees",
    "address": lambda r: ".".join(str(r.randrange(256)) for _ in range(4)),
    "coordinates": lambda r: f"{r.uniform(-90, 90):.7f}, {r.uniform(-180, 180):.7f}",
    "version": lambda r: f"v{r.randrange(30)}.{r.randrange(30)}.{r.randrange(30000)}.{r.randrange(3000)}",
}  # fmt: skip


@pytest.mark.parametrize("kind", ORDINARY)
def test_ordinary_data_is_not_personal(kind: str) -> None:
    numbers = random.Random(kind)
    for text in (ORDINARY[kind](numbers) for _ in range(500)):
        assert _found(text) == [], text


@pytest.mark.parametrize(
    "text",
    [
        "Vitamin B12, the G20 summit, seat A12 and an F16",
        "A patient asked about vitamin B12",
        "INV2026010112345678ABCD",
        "The iPhone 15 2023 1234567",
        "8000000000 people",
        '{"order_ids": [1234567890], "call_id": 6224782090, "phone_id": 123456789}',
        "GB82 WEST 1234 5698 7654 33",  # wrong check digits
    ],
)
def test_what_only_looks_like_personal_data(text: str) -> None:
    assert _found(text) == []


@pytest.mark.parametrize(
    ("text", "kind", "value"),
    [
        ("Call +91 98765 43210 now", "phone", "+91 98765 43210"),
        ("Rajesh 9876543210", "phone", "9876543210"),
        ("Rajesh, 98765 43210.", "phone", "98765 43210"),
        ("Mob.09876543210", "phone", "09876543210"),
        ("WhatsApp 919876543210", "phone", "919876543210"),
        ("office 022-12345678", "phone", "022-12345678"),
        ("+442071234567", "phone", "+442071234567"),
        ("London 020 7946 0958", "phone", "020 7946 0958"),
        ("+49 1512 3456789", "phone", "+49 1512 3456789"),
        ("(555) 234-5678", "phone", "(555) 234-5678"),
        ("1-800-555-0199", "phone", "1-800-555-0199"),
        ("555.234.5678", "phone", "555.234.5678"),
        ('{"phone": "604028385"}', "phone", "604028385"),
        ('{"phoneNumber": 5552345678}', "phone", "5552345678"),
        ("Telefon: 711 1234567", "phone", "711 1234567"),
        ("call me at 5552345678", "phone", "5552345678"),
        ("card 4111 1111 1111 1111", "credit_card", "4111 1111 1111 1111"),
        ("4111\u00a01111\u00a01111\u00a01111", "credit_card", "4111\u00a01111\u00a01111\u00a01111"),
        ("4532-0151-1283-0366", "credit_card", "4532-0151-1283-0366"),
        ("5555555555554444", "credit_card", "5555555555554444"),
        ("3782 822463 10005", "credit_card", "3782 822463 10005"),
        ("RuPay 6074000000000008", "credit_card", "6074000000000008"),
        ("2341 2341 2346", "aadhaar", "2341 2341 2346"),
        ("234123412346", "aadhaar", "234123412346"),
        ("Aadhaar no. 9999-8888-7777", "aadhaar", "9999-8888-7777"),
        ("SSN 123-45-6789", "ssn", "123-45-6789"),
        ("Alice Smith, SSN: 999-88-7777, order 123456789", "ssn", "999-88-7777"),
        ('{"customer_ssn": "123456789"}', "ssn", "123456789"),
        ("Social Security number of the patient: 123 45 6789", "ssn", "123 45 6789"),
        ("mail ann.b@example.co.in", "email", "ann.b@example.co.in"),
        ("PAN ABCDE1234F", "indian_pan", "ABCDE1234F"),
        ("MRN-984719", "medical_record_number", "MRN-984719"),
        ("The patient has E11.9", "icd10_code", "E11.9"),
        ("ICD-10: F32", "icd10_code", "F32"),
        ("DE89 3704 0044 0532 0130 00 THEN", "iban", "DE89 3704 0044 0532 0130 00"),
        ("pay BE68 5390 0754 7034 NOW", "iban", "BE68 5390 0754 7034"),
        ("GB82WEST12345698765432", "iban", "GB82WEST12345698765432"),
    ],
)
def test_personal_data_is_found_once_and_exactly(text: str, kind: str, value: str) -> None:
    assert _found(text) == [(kind, value)]


def test_the_check_digit_catches_every_typo() -> None:
    assert all(sorted(row) == list(range(10)) for row in _VERHOEFF_MULTIPLY)
    right = "234123412346"
    assert _verhoeff_check(right)
    for i in range(12):
        for digit in set("0123456789") - {right[i]}:
            assert not _verhoeff_check(right[:i] + digit + right[i + 1 :])
        swapped = right[:i] + right[i : i + 2][::-1] + right[i + 2 :]
        assert _verhoeff_check(swapped) == (swapped == right)


def test_one_violation_for_each_kind_of_data() -> None:
    people = " ".join(f"p{i}@example.com" for i in range(300)) + " and 123-45-6789"
    violations = pii_matches_to_violations(scan_all_pii(people))
    counts = {v["violation_type"]: v["details"]["count"] for v in violations}
    assert counts == {"pii_exposure_email": 300, "pii_exposure_ssn": 1}


@pytest.mark.parametrize(
    "piece",
    ["1", "+1", "1 ", "9876543210 ", "+12345 ", "phone ", "A12 ", "0.1", "DE89 ", "a@", "a@1."],
)
def test_long_texts_are_scanned_quickly(piece: str) -> None:
    started = time.monotonic()
    scan_all_pii(piece * (100_000 // len(piece)))
    assert time.monotonic() - started < 2
