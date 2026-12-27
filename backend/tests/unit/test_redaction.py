"""Redacting a text hides all of the personal data and leaves the rest usable."""

from __future__ import annotations

import json

import pytest

from a2a_firewall.core.dlp_tokenizer import PIIOccurrence, collapse_spans, redact_spans
from a2a_firewall.core.response_inspector import ResponseInspector
from a2a_firewall.proxy.response_scanner import decode_body


def redact(text: str) -> str:
    redacted = ResponseInspector().inspect(text).redacted_text
    assert redacted is not None
    return redacted


@pytest.mark.parametrize("indent", [None, 2])
def test_json_stays_json(indent: int | None) -> None:
    answer = {
        "id": "chatcmpl-123",
        "created": 1767225600,
        "contact": {"phone": 9820012345, "card": 4539578763621486, "score": -0.25},
        "choices": [{"message": {"content": 'Say "hi" to\nann@example.com\t+91 98200 12345'}}],
        "usage": {"total_tokens": 21},
    }
    redacted = json.loads(redact(json.dumps(answer, indent=indent)))
    assert redacted["contact"] == {
        "phone": "[REDACTED:phone]",
        "card": "[REDACTED:credit_card]",
        "score": -0.25,
    }
    content = redacted["choices"][0]["message"]["content"]
    assert content == 'Say "hi" to\n[REDACTED:email]\t[REDACTED:phone]'
    for unchanged in ("id", "created", "usage"):
        assert redacted[unchanged] == answer[unchanged]


def test_a_text_that_only_looks_like_json() -> None:
    assert redact("[Note] card 4539578763621486") == "[Note] card [REDACTED:credit_card]"
    assert redact('{"card": 4539578763621486') == '{"card": [REDACTED:credit_card]'


def spans(text: str, *values: str) -> list[PIIOccurrence]:
    return [
        PIIOccurrence(value, text.index(value), text.index(value) + len(value), f"<{value}>")
        for value in values
    ]


def test_overlapping_finds_are_hidden_completely() -> None:
    text = "a 123456789 b"
    assert redact_spans(text, spans(text, "1234", "3456789")) == "a <3456789> b"
    assert redact_spans(text, spans(text, "123456789", "345")) == "a <123456789> b"
    assert [span.value for span in collapse_spans(spans(text, "6789", "1234567"))] == ["123456789"]
    # Next to each other is not overlapping
    assert redact_spans(text, spans(text, "1234", "56789")) == "a <1234><56789> b"


def test_a_body_is_read_and_written_without_loss() -> None:
    for body in ("naïve — ok".encode(), "caf\xe9".encode("latin-1"), bytes(range(256))):
        text, encoding = decode_body(body)
        assert text.encode(encoding) == body
