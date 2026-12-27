"""Replaces the parts of a text in which a detector found personal data."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass


@dataclass
class PIIOccurrence:
    """A sensitive value located in a source string at a known span."""

    value: str
    start: int
    end: int
    placeholder: str | None = None


def collapse_spans(occurrences: Iterable[PIIOccurrence]) -> list[PIIOccurrence]:
    """Merge overlapping spans, such as a phone number found within a card number.

    The merged span has the placeholder of the widest one.
    """
    merged: list[PIIOccurrence] = []
    for occ in sorted(occurrences, key=lambda o: (o.start, -o.end)):
        last = merged[-1] if merged else None
        if last is None or occ.start >= last.end:
            merged.append(occ)
        elif occ.end > last.end:
            widest = max(last, occ, key=lambda o: o.end - o.start)
            value = last.value + occ.value[last.end - occ.start :]
            merged[-1] = PIIOccurrence(value, last.start, occ.end, widest.placeholder)
    return merged


def redact_spans(text: str, spans: Iterable[PIIOccurrence], placeholder: str = "[REDACTED]") -> str:
    """Replace every given span with ``placeholder`` (or per-occurrence one)."""
    return replace_spans(text, spans, lambda occ: occ.placeholder or placeholder)


def replace_spans(
    text: str, occurrences: Iterable[PIIOccurrence], replacement: Callable[[PIIOccurrence], str]
) -> str:
    """Replace every span by what ``replacement`` returns for it.

    In a JSON text, a number becomes a string, so that the text stays JSON.
    """
    spans = collapse_spans(occurrences)
    numbers = _numbers_in_json(text) if spans else []
    out: list[str] = []
    cursor = 0
    for occ in spans:
        start, end, new = occ.start, occ.end, replacement(occ)
        while numbers and numbers[-1][1] <= start:
            numbers.pop()
        if numbers and numbers[-1][0] < end:
            start, end = numbers[-1]
            new = f'"{new}"'
        out += text[cursor:start], new
        cursor = end
    return "".join(out) + text[cursor:]


_JSON_STRING_OR_NUMBER = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|-?\d[\d.eE+-]*')


def _numbers_in_json(text: str) -> list[tuple[int, int]]:
    """Where the numbers of a JSON text are, the last one first. Empty for other texts."""
    if text.lstrip()[:1] not in ("{", "["):
        return []
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return []
    found = _JSON_STRING_OR_NUMBER.finditer(text)
    return [match.span() for match in found if match[0][0] != '"'][::-1]
