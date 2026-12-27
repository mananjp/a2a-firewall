"""Regular expressions that customers supply, in schemas and threat indicators.

A badly written one can take hours on a short text, or all of the server's memory before
it is even used. Here it is given up, or refused.
"""

from __future__ import annotations

import re
from re import _constants, _parser  # type: ignore[attr-defined]
from typing import Any

import regex

MAX_SECONDS = 0.05  # to search one text
MAX_PARTS = 20_000  # of one pattern. A part takes up to 270 bytes.
_MAX_KEPT_PARTS = 200_000

_REPEATS = (_constants.MAX_REPEAT, _constants.MIN_REPEAT, _constants.POSSESSIVE_REPEAT)
# With this flag, "a{1 000 000}" is a repeat too
_VERBOSE = re.compile(r"\(\?[a-zA-Z]*x")

_kept: dict[tuple[str, int], tuple[Any, int]] = {}


def _count_parts(node: Any) -> int:
    """How many parts ``regex`` makes of a parsed pattern.

    It copies a part for each time that it has to occur, and nested ones multiply.
    """
    if isinstance(node, tuple) and node[0] in _REPEATS:
        low, high, repeated = node[1]
        copies: int = low + (low < high)
        return copies * _count_parts(repeated)
    if isinstance(node, (tuple, list, _parser.SubPattern)):
        return sum(map(_count_parts, node))
    return 1


def compile_pattern(pattern: str, flags: int = 0) -> Any:
    """For ``.search(text, timeout=...)``. ValueError if the pattern cannot be used."""
    if found := _kept.get((pattern, flags)):
        return found[0]
    try:
        parts = _count_parts(_parser.parse(pattern))
        if parts > MAX_PARTS or _VERBOSE.search(pattern):
            raise ValueError(f"The pattern '{pattern[:100]}' is too complicated")
        compiled = regex.compile(pattern, flags, cache_pattern=False)
    except (re.error, regex.error, RecursionError, OverflowError) as exc:
        raise ValueError(f"'{pattern[:100]}' is not a valid pattern") from exc
    if parts + sum(size for _, size in list(_kept.values())) > _MAX_KEPT_PARTS:
        _kept.clear()
    _kept[pattern, flags] = compiled, parts
    return compiled
