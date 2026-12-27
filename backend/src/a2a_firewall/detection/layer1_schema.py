"""Layer 1: does the payload have the shape that was registered for its kind of task?

Schemas come from customers. Checking one never contacts another server, and it is
given up when it takes too long.
"""

from __future__ import annotations

import asyncio
import functools
import json
import time
from collections.abc import Callable, Iterator
from contextvars import ContextVar
from typing import Any

import jsonschema
from jsonschema import _keywords, _legacy_keywords, _utils
from referencing import Registry
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.db.models import TaskSchema
from a2a_firewall.detection.customer_patterns import MAX_SECONDS, compile_pattern

MAX_SCHEMA_CHARS = 100_000
MAX_CHECK_SECONDS = 0.5

Keyword = Callable[[Any, Any, Any, Any], Iterator[jsonschema.ValidationError] | None]

_give_up_at: ContextVar[float] = ContextVar("give_up_at", default=float("inf"))


def _time_left() -> float:
    left = _give_up_at.get() - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


class _LimitedPatterns:
    """What jsonschema uses of ``re``, but a slow pattern is given up."""

    @staticmethod
    def search(pattern: str, text: str) -> Any:
        return compile_pattern(pattern).search(text, timeout=min(_time_left(), MAX_SECONDS))


# There is no setting for this, and jsonschema uses patterns in more than one keyword
for _module in (_keywords, _legacy_keywords, _utils):
    _module.re = _LimitedPatterns


def _unique_items(
    validator: Any, wanted: Any, instance: Any, schema: Any
) -> Iterator[jsonschema.ValidationError]:
    """Like jsonschema's own, which compares every pair of items."""
    if wanted and validator.is_type(instance, "array"):
        different = {json.dumps(item, sort_keys=True) for item in instance}
        if len(different) < len(instance):
            yield jsonschema.ValidationError("Has non-unique elements")


def _limited(keyword: Keyword) -> Keyword:
    def check(validator: Any, value: Any, instance: Any, schema: Any) -> Iterator[Any]:
        _time_left()
        yield from keyword(validator, value, instance, schema) or ()

    return check


@functools.cache
def _limited_draft(draft: Any) -> Any:
    keywords = {**draft.VALIDATORS, "uniqueItems": _unique_items}
    return jsonschema.validators.extend(
        draft, {name: _limited(keyword) for name, keyword in keywords.items()}
    )


def _draft(schema: dict[str, Any]) -> Any:
    return jsonschema.validators.validator_for(schema, default=jsonschema.Draft202012Validator)


def _problem(schema: dict[str, Any], payload: Any) -> str | None:
    """What is wrong with the payload, or None."""
    _give_up_at.set(time.monotonic() + MAX_CHECK_SECONDS)
    try:
        # An empty registry: a reference to another document is an error, not a download
        checker = _limited_draft(_draft(schema))(schema, registry=Registry())
        error = jsonschema.exceptions.best_match(checker.iter_errors(payload))
        return str(error.message) if error else None
    except TimeoutError:
        return "Checking the payload against the registered schema takes too long"
    except Exception as exc:
        return f"The registered schema cannot be used: {type(exc).__name__}: {exc}"


def _texts(node: Any, key: str) -> Iterator[str]:
    """Every text under this key, anywhere in the schema. Of an object, the names in it."""
    if isinstance(node, dict):
        if isinstance(node.get(key), str):
            yield node[key]
        elif isinstance(node.get(key), dict):
            yield from node[key]
        node = list(node.values())
    if isinstance(node, list):
        for item in node:
            yield from _texts(item, key)


def schema_problem(schema: dict[str, Any]) -> str | None:
    """Why a schema cannot be registered, or None."""
    if len(json.dumps(schema)) > MAX_SCHEMA_CHARS:
        return f"The schema is longer than {MAX_SCHEMA_CHARS} characters"
    try:
        _draft(schema).check_schema(schema)
        for key in ("pattern", "patternProperties"):
            for pattern in _texts(schema, key):
                compile_pattern(pattern)
    except jsonschema.SchemaError as exc:
        return f"This is not a valid JSON schema: {exc.message[:300]}"
    except ValueError as exc:
        return str(exc)
    except Exception as exc:  # such as one that is nested too deeply
        return f"This schema cannot be used: {type(exc).__name__}"
    own = set(_texts(schema, "$id"))
    for reference in _texts(schema, "$ref"):
        document = reference.split("#")[0]
        if "://" in document and document not in own and "://json-schema.org/" not in document:
            return f"The schema refers to '{reference[:200]}'. It has to contain everything itself"
    return None


async def validate_schema(
    request_data: dict[str, Any], workspace: Any, db: AsyncSession
) -> dict[str, Any]:
    result = await db.execute(
        select(TaskSchema.json_schema)
        .where(
            TaskSchema.workspace_id == workspace.id,
            TaskSchema.task_type == request_data.get("task_type"),
            TaskSchema.version == request_data.get("schema_version", "v1"),
            TaskSchema.is_active.is_(True),
        )
        .order_by(TaskSchema.created_at.desc())
        .limit(1)
    )
    schema = result.scalar_one_or_none()
    if schema is None:
        return {"violations": []}  # no schema registered = pass through
    # In a thread, so that a long check does not hold up everybody else
    problem = await asyncio.to_thread(_problem, schema, request_data["payload"])
    if problem is None:
        return {"violations": []}
    return {
        "violations": [
            {
                "layer": "schema",
                "violation_type": "schema_validation_failed",
                "severity": "high",
                "details": {"message": problem[:500]},
            }
        ]
    }
