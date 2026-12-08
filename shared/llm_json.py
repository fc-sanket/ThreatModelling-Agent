"""
shared/llm_json.py
==================

Helpers for parsing JSON out of model responses that may carry markdown
fences, a preamble, or trailing prose after a valid JSON value.

Structured outputs (`output_config.format`) remove the need for this on the
happy path, but a tool-calling loop still returns free text on its final
turn, and a model that hits `max_tokens` mid-object produces something only
a tolerant parser can salvage. These helpers are the fallback.
"""

from __future__ import annotations

import json
from typing import Any, Tuple


def strip_markdown_fences(raw: str) -> str:
    """Remove a leading ``` / ```json fence when present."""
    text = (raw or "").strip()
    if not text.startswith("```"):
        return text
    lines = text.splitlines()
    if lines and lines[0].startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    return "\n".join(lines).strip()


def extract_first_json_value(raw: str) -> Tuple[Any, str]:
    """Parse the first JSON value in `raw`, ignoring trailing junk.

    Returns (value, remainder). Raises json.JSONDecodeError if nothing
    decodable is present.
    """
    text = strip_markdown_fences(raw)
    decoder = json.JSONDecoder()

    # Start at the earliest object/array opener so `[{"a":1}]` is not
    # mis-parsed as the inner object.
    candidates = [i for i in (text.find("{"), text.find("[")) if i >= 0]
    if candidates:
        idx = min(candidates)
        try:
            value, end = decoder.raw_decode(text, idx)
            return value, text[end:].strip()
        except json.JSONDecodeError:
            pass

    start = 0
    while start < len(text) and text[start].isspace():
        start += 1
    if start >= len(text):
        raise json.JSONDecodeError("Expecting value", text, 0)
    value, end = decoder.raw_decode(text, start)
    return value, text[end:].strip()


def extract_first_json_object(raw: str) -> dict:
    """Like extract_first_json_value, but require a JSON object root."""
    value, _ = extract_first_json_value(raw)
    if not isinstance(value, dict):
        raise json.JSONDecodeError("JSON root must be an object", raw or "", 0)
    return value


def extract_json_array(raw: str, key: str = "") -> list:
    """Pull a list out of a response that may be a bare array or an object
    wrapping one under `key`.

    Models asked for "a list of findings" return `[...]` about as often as
    `{"findings": [...]}`; accepting both avoids a retry that costs more
    than the branch.
    """
    value, _ = extract_first_json_value(raw)
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        if key and isinstance(value.get(key), list):
            return value[key]
        for v in value.values():
            if isinstance(v, list):
                return v
    return []
