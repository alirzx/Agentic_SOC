"""Validate investigator output before optional defaults can mask a failed turn."""

import json


def assessment(response, text, collections):
    metadata = getattr(response, "response_metadata", None) or {}
    if metadata.get("finish_reason") not in (None, "stop"):
        raise ValueError("incomplete response")
    if not isinstance(text, str):
        raise ValueError("missing structured response")
    text = text.strip()
    if text.startswith("```") and text.endswith("```"):
        text = text[3:-3].removeprefix("json").strip()
    result = json.loads(text)
    if (
        not isinstance(result, dict)
        or not isinstance(result.get("summary"), str)
        or not result["summary"].strip()
        or any(not isinstance(result.get(key, []), list) for key in collections)
    ):
        raise ValueError("invalid assessment")
    return result
