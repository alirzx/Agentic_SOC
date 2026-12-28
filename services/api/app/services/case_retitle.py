"""Rewrite untouched graph-engine case titles into analyst-facing names."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Sequence

_HASH_VALUE = re.compile(r"^[a-fA-F0-9]{32,64}$")


def short_rule_name(name: str) -> str:
    text = str(name or "").strip()
    text = re.sub(r"^ESCU\s*-\s*", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\s*-\s*Rule$", "", text, flags=re.IGNORECASE)
    text = re.sub(r"^Soorin-Endpoint-", "", text, flags=re.IGNORECASE)
    text = re.sub(r"^Endpoint\s*-\s*Soorin\s*-\s*", "", text, flags=re.IGNORECASE)
    return text[:90].strip(" -")


def _is_username_dump(value: str) -> bool:
    tokens = [part for part in value.split() if part]
    return len(tokens) >= 3 or len(value) > 48


def _collapse_hosts(values: Sequence[str]) -> list[str]:
    chosen: dict[str, str] = {}
    order: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text or text in {"[]", "[, ]", "{}", "null"} or _is_username_dump(text):
            continue
        key = text.lower().split(".", 1)[0]
        previous = chosen.get(key)
        if previous is None:
            chosen[key] = text
            order.append(key)
        elif "." in text and "." not in previous:
            chosen[key] = text
    return [chosen[key] for key in order]


def engine_generated_title(title: str | None) -> bool:
    text = str(title or "").strip()
    return text.startswith(
        ("Correlated security activity", "Correlated campaign ", "Suspected ")
    ) or " involving " in text


def build_live_case_title(
    *,
    alert_titles: Iterable[str],
    hosts: Iterable[str] = (),
    ips: Iterable[str] = (),
    users: Iterable[str] = (),
    hashes: Iterable[str] = (),
) -> str | None:
    counts = Counter(str(title).strip() for title in alert_titles if str(title).strip())
    if not counts:
        return None
    rule = short_rule_name(counts.most_common(1)[0][0])
    entities = _collapse_hosts([*hosts, *ips])
    if not entities:
        for user in users:
            text = str(user or "").strip()
            if text and not _is_username_dump(text):
                entities.append(text)
                break
    if not entities:
        for digest in hashes:
            text = str(digest or "").strip()
            if _HASH_VALUE.match(text):
                entities.append(f"{text[:12]}…")
                break
    if not rule:
        return None
    if entities:
        return f"{rule} on {', '.join(entities[:3])}"[:500]
    return rule[:500]
