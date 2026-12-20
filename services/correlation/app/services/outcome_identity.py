"""Canonical outcome-field identity for exact and graph deduplication.

CONTRACT — read before adding markers or calling this on an alert row:

* ``status`` / ``status_code`` / ``http_status`` here mean *event* outcome
  fields (HTTP 200 vs 404, allowed vs blocked, granted_access, ...). They are
  material evidence and MUST keep splitting observations.
* The alert row's triage lifecycle column ``alerts.status`` (new, in_progress,
  resolved, ...) is NOT event outcome. Callers that pass an alert-row dict
  (``services/api/app/services/dedup/alert_identity.py``
  ``_MUTABLE_ROW_FIELDS`` / ``_outcome_discriminator``) MUST strip row-level
  mutable fields first. Feeding an unstripped row here, or adding row lifecycle
  keys, splits duplicates whenever an analyst changes status.
* Rule-catalog metadata ``status`` is already ignored by the path check in
  ``_is_rule_metadata_path`` / ``extract_outcome_discriminator``; keep that
  guard.
* Live examples, root cause and guard tests:
  ``docs/plans/REPORT-20261220-alerts-grouping-dedupe-fa.md``.
* Keep this file byte-identical in the three copies:
  ``services/api/app/_vendor/outcome_identity.py``,
  ``services/agents/app/core/outcome_identity.py``,
  ``services/correlation/app/services/outcome_identity.py``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

OUTCOME_FIELD_MARKERS = (
    "status",
    "status_code",
    "http_status",
    "http.status",
    "http_status_code",
    "response_status",
    "response_status_code",
    "responseStatus.code",
    "responseStatus.message",
    "responseStatus.reason",
    "responseStatus.status",
    "response_code",
    "responseStatus",
    "outcome",
    "outcome.result",
    "outcome.reason",
    "success",
    "success_dc",
    "successful",
    "succeeded",
    "has_successful_auth",
    "failure",
    "failures",
    "failed",
    "failed_dc",
    "failed_src",
    "failed_user",
    "failure_description",
    "failureReason",
    "status.failureReason",
    "status.additionalDetails",
    "result",
    "result_id",
    "resultDescription",
    "reply_code",
    "reply_code_id",
    "error",
    "errorCode",
    "errorCodes",
    "errorMessage",
    "errorMessages",
    "error_details",
    "error_types",
    "errors",
    "InlineResult",
    "InlineResultReason",
    "action",
    "action.name",
    "action_name",
    "actionlabel",
    "event_action",
    "vendor_action",
    "filter_action",
    "key_policy_action",
    "requestParameters.ruleAction",
    "http_method",
    "http.http_method",
    "verb",
    "operation",
    "reason",
    "phase",
    "decision",
    "verdict",
    "enabled",
    "disabled",
    "isAllowed",
    "isDenied",
    "rejected",
    "denied",
    "blocked",
    "allowed",
    "queryStatus",
    "validation_result",
    "compliance_status",
    "management_status",
    "ami_status",
    "userStatus",
    "isOutlier",
    "exit_code",
    "sha_disposition",
    "signatureStatus",
    "queryStatus",
    "queryResults",
    "old_status",
    "status_codes",
    "granted_access",
    "AccessReason",
    "has_write_execute",
    "mandatory_job_executed",
    "mandatory_step_executed",
    "unsuccessful",
    "Additional_Actions_String",
    "DisabledPlans",
    "EnabledPrivilegeList",
    "LogonError",
    "Permissions",
    "Reasons",
    "grantFullControl",
    "grantRead",
    "grantReadAcp",
    "grantWrite",
    "grantWriteAcp",
    "data.protoPayload.authorizationInfo{}.permission",
    "execution_count",
    "execution_type",
    "first_error",
    "last_error",
    "response_automation",
    "service_dll_signature_exists",
    "service_dll_signature_verified",
    "statuses",
    "unique_error_types",
    "unique_errors",
)

_NONE = {"", "none", "null", "n/a", "-", "unknown"}
_SUCCESS_WORDS = {
    "ok",
    "allowed",
    "allow",
    "success",
    "successful",
    "succeeded",
    "pass",
    "passed",
    "true",
    "200",
    "201",
    "202",
    "204",
}
_FAILURE_WORDS = {
    "failure",
    "failed",
    "deny",
    "denied",
    "blocked",
    "block",
    "rejected",
    "reject",
    "false",
    "error",
    "400",
    "401",
    "403",
    "404",
    "409",
    "429",
    "500",
    "502",
    "503",
    "504",
}

_PLACEHOLDER_PATH_SEGMENTS = frozenset({"rule", "detection", "metadata", "annotations"})


def _normalize_field_name(name: Any) -> str:
    text = str(name or "").strip().lower()
    text = text.replace("-", "_").replace(" ", "_").replace("{}", "")
    text = re.sub(r"[^a-z0-9_.]+", "_", text)
    text = re.sub(r"_+", "_", text)
    return text.strip("._")


def _compact_field_name(name: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", _normalize_field_name(name))


_MARKER_COMPACT_NAMES = frozenset(
    _compact_field_name(marker)
    for marker in OUTCOME_FIELD_MARKERS
)


def is_outcome_field_name(name: Any) -> bool:
    """Return whether a field name is safe to use as outcome identity."""
    normalized = _normalize_field_name(name)
    compact = _compact_field_name(normalized)
    if not compact:
        return False
    if compact in _MARKER_COMPACT_NAMES:
        return True

    suffixes = (
        "status",
        "statuscode",
        "httpstatus",
        "responsestatus",
        "responsecode",
        "result",
        "resultid",
        "outcome",
        "reason",
        "action",
        "eventaction",
        "vendoraction",
        "filteraction",
        "decision",
        "verdict",
        "phase",
        "success",
        "successful",
        "succeeded",
        "successes",
        "failure",
        "failures",
        "failed",
        "outlier",
        "executed",
        "reasons",
        "statuses",
        "errors",
        "exists",
        "verified",
        "unsuccessful",
        "denied",
        "blocked",
        "rejected",
        "allowed",
        "enabled",
        "disabled",
        "replycode",
        "replycodeid",
        "errorcode",
        "errormessage",
        "errormessages",
        "inlineresult",
        "inlineresultreason",
    )
    return compact.endswith(suffixes)


def _is_rule_metadata_path(path: tuple[str, ...]) -> bool:
    segments = {_normalize_field_name(part) for part in path}
    return bool(segments & _PLACEHOLDER_PATH_SEGMENTS)


def _normalize_outcome_value(value: Any, field_name: str) -> str:
    if isinstance(value, bool):
        return "success" if value else "failure"

    compact_field = _compact_field_name(field_name)

    if compact_field.endswith(("status", "statuscode", "httpstatus", "responsestatus", "responsecode", "replycode", "replycodeid", "errorcode", "code")):
        if isinstance(value, int):
            return f"status:{value}"
        text = str(value).strip().lower()
        if text and text not in _NONE:
            return f"status:{text.replace(' ', '_')[:64]}"

    if isinstance(value, int):
        if 200 <= value < 400:
            return "success"
        if 400 <= value < 600:
            return "failure"
        if compact_field and (
            compact_field.endswith(("success", "successful", "succeeded", "allowed", "enabled", "passed"))
        ):
            return "success" if value != 0 else "failure"
        if compact_field and (
            compact_field.endswith(("failure", "failed", "failures", "denied", "blocked", "rejected", "disabled", "error"))
        ):
            return "failure" if value != 0 else "success"
        if compact_field.endswith(("status", "statuscode", "httpstatus", "responsecode", "replycode", "replycodeid", "errorcode", "code")):
            return f"status:{value}"
        return str(value)

    text = str(value).strip().lower()
    if not text or text in _NONE:
        return ""

    if re.match(r"^[23]\d{2}$|^(2|3)xx$", text):
        return "success"
    if re.match(r"^[45]\d{2}$|^(4|5)xx$", text):
        return "failure"

    if text in _SUCCESS_WORDS:
        return "success"
    if text in _FAILURE_WORDS:
        return "failure"

    if text in {"0", "false"}:
        if compact_field and compact_field.endswith(("failure", "failed", "failures", "denied", "blocked", "rejected", "disabled", "error")):
            return "success"
        return "failure" if compact_field.endswith(("success", "successful", "succeeded", "allowed", "enabled", "passed")) else text.replace(" ", "_")[:64]

    if text in {"1", "true"}:
        if compact_field and compact_field.endswith(("failure", "failed", "failures", "denied", "blocked", "rejected", "disabled", "error")):
            return "failure"
        if compact_field.endswith(("success", "successful", "succeeded", "allowed", "enabled", "passed")):
            return "success"

    return text.replace(" ", "_")[:64]


def _values_from_field(field_name: str, value: Any) -> list[str]:
    if isinstance(value, Mapping):
        nested: list[Any] = []
        for nested_value in value.values():
            if isinstance(nested_value, Mapping):
                nested.extend(_scalar_values(nested_value))
            elif isinstance(nested_value, (Sequence, set, frozenset)) and not isinstance(nested_value, (str, bytes, bytearray)):
                nested.extend(nested_value)
            else:
                nested.append(nested_value)
        values = nested
    elif isinstance(value, (list, tuple, set, frozenset)):
        values = list(value)
    else:
        values = [value]

    normalized: list[str] = []
    for item in values:
        normalized_value = _normalize_outcome_value(item, field_name)
        if normalized_value:
            normalized.append(normalized_value)
    return normalized


def _scalar_values(value: Mapping[str, Any]) -> list[Any]:
    found: list[Any] = []
    for child in value.values():
        if isinstance(child, Mapping):
            found.extend(_scalar_values(child))
        elif isinstance(child, (Sequence, set, frozenset)) and not isinstance(child, (str, bytes, bytearray)):
            found.extend(child)
        else:
            found.append(child)
    return found


def extract_outcome_discriminator(obj: Any) -> str:
    """Extract a stable, bounded outcome discriminator from an alert payload."""
    found: list[str] = []

    def visit(value: Any, path: tuple[str, ...] = ()) -> None:
        if isinstance(value, Mapping):
            for key, child in value.items():
                leaf = _normalize_field_name(key)
                full_path = ".".join((*path, leaf)) if leaf else ""
                if leaf:
                    rule_metadata = _is_rule_metadata_path((*path, leaf))
                    matched = is_outcome_field_name(full_path) or is_outcome_field_name(leaf)
                    if matched and not (rule_metadata and leaf == "status"):
                        found.extend(_values_from_field(full_path or leaf, child))
                if isinstance(child, Mapping):
                    visit(child, (*path, leaf))
                elif isinstance(child, (list, tuple, set, frozenset)):
                    visit(child, (*path, leaf))
        elif isinstance(value, (list, tuple, set, frozenset)):
            for item in value:
                visit(item, path)

    visit(obj)
    return "|".join(sorted(set(found))[:3])


__all__ = [
    "OUTCOME_FIELD_MARKERS",
    "extract_outcome_discriminator",
    "is_outcome_field_name",
]
