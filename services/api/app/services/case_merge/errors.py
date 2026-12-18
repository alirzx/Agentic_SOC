"""Stable error contract for case merge and split operations."""

from __future__ import annotations

from typing import Any


class CaseOperationError(RuntimeError):
    """A user-correctable operation error with an HTTP response code."""

    def __init__(
        self,
        code: str,
        detail: str,
        *,
        status_code: int = 409,
        context: dict[str, Any] | None = None,
    ) -> None:
        message = f"{code}: {detail}" if detail else code
        super().__init__(message)
        self.code = code
        self.detail = detail
        self.status_code = status_code
        self.context = context or {}

    def response_detail(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"error": self.code, "reason": self.detail}
        if self.context:
            payload.update(self.context)
        return payload
