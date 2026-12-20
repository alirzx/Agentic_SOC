"""In-process progress records for asynchronous merge assessments."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID, uuid4


@dataclass
class AssessmentJob:
    id: str
    tenant_id: UUID
    left_case_id: UUID
    right_case_id: UUID
    state: str = "queued"
    stage: str = "precheck"
    result: dict[str, Any] | None = None
    error: str | None = None
    started: float = field(default_factory=time.monotonic)
    elapsed_ms: int = 0

    def touch(self, **values: Any) -> None:
        for key, value in values.items():
            setattr(self, key, value)

    def snapshot(self) -> dict[str, Any]:
        if self.state in {"queued", "running"}:
            self.elapsed_ms = int((time.monotonic() - self.started) * 1000)
        return {
            "job_id": self.id,
            "state": self.state,
            "stage": self.stage,
            "left_case_id": str(self.left_case_id),
            "right_case_id": str(self.right_case_id),
            "elapsed_ms": self.elapsed_ms,
            "result": self.result,
            "error": self.error,
        }


_JOBS: dict[str, AssessmentJob] = {}
_KEEP = 30


def start(*, tenant_id: UUID, left_case_id: UUID, right_case_id: UUID) -> AssessmentJob:
    if len(_JOBS) >= _KEEP:
        for key in list(_JOBS)[: len(_JOBS) - _KEEP + 1]:
            _JOBS.pop(key, None)
    job = AssessmentJob(
        id=str(uuid4()),
        tenant_id=tenant_id,
        left_case_id=left_case_id,
        right_case_id=right_case_id,
    )
    _JOBS[job.id] = job
    return job


def get(job_id: str, *, tenant_id: UUID) -> AssessmentJob | None:
    job = _JOBS.get(job_id)
    if job is None or job.tenant_id != tenant_id:
        return None
    return job


def finish(job: AssessmentJob, result: dict[str, Any]) -> None:
    job.touch(state="done", stage="done", result=result)
    job.elapsed_ms = int((time.monotonic() - job.started) * 1000)


def fail(job: AssessmentJob, error: str) -> None:
    job.touch(state="failed", stage="done", error=error)
    job.elapsed_ms = int((time.monotonic() - job.started) * 1000)
