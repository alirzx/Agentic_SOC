"""One reservation book shared by all child tasks of an investigation."""

import json
from dataclasses import dataclass
from time import monotonic
from uuid import uuid4

from app.core.cost_telemetry import _extract_token_usage


@dataclass
class WorkflowBudget:
    limit: int
    calls: int
    reserve: int
    used: int = 0
    admitted: int = 0
    uncertain: bool = False

    def check(self, llm, messages, kwargs, profile):
        # No await between checking capacity and charging it. Count the projected
        # bytes conservatively, including role framing and provider options.
        output = getattr(llm, "max_tokens", None)
        if not output or llm.max_retries or self.uncertain:
            raise RuntimeError("workflow_admission_denied")
        options = {k: v for k, v in kwargs.items() if k != "config"}
        estimate = output + 128 + len(json.dumps(options).encode())
        for message in messages:
            value = message if isinstance(message, dict) else message.content
            estimate += 16 + len(json.dumps(value, ensure_ascii=False).encode())
        final = profile in {"report", "persian"}
        remaining = 0 if profile == "persian" else (self.reserve // 2 if final else self.reserve)
        if self.used + estimate + remaining > self.limit or self.admitted + (1 if profile == "persian" else 2 if final else 3) > self.calls:
            raise RuntimeError("workflow_budget_exhausted")
        return estimate

    async def invoke(self, llm, messages, kwargs, profile, tracker, *, attempt_id=None):
        estimate = self.check(llm, messages, kwargs, profile)
        self.used += estimate
        self.admitted += 1
        start = monotonic()
        status = "unknown_completion"
        actual = None
        try:
            result = await llm.ainvoke(messages, **kwargs)
            prompt, completion, reported, _ = _extract_token_usage(result)
            reported = reported and prompt + completion > 0
            if reported:
                actual = prompt + completion
                self.used += actual - estimate
            status = "reported" if reported else "reserved_unknown"
            if reported and actual > estimate:
                status = "reported_over_reservation"
            return result
        finally:
            if status == "unknown_completion":
                self.uncertain = True
                from app.runtime.engine.operational import workflow_uncertainty
                marker = workflow_uncertainty.get()
                if marker is not None:
                    marker["uncertain"] = True
            tracker.attempts.append(
                {
                    "attempt": str(attempt_id or uuid4()),
                    "profile": profile,
                    "status": status,
                    "backend": "hermes" if getattr(llm, "_soc_workspace", None) else "native",
                    "latency_ms": round((monotonic() - start) * 1000),
                    "reserved": estimate,
                    "actual": actual,
                }
            )
