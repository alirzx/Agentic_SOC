"""Small fixed-field audit record shared by the separate SOC and engine processes."""

import json
import logging
import time
from datetime import UTC, datetime

logger = logging.getLogger("soc.execution")


def emit(service, state, *, identity=None, backend="hermes", started=None, error=None, usage=None, model=None, retries=None):
    """Callers supply validated identities and static categories only."""
    severity = "warning" if error else "info"
    data = {
        "timestamp": datetime.now(UTC).isoformat(),
        "severity": severity,
        "service": service,
        "component": "runtime",
        "backend": backend,
        "model": model,
        "retry_count": retries,
        "status": state,
        "duration_ms": round((time.monotonic() - started) * 1000, 2) if started is not None else None,
        "error": error,
        "usage": usage.model_dump() if usage is not None else None,
    }
    if identity is not None:
        for field in ("profile", "run_id", "turn_id", "attempt_id", "correlation_id"):
            value = getattr(identity, field, None)
            if value is not None:
                data[field] = str(value)
    logger.log(logging.WARNING if error else logging.INFO, "%s", json.dumps(data, separators=(",", ":")))
