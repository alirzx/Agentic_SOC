"""Fixed synthetic evaluation only. Never accepts an alert or an external provider."""

import os
from pathlib import Path
from typing import Any
from uuid import UUID

from app.llm.prompt_registry import default_registry
from app.privacy.context import privacy_backend_name, privacy_context, production_environment
from app.runtime.contracts import AgentContext, AgentResult
from app.runtime.engine.backend import NativeRuntimeBackend, RuntimeBackend, RuntimeError, selected_backend
from app.runtime.engine.contract import ExecutionMode, ExecutionRequest, ExecutionResult, Message
from app.runtime.engine.hermes import FIXTURE_TENANT, HermesRuntimeBackend
from app.runtime.llm_agents.triage import run_llm_triage
from app.runtime.tools import SocToolRegistry


async def evaluate_fixture(*, native_fixture_factory: Any = None) -> tuple[ExecutionResult, AgentResult]:
    if os.getenv("AISOC_ENV") != "test" or production_environment() or privacy_backend_name() != "local":
        raise RuntimeError("denied")
    backend: RuntimeBackend
    if selected_backend() == "hermes":
        backend = HermesRuntimeBackend(os.getenv("SOC_ENGINE_URL", "http://127.0.0.1:8097"), Path(os.environ["SOC_ENGINE_KEY_FILE"]))
    elif native_fixture_factory is not None:
        backend = NativeRuntimeBackend(factory=native_fixture_factory)
    else:
        raise RuntimeError("native_fixture_required")
    context = AgentContext(
        incident_id="synthetic",
        tenant_id=FIXTURE_TENANT,
        objective="Synthetic login on endpoint01.corp.synthetic.test",
        metadata={"shadow_mode": True},
    )
    prompt = default_registry().get("summary.system")
    with privacy_context(context.tenant_id) as session:
        if not session:
            raise RuntimeError("privacy_required")
        summary = await backend.execute(
            ExecutionRequest(
                agent="summary",
                agent_version=prompt.version,
                correlation_id=UUID(context.correlation_id),
                role="summary",
                mode=ExecutionMode.SINGLE,
                profile="soc-single-pass",
                messages=(Message(role="system", content=prompt.text), Message(role="user", content=context.objective)),
            )
        )
        triage = await run_llm_triage(context, SocToolRegistry(), evaluation_backend=backend)
    return summary, triage
