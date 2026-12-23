"""Model descriptor for SOC evaluation. It has no direct provider method."""

from dataclasses import dataclass
from uuid import UUID

from langchain_core.messages import AIMessage

from app.privacy.gateway import PRIVACY_SYSTEM_GUIDANCE

from .dispatch import ExecutionError, Run, current
from .v2 import PROFILES, Options


@dataclass
class Binding:
    run: Run
    profile: str
    model: str
    options: Options
    timeout: float
    last_turn: UUID | None = None

    @property
    def model_name(self):
        return self.model

    def validate(self, gateway, messages, *, repair=False):
        if self.profile in {"planner", "assessment"}:
            from app.integrations.tkg.tools import active

            session = active.get()
            if session and str(session.workspace) != self.run.workspace:
                raise ExecutionError("workspace_mismatch")
        if (
            self.run is not current.get()
            or not gateway
            or gateway.tenant_id != self.run.workspace
            or messages[0]["content"] != PRIVACY_SYSTEM_GUIDANCE
        ):
            raise ExecutionError("invalid_binding")
        if repair and self.last_turn is None:
            raise ExecutionError("missing_turn")

    async def protected(self, gateway, messages, *, repair=False, retry_of=None):
        result = await self.run.execute(
            gateway.tenant_id,
            self.profile,
            messages,
            self.options,
            timeout=self.timeout,
            retry_of=retry_of,
            repair_of=self.last_turn if repair else None,
        )
        self.last_turn = result.turn_id
        usage = result.usage
        response = AIMessage(content=result.text, response_metadata={"finish_reason": "stop"})
        if usage.input_tokens is not None and usage.output_tokens is not None:
            total = usage.input_tokens + usage.output_tokens
            response.usage_metadata = {"input_tokens": usage.input_tokens, "output_tokens": usage.output_tokens, "total_tokens": total}
            response.response_metadata["token_usage"] = {
                "prompt_tokens": usage.input_tokens,
                "completion_tokens": usage.output_tokens,
                "total_tokens": total,
            }
        return response


def bind(run, profile, role, model, temperature, max_tokens, timeout, kwargs):
    if (
        profile not in PROFILES
        or PROFILES[profile].role != role
        or kwargs.keys() - {"max_retries", "timeout"}
        or kwargs.get("max_retries", 0) != 0
    ):
        raise ExecutionError("unsupported_invocation")
    return Binding(run, profile, model, Options(temperature=temperature, max_tokens=max_tokens), kwargs.get("timeout", timeout))
