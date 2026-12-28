"""Recon-only admission accounting at the protected model boundary."""

import json
from decimal import Decimal
from functools import partial

from app.core.cost_telemetry import estimated_charge, model_token_prices


class ModelBudgetStop(RuntimeError):
    pass


class ModelBudget:
    def __init__(self, limits):
        self.limits = limits
        self.tokens = 0
        self._cost = Decimal(0)
        self.admitted_tokens = 0
        self.reported_tokens = 0
        self.reported_input_tokens = 0
        self.reported_output_tokens = 0
        self._reported_cost = Decimal(0)
        self.reported_calls = 0
        self.provider_calls = 0

    @property
    def estimated_cost(self):
        return float(self._cost)

    @property
    def reported_cost(self):
        return float(self._reported_cost) if self.reported_calls else None

    def guard(self, *, final):
        return partial(self.admit, final=final)

    def admit(self, model, messages, *, final):
        limits = self.limits
        # Separate actual usage from the conservative byte-based preflight.
        target = 26000 if getattr(limits, "profile", "standard") == "deep_case" else 16000
        if not final and self.reported_tokens + limits.assessment_tokens >= target:
            raise ModelBudgetStop("model_token_budget")
        prices = model_token_prices(model, (limits.unknown_input_usd_per_1k, limits.unknown_output_usd_per_1k))
        if prices is None:
            raise ModelBudgetStop("model_price_unavailable")
        # This includes privacy aliases and schema text at the provider boundary.
        input_tokens = 128 + sum(
            16 + len(json.dumps(message.content, ensure_ascii=False).encode("utf-8"))
            for message in messages
        )
        output_tokens = limits.assessment_tokens if final else limits.max_planner_output_tokens
        reserve_input = 0 if final else limits.assessment_reserved_input
        reserve_output = 0 if final else limits.assessment_tokens
        usd = estimated_charge(prices, input_tokens, output_tokens)
        reserve_usd = estimated_charge(prices, reserve_input, reserve_output)
        if self.provider_calls + (1 if final else 2) > limits.max_llm_calls:
            raise ModelBudgetStop("llm_budget")
        if self.tokens + input_tokens + output_tokens + reserve_input + reserve_output > limits.max_model_tokens:
            raise ModelBudgetStop("model_token_budget")
        if self._cost + usd + reserve_usd > Decimal(str(limits.max_cost_usd)):
            raise ModelBudgetStop("cost_budget")
        self.tokens += input_tokens + output_tokens
        self.admitted_tokens += input_tokens + output_tokens
        self._cost += usd
        self.provider_calls += 1

        reconciled = False

        def reconcile(result):
            nonlocal reconciled
            usage = getattr(result, "usage_metadata", None)
            if reconciled or not isinstance(usage, dict):
                return
            prompt, completion = usage.get("input_tokens"), usage.get("output_tokens")
            if any(type(n) is not int or n < 0 for n in (prompt, completion)):
                return
            actual = prompt + completion
            total = usage.get("total_tokens", actual)
            if type(total) is not int or total != actual:
                return
            # Reasoning and cached subtotals are already included in these totals.
            reconciled = True
            self.reported_calls += 1
            self.reported_tokens += actual
            self.reported_input_tokens += prompt
            self.reported_output_tokens += completion
            self._reported_cost += estimated_charge(prices, prompt, completion)
            self.tokens += actual - input_tokens - output_tokens
            self._cost += estimated_charge(prices, prompt, completion) - usd

        return reconcile
