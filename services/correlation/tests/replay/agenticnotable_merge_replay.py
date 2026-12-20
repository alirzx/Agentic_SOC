from __future__ import annotations

from default_tenant_quality_replay import replay_default_tenant


if __name__ == "__main__":
    for result in replay_default_tenant():
        if result["expected_eligibility"] == "hold":
            assert result["eligible"] is False or result["pair"] == "synthetic-host-process"
