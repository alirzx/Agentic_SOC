"""Read rendered Compose JSON on stdin. Never echo interpolated environment data."""

import argparse
import json
import re
import sys


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def verify(config, development=False):
    services = config["services"]
    engine = services["agent-engine"]
    if not development:
        require(re.fullmatch(r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}", engine["image"]), "require a reviewed image digest")
    members = {k for k, v in services.items() if "engine_eval" in v.get("networks", {})}
    require(members == {"api", "agents", "agent-engine"}, "unexpected engine peers")
    require(config["networks"]["engine_eval"].get("internal") and set(engine["networks"]) == {"engine_eval"}, "engine network")
    require(
        not any(engine.get(k) for k in ("ports", "volumes", "privileged", "cap_add", "devices", "build", "network_mode")),
        "engine isolation",
    )
    require(engine["user"] == "10001:10001" and engine["read_only"] and engine["pull_policy"] == "never", "engine identity")
    require("ALL" in engine["cap_drop"] and "no-new-privileges:true" in engine["security_opt"], "engine privileges")
    require({v.split(":")[0] for v in engine["tmpfs"]} == {"/tmp", "/opt/data"}, "engine scratch space")
    require([s["source"] for s in engine["secrets"]] == ["engine_key"], "engine mounts")
    env = engine["environment"]
    require(set(env) == {"SOC_ENGINE_CONCURRENCY", "SOC_ENGINE_KEY_FILE", "SOC_ENGINE_BIND", "CUDA_VISIBLE_DEVICES"}, "engine environment")
    require(env["SOC_ENGINE_KEY_FILE"] == "/run/secrets/engine_key" and env["SOC_ENGINE_BIND"] == "0.0.0.0", "engine listener")
    for name in ("api", "agents"):
        consumer = services[name]
        settings = consumer["environment"]
        require(not settings.get("AISOC_RUNTIME_LOCAL_MODEL"), "host-only local model configured in Compose")
        require(settings["AISOC_RUNTIME_URL"] == "http://agent-engine:8097", "internal URL")
        require(settings["AISOC_RUNTIME_KEY_FILE"] == env["SOC_ENGINE_KEY_FILE"], "key path")
        require(any(s["source"] == "engine_key" for s in consumer["secrets"]), "missing key")
        if not development:
            require({"aisoc", "privacy_gateway"} <= set(consumer["networks"]), "missing application network")
            require(settings["AISOC_RUNTIME_BACKEND"] == "native" and settings["AISOC_RUNTIME_HERMES_ENABLED"] == "false", "keep native")
            require(not json.loads(settings.get("AISOC_RUNTIME_ROUTES") or "{}"), "unset evaluation routes")
            require(not json.loads(settings.get("AISOC_RUNTIME_ROLES") or "{}"), "unset evaluation roles")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--development", action="store_true", help="permit local tags and isolated test mappings")
    verify(json.load(sys.stdin), parser.parse_args().development)
    print("Compose isolation checks passed")
