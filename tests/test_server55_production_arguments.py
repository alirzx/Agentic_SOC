"""Verify the production configuration entry point only asks Docker to resolve input."""

import json
import os
from pathlib import Path
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]


def test_config_adds_tkg_overlays_before_private_runtime_override(tmp_path):
    config = tmp_path / "runtime.yaml"
    config.write_text("services: {}\n")
    env_file = tmp_path / "fixture.env"
    env_file.write_text("FIXTURE=1\n")
    capture = tmp_path / "docker-args.json"
    docker = tmp_path / "docker"
    docker.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "with open(os.environ['FIXTURE_CAPTURE'], 'w') as f:\n"
        "    json.dump(sys.argv[1:], f)\n"
        "print('{}')\n"
    )
    docker.chmod(0o755)
    result = subprocess.run(
        ["bash", "scripts/server55_soc_build.sh", "config"], cwd=ROOT, timeout=10,
        capture_output=True, text=True, env={
            **os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "SOC_COMPOSE_ENV": str(env_file),
            "SOC_RUNTIME_OVERRIDE": str(config), "SOC_TKG_OVERLAY": "private-ca", "FIXTURE_CAPTURE": str(capture),
        },
    )
    # Intentionally incomplete Docker fixture must fail validation without additional Docker calls.
    assert result.returncode != 0
    args = json.loads(capture.read_text())
    assert args[-3:] == ["config", "--format", "json"]
    assert args[args.index("-p") + 1] == "aisoc-demo"
    assert args[args.index("--profile") + 1] == "tkg-sync"
    assert args.index("infra/compose/privacy-ca.override.yml") < args.index("infra/compose/tkg-network.override.yml")
    assert args.index("infra/compose/tkg-ca.override.yml") < args.index(str(config))


@pytest.mark.parametrize("cross_repository", [False, True], ids=["soc_only", "cross_repository"])
def test_static_production_matrix(tmp_path, cross_repository):
    checkout = os.getenv("SOORIN_TKG_CHECKOUT")
    if cross_repository and not checkout:
        pytest.skip("requires an adjacent TKG checkout and Docker Compose config")
    env_file = tmp_path / "fixture.env"
    env_file.write_text("SYNTHETIC_FIXTURE=1\n")
    runtime = tmp_path / "runtime.yml"
    dlp = "\n".join(f"      {key}: '{value}'" for key, value in {
        "AISOC_LLM_PRIVACY_ENABLED": "1", "AISOC_LLM_PRIVACY_REQUIRED": "1", "AISOC_PRIVACY_BACKEND": "remote",
        "AISOC_PRIVACY_REMOTE_URL": "https://privacy-gateway:8443", "AISOC_PRIVACY_REMOTE_API_KEY": "fixture-only",
        "AISOC_AGENTS_TENANT_SIGNING_KEY": "fixture-only-signing-key-000000000000", "ENV": "production",
    }.items())
    runtime.write_text(f"services:\n  api:\n    environment:\n{dlp}\n  agents:\n    environment:\n{dlp}\n")
    exposed = tmp_path / "exposed.yml"
    exposed.write_text(runtime.read_text() + "  ingest-worker:\n    ports: ['0.0.0.0:18888:8080']\n")
    settings = {
        **os.environ, "SOC_COMPOSE_ENV": str(env_file), "SOC_RUNTIME_OVERRIDE": str(runtime),
        "AISOC_CREDENTIAL_KEY": "A"*43+"=", "AISOC_CREDENTIAL_KEY_ROTATION_FROM": "",
        "AISOC_BIND_ADDR": "127.0.0.1", "AISOC_PRIVACY_CA_BUNDLE_HOST": str(tmp_path / "fake-dlp-ca"),
        "AISOC_TKG_CA_FILE_HOST": str(tmp_path / "fake-tkg-ca"), "SOORIN_PROD_ENV_FILE": str(env_file),
        "SOORIN_DB_IMAGE": "example.invalid/postgres@sha256:" + "1" * 64,
        "SOORIN_IMAGE": "example.invalid/tkg@sha256:" + "2" * 64,
        "SOORIN_MODEL_IMAGE": "example.invalid/models@sha256:" + "3" * 64,
        "SOORIN_DB_OWNER_PASSWORD": "fixture-only", "SOORIN_DB_RUNTIME_PASSWORD": "fixture-only",
        "SOORIN_RUNTIME_DATABASE_URL": "postgresql://utopia_app:fixture@db/utopia",
        "SOORIN_MIGRATION_DATABASE_URL": "postgresql://utopia:fixture@db/utopia",
        "UTOPIA_JWT_SECRET": "fixture-only", "UTOPIA_SECRET_KEY": "fixture-only",
        "SOORIN_PUBLIC_ORIGIN": "https://fixture.invalid",
    }

    def check(command, cwd, extra, expected):
        result = subprocess.run(command, cwd=cwd, env={**settings, **extra}, capture_output=True, text=True, timeout=10)
        assert (result.returncode == 0) == expected, result.stderr[-1000:]
        assert "fixture-only" not in result.stdout

    soc = ["bash", "scripts/server55_soc_build.sh", "config"]
    tkg = ["bash", "scripts/server55_tkg_production.sh", "config"]
    check(soc, ROOT, {"SOC_TKG_OVERLAY": "off"}, True)
    check(soc, ROOT, {"SOC_TKG_OVERLAY": "on"}, True)
    check(soc, ROOT, {
        "SOC_TKG_OVERLAY": "private-ca", "AISOC_TKG_RECON_PROFILE": "deep_case", "AISOC_TKG_RECON_ENABLED": "true",
        "AISOC_TKG_RECONCILE_ENABLED": "true", "AISOC_TKG_RECONCILE_DATABASE_URL": "postgresql://reconcile:fixture@postgres/aisoc",
    }, True)
    check(soc, ROOT, {"SOC_TKG_OVERLAY": "on", "AISOC_TKG_RECONCILE_ENABLED": "true"}, False)
    check(soc, ROOT, {"SOC_RUNTIME_OVERRIDE": str(exposed)}, False)
    candidate = {"SOC_HERMES_OVERLAY":"on", "SOC_TKG_OVERLAY":"private-ca",
                 "SOC_ENGINE_KEY_FILE":str(tmp_path / "engine-key"),
                 "SOC_ENGINE_IMAGE":"example.invalid/engine@sha256:" + "4"*64}
    check(soc, ROOT, candidate, True)
    check(soc, ROOT, {**candidate, "AISOC_INVESTIGATION_WORKFLOW_TOKENS": "32000",
                      "AISOC_INVESTIGATION_FINALIZATION_TOKENS": "32000"}, False)
    for invalid in ("", "bad"):
        check(soc, ROOT, {**candidate, "AISOC_CREDENTIAL_KEY": invalid}, False)
    mismatch = tmp_path / "mismatch.yml"
    mismatch.write_text(runtime.read_text() + "      AISOC_CREDENTIAL_KEY: " + "B"*43 + "=\n")
    check(soc, ROOT, {**candidate,"SOC_RUNTIME_OVERRIDE":str(mismatch)}, False)
    check(soc, ROOT, {**candidate, "SOC_ENGINE_IMAGE":"example.invalid/engine:latest"}, False)
    leaked = tmp_path / "leaked.yml"
    leaked.write_text(runtime.read_text() + "  agent-engine:\n    networks: [privacy_gateway]\n")
    check(soc, ROOT, {**candidate, "SOC_RUNTIME_OVERRIDE":str(leaked)}, False)
    provision = {**candidate, "SOC_TKG_PROVISION_OVERLAY":"on",
                 "AISOC_TKG_PROVISION_WORKSPACE_ID":"00000000-0000-0000-0000-000000000001",
                 "AISOC_TKG_PROVISION_KEY_HOST":str(tmp_path/"fixture-provision-key"),
                 "AISOC_TKG_PROVISION_DATABASE_URL":"postgresql://provision:fixture@postgres/aisoc"}
    check(soc, ROOT, provision, True)
    active = {**provision, "AISOC_TKG_PROVISION_ENABLED": "true", "AISOC_TKG_ORIGIN_SERVER55": "https://soorin-tkg:1516"}
    check(soc, ROOT, active, True)
    login = {**provision, "AISOC_TKG_PROVISION_ENABLED": "true", "AISOC_TKG_PROVISION_AUTH_MODE": "login",
             "AISOC_TKG_PROVISION_ORIGIN": "https://tkg-tls"}
    check(soc, ROOT, login, False)
    login["AISOC_TKG_PROVISION_USER_ID"] = "00000000-0000-0000-0000-000000000002"
    check(soc, ROOT, login, True)
    check(soc, ROOT, {**login, "AISOC_TKG_PROVISION_ORIGIN": "http://tkg-tls"}, False)
    check(soc, ROOT, {**login, "AISOC_TKG_PROVISION_KEY_HOST": "/etc/aisoc/tkg"}, False)
    check(soc, ROOT, {**active, "AISOC_TKG_ORIGIN_SERVER55": "http://soorin-tkg:1516"}, False)
    check(soc, ROOT, {**active, "AISOC_TKG_PROVISION_KEY_HOST": "/etc/aisoc/tkg/reader/private"}, False)
    if not cross_repository:
        return
    check(tkg, checkout, {"SOORIN_SOC_INTEGRATION": "off"}, True)
    check(tkg, checkout, {"SOORIN_SOC_INTEGRATION": "on"}, True)
    check(tkg, checkout, {"SOORIN_IMAGE": "example.invalid/tkg:latest"}, False)
    check(["python3", "scripts/qualify_tkg_compose.py", "--tkg-checkout", checkout, "--runtime-override", str(runtime),
           "--soc-env", str(env_file), "--tkg-env", str(env_file), "--private-ca"], ROOT, {}, True)


def test_investigation_and_graph_settings_reach_the_owning_containers(tmp_path):
    bindings = '{"00000000-0000-4000-8000-000000000001":"00000000-0000-4000-8000-000000000002"}'
    env = tmp_path / "fixture.env"
    env.write_text(
        "AISOC_INVESTIGATION_DEADLINE_SECONDS=800\n"
        "AISOC_TKG_RECON_MAX_PLANNER_OUTPUT_TOKENS=1536\n"
        "AISOC_TKG_RECON_ASSESSMENT_INPUT_OVERHEAD_TOKENS=6000\n"
        "AISOC_INVESTIGATION_POLL_INTERVAL_MS=7000\n"
        "AISOC_LLM_MAX_RETRIES=1\n"
        "AISOC_TKG_GRAPH_ENABLED=true\n"
        "AISOC_TKG_GRAPH_PROOFS_ENABLED=true\n"
        f"AISOC_TKG_GRAPH_BINDINGS='{bindings}'\n"
        "AISOC_TKG_GRAPH_REFRESH_SECONDS=40\n"
    )
    result = subprocess.run(
        ["docker", "compose", "--env-file", str(env), "-f", "infra/compose/docker-compose.demo.yml",
         "-f", "infra/compose/tkg-network.override.yml", "config", "--format", "json"],
        cwd=ROOT, timeout=15, check=True, capture_output=True, text=True,
    )
    services = json.loads(result.stdout)["services"]
    agents = services["agents"]["environment"]
    assert agents["AISOC_INVESTIGATION_DEADLINE_SECONDS"] == "800"
    assert agents["AISOC_TKG_RECON_MAX_PLANNER_OUTPUT_TOKENS"] == "1536"
    assert agents["AISOC_TKG_RECON_ASSESSMENT_INPUT_OVERHEAD_TOKENS"] == "6000"
    assert agents["AISOC_LLM_MAX_RETRIES"] == "1"
    api = services["api"]["environment"]
    assert api["AISOC_INVESTIGATION_POLL_INTERVAL_MS"] == "7000"
    assert api["AISOC_TKG_GRAPH_ENABLED"] == "true"
    assert api["AISOC_TKG_GRAPH_PROOFS_ENABLED"] == "true"
    assert api["AISOC_TKG_GRAPH_BINDINGS"] == bindings
    assert api["AISOC_TKG_GRAPH_REFRESH_SECONDS"] == "40"
    assert all(not key.startswith("AISOC_TKG_GRAPH_") for key in services["web"]["environment"])
