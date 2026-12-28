import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from app.security.credential_vault import CredentialVault
from app.services import llm_resolver
from cryptography.fernet import Fernet


@pytest.mark.parametrize("service", ["agents", "connectors"])
def test_api_ciphertext_rotation(service):
    path = Path(__file__).resolve().parents[2] / service / "app/security/credential_vault.py"
    spec = importlib.util.spec_from_file_location(service + "_reader", path)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    old, new = Fernet.generate_key(), Fernet.generate_key()
    ciphertext = CredentialVault(old).encrypt("synthetic")
    assert reader.CredentialVault(new, [old]).decrypt(ciphertext) == "synthetic"
    with pytest.raises(reader.CredentialVaultError):
        reader.CredentialVault(new).decrypt(ciphertext)


@pytest.mark.parametrize(
    ("key", "token"),
    [("invalid-key-é", "vault:v1:abc"), (Fernet.generate_key().decode(), "vault:v1:é")],
)
def test_invalid_vault_material_disables_tenant_key(monkeypatch, key, token):
    from app.security import credential_vault as vault_module

    monkeypatch.setattr(vault_module.settings, "AISOC_CREDENTIAL_KEY", key)
    monkeypatch.setattr(vault_module.settings, "AISOC_CREDENTIAL_KEY_ROTATION_FROM", "")
    vault_module.reset_vault_for_tests()
    try:
        assert llm_resolver._decrypt_vault_token(token, uuid4()) is None
    finally:
        vault_module.reset_vault_for_tests()


@pytest.mark.asyncio
async def test_status_survives_invalid_vault_key(monkeypatch):
    from app.api.v1.endpoints import llm_status
    from app.security import credential_vault as vault_module

    for var in ("OPENAI_API_KEY", "LLM_API_KEY", "OPENAI_BASE_URL", "LLM_BASE_URL", "OPENAI_MODEL", "LLM_MODEL", "AISOC_LLM_MODEL"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(vault_module.settings, "AISOC_CREDENTIAL_KEY", "invalid-key-é")
    monkeypatch.setattr(vault_module.settings, "AISOC_CREDENTIAL_KEY_ROTATION_FROM", "")
    vault_module.reset_vault_for_tests()
    row = SimpleNamespace(enabled=True, base_url=None, model=None, api_key_vault="vault:v1:abc")
    result = Mock()
    result.scalar_one_or_none.return_value = row
    try:
        status = await llm_status.tenant_llm_status(
            SimpleNamespace(execute=AsyncMock(return_value=result)), uuid4()
        )
        assert status["key_set"] is False
    finally:
        vault_module.reset_vault_for_tests()


@pytest.mark.asyncio
@pytest.mark.parametrize("token", [None, "vault:v1:invalid"])
async def test_platform_key_cannot_follow_tenant_url(monkeypatch, token):
    monkeypatch.setattr(llm_resolver, "_env_baseline", lambda: ("https://platform.invalid", "test", "synthetic"))
    monkeypatch.setattr(llm_resolver, "_decrypt_vault_token", lambda *_: None)
    row = SimpleNamespace(base_url="https://tenant.invalid", model="test", api_key_vault=token)
    result = Mock()
    result.scalar_one_or_none.return_value = row
    config = await llm_resolver.resolve_llm_config(SimpleNamespace(execute=AsyncMock(return_value=result)), uuid4())
    assert not config.allowed and config.api_key is None
