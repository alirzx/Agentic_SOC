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
