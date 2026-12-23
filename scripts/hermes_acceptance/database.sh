# Source after defining a03compose in a disposable project.
tar -C services -cf - agents/tests/test_coordinator.py agents/tests/test_triage_lease.py \
    api/app/services/agents_tenant_auth.py api/scripts/provision_investigation_coordinator.sql |
    a03compose exec -T agents python -B -c '
import os, sys, tarfile, tempfile
from urllib.parse import urlparse
import pytest
dsn = os.environ["DATABASE_URL"].replace("postgresql+asyncpg:", "postgresql:")
assert urlparse(dsn).hostname == "db" and os.environ["AISOC_ENV"] == "test"
os.environ["TKG_TEST_CHAIN_DSN"] = dsn
with tempfile.TemporaryDirectory() as d:
    with tarfile.open(fileobj=sys.stdin.buffer,mode="r|") as t:
        t.extractall(d,filter="data")
    sys.exit(pytest.main(["-q", "-rs", "--tb=short", "-p", "no:cacheprovider", d+"/agents/tests"]))
'
