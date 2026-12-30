"""Bounded workspace reconciliation. Runs only with dedicated provisioning credentials."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import tempfile
import time
from pathlib import Path
from uuid import UUID

import asyncpg
import httpx

from app.services.tkg.binding import BindingError, tls_context
from app.services.tkg.provision_auth import Failure, category, configured_session, login_body
from app.services.tkg.shutdown import sleep_or_stop, worker_shutdown

log = logging.getLogger(__name__)
INSTANCE = "server55"


REMOTE_CONFLICT_CODES = frozenset(
    {
        "workspace_ownership_conflict",
        "legacy_ownership_conflict",
        "legacy_authority_conflict",
        "kb_visibility_conflict",
        "kb_ontology_conflict",
    }
)


class Conflict(Exception):
    pass


def read_secret(path: Path) -> str:
    if path.is_symlink() or path.parent.is_symlink():
        raise BindingError("invalid_credential_path")
    with path.open(encoding="ascii") as handle:
        token = handle.read(4097).strip()
    if not token or not token.isprintable() or any(c.isspace() for c in token) or len(token) > 4096:
        raise BindingError("invalid_credential")
    return token


def publish(path: Path, token: str) -> None:
    """Atomic replacement on the secret volume, including persistence across restart."""
    if (
        not isinstance(token, str)
        or not token
        or not token.isprintable()
        or not token.isascii()
        or any(c.isspace() for c in token)
        or len(token) > 4096
    ):
        raise BindingError("invalid_credential")
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    if path.parent.is_symlink() or path.is_symlink():
        raise BindingError("invalid_credential_path")
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            # The dedicated volume is shared with the matching read-only container group.
            os.fchmod(handle.fileno(), 0o640)
            handle.write(token)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


async def read_response(response, limit):
    payload = bytearray()
    async for chunk in response.aiter_bytes():
        if len(payload) + len(chunk) > limit:
            raise ValueError("response_limit")
        payload.extend(chunk)
    return json.loads(payload) if payload else None


class Provisioner:
    def __init__(self, http, workspace: UUID, key_file: Path, secrets: Path):
        self.http = http
        self.workspace = workspace
        self.key_file = key_file
        self.secrets = secrets
        self.session = configured_session(self)
        self.login = os.getenv("AISOC_TKG_PROVISION_AUTH_MODE") == "login"

    async def request(self, method, path, body=None, token=None):
        admin = token is None
        if admin:
            token = await self.session.acquire() if self.login else read_secret(self.key_file)
            if not self.login and self.session.principal:
                await self.session.verify(token)
        try:
            return await self.send(method, path, body, token, provisioning=True)
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            if admin and status == 401 and token == self.session.token:
                self.session.token = None
                self.session.retry = time.monotonic() + 60
                self.session.reason = "authentication_unavailable"
            raise

    async def send(self, method, path, body, token, *, provisioning=False):
        headers = {"Authorization": "Bearer " + token} if token else {}
        request = self.http.build_request(method, "/api/v1" + path, json=body, headers=headers)
        request.headers.pop("cookie", None)
        response = await self.http.send(request, stream=True, follow_redirects=False)
        self.http.cookies.clear()
        try:
            if provisioning and response.status_code == 404:
                raise Conflict("remote_not_found")
            if provisioning and response.status_code == 409:
                code = "remote_conflict"
                if response.headers.get("content-encoding", "identity") == "identity":
                    try:
                        async with asyncio.timeout(1):
                            data = await read_response(response, 4096)
                        candidate = data.get("code") if isinstance(data, dict) else None
                        if isinstance(candidate, str) and candidate in REMOTE_CONFLICT_CODES:
                            code = candidate
                    except (TimeoutError, ValueError, httpx.HTTPError):
                        pass
                raise Conflict(code)
            response.raise_for_status()
            return await read_response(response, 1024 * 1024)

        finally:
            await response.aclose()

    def secret(self, role, tenant, binding):
        return self.secrets / role / str(tenant) / str(binding)

    async def credential(self, tenant, kb, binding, role, scope):
        path = self.secret(role, tenant, binding)

        async def verify(token):
            data = await self.request("GET", f"/kbs/{kb}/soc/credential", token=token)
            if UUID(data["kb_id"]) != kb or data["scope"] != scope:
                raise Conflict("credential_scope_mismatch")

        try:
            token = read_secret(path)
        except FileNotFoundError:
            token = None
        except (BindingError, UnicodeError):
            raise Failure("invalid_credential") from None
        if token:
            try:
                await verify(token)
                return token
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 401:
                    raise
        data = await self.request(
            "POST",
            "/me/tokens",
            {
                "name": f"soc-{role}-{binding}",
                "scope": scope,
                "kb_ids": [str(kb)],
                "expires_in_days": 90,
            },
        )
        info = data["info"]
        if info["kb_ids"] != [str(kb)] or info["scope"] != scope or not info["expires_at"]:
            raise Conflict("issued_scope_mismatch")
        token = data["token"]
        await verify(token)
        publish(path, token)
        return token

    async def reader(self, tenant, kb, binding):
        return await self.credential(tenant, kb, binding, "reader", "read")

    async def diagnostics(self, tenant, kb, binding):
        return await self.credential(tenant, kb, binding, "diagnostics", "receipt_status")

    async def reconcile(self, conn, tenant, name):
        owners = await conn.fetch("SELECT * FROM workspace_tkg_kbs WHERE tenant_id=$1", tenant)
        if len(owners) > 1 or (owners and (not owners[0]["canonical"] or owners[0]["instance"] != INSTANCE)):
            raise Conflict("ambiguous_local_ownership")
        owner = owners[0] if owners else None
        body = {"name": name.strip()[:64]}
        if owner:
            legacy = await conn.fetchrow("SELECT * FROM workspace_tkg_bindings WHERE tenant_id=$1 AND id=$2", tenant, owner["id"])
            if legacy:
                body["existing"] = {key: str(legacy[key]) for key in ("kb_id", "source_id", "source_system", "source_instance")}
                body["existing"]["tenant_id"] = owner["tkg_tenant"]
                if legacy["connector_id"]:
                    body["existing"]["connector_id"] = str(legacy["connector_id"])
        result = await self.request("PUT", f"/workspaces/{self.workspace}/soc/kbs/{tenant}", body)
        if UUID(result["workspace_id"]) != tenant:
            raise Conflict("remote_workspace_mismatch")
        kb = UUID(result["kb_id"])
        tkg_tenant = result["tenant_id"]
        if not owner and tkg_tenant != str(tenant):
            raise Conflict("remote_tenant_mismatch")
        if owner and (owner["kb_id"] != kb or owner["tkg_tenant"] != tkg_tenant):
            raise Conflict("remote_kb_mismatch")
        if not owner:
            owner = await conn.fetchrow(
                """INSERT INTO workspace_tkg_kbs(id,tenant_id,instance,kb_id,tkg_tenant)
                VALUES($3,$1,$2,$3,$4) RETURNING *""",
                tenant,
                INSTANCE,
                kb,
                tkg_tenant,
            )
        reader = await self.reader(tenant, kb, owner["id"])
        diagnostics = await self.diagnostics(tenant, kb, owner["id"])
        # A rotated PAT may span multiple refresh pages. Fence readiness
        # on the exact pair validated above, including after a worker crash.
        generation = hashlib.sha256(f"{reader}\n{diagnostics}".encode("ascii")).digest()
        # One bounded connector page per reconciliation. Existing legacy source IDs are retained.
        connectors = await conn.fetch(
            """SELECT c.id FROM connectors c
            WHERE c.tenant_id=$1 AND c.connector_type='splunk' AND c.is_enabled
              AND NOT EXISTS(SELECT 1 FROM workspace_tkg_bindings b WHERE
                   b.tenant_id=c.tenant_id AND b.connector_id=c.id AND b.kb_id=$2)
            ORDER BY c.id LIMIT 2""",
            tenant,
            kb,
        )
        for connector in connectors[:1]:
            ident = connector["id"]
            source = await self.request("PUT", f"/kbs/{kb}/soc/workspaces/{tenant}/sources/{ident}", {"active": True})
            if (
                UUID(source["kb_id"]) != kb
                or source["tenant_id"] != tkg_tenant
                or source["active"] is not True
                or source["source_system"] != "splunk"
                or UUID(source["source_instance"]) != ident
            ):
                raise Conflict("remote_source_mismatch")
            src = UUID(source["source_id"])
            # Source UUID is stable on lost responses. Use it for the local binding as well.
            publish(self.secret("ingest", tenant, src), source["ingest_token"])
            publish(self.secret("reader", tenant, src), reader)
            publish(self.secret("diagnostics", tenant, src), diagnostics)
            await conn.execute(
                """INSERT INTO workspace_tkg_bindings
              (id,tenant_id,instance,kb_id,source_id,tkg_tenant,source_system,source_instance,connector_id,enabled,auto_ingest)
              VALUES($1,$2,$3,$4,$1,$5,'splunk',$6,$7,true,true)
""",
                src,
                tenant,
                INSTANCE,
                kb,
                tkg_tenant,
                str(ident),
                ident,
            )
        # Refresh credential copies on one bounded page. Active state is
        # independently derived from the durable owning connector.
        managed = await conn.fetch(
            """SELECT b.id,b.source_id,b.connector_id,b.source_instance,
            (b.enabled AND COALESCE(c.is_enabled,false)) AS active FROM workspace_tkg_bindings b
            LEFT JOIN connectors c ON (c.tenant_id,c.id)=(b.tenant_id,b.connector_id)
            WHERE b.tenant_id=$1 AND b.kb_id=$2 AND b.connector_id IS NOT NULL
            ORDER BY (b.reconciled_active IS DISTINCT FROM (b.enabled AND COALESCE(c.is_enabled,false))) DESC,
                     (b.credential_generation IS DISTINCT FROM $3::bytea) DESC,b.updated_at,b.id LIMIT 8""",
            tenant,
            kb,
            generation,
        )
        for binding in managed:
            response = await self.request(
                "PUT", f"/kbs/{kb}/soc/workspaces/{tenant}/sources/{binding['connector_id']}", {"active": binding["active"]}
            )
            if (
                UUID(response["source_id"]) != binding["source_id"]
                or UUID(response["kb_id"]) != kb
                or response["tenant_id"] != tkg_tenant
                or response["source_instance"] != binding["source_instance"]
                or response["source_system"] != "splunk"
                or response["active"] is not binding["active"]
            ):
                raise Conflict("remote_source_mismatch")
            publish(self.secret("diagnostics", tenant, binding["id"]), diagnostics)
            if binding["active"]:
                publish(self.secret("ingest", tenant, binding["id"]), response["ingest_token"])
                publish(self.secret("reader", tenant, binding["id"]), reader)
            await conn.execute(
                "UPDATE workspace_tkg_bindings SET reconciled_active=$2,credential_generation=$3 WHERE id=$1",
                binding["id"],
                binding["active"],
                generation,
            )
        pending = len(connectors) > 1 or await conn.fetchval(
            """SELECT EXISTS(SELECT FROM workspace_tkg_bindings b
            LEFT JOIN connectors c ON (c.tenant_id,c.id)=(b.tenant_id,b.connector_id)
            WHERE b.tenant_id=$1 AND b.connector_id IS NOT NULL AND
                (b.credential_generation IS DISTINCT FROM $2::bytea OR
                 b.reconciled_active IS DISTINCT FROM (b.enabled AND COALESCE(c.is_enabled,false))))""",
            tenant,
            generation,
        )
        await conn.execute("UPDATE workspace_tkg_kbs SET ready=$2 WHERE id=$1", owner["id"], not pending)
        return pending

    async def disable(self, conn, tenant, name):
        owner = await conn.fetchrow("SELECT * FROM workspace_tkg_kbs WHERE tenant_id=$1 AND canonical", tenant)
        if owner:
            value = await self.request(
                "PUT", f"/workspaces/{self.workspace}/soc/kbs/{tenant}", {"name": name.strip()[:64], "active": False}
            )
            if UUID(value["kb_id"]) != owner["kb_id"]:
                raise Conflict("remote_kb_mismatch")
            await conn.execute("UPDATE workspace_tkg_kbs SET ready=false WHERE id=$1", owner["id"])

    async def backfill(self, conn, tenant):
        # Scan one keyset page. The outbox uniqueness guard covers replays.
        binding = await conn.fetchrow(
            """SELECT b.*,f.after_alert_id FROM workspace_tkg_bindings b
            JOIN connectors c ON (c.tenant_id,c.id)=(b.tenant_id,b.connector_id)
            LEFT JOIN workspace_tkg_backfill f ON f.binding_id=b.id
            WHERE b.tenant_id=$1 AND b.enabled AND b.auto_ingest AND c.is_enabled
              AND NOT COALESCE(f.complete,false)
            ORDER BY b.id LIMIT 1""",
            tenant,
        )
        if not binding:
            return
        rows = await conn.fetch(
            """SELECT id FROM alerts WHERE tenant_id=$1 AND connector_id=$2
             AND ($3::uuid IS NULL OR id>$3)
             ORDER BY id LIMIT 100""",
            tenant,
            binding["connector_id"],
            binding["after_alert_id"],
        )
        if rows:
            await conn.execute(
                """SELECT tkg_enqueue_scoped(a,b,b.delivery_scope)
                FROM alerts a JOIN workspace_tkg_bindings b ON (a.tenant_id,a.connector_id)=(b.tenant_id,b.connector_id)
                WHERE a.tenant_id=$1 AND b.id=$2 AND a.id=ANY($3::uuid[]) AND b.enabled AND b.auto_ingest
                AND (b.delivery_scope='all' OR a.correlation_state NOT IN ('claimed','deferred','error')
                    OR (a.correlation_state IS NULL AND (a.llm_payload IS NULL OR a.disposition IN
                      ('false_positive','benign','benign_true_positive'))))""",
                tenant,
                binding["id"],
                [row["id"] for row in rows],
            )
        await conn.execute(
            """INSERT INTO workspace_tkg_backfill(binding_id,after_alert_id,complete)
            VALUES($1,$2,$3) ON CONFLICT(binding_id) DO UPDATE SET
            after_alert_id=EXCLUDED.after_alert_id,complete=EXCLUDED.complete""",
            binding["id"],
            rows[-1]["id"] if rows else binding["after_alert_id"],
            len(rows) < 100,
        )


async def tick(conn, provisioner):
    # Commit the lease before network I/O. Concurrent connector/name changes
    # increment revision and fence publication without waiting on the queue row.
    row = await conn.fetchrow("""WITH candidate AS (
        SELECT tenant_id FROM workspace_tkg_provisioning
        WHERE state<>'conflict' AND next_attempt<=now() AND (lease_until IS NULL OR lease_until<now())
        ORDER BY next_attempt,tenant_id FOR UPDATE SKIP LOCKED LIMIT 1)
        UPDATE workspace_tkg_provisioning p SET lease_id=gen_random_uuid(),
        lease_until=now()+interval '60 seconds',state='provisioning',updated_at=now()
        FROM candidate WHERE candidate.tenant_id=p.tenant_id RETURNING p.*""")
    if not row:
        return False
    tenant = row["tenant_id"]
    try:
        async with asyncio.timeout(30), conn.transaction():
            await conn.execute("SET LOCAL lock_timeout='2s'")
            await conn.execute("SELECT set_config('app.current_tenant_id',$1,true)", str(tenant))
            workspace = await conn.fetchrow("SELECT name,is_active FROM tenants WHERE id=$1", tenant)
            if not workspace["is_active"]:
                await provisioner.disable(conn, tenant, workspace["name"])
                state = "disabled"
            else:
                pending = await provisioner.reconcile(conn, tenant, workspace["name"])
                state = "pending" if pending else "ready"
                if not pending and os.getenv("AISOC_TKG_PROVISION_BACKFILL") == "true":
                    await provisioner.backfill(conn, tenant)
            if not await conn.fetchval(
                """SELECT true FROM workspace_tkg_provisioning WHERE tenant_id=$1
                AND lease_id=$2 AND revision=$3 AND lease_until>clock_timestamp() FOR UPDATE""",
                tenant,
                row["lease_id"],
                row["revision"],
            ):
                raise ValueError("stale_lease")
        error = None
    except Conflict as exc:
        state, error = "conflict", str(exc)
    except (OSError, TimeoutError, httpx.HTTPError, ValueError, TypeError, KeyError, asyncpg.PostgresError) as exc:
        log.warning("tkg_provision_failed category=%s", type(exc).__name__)
        state, error = ("failed" if row["attempts"] >= 7 else "retry_scheduled"), category(exc)
    delay = {"ready": 60, "pending": 2, "disabled": 3600, "failed": 3600}.get(state, min(3600, 2 ** min(row["attempts"] + 1, 11)))
    await conn.execute(
        """UPDATE workspace_tkg_provisioning
        SET state=CASE WHEN revision=$6 THEN $2 ELSE 'pending' END,error_code=CASE WHEN revision=$6 THEN $3 END,
        attempts=CASE WHEN $3::text IS NULL THEN 0 ELSE attempts+1 END,lease_id=NULL,lease_until=NULL,
        next_attempt=CASE WHEN revision=$6 THEN now()+$4*interval '1 second' ELSE now() END,updated_at=now()
        WHERE tenant_id=$1 AND lease_id=$5""",
        tenant,
        state,
        error,
        float(delay),
        row["lease_id"],
        row["revision"],
    )
    return True


async def check_role(conn):
    if not await conn.fetchval("""SELECT NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
            AND pg_has_role(current_user,'aisoc_tkg_provisioner','USAGE')
            AND NOT pg_has_role(current_user,'aisoc_app','MEMBER')
            AND NOT pg_has_role(current_user,(SELECT relowner FROM pg_class
                WHERE oid='workspace_tkg_bindings'::regclass),'MEMBER')
            FROM pg_roles WHERE rolname=current_user"""):
        raise Failure("database_role")


async def preflight(conn, worker):
    rows = await conn.fetch("SELECT state,count(*) FROM workspace_tkg_provisioning GROUP BY state ORDER BY state")
    print(json.dumps({"states": [dict(row) for row in rows]}))
    if any(row["state"] == "conflict" for row in rows):
        raise Failure("ownership_conflict")
    for role in ("reader", "ingest", "diagnostics"):
        path = worker.secrets / role
        if path.is_symlink() or not path.is_dir() or path.stat().st_mode & 0o007 or not os.access(path, os.R_OK | os.W_OK | os.X_OK):
            raise Failure("secret_access")
    key = worker.key_file
    if worker.login:
        login_body(key)
        key = key / "probe.jwt"
    if not key.exists():
        raise Failure("authentication_unavailable")
    if not key.is_file() or key.stat().st_mode & 0o027:
        raise Failure("secret_access")
    await worker.session.verify(read_secret(key))
    print(json.dumps({"preflight": "ok", "identity_pinned": bool(worker.session.principal)}))


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.apply and os.getenv("AISOC_TKG_PROVISION_ENABLED") != "true":
        return
    try:
        conn = await asyncpg.connect(
            os.environ["AISOC_TKG_PROVISION_DATABASE_URL"].replace("postgresql+asyncpg://", "postgresql://"), timeout=10, command_timeout=20
        )
    except (OSError, asyncpg.PostgresError) as exc:
        raise Failure("database_role" if category(exc) == "database_role" else "database_connectivity") from None
    try:
        await check_role(conn)
        origin = (os.getenv("AISOC_TKG_PROVISION_ORIGIN") or os.environ["AISOC_TKG_ORIGIN_SERVER55"]).rstrip("/")
        from urllib.parse import urlsplit

        url = urlsplit(origin)
        if (
            url.username is not None
            or url.password is not None
            or url.path
            or url.query
            or url.fragment
            or not url.hostname
            or url.scheme != "https"
        ):
            raise Failure("invalid_configuration")
        try:
            tls = tls_context()
        except OSError:
            raise Failure("tls_failure") from None
        async with httpx.AsyncClient(base_url=origin, verify=tls, timeout=10, trust_env=False) as http:
            provisioner = Provisioner(
                http,
                UUID(os.environ["AISOC_TKG_PROVISION_WORKSPACE_ID"]),
                Path(os.environ["AISOC_TKG_PROVISION_KEY_FILE"]),
                Path("/run/secrets/tkg"),
            )
            if not args.apply:
                async with asyncio.timeout(30), conn.transaction(readonly=True):
                    await preflight(conn, provisioner)
                return
            with worker_shutdown() as stop:
                while not stop.is_set():
                    worked = await tick(conn, provisioner)
                    await sleep_or_stop(stop, 1 if worked else 5)
    finally:
        await conn.close(timeout=5)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as exc:
        print(json.dumps({"error": category(exc)}))
        raise SystemExit(1) from None
