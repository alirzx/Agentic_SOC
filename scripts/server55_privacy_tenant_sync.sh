#!/usr/bin/env bash
# Keep the privacy gateway tenant allowlist in sync with active AiSOC tenants.
#
# The gateway authorizes the `agentic-soc` client per tenant (DLP_CLIENTS_JSON
# in the gateway .env). A tenant created in AiSOC but missing there gets 403
# `unauthorized_tenant_or_context`, so auto-triage dead-letters all of its
# alerts. This script adds every active tenant that is missing, recreates only
# the gateway's privacy-api service, and replays that tenant's dead-lettered
# alerts. Tenants are only ever added, never removed.
#
# Runs as the `api` user (docker group). The gateway directory is root-owned, so
# edits and compose run inside short-lived containers built from the gateway image.
#
#   bash scripts/server55_privacy_tenant_sync.sh            # sync once
#   bash scripts/server55_privacy_tenant_sync.sh --dry-run  # report only
#
# Cron (every minute, non-overlapping):
#   * * * * * flock -n /tmp/aisoc-privacy-tenant-sync.lock bash /home/api/Agentic_SOC/scripts/server55_privacy_tenant_sync.sh >> /home/api/deployment-logs/privacy-tenant-sync.log 2>&1
set -euo pipefail

GW_DIR="${GW_DIR:-/root/Agent_Data_privacy_gateway}"
GW_PROJECT="${GW_PROJECT:-soorin-privacy-v2}"
GW_COMPOSE_FILE="${GW_COMPOSE_FILE:-docker-compose.production.yml}"
GW_CONTAINER="${GW_CONTAINER:-soorin-privacy-v2-privacy-api-1}"
GW_CLIENT_ID="${GW_CLIENT_ID:-agentic-soc}"
PG_CONTAINER="${PG_CONTAINER:-aisoc-demo-postgres}"
PG_USER="${PG_USER:-aisoc}"
PG_DB="${PG_DB:-aisoc}"
AGENTS_CONTAINER="${AGENTS_CONTAINER:-aisoc-demo-agents}"
COMPOSE_PLUGIN="${COMPOSE_PLUGIN:-/usr/libexec/docker/cli-plugins/docker-compose}"
DRY_RUN=0
[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=1

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }

active_tenants() {
  docker exec "$PG_CONTAINER" psql -U "$PG_USER" -d "$PG_DB" -At \
    -c "SELECT id FROM tenants WHERE is_active ORDER BY created_at" | tr -d '\r' | sed '/^$/d'
}

allowed_tenants() {
  docker inspect "$GW_CONTAINER" --format '{{range .Config.Env}}{{println .}}{{end}}' |
    sed -n 's/^DLP_CLIENTS_JSON=//p' |
    python3 -c '
import json, sys
client = sys.argv[1]
for entry in json.loads(sys.stdin.read() or "[]"):
    if entry.get("client_id") == client:
        print("\n".join(entry.get("tenants", [])))
' "$GW_CLIENT_ID"
}

mapfile -t ACTIVE < <(active_tenants)
mapfile -t ALLOWED < <(allowed_tenants)
if [[ ${#ACTIVE[@]} -eq 0 ]]; then
  log "FAIL: no active tenants read from $PG_CONTAINER" >&2
  exit 1
fi
if [[ ${#ALLOWED[@]} -eq 0 ]]; then
  log "FAIL: no '$GW_CLIENT_ID' client in $GW_CONTAINER DLP_CLIENTS_JSON" >&2
  exit 1
fi

MISSING=()
for tenant in "${ACTIVE[@]}"; do
  [[ "$tenant" =~ ^[0-9a-f-]{36}$ ]] || continue
  printf '%s\n' "${ALLOWED[@]}" | grep -qx "$tenant" || MISSING+=("$tenant")
done
[[ ${#MISSING[@]} -eq 0 ]] && exit 0

log "missing from gateway allowlist: ${MISSING[*]}"
if [[ $DRY_RUN -eq 1 ]]; then
  log "dry run: no changes made"
  exit 0
fi

IMG="$(docker inspect "$GW_CONTAINER" --format '{{.Config.Image}}')"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RESTART_STARTED="$(date -u +%Y-%m-%dT%H:%M:%S)"

docker run --rm --user 0 --entrypoint python -e ADD="${MISSING[*]}" -e CLIENT="$GW_CLIENT_ID" \
  -v "$GW_DIR:$GW_DIR" -w "$GW_DIR" "$IMG" -c "
import json, os, shutil
shutil.copy2('.env', '.env.bak.tenants-$STAMP')
lines = open('.env', encoding='utf-8').read().split('\n')
found = False
for i, line in enumerate(lines):
    if not line.startswith('DLP_CLIENTS_JSON='):
        continue
    clients = json.loads(line.split('=', 1)[1])
    for entry in clients:
        if entry.get('client_id') == os.environ['CLIENT']:
            found = True
            for tenant in os.environ['ADD'].split():
                if tenant not in entry['tenants']:
                    entry['tenants'].append(tenant)
    lines[i] = 'DLP_CLIENTS_JSON=' + json.dumps(clients, separators=(',', ':'))
if not found:
    raise SystemExit('client not found in .env DLP_CLIENTS_JSON')
open('.env', 'w', encoding='utf-8').write('\n'.join(lines))
"
log "gateway .env updated (backup .env.bak.tenants-$STAMP)"

docker run --rm --user 0 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /usr/bin/docker:/usr/bin/docker:ro \
  -v "$COMPOSE_PLUGIN:/usr/libexec/docker/cli-plugins/docker-compose:ro" \
  -v "$GW_DIR:$GW_DIR" -w "$GW_DIR" --entrypoint docker "$IMG" \
  compose -p "$GW_PROJECT" -f "$GW_COMPOSE_FILE" up -d --no-deps --no-build privacy-api

status=missing
for _ in $(seq 1 60); do
  status="$(docker inspect "$GW_CONTAINER" --format '{{.State.Health.Status}}' 2>/dev/null || echo missing)"
  [[ "$status" == healthy ]] && break
  sleep 3
done
if [[ "$status" != healthy ]]; then
  log "FAIL: $GW_CONTAINER not healthy after recreate (status=$status)" >&2
  exit 1
fi

mapfile -t ALLOWED < <(allowed_tenants)
for tenant in "${MISSING[@]}"; do
  if ! printf '%s\n' "${ALLOWED[@]}" | grep -qx "$tenant"; then
    log "FAIL: $tenant still not allowed after recreate" >&2
    exit 1
  fi
  log "allowed $tenant; replaying its dead-lettered alerts"
  docker exec "$AGENTS_CONTAINER" python -m app.scripts.replay_triage_dlq \
    --tenant "$tenant" --error PrivacyConfigurationError --apply ||
    log "WARN: replay failed for $tenant; rerun app.scripts.replay_triage_dlq manually" >&2
done

# Every tenant's triage fails while privacy-api restarts; let in-flight retries
# finish, then replay whatever was dead-lettered during that window.
sleep 15
log "replaying alerts dead-lettered since $RESTART_STARTED (gateway restart window)"
docker exec "$AGENTS_CONTAINER" python -m app.scripts.replay_triage_dlq \
  --since "$RESTART_STARTED" --apply ||
  log "WARN: restart-window replay failed; rerun app.scripts.replay_triage_dlq --since $RESTART_STARTED" >&2
log "sync complete"
