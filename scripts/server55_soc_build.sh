#!/usr/bin/env bash
# Safe repeatable build for existing Server 55 aisoc-demo deployment.
# No 'down', seed/bootstrap, Docker prune or volume removal.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
OVERRIDE="${SOC_RUNTIME_OVERRIDE:-$HOME/soc-deploy/runtime-security.override.yml}"
ENV_FILE="${SOC_COMPOSE_ENV:-$ROOT/.env}"
TKG="${SOC_TKG_OVERLAY:-off}"
C=(docker compose --project-directory "$ROOT" --env-file "$ENV_FILE" -p aisoc-demo
  -f infra/compose/docker-compose.demo.yml
  -f infra/compose/privacy-network.override.yml
  -f infra/compose/privacy-ca.override.yml)
case "$TKG" in
  off) ;;
  on) C+=(-f infra/compose/tkg-network.override.yml --profile tkg-sync) ;;
  private-ca) C+=(-f infra/compose/tkg-network.override.yml -f infra/compose/tkg-ca.override.yml --profile tkg-sync) ;;
  *) echo 'FAIL: SOC_TKG_OVERLAY must be off, on or private-ca' >&2; exit 2 ;;
esac
PROVISION="${SOC_TKG_PROVISION_OVERLAY:-off}"
case "$PROVISION" in
  off) ;;
  on)
    [[ "$TKG" == private-ca ]] || { echo 'FAIL: provisioning requires the TKG private CA overlay' >&2; exit 2; }
    C+=(-f infra/compose/tkg-provisioning.override.yml)
    ;;
  *) echo 'FAIL: SOC_TKG_PROVISION_OVERLAY must be off or on' >&2; exit 2 ;;
esac
HERMES="${SOC_HERMES_OVERLAY:-off}"
case "$HERMES" in
  off) ;;
  on) C+=(-f infra/compose/hermes-production.override.yml) ;;
  *) echo "FAIL: SOC_HERMES_OVERLAY must be off or on" >&2; exit 2 ;;
esac
# Keep on-host security settings authoritative over tracked overlays.
C+=(-f "$OVERRIDE")
APPS=(api agents web fusion connectors realtime ingest-worker correlation)

resolved_config() {
  [[ -s "$ENV_FILE" ]] || { echo 'FAIL: Compose environment file missing' >&2; return 1; }
  [[ -f "$OVERRIDE" ]] || { echo 'FAIL: runtime override missing' >&2; return 1; }
  "${C[@]}" config --format json 2>/dev/null || { echo 'FAIL: Compose inputs could not resolve' >&2; return 1; }
}

config() {
  resolved_config | python3 -I -c '
import json,sys
from pathlib import Path
from urllib.parse import urlsplit
data=json.load(sys.stdin)
services=data["services"]
tkg=sys.argv[1]
expected={"postgres","redis","kafka","zookeeper","api","agents","web","fusion","connectors","realtime","ingest-worker","correlation"}
assert expected <= services.keys(), "missing services"
import base64, hashlib
def vault(name):
  env=services[name]["environment"]
  keys=[env.get("AISOC_CREDENTIAL_KEY","")]+[k.strip() for k in env.get("AISOC_CREDENTIAL_KEY_ROTATION_FROM","").split(",") if k.strip()]
  try:
    material=[base64.b64decode(k,altchars=b"-_",validate=True) for k in keys]
    # The former public demo key must never be used in a deployment.
    valid=all(len(k)==32 and hashlib.sha256(k).hexdigest()!="0ab0a4122659bf9bad0520b9c84d276e606625231a2a338f0d6b8b817d1b6f85" for k in material)
  except ValueError:
    valid=False
  assert valid, f"{name}: missing or invalid vault key"
  return keys
assert vault("api")==vault("agents")==vault("connectors"), "credential vault drift"
assert data["networks"]["privacy_gateway"]["name"]=="aisoc-privacy"
for name in ("api","agents"):
  service=services[name]
  env=service["environment"]
  assert "privacy_gateway" in service["networks"]
  for var,value in {
    "AISOC_LLM_PRIVACY_ENABLED":"1",
    "AISOC_LLM_PRIVACY_REQUIRED":"1",
    "AISOC_PRIVACY_BACKEND":"remote",
    "AISOC_PRIVACY_REMOTE_URL":"https://privacy-gateway:8443",
    "AISOC_PRIVACY_REMOTE_PROFILE":"agentic-soc-v1",
    "SSL_CERT_FILE":"/run/secrets/aisoc-dlp-ca.pem",
    "ENV":"production"
  }.items():
    assert str(env.get(var,""))==value, f"{name}: invalid {var}"
  assert env.get("AISOC_PRIVACY_REMOTE_API_KEY"), f"{name}: token empty"
  assert len(env.get("AISOC_AGENTS_TENANT_SIGNING_KEY","").encode())>=32
  assert any(v.get("target")=="/run/secrets/aisoc-dlp-ca.pem" and v.get("read_only") for v in service.get("volumes",[]))
assert services["api"]["environment"]["AISOC_PRIVACY_REMOTE_API_KEY"]==services["agents"]["environment"]["AISOC_PRIVACY_REMOTE_API_KEY"]
assert services["api"]["environment"]["AISOC_AGENTS_TENANT_SIGNING_KEY"]==services["agents"]["environment"]["AISOC_AGENTS_TENANT_SIGNING_KEY"]
assert {name for name,svc in services.items() if "privacy_gateway" in svc.get("networks",{})}=={"api","agents"}
for name in ("ingest-worker","correlation","fusion","connectors"):
  assert all(p.get("host_ip") in {"127.0.0.1","::1"} for p in services[name].get("ports",[])), f"{name} must be private"
enabled=lambda env,key: str(env.get(key,"")).lower() in {"1","true","on","yes"}
agents=services["agents"]["environment"]
workflow=agents.get("AISOC_INVESTIGATION_WORKFLOW_TOKENS")
reserve=int(agents.get("AISOC_INVESTIGATION_FINALIZATION_TOKENS") or 12000)
assert 2048<=reserve<=50000 and 6<=int(agents.get("AISOC_INVESTIGATION_WORKFLOW_CALLS") or 14)<=50, "invalid workflow limits"
if workflow:
  assert 16000<=int(workflow)<=500000 and reserve<int(workflow), "invalid workflow reserve"
for flag in ("AISOC_AGENTS_ALLOW_UNSIGNED_TENANT_HEADER", "AISOC_LLM_HUMAN_TRACE_ENABLED"):
  assert agents.get(flag)=="0", f"agents: invalid {flag}"
if tkg=="off":
  assert not enabled(agents,"AISOC_TKG_RECON_ENABLED"), "TKG enabled without its overlay"
else:
  assert data["networks"]["aisoc_tkg"]["external"] and data["networks"]["aisoc_tkg"]["name"]=="aisoc-tkg"
  assert {name for name,svc in services.items() if "aisoc_tkg" in svc.get("networks",{})}==({"api","agents","tkg-sync","tkg-reconcile"} | ({"tkg-provision"} if sys.argv[4]=="on" else set()))
  assert agents["AISOC_TKG_RECON_PROFILE"] in {"standard","deep_case"}, "invalid Recon profile"
  if enabled(agents,"AISOC_TKG_RECON_ENABLED"):
    horizon=float(agents.get("AISOC_TKG_RECON_TIMEOUT_SECONDS") or (240 if agents["AISOC_TKG_RECON_PROFILE"]=="deep_case" else 120))
    dlp_timeout=float(agents.get("AISOC_PRIVACY_REMOTE_TIMEOUT_SECONDS") or 30)
    assert float(agents.get("AISOC_PRIVACY_CONTEXT_TTL_SECONDS") or 3600)>horizon+dlp_timeout, "DLP context expires before configured Recon budget"
  db_users={}
  assert not enabled(agents,"AISOC_TKG_RECON_LOOP_ENABLED") or enabled(agents,"AISOC_TKG_RECON_ENABLED"), "planner requires historical Recon"
  for name,role,flag,dsn in (
    ("api","reader",None,None), ("agents","reader","AISOC_TKG_RECON_ENABLED",None),
    ("tkg-sync","ingest","AISOC_TKG_AUTO_INGEST_ENABLED","DATABASE_URL"),
    ("tkg-reconcile","diagnostics","AISOC_TKG_RECONCILE_ENABLED","AISOC_TKG_RECONCILE_DATABASE_URL"),
  ):
    service=services[name]
    assert "aisoc-demo" in service["networks"]
    env=service["environment"]
    mounts={v["target"]:v for v in service.get("volumes",[])}
    target=f"/run/secrets/tkg/{role}"
    assert {k for k in mounts if k.startswith("/run/secrets/tkg/")}=={target}
    assert mounts[target]["read_only"]
    if tkg=="private-ca":
      assert mounts["/run/ca/tkg.pem"]["read_only"]
      assert env["AISOC_TKG_CA_FILE"]=="/run/ca/tkg.pem"
    if (flag and enabled(env,flag)) or (name=="api" and enabled(agents,"AISOC_TKG_RECON_ENABLED")):
      if sys.argv[2]=="runtime":
        assert Path(mounts[target]["source"]).is_dir(), f"{name}: credential mount is unavailable"
        if tkg=="private-ca":
          assert Path(mounts["/run/ca/tkg.pem"]["source"]).is_file(), f"{name}: TKG CA is unavailable"
      origin=env["AISOC_TKG_ORIGIN_SERVER55"]
      assert origin=="http://soorin-tkg:1516" or origin.startswith("https://"), f"{name}: invalid TKG origin"
    if dsn:
      assert service["image"]==services["api"]["image"] and "build" not in service and not service.get("ports")
      assert service.get("mem_limit") and service.get("cpus") and "tkg-sync" in service.get("profiles",[])
      if enabled(env,flag):
        db_users[name]=urlsplit(env[dsn]).username
        assert db_users[name], f"{name}: dedicated database login required"
  if sys.argv[4]=="on":
    provision=services["tkg-provision"]
    env=provision["environment"]
    assert set(provision["networks"])=={"aisoc-demo","aisoc_tkg"} and not provision.get("ports")
    assert provision["image"]==services["api"]["image"] and not provision.get("build")
    assert provision["read_only"] and provision.get("mem_limit") and provision.get("cpus")
    assert provision["command"]==["python","-m","app.services.tkg.provision","--apply"]
    assert provision["environment"]["AISOC_TKG_PROVISION_KEY_FILE"]=="/run/secrets/tkg-admin"
    mounts={v["target"]:v for v in provision["volumes"]}
    assert mounts["/run/secrets/tkg-admin"]["read_only"] and mounts["/run/ca/tkg.pem"]["read_only"]
    assert set(mounts)=={"/run/secrets/tkg-admin","/run/ca/tkg.pem","/run/secrets/tkg/reader","/run/secrets/tkg/ingest","/run/secrets/tkg/diagnostics"}
    db_users["tkg-provision"]=urlsplit(env["AISOC_TKG_PROVISION_DATABASE_URL"]).username
    assert db_users["tkg-provision"]
    import uuid
    assert uuid.UUID(env["AISOC_TKG_PROVISION_WORKSPACE_ID"]).int
    admin=Path(mounts["/run/secrets/tkg-admin"]["source"]).resolve()
    for role,consumer in (("reader","api"),("ingest","tkg-sync"),("diagnostics","tkg-reconcile")):
      dest="/run/secrets/tkg/"+role
      assert not mounts[dest].get("read_only")
      assert any(v["target"]==dest and v["source"]==mounts[dest]["source"] and v["read_only"] for v in services[consumer]["volumes"])
    mode=env["AISOC_TKG_PROVISION_AUTH_MODE"]
    assert mode in ("static","login")
    if mode=="login" or env.get("AISOC_TKG_PROVISION_USER_ID"):
      assert uuid.UUID(env["AISOC_TKG_PROVISION_USER_ID"]).int
    if enabled(env,"AISOC_TKG_PROVISION_ENABLED") or env.get("AISOC_TKG_PROVISION_ORIGIN"):
      url=urlsplit(env.get("AISOC_TKG_PROVISION_ORIGIN") or env["AISOC_TKG_ORIGIN_SERVER55"])
      assert url.scheme=="https" and url.hostname and url.username is None and not url.path.strip("/") and not url.query and not url.fragment
      assert url.port is None or url.port>0
    roots=[admin]+[Path(mounts["/run/secrets/tkg/"+r]["source"]).resolve() for r in ("reader","ingest","diagnostics")]
    assert all(not a.is_relative_to(b) for i,a in enumerate(roots) for j,b in enumerate(roots) if i!=j)
    for name,svc in services.items():
      if name!="tkg-provision":
        assert not any(admin.is_relative_to(Path(v["source"]).resolve()) or Path(v["source"]).resolve().is_relative_to(admin) for v in svc.get("volumes",[]) if v.get("type")=="bind")
    if sys.argv[2]=="runtime":
      if mode=="login":
        assert admin.is_dir() and not admin.stat().st_mode & 0o027
        admin=admin/"login.json"
      assert not admin.is_symlink() and admin.is_file() and not admin.stat().st_mode & 0o027
      assert Path(mounts["/run/ca/tkg.pem"]["source"]).is_file()
      assert len({Path(mounts["/run/secrets/tkg/"+r]["source"]).resolve() for r in ("reader","ingest","diagnostics")})==3
  api_db=urlsplit(services["api"]["environment"].get("DATABASE_URL","")).username
  assert len(set(db_users.values()))==len(db_users) and api_db not in db_users.values(), "database logins must be separate"
if sys.argv[3]=="on":
  import re,uuid
  consumers={"agents","api"}
  participants=consumers | {"agent-engine"}
  assert data["networks"]["hermes_internal"]["internal"]
  assert data["networks"]["privacy_gateway"]["external"]
  assert {name for name,v in services.items() if "hermes_internal" in v.get("networks",{})}==participants
  assert {name for name,v in services.items() if any(m["source"]=="soc_engine_key" for m in v.get("secrets",[]))}==participants
  key=Path(data["secrets"]["soc_engine_key"]["file"])
  if sys.argv[2]=="runtime":
    assert key.is_file() and 32<=key.stat().st_size<=257, "invalid key file"
  for name in participants:
    svc=services[name]
    env=svc["environment"]
    assert any(m["source"]=="soc_engine_key" and m.get("target","soc_engine_key") in {"soc_engine_key","/run/secrets/soc_engine_key"} for m in svc["secrets"])
    if name in consumers:
      assert "aisoc-demo" in svc["networks"]
      assert env["AISOC_RUNTIME_URL"]=="http://agent-engine:8097" and env["AISOC_RUNTIME_BACKEND"]=="native"
      assert env["AISOC_RUNTIME_KEY_FILE"]=="/run/secrets/soc_engine_key"
      assert enabled(env,"AISOC_RUNTIME_HERMES_ENABLED") and not env.get("AISOC_RUNTIME_LOCAL_MODEL")
      assert not enabled(env,"AISOC_LLM_HUMAN_TRACE_ENABLED")
      routes=json.loads(env["AISOC_RUNTIME_ROUTES"])
      scope=json.loads(env["AISOC_RUNTIME_WORKSPACES"])
      assert isinstance(scope,list) and all(str(uuid.UUID(w))==w for w in scope)
      assert isinstance(routes,dict) and routes.keys() <= ({"api","api_phishing","api_translation","api_detection","api_hunt","api_nl","api_detection_loop","api_knowledge"} if name=="api" else {"summary","copilot","auto","registry","specialist","identity","cloud","phishing","insider","investigation","planner","assessment","siem","forensic","advisory","report","persian","contextual","nl"})
      assert set(routes.values()) <= {"hermes","native"}
      if enabled(env,"AISOC_RUNTIME_OPERATIONAL"):
        assert scope and "hermes" in routes.values()
      else:
        assert not scope and not routes
      continue
    assert set(svc["networks"])=={"hermes_internal"} and not svc.get("ports") and not svc.get("build")
    assert not svc.get("volumes") and not svc.get("privileged") and not svc.get("cap_add")
    assert svc["read_only"] and svc["user"]=="10001:10001" and "ALL" in svc["cap_drop"]
    assert svc.get("init") and svc["pids_limit"]==64 and int(svc["mem_limit"])==1073741824 and svc["cpus"]==1
    assert "no-new-privileges:true" in svc["security_opt"] and svc["pull_policy"]=="never"
    assert {v.split(":")[0] for v in svc["tmpfs"]}=={"/tmp","/opt/data"}
    assert len(svc["secrets"])==1 and not svc.get("entrypoint") and not svc.get("command")
    assert svc["healthcheck"]["test"]==["CMD","/opt/hermes/.venv/bin/python","-B","-m","soc_engine.ready"]
    assert env=={"SOC_ENGINE_MODE":"operational","SOC_ENGINE_BIND":"0.0.0.0","SOC_ENGINE_CONCURRENCY":"1","SOC_ENGINE_KEY_FILE":"/run/secrets/soc_engine_key"}
    assert re.fullmatch(r".+@sha256:[a-f0-9]{64}",svc["image"]), "require verified engine digest"
else:
  assert "agent-engine" not in services
print("PASS: SOC Compose, network, image and privacy policy validated (secrets hidden)")
' "$TKG" "${1:-static}" "$HERMES" "$PROVISION"
}

preflight() {
  config runtime
  docker network inspect aisoc-privacy >/dev/null
  if [[ "$TKG" != off ]]; then
    docker network inspect aisoc-tkg >/dev/null
  fi
  [[ "$(docker inspect aisoc-demo-api --format '{{ index .Config.Labels "com.docker.compose.project" }}')" == "aisoc-demo" ]]
  echo "PASS: existing Compose project verified"
}

# Check both Debian Release metadata endpoints before beginning a full build.
# APT still verifies Debian's GPG signatures inside the Docker image.
apt_probe() {
  command -v curl >/dev/null || { echo 'FAIL: curl required for apt-probe' >&2; return 1; }
  local archive="${APT_DEBIAN_MIRROR:-https://mirror.dogado.de/debian}"
  local security="${APT_SECURITY_MIRROR:-https://mirror.dogado.de/debian-security}"
  local entry url body valid_until
  for entry in "$archive|trixie" "$archive|trixie-updates" "$security|trixie-security"; do
    url="${entry%%|*}/dists/${entry##*|}/InRelease"
    [[ "$url" == https://* ]] || { echo 'FAIL: Debian repository URL must be HTTPS' >&2; return 1; }
    echo "Checking Debian repository: $url"
    body="$(curl --fail --location --proto "=https" --proto-redir "=https" --silent --show-error --retry 1 --max-time 18 "$url")" ||
      { echo "FAIL: Debian repository unreachable: $url" >&2; return 1; }
    # A mirror that stopped syncing still answers 200; apt rejects its expired index.
    valid_until="$(printf '%s\n' "$body" | sed -n 's/^Valid-Until: //p' | head -n 1)"
    if [[ "$entry" == *"|trixie-security" && -z "$valid_until" ]]; then
      echo "FAIL: missing security index expiry" >&2
      return 1
    fi
    if [[ -n "$valid_until" ]] && (( $(date -u -d "$valid_until" +%s) < $(date -u +%s) )); then
      echo "FAIL: Debian repository index expired ($valid_until): $url" >&2
      return 1
    fi
  done
  echo "PASS: Debian release endpoints reachable and current; APT will validate signatures"
}

snapshot() {
  local stamp manifest service container image
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  umask 077
  mkdir -p "$HOME/soc_git_backups"
  manifest="$HOME/soc_git_backups/app-images-before-build-$stamp.txt"
  for service in "${APPS[@]}"; do
    container="aisoc-demo-$service"
    [[ "$service" == "ingest-worker" ]] && container="aisoc-demo-ingest"
    if ! image="$(docker inspect "$container" --format '{{.Image}}' 2>/dev/null)"; then
      if [[ "$service" == correlation ]]; then
        printf '%s %s\n' "$service" absent >> "$manifest"
        continue
      fi
      echo "FAIL: current $service image could not be inventoried" >&2
      return 1
    fi
    docker image tag "$image" "aisoc-rollback/$service:before-$stamp"
    printf '%s %s\n' "$service" "$image" >> "$manifest"
  done
  chmod 600 "$manifest"
  echo "PASS: existing application images tagged for rollback"
  echo "MANIFEST: $manifest"
}

build() {
  preflight
  apt_probe
  snapshot
  for service in "${APPS[@]}"; do
    echo "Building $service (running containers stay untouched)"
    "${C[@]}" build "$service"
  done
  echo "PASS: application image builds finished; no containers recreated"
}

build_candidate() {
  [[ "$HERMES" == on && "$TKG" != off && "${AISOC_TAG:-}" == "$(git rev-parse HEAD)" ]] || {
    echo "FAIL: enable both overlays and export AISOC_TAG matching HEAD" >&2
    return 1
  }
  git diff --quiet HEAD -- services/agents services/api apps/web packages pnpm-lock.yaml package.json infra/compose scripts/server55_soc_build.sh
  [[ -z "$(git ls-files --others --exclude-standard -- services/agents services/api apps/web packages)" ]] || { echo "FAIL: untracked build inputs" >&2; return 1; }
  preflight
  resolved_config | python3 -I -c '
import json,sys
from pathlib import Path
services=json.load(sys.stdin)["services"]
for name in ("api","agents"):
  svc=services[name]
  assert svc["image"].endswith(":"+sys.argv[1])
  assert all(svc["build"]["args"][k].startswith("https://") for k in ("PYPI_INDEX_URL","APT_DEBIAN_MIRROR","APT_SECURITY_MIRROR"))
  assert Path(svc["build"]["context"]).resolve()==Path("services",name).resolve()
  assert not svc["build"].get("dockerfile_inline") and svc["build"].get("dockerfile","Dockerfile")=="Dockerfile"
  assert svc["environment"]["AISOC_RUNTIME_OPERATIONAL"]=="false"
web=services["web"]
assert web["image"].endswith(":"+sys.argv[1])
assert Path(web["build"]["context"]).resolve()==Path.cwd()
assert web["build"]["dockerfile"]=="apps/web/Dockerfile" and not web["build"].get("dockerfile_inline")
' "$AISOC_TAG"
  apt_probe
  snapshot
  for service in agents api web; do
    "${C[@]}" build "$service"
  done
}

smoke() {
  preflight
  for service in api agents; do
    echo "Testing DLP HTTPS from newly built $service image"
    "${C[@]}" run --rm --no-deps --entrypoint python "$service" -c '
import json,os,urllib.request
base=os.environ["AISOC_PRIVACY_REMOTE_URL"].rstrip("/")
for endpoint in ("/health","/ready"):
    with urllib.request.urlopen(base+endpoint,timeout=20) as response:
        assert response.status==200
        assert isinstance(json.load(response),dict)
request=urllib.request.Request(
    base+"/v1/policies",
    headers={"Authorization":"Bearer "+os.environ["AISOC_PRIVACY_REMOTE_API_KEY"]}
)
with urllib.request.urlopen(request,timeout=20) as response:
    assert response.status==200
    assert isinstance(json.load(response),dict)
print("PASS: verified TLS, health, readiness, authenticated policies")
'
  done
}

case "${1:-}" in
  config) config ;;
  preflight) preflight ;;
  apt-probe) apt_probe ;;
  snapshot) snapshot ;;
  build) build ;;
  build-candidate) build_candidate ;;
  smoke) smoke ;;
  status) "${C[@]}" ps -a ;;
  images) "${C[@]}" images ;;
  *) echo "Usage: bash scripts/server55_soc_build.sh config|preflight|apt-probe|snapshot|build|build-candidate|smoke|status|images"; exit 2 ;;
esac
