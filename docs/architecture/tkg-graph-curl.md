# Graph Gateway curl quick reference

Enter the SOC origin and the workspace UUID in a private shell. Login and workspace selection require only SOC credentials. The example uses request bodies from stdin so the password stays out of the curl argument list. Run these commands on a trusted host over HTTPS. Local loopback tests may use HTTP.

```bash
read -r SOC_BASE
read -r SOC_EMAIL
read -rs SOC_PASSWORD
printf '\n'
SOC_LOGIN=$(printf '%s' "$SOC_PASSWORD" | jq -Rs --arg email "$SOC_EMAIL" '{email:$email,password:.}' |
  curl -fsS "$SOC_BASE/api/v1/auth/login" -H 'Content-Type: application/json' --data-binary @- | jq -r .access_token)
unset SOC_PASSWORD

select_workspace() {
  SOC_ACCESS=$(jq -n --arg workspace "$WORKSPACE" '{tenant_id:$workspace}' |
    curl -fsS "$SOC_BASE/api/v1/auth/select-workspace" --header @<(printf "Authorization: Bearer %s\n" "$SOC_LOGIN") \
      -H 'Content-Type: application/json' --data-binary @- | jq -r .access_token)
}
graph() {
  curl -fsS "$SOC_BASE/api/v1/tkg$1" --header @<(printf "Authorization: Bearer %s\n" "$SOC_ACCESS") -H "X-Tenant-Id: $WORKSPACE"
}
read -r WORKSPACE
select_workspace
graph '/binding'
graph '/kb'
graph '/ontology'
graph '/graph/overview?limit=150'
graph '/entities?q=synthetic&limit=20&offset=0'
read -r ENTITY
graph "/graph/neighborhood?entity=$ENTITY&hops=1"
graph "/entities/$ENTITY"
graph "/entities/$ENTITY/history?page=0&per=30"
graph '/graph/overview?at=2026-11-30&as_of=2026-12-01'
read -r FACT
graph "/facts/$FACT/evidence"
read -r DERIVED
graph "/derived/$DERIVED/proof"
read -r VIOLATION
graph "/violations/$VIOLATION/proof"
read -r WORKSPACE
select_workspace
graph '/binding'
unset SOC_LOGIN SOC_ACCESS
```

Use the optional `X-Graph-Binding` header on data reads after acquiring `binding_generation` from `/binding`. Call `/binding` again if the gateway returns `409 binding_changed`.
