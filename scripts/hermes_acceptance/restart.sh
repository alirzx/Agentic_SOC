# Source in the disposable acceptance project only. Require a *new* admission.
(
set -eu
: "${Q:?}" "${J:?}"
count_admissions() {
    a03compose logs --no-color agent-engine | grep -c '"status":"admitted"' || true
}
before=$(count_admissions)
probe=projection.py
if [ "${1:-}" = durable ]; then probe=durable.py; fi
a03compose exec -T agents python -B - agents restart <"$J/$probe" >"$Q/restart-probe" 2>&1 &
pending=$!
for i in {1..60}; do
    if [ "$(count_admissions)" -gt "$before" ]; then break; fi
    sleep 0.15
done
test "$(count_admissions)" -eq "$((before+1))"
kill -0 "$pending"
a03compose restart -t 0 agent-engine
wait "$pending"
test "$(count_admissions)" -eq "$((before+1))"
a03compose up -d --wait --wait-timeout 35 --no-deps --no-build --pull never agent-engine
)
