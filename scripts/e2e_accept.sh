#!/bin/bash
set -euo pipefail
source "$HOME/.cargo/env"
ROOT=/workspace/VirtMirror
BIN=$ROOT/dist/bin
DATA=$ROOT/data/e2e
STATIC=$ROOT/web/dist
FIX=$ROOT/fixtures
pkill -f 'virtmirror-master --bind 127.0.0.1:8787' 2>/dev/null || true
pkill -f 'mock_llm_server.py' 2>/dev/null || true
sleep 0.3
rm -rf "$DATA"
mkdir -p "$DATA" "$DATA/agent"

python3 "$ROOT/scripts/mock_llm_server.py" >"$DATA/mock-llm.log" 2>&1 &
LLM_PID=$!
"$BIN/virtmirror-master"   --bind 127.0.0.1:8787   --data-dir "$DATA/master"   --static-dir "$STATIC"   --admin-user admin   --admin-pass virtmirror   --jwt-secret e2e-jwt-secret-for-tests-only   >"$DATA/master.log" 2>&1 &
MASTER_PID=$!
sleep 1
cleanup() { kill $MASTER_PID $LLM_PID 2>/dev/null || true; }
trap cleanup EXIT

echo "== health =="
curl -fsS http://127.0.0.1:8787/api/health; echo

echo "== login =="
TOKEN=$(curl -fsS -X POST http://127.0.0.1:8787/api/auth/login   -H 'content-type: application/json'   -d '{"username":"admin","password":"virtmirror"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
AUTH="Authorization: Bearer $TOKEN"

echo "== enroll token =="
ENROLL=$(curl -fsS -X POST http://127.0.0.1:8787/api/enroll/token -H "$AUTH" -H 'content-type: application/json' -d '{"label":"e2e"}')
ETOKEN=$(echo "$ENROLL" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

echo "== agent enroll =="
"$BIN/virtmirror-agent" enroll --master http://127.0.0.1:8787 --token "$ETOKEN" --data-dir "$DATA/agent"

echo "== reuse enroll token should fail =="
if "$BIN/virtmirror-agent" enroll --master http://127.0.0.1:8787 --token "$ETOKEN" --data-dir "$DATA/agent2" 2>"$DATA/reuse.err"; then
  echo "FAIL: token reuse succeeded"; exit 1
else
  echo "OK: reuse rejected"
fi

echo "== collect with fixtures =="
"$BIN/virtmirror-agent" collect --fixtures "$FIX" >"$DATA/collect.json"
python3 - <<'PY'
import json
d=json.load(open("/workspace/VirtMirror/data/e2e/collect.json"))
print("guests", len(d["guests"]), "complete", d["inventory_complete"], "hash", d["inventory_hash"][:16])
kinds={}
for g in d["guests"]:
    kinds[g["kind"]]=kinds.get(g["kind"],0)+1
print("kinds", kinds)
PY

echo "== agent run once =="
/usr/bin/time -f 'AGENT_TIME user=%U sys=%S elapsed=%E maxrss_kb=%M'   "$BIN/virtmirror-agent" run --data-dir "$DATA/agent" --once --fixtures "$FIX"   >"$DATA/agent-run.log" 2>"$DATA/agent-time.txt"
cat "$DATA/agent-time.txt"

echo "== dashboard =="
curl -fsS http://127.0.0.1:8787/api/dashboard -H "$AUTH"; echo
curl -fsS http://127.0.0.1:8787/api/guests -H "$AUTH" | python3 -c 'import sys,json; g=json.load(sys.stdin); print("guest_api", len(g))'
FINDINGS=$(curl -fsS 'http://127.0.0.1:8787/api/findings?open=true' -H "$AUTH")
echo "$FINDINGS" | python3 -c 'import sys,json; f=json.load(sys.stdin); print("findings", len(f)); print(sorted({x["rule_key"] for x in f}))'

echo "== AI profile =="
curl -fsS -X POST http://127.0.0.1:8787/api/ai/profiles -H "$AUTH" -H 'content-type: application/json'   -d '{"name":"mock","base_url":"http://127.0.0.1:18080/v1","model":"mock-model","api_key":"sk-test-secret-key-abcdef","set_default":true,"timeout_secs":30}'; echo
PROFILES=$(curl -fsS http://127.0.0.1:8787/api/ai/profiles -H "$AUTH")
echo "$PROFILES" | python3 -c 'import sys,json; ps=json.load(sys.stdin); assert "sk-test" not in json.dumps(ps); print("masked_ok", ps[0].get("api_key_masked"))'

echo "== AI test =="
curl -fsS -X POST http://127.0.0.1:8787/api/ai/test -H "$AUTH" -H 'content-type: application/json' -d '{}'; echo

echo "== AI deep review guest =="
python3 - <<'PY'
import json, urllib.request, os
auth = open("/tmp/vm_auth.txt","w")
PY
# pass token via env
export VM_TOKEN="$TOKEN"
python3 - <<'PY'
import json, urllib.request, os
TOKEN=os.environ["VM_TOKEN"]
req=urllib.request.Request("http://127.0.0.1:8787/api/agents", headers={"Authorization": f"Bearer {TOKEN}"})
agents=json.load(urllib.request.urlopen(req))
aid=agents[0]["id"]
req=urllib.request.Request("http://127.0.0.1:8787/api/guests", headers={"Authorization": f"Bearer {TOKEN}"})
guests=json.load(urllib.request.urlopen(req))
gid=[g["guest_id"] for g in guests if g["name"]=="web-lxc"][0]
body=json.dumps({"scope":"guest","agent_id":aid,"guest_id":gid}).encode()
req=urllib.request.Request("http://127.0.0.1:8787/api/ai/review", data=body, headers={"Authorization": f"Bearer {TOKEN}", "Content-Type":"application/json"})
resp=json.load(urllib.request.urlopen(req))
assert resp["status"]=="ok", resp
assert resp.get("advisory_only") is True
assert resp["verdict"]=="risk"
print("AI_REVIEW_OK", resp["summary"])
# ensure rule findings still exist independently
req=urllib.request.Request("http://127.0.0.1:8787/api/findings?open=true", headers={"Authorization": f"Bearer {TOKEN}"})
findings=json.load(urllib.request.urlopen(req))
assert any(f["rule_key"]=="incus.privileged" for f in findings)
print("RULE_ENGINE_INDEPENDENT_OK", len(findings))
PY

echo "== second run heartbeat path =="
"$BIN/virtmirror-agent" run --data-dir "$DATA/agent" --once --fixtures "$FIX" >"$DATA/agent-run2.log" 2>&1

echo "== master RSS =="
ps -o pid,rss,pcpu,cmd -p $MASTER_PID

echo "== disk writes (sqlite) =="
ls -lh "$DATA/master" || true
du -sh "$DATA/master"

echo E2E_OK
