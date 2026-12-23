#!/bin/bash
set -euo pipefail
ROOT=/workspace/VirtMirror
BIN=$ROOT/dist/bin
DATA=$ROOT/data/steady
STATIC=$ROOT/web/dist
mkdir -p "$DATA"
pkill -f 'virtmirror-master --bind 127.0.0.1:8795' 2>/dev/null || true
pkill -f 'virtmirror-agent run --data-dir /workspace/VirtMirror/data/steady' 2>/dev/null || true
sleep 0.5
rm -rf "$DATA/master" "$DATA/agent"
mkdir -p "$DATA/master" "$DATA/agent"

# Short intervals for denser cycles in 10 minutes: patch via env not available; use defaults and run longer
# We'll create a temporary agent config after enroll and rewrite intervals
"$BIN/virtmirror-master" --bind 127.0.0.1:8795 --data-dir "$DATA/master" --static-dir "$STATIC" --bin-dir "$BIN"   --admin-pass virtmirror --jwt-secret steady-jwt-secret-key-00001 >"$DATA/master.log" 2>&1 &
MPID=$!
sleep 1
TOKEN=$(curl -fsS -X POST http://127.0.0.1:8795/api/auth/login -H 'content-type: application/json' -d '{"username":"admin","password":"virtmirror"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
ET=$(curl -fsS -X POST http://127.0.0.1:8795/api/enroll/token -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' -d '{}')
ETOKEN=$(echo "$ET" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
"$BIN/virtmirror-agent" enroll --master http://127.0.0.1:8795 --token "$ETOKEN" --data-dir "$DATA/agent"
# Speed up: set intervals to 20s/10s in config.json
python3 - <<'PY'
import json
p="/workspace/VirtMirror/data/steady/agent/config.json"
d=json.load(open(p))
d["collect_interval_secs"]=20
d["heartbeat_interval_secs"]=10
json.dump(d, open(p,"w"), indent=2)
print(d)
PY
"$BIN/virtmirror-agent" run --data-dir "$DATA/agent" >"$DATA/agent.log" 2>&1 &
APID=$!

# Sample for 10 minutes every 30s
echo "ts,master_rss_kb,master_pcpu,agent_rss_kb,agent_pcpu,db_bytes,wal_bytes" >"$DATA/samples.csv"
END=$((SECONDS+600))
while (( SECONDS < END )); do
  MR=$(ps -o rss= -p $MPID 2>/dev/null | tr -d ' ' || echo 0)
  MC=$(ps -o pcpu= -p $MPID 2>/dev/null | tr -d ' ' || echo 0)
  AR=$(ps -o rss= -p $APID 2>/dev/null | tr -d ' ' || echo 0)
  AC=$(ps -o pcpu= -p $APID 2>/dev/null | tr -d ' ' || echo 0)
  DB=$(stat -c%s "$DATA/master/virtmirror.db" 2>/dev/null || echo 0)
  WAL=$(stat -c%s "$DATA/master/virtmirror.db-wal" 2>/dev/null || echo 0)
  echo "$(date +%H:%M:%S),$MR,$MC,$AR,$AC,$DB,$WAL" | tee -a "$DATA/samples.csv"
  sleep 30
done
kill $APID $MPID 2>/dev/null || true
python3 - <<'PY'
import csv,statistics
rows=list(csv.DictReader(open("/workspace/VirtMirror/data/steady/samples.csv")))
def nums(k):
    return [float(r[k]) for r in rows if r[k] not in ("","0") or True]
for k in ["master_rss_kb","agent_rss_kb","master_pcpu","agent_pcpu","db_bytes","wal_bytes"]:
    vals=[float(r[k]) for r in rows]
    print(f"{k}: n={len(vals)} min={min(vals):.1f} max={max(vals):.1f} avg={sum(vals)/len(vals):.1f}")
print("samples", len(rows))
PY
