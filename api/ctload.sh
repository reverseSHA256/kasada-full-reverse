#!/bin/bash
# ctload.sh [threads] [max solves] [max seconds] [device]: live load on solve-api GET /ct.
# Start ./solve-api first. Defaults: 64 threads, 300 solves, 40 s, random device.
# Caps exist because the home IP was refused for 2-4 h after ~1,000 solves in an
# hour (CLAUDE.md §9.4). Stops at once on the first 503 (/fp refused).
T=${1:-64}; N=${2:-300}; S=${3:-40}; D=${4:-}; API=${API:-http://127.0.0.1:8088}
L=${TMPDIR:-/tmp}/ctload.$$; mkdir -p $L; START=$(date +%s); END=$((START+S))
worker() {
  while :; do
    [ -e $L/stop ] && return
    [ $(date +%s) -ge $END ] && return
    n=$(ls $L/r.* 2>/dev/null | wc -l); [ $n -ge $N ] && return
    f=$L/r.$1.$RANDOM$RANDOM
    code=$(curl -s -o $f -w '%{http_code}' --max-time 60 "$API/ct${D:+?device=$D}")
    [ "$code" = 503 ] && { touch $L/stop; echo "STOP: 503 (address refused or saturated)"; return; }
    python3 -c "import json;d=json.load(open('$f'));b=d.get('tl_body') or '{}';r=json.loads(b).get('reload') if b.strip().startswith('{') else None;print('$code',d.get('device','-'),'PASS' if d.get('pass') else 'FAIL','reload='+str(r).lower(),d.get('ms',0),d.get('attempts',0))" 2>/dev/null || echo "$code - FAIL reload=none 0 0"
  done
}
for t in $(seq $T); do worker $t & done | tee $L/out | while IFS= read -r line; do
  n=$((n+1)); case "$line" in *PASS*) k=$((k+1));; esac; e=$(( $(date +%s) - START )); [ $e -lt 1 ] && e=1
  printf '%s  | #%d pass %d  %ds  cpm %d\n' "$line" $n ${k:-0} $e $(( ${k:-0}*60/e ))
done
wait
E=$(( $(date +%s) - START )); A=$(grep -c . $L/out); K=$(grep -c PASS $L/out)
grep PASS $L/out | awk '{print $5}' | sort -n | awk '{v[NR]=$1} END{if(NR)printf "== ms: p50 %d  p90 %d  max %d\n",v[int((NR+1)*.5)],v[int((NR+1)*.9)>NR?NR:int((NR+1)*.9)],v[NR]}'
RT=$(grep -c 'reload=true' $L/out)
echo "== pass $K / $A in ${E}s  ~$(( K*60/(E>0?E:1) )) CPM  (mac $(grep -c 'mac PASS' $L/out) phone $(grep -c 'phone PASS' $L/out) edge $(grep -c 'edge PASS' $L/out))"
echo "== reload=true: $RT / $A   (reload!=true: $(( A - RT )))"
rm -rf $L
