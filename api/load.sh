#!/bin/bash
# load.sh [threads] [solves per thread] [proxy]: live load through solve-api.
# Start ./solve-api first. Each solve draws a random device (mac/phone/edge).
cd "$(dirname "$0")"; T=${1:-32}; N=${2:-2}; P=${3:-}; L=${TMPDIR:-/tmp}/api-load.$$; S=$(date +%s)
for t in $(seq $T); do (
  for i in $(seq $N); do ./example/example ${P:+-proxy "$P"} 2>&1 | tail -1; done
) & done | while IFS= read -r line; do
  n=$((n+1)); case "$line" in *PASS*) k=$((k+1));; esac; e=$(( $(date +%s) - S )); [ $e -lt 1 ] && e=1
  printf '%s  | #%d pass %d  %ds  cpm %d\n' "$line" $n ${k:-0} $e $(( ${k:-0}*60/e ))
done | tee $L
E=$(( $(date +%s) - S )); A=$(wc -l < $L); K=$(grep -c PASS $L)
grep -o 'total=[0-9]*' $L | cut -d= -f2 | sort -n | awk '{v[NR]=$1} END{if(NR)printf "== solve time ms: p50 %d  p90 %d  p99 %d  max %d\n",v[int((NR+1)*.5)],v[int((NR+1)*.9)],v[int((NR+1)*.99)<1?1:int((NR+1)*.99)>NR?NR:int((NR+1)*.99)],v[NR]}'
grep -o 'api=[0-9]*' $L | cut -d= -f2 | sort -n | awk '{v[NR]=$1} END{if(NR)printf "== api time ms:   p50 %d  p90 %d  max %d\n",v[int((NR+1)*.5)],v[int((NR+1)*.9)>NR?NR:int((NR+1)*.9)],v[NR]}'
echo "== pass $K / $A in ${E}s  ~$(( K*60/(E>0?E:1) )) CPM  (mac $(grep -c 'dev=mac.*PASS' $L) phone $(grep -c 'dev=phone.*PASS' $L) edge $(grep -c 'dev=edge.*PASS' $L))"; rm -f $L
