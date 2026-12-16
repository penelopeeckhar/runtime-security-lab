#!/usr/bin/env bash
# Usage: count-alerts.sh <pod-name> <seconds> [rule-name] [max-attempts]
# Counts Falco alerts for a pod during a time window, from Falco's own event timestamps.
# A window is "clean" when the real elapsed time is close to the requested duration and
# the largest gap between two alerts stays small (no VM stall). Otherwise it is repeated.
pod="$1"; secs="$2"; rule="${3:-Unexpected Shell in detection-lab}"; max="${4:-4}"
for attempt in $(seq 1 "$max"); do
  s0=$(date +%s); t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  sleep "$secs"
  s1=$(date +%s); elapsed=$((s1 - s0))
  times=$(kubectl -n falco logs -l app.kubernetes.io/name=falco -c falco --tail=-1 --since-time="$t0" \
    | grep "\"rule\":\"$rule\"" | grep "k8s_pod_name=$pod" \
    | grep -o '"time":"[^"]*"' | cut -d'"' -f4 | sed 's/\.[0-9]*Z$//' | sort)
  n=$(printf '%s\n' "$times" | grep -c .)
  maxgap=0; prev=""
  while read -r t; do
    [ -z "$t" ] && continue
    e=$(date -u -d "$t" +%s)
    if [ -n "$prev" ] && [ $((e - prev)) -gt "$maxgap" ]; then maxgap=$((e - prev)); fi
    prev=$e
  done <<< "$times"
  verdict="CLEAN"; { [ "$elapsed" -gt $((secs + 8)) ] || [ "$maxgap" -gt 10 ]; } && verdict="STALLED"
  echo "attempt $attempt: start=$t0 requested=${secs}s elapsed=${elapsed}s alerts=$n max_gap=${maxgap}s -> $verdict"
  [ "$verdict" = "CLEAN" ] && { echo "RESULT: $n alerts for pod $pod in ${secs}s (rule: $rule)"; exit 0; }
done
echo "RESULT: no clean window after $max attempts (last count: $n)"
exit 0
