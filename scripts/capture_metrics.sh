#!/usr/bin/env bash
#  ./capture_metrics.sh <GATE_URL> <IMAGE_REF> <REPOSITORY> <DIGEST>
# set -x
set -euo pipefail

GATE_URL="${1:?usage: capture_metrics.sh <GATE_URL> <IMAGE_REF> <REPOSITORY> <DIGEST>}"
IMAGE="${2:?}"
REPO="${3:?}"
DIGEST="${4:-demo-digest}"

OUT_DIR="metrics"
mkdir -p "$OUT_DIR"
CSV="$OUT_DIR/latency.csv"
echo "n,latency_ms,decision" > "$CSV"

N=50
for i in $(seq 1 "$N"); do
  T0=$(date +%s%N)
  RESP=$(curl -s -X POST "$GATE_URL/verdict" -H 'Content-Type: application/json' \
    -d "{\"image\":\"$IMAGE\",\"digest\":\"$DIGEST\",\"repository\":\"$REPO\"}")
  T1=$(date +%s%N)
  LAT=$(( (T1 - T0) / 1000000 ))
  DEC=$(echo "$RESP" | jq -r .decision)
  echo "$i,$LAT,$DEC" >> "$CSV"
done

python3 - "$CSV" <<'EOF'
import csv, sys, statistics
rows = list(csv.DictReader(open(sys.argv[1])))
lat = sorted(int(r["latency_ms"]) for r in rows)
def pct(p): 
    return lat[min(len(lat)-1, int(len(lat)*p/100))]
print(f"n={len(lat)}")
print(f"p50={pct(50)} ms  p95={pct(95)} ms  p99={pct(99)} ms")
print(f"mean={statistics.mean(lat):.1f} ms  max={lat[-1]} ms")
deny = sum(1 for r in rows if r["decision"] == "deny")
print(f"allow={len(lat)-deny}  deny={deny}")
EOF

echo "--- экспорт метрик ---"
curl -s "$GATE_URL/metrics" | grep '^scsgate_' > "$OUT_DIR/gate.prom" || true
echo "Файлы: $CSV, $OUT_DIR/gate.prom"
