#!/bin/bash
# Redeploy this lab: the server on 10.69.2.167 and the three EE10 hosts.
# For any other machine, use deploy-server.sh and deploy-agent.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SERVER="${INSIGHTS_SSH:-sergei@10.69.2.167}"
URL="${INSIGHTS_URL:-http://10.69.2.167:8080}"
NODES=(${INSIGHTS_NODES:-10.69.0.102 10.69.0.103 10.69.0.104})

bash "$ROOT/deploy/deploy-server.sh" "$SERVER"

for ip in "${NODES[@]}"; do
  INSIGHTS_SSH="$SERVER" bash "$ROOT/deploy/deploy-agent.sh" "root@${ip}" EE10 \
    --kind nutanix \
    --description "Nutanix AHV cluster EE10" \
    --url "$URL" \
    --insights-host "$SERVER"
done

echo "Open ${URL}"
