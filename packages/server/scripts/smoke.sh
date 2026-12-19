#!/usr/bin/env bash
# Checks a running service built from open-connect.example.json: it answers /healthz, loads the
# catalog and refuses a token for an unconnected principal with 409 not_connected.
set -euo pipefail
url="${1:-http://localhost:3000}"
for _ in $(seq 30); do curl -fs "$url/healthz" >/dev/null && break; sleep 1; done
curl -fs "$url/healthz"
status=$(curl -s -o /tmp/oc-smoke.json -w '%{http_code}' -X POST "$url/v1/token" \
  -H "authorization: Bearer $TRIAGE_BOT_SERVICE_TOKEN" -H 'content-type: application/json' \
  -d '{"connection":"linear","principal":{"type":"agent","id":"triage-bot"},"tool":"linear.read"}')
grep -q '"code":"not_connected"' /tmp/oc-smoke.json && [ "$status" = 409 ] || { echo "unexpected $status: $(cat /tmp/oc-smoke.json)"; exit 1; }
echo " token refusal: $status not_connected"
