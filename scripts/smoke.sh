#!/usr/bin/env bash
# API smoke test against a running WiFi Test Tool instance.
# Usage: scripts/smoke.sh [base-url]   (default http://127.0.0.1:18080)
# Requires: curl, python3. The checks are read-only (no active wireless tests).
set -euo pipefail

BASE="${1:-http://127.0.0.1:18080}"
BASE="${BASE%/}"

fail() { echo "[FAIL] $*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"

echo "[*] health"
HEALTH="$(curl -fsS -m 5 "$BASE/api/v1/health")"
echo "    $HEALTH"
echo "$HEALTH" | grep -q '"status":"ok"' || fail "health not ok"

echo "[*] system & tools"
SYS="$(curl -fsS -m 10 "$BASE/api/v1/system")"
echo "$SYS" | python3 -c '
import json, sys
d = json.load(sys.stdin)
if not d.get("version"):
    raise SystemExit("missing version")
print("    version:", d["version"])
print("    interfaces:", ", ".join(i["name"] for i in d.get("interfaces", [])) or "none")
tools = d.get("tools", [])
print("    tools:", sum(1 for t in tools if t.get("available")), "/", len(tools))
if not tools:
    raise SystemExit("tool list is empty")
print("    ap:", d.get("ap", {}).get("state"), "| phishing:", d.get("phishing", {}).get("state"))
'

echo "[*] compliance templates"
curl -fsS -m 10 "$BASE/api/v1/compliance/templates" | python3 -c '
import json, sys
d = json.load(sys.stdin)
items = d.get("templates", [])
ids = [t.get("id") for t in items]
if len(items) != 10 or "WIFI_COMP_010" not in ids:
    raise SystemExit(f"invalid compliance templates: {ids}")
print("    cases:", len(items))
'

echo "[*] dos modes"
curl -fsS -m 10 "$BASE/api/v1/dos/modes" >/dev/null
curl -fsS -m 10 "$BASE/api/v1/dos/modes" | grep -q 'deauth_flood' || fail "dos modes missing"
echo "    ok"

echo "[*] phishing templates"
curl -fsS -m 10 "$BASE/api/v1/phishing/templates" | grep -q 'wifi-auth' || fail "phishing templates missing"
echo "    ok"

echo "[*] API validation"
CODE="$(curl -sS -m 10 -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/analysis/pcap" \
  -H 'Content-Type: application/json' -d '{"capture":"../etc/passwd"}')"
[ "$CODE" = "400" ] || fail "invalid capture name should return 400, got $CODE"
echo "    ok"

echo "[*] frontend & SPA fallback"
curl -fsS -m 10 "$BASE/" | grep -qi '<div id="app">' || fail "frontend index missing"
curl -fsS -m 10 "$BASE/compliance" | grep -qi '<div id="app">' || fail "SPA fallback missing for /compliance"
echo "    ok"

echo "[ok] smoke test passed"
