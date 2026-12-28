#!/usr/bin/env bash
# API smoke test against a running WiFi Test Tool instance.
# Usage: scripts/smoke.sh [base-url]   (default http://127.0.0.1:18080)
set -euo pipefail
BASE="${1:-http://127.0.0.1:18080}"

fail() { echo "[FAIL] $*" >&2; exit 1; }
json_field() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

echo "[*] health"
HEALTH="$(curl -fsS "$BASE/api/v1/health")"
echo "    $HEALTH"
echo "$HEALTH" | grep -q '"status":"ok"' || fail "health not ok"

echo "[*] system"
SYS="$(curl -fsS "$BASE/api/v1/system")"
echo "$SYS" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("    version:", d["version"])
print("    interfaces:", ", ".join(i["name"] for i in d["interfaces"]) or "none")
print("    tools:", sum(1 for t in d["tools"] if t["available"]), "/", len(d["tools"]))
print("    fragattacks VM:", d["fragattacks"]["state"], d["fragattacks"].get("reason", ""))
'

echo "[*] dos modes"
curl -fsS "$BASE/api/v1/dos/modes" | grep -q 'deauth_flood' || fail "dos modes missing"
echo "    ok"

echo "[*] fragattacks catalog"
curl -fsS "$BASE/api/v1/fragattacks/catalog" | grep -q 'CVE-2020-24588' || fail "frag catalog missing"
echo "    ok"

echo "[*] phishing templates"
curl -fsS "$BASE/api/v1/phishing/templates" | grep -q 'wifi-auth' || fail "phishing templates missing"
echo "    ok"

echo "[*] frontend"
curl -fsS "$BASE/" | grep -qi '<div id="app">' || fail "frontend index missing"
echo "    ok"

echo "[ok] smoke test passed"
