#!/usr/bin/env bash
# API smoke test against a running WiFi Test Tool instance.
# Usage: scripts/smoke.sh [base-url]   (default http://127.0.0.1:18080)
# Requires: curl, python3. Does not trigger active wireless tests; creates and
# deletes a temporary compliance assessment.
set -euo pipefail

BASE="${1:-http://127.0.0.1:18080}"
BASE="${BASE%/}"
AUTH_ARGS=()
if [ -n "${WIFI_API_TOKEN:-}" ]; then
  AUTH_ARGS=(-H "Authorization: Bearer ${WIFI_API_TOKEN}")
fi

fail() { echo "[FAIL] $*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"

TMP="$(mktemp -d)"
ASSESSMENT_ID=""

cleanup() {
  if [ -n "$ASSESSMENT_ID" ]; then
    local code
    code="$(curl -sS -m 10 "${AUTH_ARGS[@]}" -o "$TMP/discard.out" -w '%{http_code}' -X DELETE \
      "$BASE/api/v1/compliance/assessments/$ASSESSMENT_ID" || true)"
    echo "[*] cleanup: delete assessment $ASSESSMENT_ID -> HTTP ${code:-000}"
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

echo "[*] health"
HEALTH="$(curl -fsS -m 5 "$BASE/api/v1/health")" || fail "health request failed"
echo "    $HEALTH"
echo "$HEALTH" | grep -q '"status":"ok"' || fail "health not ok"

if [ -n "${WIFI_API_TOKEN:-}" ]; then
  echo "[*] api token auth"
  UNAUTH_CODE="$(curl -sS -m 5 -o "$TMP/unauth.out" -w '%{http_code}' "$BASE/api/v1/system")" \
    || fail "unauthenticated GET /api/v1/system failed"
  [ "$UNAUTH_CODE" = "401" ] || fail "unauthenticated GET /api/v1/system should return 401 when WIFI_API_TOKEN is set, got $UNAUTH_CODE"
  echo "    ok (401 without token)"
fi

echo "[*] system"
SYS="$TMP/system.json"
curl -fsS -m 10 "${AUTH_ARGS[@]}" "$BASE/api/v1/system" -o "$SYS" || fail "GET /api/v1/system failed"
python3 - "$SYS" <<'PY' || fail "system check failed"
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    d = json.load(fh)
if not d.get("version"):
    raise SystemExit("missing version")
print("    version:", d["version"])
print("    interfaces:", ", ".join(i["name"] for i in d.get("interfaces", [])) or "none")
print("    ap:", d.get("ap", {}).get("state"), "| phishing:", d.get("phishing", {}).get("state"))
PY

echo "[*] tools"
TOOLS="$TMP/tools.json"
curl -fsS -m 15 "${AUTH_ARGS[@]}" "$BASE/api/v1/tools" -o "$TOOLS" || fail "GET /api/v1/tools failed"
python3 - "$TOOLS" <<'PY' || fail "tool report check failed"
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    d = json.load(fh)
tools = [t for t in (d.get("tools") or []) if isinstance(t, dict)]
by_name = {t.get("name"): t for t in tools}
core = ("iw", "hostapd", "dnsmasq", "tshark", "aircrack-ng", "mdk4")
available_total = sum(1 for t in tools if t.get("available"))
print("    available: %d/%d" % (available_total, len(tools)))
print("    core: " + ", ".join("%s=%s" % (n, "ok" if by_name.get(n, {}).get("available") else "missing") for n in core))
if available_total == 0:
    raise SystemExit("no tools are available")
missing = [n for n in core if n not in by_name]
if missing:
    raise SystemExit("core tools not reported: " + ", ".join(missing))
unavailable = [n for n in core if not by_name[n].get("available")]
if unavailable:
    raise SystemExit("core tools unavailable: " + ", ".join(unavailable))
PY

echo "[*] compliance templates"
curl -fsS -m 10 "${AUTH_ARGS[@]}" "$BASE/api/v1/compliance/templates" | python3 -c '
import json, sys
d = json.load(sys.stdin)
items = d.get("templates", [])
ids = [t.get("id") for t in items]
if len(items) != 10 or "WIFI_COMP_010" not in ids:
    raise SystemExit(f"invalid compliance templates: {ids}")
print("    cases:", len(items))
'

echo "[*] dos modes"
DOS="$TMP/dos-modes.json"
curl -fsS -m 10 "${AUTH_ARGS[@]}" "$BASE/api/v1/dos/modes" -o "$DOS" || fail "GET /api/v1/dos/modes failed"
grep -q 'deauth_flood' "$DOS" || fail "dos modes missing"
echo "    ok"

echo "[*] phishing templates"
curl -fsS -m 10 "${AUTH_ARGS[@]}" "$BASE/api/v1/phishing/templates" | grep -q 'wifi-auth' || fail "phishing templates missing"
echo "    ok"

echo "[*] core read endpoints"
check_json_get() {
  local path="$1" body="$TMP/body.json" code
  code="$(curl -sS -m 10 "${AUTH_ARGS[@]}" -o "$body" -w '%{http_code}' "$BASE$path")" || fail "GET $path failed"
  [ "$code" = "200" ] || fail "GET $path returned HTTP $code"
  python3 - "$body" <<'PY' || fail "GET $path did not return valid JSON"
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    json.load(fh)
PY
}
INTERFACES="$TMP/interfaces.json"
IFACE_CODE="$(curl -sS -m 10 "${AUTH_ARGS[@]}" -o "$INTERFACES" -w '%{http_code}' "$BASE/api/v1/interfaces")" \
  || fail "GET /api/v1/interfaces failed"
[ "$IFACE_CODE" = "200" ] || fail "GET /api/v1/interfaces returned HTTP $IFACE_CODE"
python3 - "$INTERFACES" <<'PY' || fail "GET /api/v1/interfaces must return JSON with an interfaces array"
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    data = json.load(fh)
if not isinstance(data, dict) or not isinstance(data.get("interfaces"), list):
    raise SystemExit("missing interfaces array")
PY
for endpoint in /api/v1/captures /api/v1/wordlists /api/v1/jobs \
  /api/v1/ap /api/v1/phishing /api/v1/compliance/assessments; do
  check_json_get "$endpoint"
done
echo "    ok"

echo "[*] API 404 JSON"
NOT_FOUND="$TMP/not-found.json"
NF_CODE="$(curl -sS -m 10 "${AUTH_ARGS[@]}" -o "$NOT_FOUND" -w '%{http_code}' "$BASE/api/v1/nonexistent")" \
  || fail "GET /api/v1/nonexistent failed"
[ "$NF_CODE" = "404" ] || fail "unknown API path should return 404, got $NF_CODE"
python3 - "$NOT_FOUND" <<'PY' || fail "404 response is not JSON with code/message"
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    body = json.load(fh)
if "code" not in body or not body.get("message"):
    raise SystemExit("missing code/message")
PY
echo "    ok"

echo "[*] cross-origin mutation blocked"
XORIGIN_CODE="$(curl -sS -m 10 "${AUTH_ARGS[@]}" -o "$TMP/discard.out" -w '%{http_code}' -X POST "$BASE/api/v1/scan" \
  -H 'Origin: https://evil.example' -H 'Content-Type: application/json' \
  -d '{"interface":"wlan0"}')" || fail "cross-origin POST /api/v1/scan failed"
[ "$XORIGIN_CODE" = "403" ] || fail "cross-origin POST /api/v1/scan should return 403, got $XORIGIN_CODE"
echo "    ok"

echo "[*] API validation"
CODE="$(curl -sS -m 10 "${AUTH_ARGS[@]}" -o "$TMP/discard.out" -w '%{http_code}' -X POST "$BASE/api/v1/analysis/pcap" \
  -H 'Content-Type: application/json' -d '{"capture":"../etc/passwd"}')"
[ "$CODE" = "400" ] || fail "invalid capture name should return 400, got $CODE"
echo "    ok"

echo "[*] frontend & SPA fallback"
INDEX="$TMP/index.html"
curl -fsS -m 10 "$BASE/" -o "$INDEX" || fail "frontend index request failed"
grep -qi '<div id="app">' "$INDEX" || fail "frontend index missing"
SPA="$TMP/spa.html"
curl -fsS -m 10 "$BASE/compliance" -o "$SPA" || fail "SPA fallback request failed"
grep -qi '<div id="app">' "$SPA" || fail "SPA fallback missing for /compliance"
ASSET_PATH="$(python3 - "$INDEX" <<'PY' | tr -d '\r'
import re, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    html = fh.read()
m = re.search(r"""<script[^>]+src=["'](/assets/[^"']+\.js)["']""", html)
if not m:
    raise SystemExit("no built /assets/*.js script reference found in index.html")
print(m.group(1))
PY
)" || fail "frontend index has no built JS asset reference"
ASSET="$TMP/asset.js"
ASSET_HEADERS="$TMP/asset.headers"
ASSET_CODE="$(curl -sS -m 15 -D "$ASSET_HEADERS" -o "$ASSET" -w '%{http_code}' "$BASE$ASSET_PATH")" \
  || fail "JS asset request failed"
[ "$ASSET_CODE" = "200" ] || fail "JS asset $ASSET_PATH returned HTTP $ASSET_CODE"
[ -s "$ASSET" ] || fail "JS asset $ASSET_PATH is empty"
ETAG="$(grep -i -m 1 '^etag:' "$ASSET_HEADERS" | sed -e 's/^[^:]*:[[:space:]]*//' | tr -d '\r' || true)"
[ -n "$ETAG" ] || fail "JS asset $ASSET_PATH missing ETag header"
ASSET_COND_CODE="$(curl -sS -m 15 -o "$TMP/asset-cond.js" -w '%{http_code}' \
  -H "If-None-Match: $ETAG" "$BASE$ASSET_PATH")" || fail "conditional JS asset request failed"
[ "$ASSET_COND_CODE" = "304" ] || fail "conditional JS asset $ASSET_PATH should return 304, got $ASSET_COND_CODE"
echo "    asset: $ASSET_PATH (HTTP 200, ETag $ETAG, conditional HTTP 304)"
MISSING_ASSET_CODE="$(curl -sS -m 10 -o "$TMP/missing-asset.out" -w '%{http_code}' \
  "$BASE/assets/does-not-exist-smoke.js")" || fail "missing asset request failed"
[ "$MISSING_ASSET_CODE" = "404" ] || fail "missing hashed asset /assets/does-not-exist-smoke.js should return 404, got $MISSING_ASSET_CODE"
echo "    missing asset: /assets/does-not-exist-smoke.js (HTTP 404)"

echo "[*] compliance round-trip"
CREATE_BODY="$TMP/assessment.json"
CREATE_CODE="$(curl -sS -m 15 "${AUTH_ARGS[@]}" -o "$CREATE_BODY" -w '%{http_code}' -X POST \
  "$BASE/api/v1/compliance/assessments" -H 'Content-Type: application/json' \
  -d "{\"name\":\"Smoke Test $(date +%s)-$$\",\"dut\":{\"vendor\":\"Smoke\",\"model\":\"CI\",\"mode\":\"AP\"},\"version\":\"smoke\"}")" \
  || fail "create assessment request failed"
[ "$CREATE_CODE" = "201" ] || fail "create assessment returned HTTP $CREATE_CODE: $(cat "$CREATE_BODY")"
ASSESSMENT_ID="$(python3 - "$CREATE_BODY" <<'PY' | tr -d '\r'
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    data = json.load(fh)
aid = data.get("id", "")
if not aid:
    raise SystemExit("assessment id missing")
cases = data.get("cases") or []
if len(cases) != 10:
    raise SystemExit("expected 10 cases, got %d" % len(cases))
print(aid)
PY
)" || fail "create assessment response invalid"

AUTO_BODY="$TMP/auto.json"
AUTO_CODE="$(curl -sS -m 30 "${AUTH_ARGS[@]}" -o "$AUTO_BODY" -w '%{http_code}' -X POST \
  "$BASE/api/v1/compliance/assessments/$ASSESSMENT_ID/auto/WIFI_COMP_010" \
  -H 'Content-Type: application/json' \
  -d '{"kernel":"6.17.0-29-generic","hostapd":"2.10","wpa_supplicant":"2.10","vendor_proof":true}')" \
  || fail "SBOM auto evaluation request failed"
[ "$AUTO_CODE" = "200" ] || fail "SBOM auto evaluation returned HTTP $AUTO_CODE: $(cat "$AUTO_BODY")"
python3 - "$AUTO_BODY" <<'PY' || fail "SBOM auto evaluation result invalid"
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    data = json.load(fh)
case = next((c for c in data.get("cases", []) if c.get("id") == "WIFI_COMP_010"), None)
if case is None:
    raise SystemExit("WIFI_COMP_010 case missing")
result = case.get("auto_result") or {}
if result.get("kind") != "sbom":
    raise SystemExit("auto_result.kind = %r, want 'sbom'" % result.get("kind"))
if not case.get("evidence"):
    raise SystemExit("no auto evidence recorded")
PY

REPORT="$TMP/report.md"
REPORT_CODE="$(curl -sS -m 20 "${AUTH_ARGS[@]}" -o "$REPORT" -w '%{http_code}' \
  "$BASE/api/v1/compliance/assessments/$ASSESSMENT_ID/report")" || fail "report request failed"
[ "$REPORT_CODE" = "200" ] || fail "compliance report returned HTTP $REPORT_CODE"
[ -s "$REPORT" ] || fail "compliance report is empty"
grep -q 'WIFI_COMP_010' "$REPORT" || fail "compliance report missing WIFI_COMP_010"

EXPORT="$TMP/export.zip"
EXPORT_HEADERS="$TMP/export.headers"
EXPORT_CODE="$(curl -sS -m 30 "${AUTH_ARGS[@]}" -D "$EXPORT_HEADERS" -o "$EXPORT" -w '%{http_code}' \
  "$BASE/api/v1/compliance/assessments/$ASSESSMENT_ID/export")" || fail "export request failed"
[ "$EXPORT_CODE" = "200" ] || fail "compliance export returned HTTP $EXPORT_CODE"
[ -s "$EXPORT" ] || fail "compliance export is empty"
grep -qi '^content-type: *application/zip' "$EXPORT_HEADERS" || fail "compliance export is not application/zip"
python3 - "$EXPORT" <<'PY' || fail "compliance export is not a valid ZIP archive"
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as zf:
    if not zf.namelist():
        raise SystemExit("export zip has no entries")
PY

DELETE_CODE="$(curl -sS -m 10 "${AUTH_ARGS[@]}" -o "$TMP/discard.out" -w '%{http_code}' -X DELETE \
  "$BASE/api/v1/compliance/assessments/$ASSESSMENT_ID")" || fail "delete assessment request failed"
[ "$DELETE_CODE" = "200" ] || fail "delete assessment returned HTTP $DELETE_CODE"
echo "    assessment $ASSESSMENT_ID created, evaluated, exported and deleted"
ASSESSMENT_ID=""

echo "[ok] smoke test passed"
