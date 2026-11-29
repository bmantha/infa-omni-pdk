#!/usr/bin/env bash
# Live demo: this policy in front of Salesforce's hosted `sobject-all` MCP server, with the DAM
# rules coming from a real CDGC org. Three callers, one SOQL query, one route.
#
#   GATEWAY_URL=https://<your-gateway>/hc/sobject-all/ \
#   EXEMPT_GROUP=<IDMC group id exempt in your DAM rule> ./playground/demo-live.sh
#
# Nothing org-specific lives in this repo: pass your own gateway URL and group id. The query
# assumes the governed columns from the README's "Live demo" section; override QUERY if yours differ.
set -euo pipefail
: "${GATEWAY_URL:?set GATEWAY_URL to the gateway route in front of sobject-all}"
: "${EXEMPT_GROUP:?set EXEMPT_GROUP to the group id your DAM rule exempts}"
ANALYST_GROUP="${ANALYST_GROUP:-some-other-group}"
QUERY="${QUERY:-SELECT Name, Attentis_SSN__pc, PersonBirthdate, Patient_ID__c, Visit_Reason__c, Appointment_Date__c FROM Account WHERE Appointment_Date__c != null AND Visit_Reason__c != null LIMIT 2}"
HDR=(-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream')

call() { # $1 = caller label, $2 = comma-separated groups ('' = anonymous)
  local h=("${HDR[@]}"); [ -n "$2" ] && h+=(-H "x-dam-user-groups: $2")
  local sid
  sid=$(curl -s -m 30 -D - -o /dev/null "${h[@]}" -X POST "$GATEWAY_URL" \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"demo","version":"1"}}}' \
    | awk 'tolower($1)=="mcp-session-id:"{print $2}' | tr -d '\r')
  [ -n "$sid" ] && h+=(-H "mcp-session-id: $sid")
  echo "=== $1"
  curl -s -m 60 -D /tmp/demo-live.h -o /tmp/demo-live.b "${h[@]}" -X POST "$GATEWAY_URL" \
    -d "$(jq -nc --arg q "$QUERY" '{jsonrpc:"2.0",id:3,method:"tools/call",params:{name:"soqlQuery",arguments:{q:$q}}}')"
  tr -d '\r' </tmp/demo-live.h | grep -iE '^(HTTP|x-classification-gate-status)' || true
  jq -c '.error // (.result.structuredContent.records | map(del(.attributes)))' /tmp/demo-live.b
  echo
}

call "anonymous (no rule matches -> DAM default: redact)" ""
call "analyst (rule: mask PHI unless exempt group)" "$ANALYST_GROUP"
call "regulatory (exempt group -> retained by DAM)" "$EXEMPT_GROUP"
