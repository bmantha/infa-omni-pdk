#!/usr/bin/env bash
# Live demo: this policy in front of Salesforce's hosted `sobject-all` MCP server, with the DAM
# rules coming from a real CDGC org and caller identity from a Keycloak-issued JWT (verified by the
# gateway's JWT Validation policy; the gate reads the groups claim).
#
#   GATEWAY_URL=https://<gateway>/hc/sobject-all/ \
#   KC_TOKEN_URL=https://<keycloak>/realms/<realm>/protocol/openid-connect/token \
#   ./playground/demo-live.sh
#
# Nothing org-specific lives in this repo. Defaults assume a public client `clinic-app` with users
# gina (analyst) and bob (regulator), password demo1234 -- a dummy demo realm; override via env.
set -euo pipefail
: "${GATEWAY_URL:?set GATEWAY_URL to the gateway route in front of sobject-all}"
: "${KC_TOKEN_URL:?set KC_TOKEN_URL to the Keycloak realm token endpoint}"
KC_CLIENT="${KC_CLIENT:-clinic-app}"; KC_PASSWORD="${KC_PASSWORD:-demo1234}"
FORGED_GROUP="${FORGED_GROUP:-some-idmc-group-id}"
QUERY="${QUERY:-SELECT Name, Attentis_SSN__pc, PersonBirthdate, Patient_ID__c, Visit_Reason__c FROM Account WHERE Appointment_Date__c != null AND Visit_Reason__c != null LIMIT 2}"
HDR=(-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream')

call() { # $1 label, $2 keycloak user ('' = no token), $3 forged x-dam-user-groups value (optional)
  local h=("${HDR[@]}") sid tok
  if [ -n "$2" ]; then
    tok=$(curl -s -m 30 "$KC_TOKEN_URL" -d grant_type=password -d "client_id=$KC_CLIENT" -d "username=$2" -d "password=$KC_PASSWORD" | jq -r .access_token)
    h+=(-H "Authorization: Bearer $tok")
  fi
  [ -n "${3:-}" ] && h+=(-H "x-dam-user-groups: $3")
  echo "=== $1"
  sid=$(curl -s -m 30 -D - -o /tmp/demo-live.i "${h[@]}" -X POST "$GATEWAY_URL" \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"demo","version":"1"}}}' \
    | tee /tmp/demo-live.ih | awk 'tolower($1)=="mcp-session-id:"{print $2}' | tr -d '\r')
  if [ -z "$sid" ]; then head -1 /tmp/demo-live.ih | tr -d '\r'; cat /tmp/demo-live.i; echo; echo; return; fi
  h+=(-H "mcp-session-id: $sid")
  curl -s -m 60 -D /tmp/demo-live.h -o /tmp/demo-live.b "${h[@]}" -X POST "$GATEWAY_URL" \
    -d "$(jq -nc --arg q "$QUERY" '{jsonrpc:"2.0",id:3,method:"tools/call",params:{name:"soqlQuery",arguments:{q:$q}}}')"
  tr -d '\r' </tmp/demo-live.h | grep -iE '^(HTTP|x-classification-gate-status)' || true
  jq -c '.error // (.result.structuredContent.records | map(del(.attributes)))' /tmp/demo-live.b
  echo
}

call "no token (rejected by JWT Validation)" ""
call "analyst gina (no IDMC group -> DAM default redaction)" gina
call "regulator bob (IDMC group exempt -> retained)" bob
call "gina + forged x-dam-user-groups header (ignored in claim mode)" gina "$FORGED_GROUP"
