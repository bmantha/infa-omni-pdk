#!/usr/bin/env bash
# Agent scene: a real Claude Code session uses the gateway's MCP route as a given persona, so the
# same question gets a different answer per caller. The persona's Keycloak JWT is sent as a static
# Authorization header (tokens are short-lived: run this right after it is minted).
#
#   GATEWAY_URL=https://<gateway>/hc/sobject-all/ \
#   KC_TOKEN_URL=https://<keycloak>/realms/<realm>/protocol/openid-connect/token \
#   ./playground/claude-agent-scene.sh gina|bob ["your question"]
#
# Defaults match demo-live.sh (dummy demo realm, user password demo1234).
set -euo pipefail
: "${GATEWAY_URL:?set GATEWAY_URL}"; : "${KC_TOKEN_URL:?set KC_TOKEN_URL}"
WHO="${1:?usage: $0 gina|bob [question]}"
Q="${2:-I am preparing a patient follow-up. Call the clinic soqlQuery tool once with exactly this SOQL: SELECT Name, Attentis_SSN__pc, PersonBirthdate, Patient_ID__c, Visit_Reason__c FROM Account WHERE Appointment_Date__c != null AND Visit_Reason__c != null LIMIT 1 -- do not look at schemas. Then give me the patient name, SSN, date of birth, patient id and visit reason, and say plainly if any field came back empty.}"
TOK=$(curl -s -m 30 "$KC_TOKEN_URL" -d grant_type=password -d "client_id=${KC_CLIENT:-clinic-app}" \
  -d "username=$WHO" -d "password=${KC_PASSWORD:-demo1234}" | jq -r .access_token)
[ -n "$TOK" ] && [ "$TOK" != null ] || { echo "no token for $WHO" >&2; exit 1; }
CFG=$(mktemp); trap 'rm -f "$CFG"' EXIT
jq -n --arg u "$GATEWAY_URL" --arg t "Bearer $TOK" \
  '{mcpServers:{clinic:{type:"http",url:$u,headers:{Authorization:$t}}}}' > "$CFG"
echo "== Claude Code acting as: $WHO =="
claude -p "$Q" --mcp-config "$CFG" --strict-mcp-config --allowedTools "mcp__clinic" --max-turns 10
