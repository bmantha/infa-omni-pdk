#!/usr/bin/env bash
# probe-dam-api.sh — check the LIVE shape of the IDMC DAM list responses this policy parses.
#
# The DAM API reference documents the request side but not the list-response envelope, so the
# policy parses defensively (bare array, or data/items/content/results/records/... envelopes).
# Run this once against your org to confirm, and compare with mocks/mock_server.py.
#
# Usage (creds come from your environment / a local .env — never commit them):
#   IDMC_LOGIN_URL=https://dm-us.informaticacloud.com \
#   IDMC_API_URL=https://cdgc-api.dm-us.informaticacloud.com \
#   IDMC_USERNAME=... IDMC_PASSWORD=... ./playground/probe-dam-api.sh
#
# Prints only structure (top-level keys, item count, first item's keys and a condition/locator
# sample) — not the full payload — so the output is safe to paste into an issue.

set -euo pipefail
: "${IDMC_LOGIN_URL:?set IDMC_LOGIN_URL}" "${IDMC_API_URL:?set IDMC_API_URL}"
: "${IDMC_USERNAME:?set IDMC_USERNAME}" "${IDMC_PASSWORD:?set IDMC_PASSWORD}"
command -v jq >/dev/null || { echo "jq is required"; exit 1; }

LOGIN=$(curl -sf -X POST "$IDMC_LOGIN_URL/identity-service/api/v1/Login" \
  -H 'Content-Type: application/json' \
  -d "$(jq -n --arg u "$IDMC_USERNAME" --arg p "$IDMC_PASSWORD" '{username:$u,password:$p}')")
SESSION=$(jq -r .sessionId <<<"$LOGIN"); ORG=$(jq -r .orgId <<<"$LOGIN")
JWT=$(curl -sf "$IDMC_LOGIN_URL/identity-service/api/v1/jwt/Token?client_id=idmc_api&nonce=probe$(date +%s)" \
  -H "IDS-SESSION-ID: $SESSION" -H "Cookie: USER_SESSION=$SESSION" | jq -r .jwt_token)

for resource in precedence-tiers data-protections data-deidentifications; do
  echo "━━━ $resource"
  curl -s -w '\nHTTP %{http_code}\n' "$IDMC_API_URL/data360/dam/api/v1/$resource?offset=0&limit=500" \
    -H "Authorization: Bearer $JWT" -H "X-INFA-ORG-ID: $ORG" -H 'Accept: application/json' \
  | awk '/^HTTP [0-9]+$/{print > "/dev/stderr"; next} {print}' \
  | jq '
      def items: if type == "array" then . else (.data // .items // .content // .results // .records // .elements // []) end;
      {
        topLevel: (if type == "object" then keys else "array" end),
        count: (items | length),
        firstItemKeys: (items[0] // {} | keys),
        sample: (items[0] // {} | {
          id, internalId, rank, enabled, enforcementMethod, precedenceTier, effectiveDate, endDate,
          techniques: (.dataProtectionTechniques // [] | map({dataProtectionTechniqueType, appliesToDataType, parameters})),
          ruleCount: (.dataDeIdentificationRules // [] | length),
          firstRuleCondition: (.dataDeIdentificationRules[0].condition // null),
          firstFieldLocator: (.dataDeIdentificationRules[0].fieldLevelProtections[0] // null)
        })
      }'
done
