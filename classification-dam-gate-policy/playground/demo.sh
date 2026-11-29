#!/usr/bin/env bash
# demo.sh — Classification Gate + Data Access Management (DAM): one MCP tool, one route, three
# callers, three different outcomes. Then a data steward edits a DAM rule and the gateway follows.
#
# The route allows unmasked data up to MEDIUM (maxAllowedClassification). The upstream MCP mock
# ALWAYS returns the raw patient record — everything the client sees beyond that is the gateway
# evaluating CDGC classifications + DAM de-identification rules for the caller.
#
#   Gina   groups=Analytics, usage=Marketing Analytics
#          DAM rule "Analytics de-identification" -> patientId tokenized, fullName -> initial,
#          visitReason (HIGH) redacted. Nothing unmasked above MEDIUM -> ALLOWED, DE-IDENTIFIED.
#   Bob    groups=Regulatory Reporting
#          DAM rule "Regulatory full access" -> RETAIN everything. Unmasked HIGH data exceeds this
#          route's MEDIUM ceiling -> BLOCKED (JSON-RPC -32015). DAM entitles Bob; the route doesn't.
#   Anon   no DAM groups
#          No rule matches -> DAM's default protection (redact) on every classified field.
#
#   Governance event: the steward changes the Analytics rule to RETAIN visitReason. After the
#   policy's refresh (30s here), Gina's exact same call is BLOCKED — no redeploy, no restart.
#
# Usage:
#   ./playground/demo.sh            (after `make run` is up, or it starts the stack itself)
#   ./playground/demo.sh --cleanup
#
# In production the x-dam-* headers MUST be set by a trusted upstream policy (e.g. JWT validation
# mapping IdP group / purpose claims); a client must never be able to choose its own groups.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
GATEWAY="http://localhost:8081/mcp/"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
info()    { echo -e "${CYAN}▶ $*${NC}"; }
success() { echo -e "${GREEN}✔ $*${NC}"; }
warn()    { echo -e "${YELLOW}⚠ $*${NC}"; }
fail()    { echo -e "${RED}✘ $*${NC}"; }
header()  { echo -e "\n${BOLD}━━━ $* ━━━${NC}"; }

if docker compose version &>/dev/null; then DC="docker compose"; else DC="docker-compose"; fi

cleanup() { info "Tearing down..."; (cd "$SCRIPT_DIR" && $DC down --remove-orphans 2>/dev/null) || true; }
if [[ "${1:-}" == "--cleanup" ]]; then cleanup; success "Done."; exit 0; fi

WASM_PATH="$PROJECT_ROOT/target/wasm32-wasip1/release/classification_dam_gate_policy.wasm"
[[ -f "$WASM_PATH" ]] || { fail "WASM not found at $WASM_PATH — run  make build  first."; exit 1; }
[[ -f "$SCRIPT_DIR/config/registration.yaml" ]] || { fail "No playground/config/registration.yaml — run  make run  once (it generates one)."; exit 1; }

header "Starting playground stack"
(cd "$SCRIPT_DIR" && $DC up -d)
info "Waiting for Flex Gateway..."
for i in $(seq 1 30); do
  if curl -s -o /dev/null "$GATEWAY"; then success "Flex Gateway is up (port 8081)"; break; fi
  sleep 2
  [[ "$i" == 30 ]] && { fail "Flex Gateway did not become ready after 60s"; exit 1; }
done

# call <label> <groups> <usage>  -> prints status headers + body
call() {
  local args=(-s -D - -X POST "$GATEWAY" -H "Content-Type: application/json"
              -d '{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"get_patient_checkin"}}')
  [[ -n "$2" ]] && args+=(-H "x-dam-user-groups: $2")
  [[ -n "$3" ]] && args+=(-H "x-dam-usage-context: $3")
  curl "${args[@]}"
}

show() {
  local resp="$1"
  echo "$resp" | tr -d '\r' | grep -iE '^(HTTP/|x-classification-gate|x-dam-)' | sed 's/^/  /'
  local body; body="$(echo "$resp" | tr -d '\r' | sed '1,/^$/d')"
  if command -v jq &>/dev/null; then
    echo "$body" | jq -C '.result.structuredContent.records[0] // .error' 2>/dev/null | sed 's/^/  /' || echo "  $body"
  else
    echo "  $body"
  fi
}

steward() {  # steward <json>  -> PUT /dam/rule on the cdgcapi mock, from inside the network
  (cd "$SCRIPT_DIR" && $DC exec -T cdgcapi python -c '
import sys, urllib.request
req = urllib.request.Request("http://localhost/dam/rule", data=sys.argv[1].encode(), method="PUT")
print(urllib.request.urlopen(req).read().decode())' "$1")
}

header "Gina — Analytics / Marketing Analytics"
R=$(call gina "Analytics" "Marketing Analytics"); show "$R"
[[ "$R" == *"deidentified"* && "$R" != *"sertraline"* ]] && success "Allowed, de-identified by the gateway per DAM — no clinical text, no name" || warn "Unexpected result"

header "Bob — Regulatory Reporting"
R=$(call bob "Regulatory Reporting" "Regulatory Reporting"); show "$R"
[[ "$R" == *"-32015"* && "$R" != *"sertraline"* ]] && success "Blocked: DAM retains HIGH data for Bob, but this route's ceiling is MEDIUM" || warn "Unexpected result"

header "Anonymous — no DAM groups"
R=$(call anon "" ""); show "$R"
[[ "$R" == *"deidentified"* && "$R" != *"Jordan"* ]] && success "No DAM rule matched — DAM default (redact) applied to every classified field" || warn "Unexpected result"

header "Governance event — steward edits the DAM rule"
info "Analytics de-identification: visitReason (Clinical Visit Reason, HIGH) Redact -> Retain"
steward '{"ruleName":"Analytics de-identification","classificationId":"ceaa1ca4-764d-4458-abc8-146ffee68222","protectionId":"p-retain"}' | sed 's/^/  /'
info "Waiting 31s for the governance snapshot to refresh (refreshIntervalSeconds: 30)..."
sleep 31

header "Gina again — same call"
R=$(call gina "Analytics" "Marketing Analytics"); show "$R"
[[ "$R" == *"-32015"* ]] && success "Now blocked: DAM would hand Gina raw HIGH data, which this route does not allow" || warn "Unexpected result (snapshot may not have refreshed yet)"

info "Restoring the rule (Retain -> Redact)"
steward '{"ruleName":"Analytics de-identification","classificationId":"ceaa1ca4-764d-4458-abc8-146ffee68222","protectionId":"p-redact"}' >/dev/null

header "Summary"
echo "  Same route, same tool, same WASM. Who you are (DAM groups + purpose) decides what you see;"
echo "  the route's ceiling decides what may ever leave unmasked; CDGC + DAM stay the source of truth."
echo ""
info "Stack still running. Tear down with: ./playground/demo.sh --cleanup"
