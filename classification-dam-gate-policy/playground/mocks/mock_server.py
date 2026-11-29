#!/usr/bin/env python3
"""Stdlib-only stand-ins for the IDMC APIs the Classification Gate (DAM) policy calls, for the
local playground (`make run`). Not meant to be realistic -- just enough to exercise the policy's
Login -> JWT -> column classifications -> classification sensitivity -> DAM (precedence tiers,
data protections, data de-identification policies) sequence in Docker, seeded with the demo
fixture (OCCE1B_CLINICNORTH_PATIENTINTAKE_RAW).

Role is picked with the ROLE env var (cdgclogin|cdgcapi|backend), port with PORT (default 80).

The DAM fixture models the policy a data steward would author in CDGC Data Access Management
for the clinic intake table:

  rank 1  "Regulatory full access"       group "Regulatory Reporting"            -> Retain all
  rank 2  "Analytics de-identification"  group "Analytics" AND usage
                                         "Marketing Analytics"                   -> tokenize patient
                                                                                    id, keep name
                                                                                    initial, redact
                                                                                    visit reason
  anyone else                            no rule matches                         -> DAM default
                                                                                    (redact)

Live governance mutations (no restart; picked up on the policy's next refresh):

    # Steward changes which protection a rule applies to a classification.
    curl -X PUT http://<cdgcapi-host>/dam/rule \\
      -d '{"ruleName": "Analytics de-identification", "classificationId": "<id>", "protectionId": "p-retain"}'

    # Link a classification to a column / change a classification's sensitivity.
    curl -X PUT http://<cdgcapi-host>/classification -d '{"columnId": "<id>", "classificationId": "<id>"}'
    curl -X PUT http://<cdgcapi-host>/sensitivity    -d '{"classificationId": "<id>", "sensitivity": "MEDIUM"}'

(Only reachable inside the Docker network; demo.sh wraps these with `docker compose exec`.)

`backend` stands in for the upstream MCP server: it returns the patient-intake record as an MCP
tools/call result, both as text content (a JSON string) and as structuredContent, so the demo
shows the gateway de-identifying both shapes.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

ROLE = os.environ.get("ROLE", "cdgclogin")
PORT = int(os.environ.get("PORT", "80"))

COL_PATIENT_ID = "9c3d6045-db8a-4bca-897a-1acc686487fa"
COL_FULL_NAME = "6d26d67b-3ee3-4d23-817b-69fb91fabbb9"
COL_APPOINTMENT_DATE = "86330022-c7c9-4e41-91c7-639f66356dab"
COL_VISIT_REASON = "b7e13420-4841-4bbe-86c0-002b1d9af165"

CLS_PATIENT_ID = "8564078f-e3f3-4c4d-a424-cfc517ccc079"
CLS_FULL_NAME = "95da15ba-025c-4a7a-85c7-9133fec97bb9"
CLS_VISIT_REASON = "ceaa1ca4-764d-4458-abc8-146ffee68222"

COLUMNS = {
    COL_PATIENT_ID: {"name": "PATIENT_ID", "classifications": [CLS_PATIENT_ID]},
    COL_FULL_NAME: {"name": "FULL_NAME", "classifications": [CLS_FULL_NAME]},
    COL_APPOINTMENT_DATE: {"name": "APPOINTMENT_DATE", "classifications": []},
    COL_VISIT_REASON: {"name": "VISIT_REASON", "classifications": [CLS_VISIT_REASON]},
}

CLASSIFICATION_SENSITIVITY = {
    CLS_VISIT_REASON: "HIGH",   # Clinical Visit Reason
    CLS_PATIENT_ID: "MEDIUM",   # Patient Identifier
    CLS_FULL_NAME: "MEDIUM",    # Patient Full Name
}

# Live shape: precedence is the tier rank, then the tier's policyOrdering (not list order).
PRECEDENCE_TIERS = [{"id": "tier-clinical", "name": "Clinical data", "rank": 100,
                     "policyOrdering": ["dam-clinic-north-intake"]}]


def technique(kind, data_type="UNKNOWN", parameters=None):
    return {"dataProtectionTechniqueType": kind, "appliesToDataType": data_type, "parameters": parameters}


DATA_PROTECTIONS = [
    # Live shape: one technique per data type; unknown types are redacted.
    {"id": "p-retain", "name": "Retain value", "dataProtectionTechniques": [
        technique("REDACT_WITH_NULL_FUNCTION", "UNKNOWN"),
        *[technique("RETAIN_FUNCTION", t) for t in ("STRING", "INTEGER", "DATE", "DECIMAL", "TIMESTAMP")]]},
    {"id": "p-redact", "name": "Redact", "dataProtectionTechniques": [technique("REDACT_WITH_NULL_FUNCTION")]},
    {"id": "p-tokenize", "name": "Consistent token",
     "dataProtectionTechniques": [technique("TOKENISE_FUNCTION", "STRING", {"consistent": True})]},
    {"id": "p-initial", "name": "First initial",
     "dataProtectionTechniques": [technique("TRUNCATE_FUNCTION", "STRING",
                                            {"length": "1", "behaviour": "PRESERVE_FIRST_FEW_CHARACTERS"})]},
]
PROTECTION_IDS = {p["id"] for p in DATA_PROTECTIONS}


def locator(classification_id):
    return {"dialect": "basic-object-locator", "version": "1.0",
            "query": {"path": "cdgc::dataelement.classifications[*].id", "value": classification_id}}


def group_is(group):
    return {"isAnyOf": [{"path": "context::principal.groups"},
                        {"constant": {"__type": "group_identifier", "type": "PLAIN", "id": group}}]}


def usage_is(usage):
    return {"isAnyOf": [{"path": "context::request.usage"}, {"constant": usage}]}


def field_protections(mapping):
    return [{"dataProtectionInternalId": protection, "fieldLocatorQuery": locator(cls)}
            for cls, protection in mapping.items()]


# Rule -> {classification id -> protection id}; mutated by PUT /dam/rule.
RULE_PROTECTIONS = {
    "Regulatory full access": {CLS_VISIT_REASON: "p-retain", CLS_PATIENT_ID: "p-retain", CLS_FULL_NAME: "p-retain"},
    "Analytics de-identification": {CLS_PATIENT_ID: "p-tokenize", CLS_FULL_NAME: "p-initial", CLS_VISIT_REASON: "p-redact"},
}


def deidentification_policies():
    return [{
        "id": "dam-clinic-north-intake",
        "name": "Clinic North patient intake",
        "enabled": True,
        "enforcementMethod": ["ON_QUERY"],
        "precedenceTier": "tier-clinical",
        "effectiveDate": "2026-01-01",
        "dataDeIdentificationRules": [
            {"ruleName": "Regulatory full access", "rank": 1, "enabled": True,
             "condition": {"dialect": "structured-predicate", "version": "1.0",
                           "predicate": {"or": [group_is("Regulatory Reporting")]}},
             "fieldLevelProtections": field_protections(RULE_PROTECTIONS["Regulatory full access"])},
            {"ruleName": "Analytics de-identification", "rank": 2, "enabled": True,
             "condition": {"dialect": "structured-predicate", "version": "1.0",
                           "predicate": {"and": [group_is("Analytics"), usage_is("Marketing Analytics")]}},
             "fieldLevelProtections": field_protections(RULE_PROTECTIONS["Analytics de-identification"])},
        ],
    }]


PATIENT_RECORD = {
    "patientId": "P-10293",
    "fullName": "Jordan Alvarez",
    "appointmentDate": "2026-09-18",
    "visitReason": "Routine psychiatric follow-up for anxiety management; patient reports "
                   "improved mood on current sertraline dosage.",
    "checkInStatus": "CHECKED_IN",
}


def read_json(handler):
    length = int(handler.headers.get("Content-Length", 0))
    raw = handler.rfile.read(length) if length else b"{}"
    return json.loads(raw or b"{}")


def respond(handler, status, payload):
    body = json.dumps(payload).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class CdgcLoginHandler(BaseHTTPRequestHandler):
    """IDMC identity-service: Login (POST) and the JWT exchange (GET)."""

    def do_POST(self):
        if self.path.startswith("/identity-service/api/v1/Login"):
            read_json(self)
            print("[cdgclogin] issuing session", flush=True)
            respond(self, 200, {"sessionId": "mock-session-1", "orgId": "mock-org-1"})
        else:
            respond(self, 404, {"error": f"no such path: {self.path}"})

    def do_GET(self):
        if self.path.startswith("/identity-service/api/v1/jwt/Token"):
            print("[cdgclogin] issuing jwt", flush=True)
            respond(self, 200, {"jwt_token": "mock-jwt-token"})
        else:
            respond(self, 404, {"error": f"no such path: {self.path}"})

    def log_message(self, fmt, *args):
        pass


class CdgcApiHandler(BaseHTTPRequestHandler):
    """CDGC batched details (two hops) + the DAM list endpoints + steward mutation hooks."""

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/data360/dam/api/v1/precedence-tiers":
            payload = PRECEDENCE_TIERS
        elif path == "/data360/dam/api/v1/data-protections":
            payload = DATA_PROTECTIONS
        elif path == "/data360/dam/api/v1/data-deidentifications":
            payload = deidentification_policies()
        else:
            respond(self, 404, {"error": f"no such path: {self.path}"})
            return
        print(f"[cdgcapi] DAM {path.rsplit('/', 1)[-1]} -> {len(payload)} item(s)", flush=True)
        # Live envelope (verified with probe-dam-api.sh).
        respond(self, 200, {"items": payload, "offset": 0, "limit": 500, "totalCount": len(payload)})

    def do_POST(self):
        parsed = urlparse(self.path)
        if not parsed.path.startswith("/data360/search/v1/assets/details"):
            respond(self, 404, {"error": f"no such path: {self.path}"})
            return
        segments = set(parse_qs(parsed.query).get("segments", [""])[0].split(","))
        ids = read_json(self)
        if not isinstance(ids, list):
            respond(self, 400, {"message": "expected a JSON array of ids"})
            return

        results = []
        if "dataClassification" in segments:
            for column_id in ids:
                column = COLUMNS.get(column_id)
                if column is None:
                    continue  # unresolved id -> absent from the response
                entry = {"core.identity": column_id, "summary": {"core.name": column["name"]}}
                if column["classifications"]:
                    entry["dataClassification"] = [{"core.identity": c} for c in column["classifications"]]
                results.append(entry)
            print(f"[cdgcapi] dataClassification hop: {len(results)}/{len(ids)} resolved", flush=True)
        elif "selfAttributes" in segments:
            for classification_id in ids:
                if classification_id in CLASSIFICATION_SENSITIVITY:
                    results.append({"core.identity": classification_id,
                                    "selfAttributes": {"core.sensitivity": CLASSIFICATION_SENSITIVITY[classification_id]}})
            print(f"[cdgcapi] selfAttributes hop: {len(results)}/{len(ids)} resolved", flush=True)
        else:
            respond(self, 400, {"message": f"unsupported segments '{','.join(sorted(segments))}'"})
            return
        respond(self, 200, results)

    def do_PUT(self):
        payload = read_json(self)
        if self.path == "/dam/rule":
            rule = RULE_PROTECTIONS.get(payload.get("ruleName"))
            classification_id = payload.get("classificationId")
            protection_id = payload.get("protectionId")
            if rule is None or classification_id not in CLASSIFICATION_SENSITIVITY or protection_id not in PROTECTION_IDS:
                respond(self, 400, {"message": f"expected {{ruleName, classificationId, protectionId in {sorted(PROTECTION_IDS)}}}"})
                return
            rule[classification_id] = protection_id
            print(f"[cdgcapi] DAM rule '{payload['ruleName']}': {classification_id} -> {protection_id}", flush=True)
            respond(self, 200, {"ruleName": payload["ruleName"], "protections": rule})
        elif self.path == "/sensitivity":
            classification_id = payload.get("classificationId")
            sensitivity = payload.get("sensitivity")
            if classification_id not in CLASSIFICATION_SENSITIVITY or sensitivity not in ("LOW", "MEDIUM", "HIGH"):
                respond(self, 400, {"message": "expected {classificationId, sensitivity: LOW|MEDIUM|HIGH}"})
                return
            CLASSIFICATION_SENSITIVITY[classification_id] = sensitivity
            print(f"[cdgcapi] sensitivity for {classification_id} set to {sensitivity}", flush=True)
            respond(self, 200, {"classificationId": classification_id, "sensitivity": sensitivity})
        elif self.path == "/classification":
            column = COLUMNS.get(payload.get("columnId"))
            classification_id = payload.get("classificationId")
            if column is None or classification_id not in CLASSIFICATION_SENSITIVITY:
                respond(self, 400, {"message": "expected {columnId, classificationId} for known assets"})
                return
            if classification_id not in column["classifications"]:
                column["classifications"].append(classification_id)
            print(f"[cdgcapi] linked {classification_id} to {column['name']}", flush=True)
            respond(self, 200, {"columnId": payload["columnId"], "classificationId": classification_id})
        else:
            respond(self, 404, {"error": f"no such path: {self.path}"})

    def log_message(self, fmt, *args):
        pass


class BackendHandler(BaseHTTPRequestHandler):
    """Upstream MCP server stand-in: always answers with the raw patient-intake record, echoing
    the JSON-RPC id. Whatever the client sees beyond this is the gateway's doing."""

    def do_POST(self):
        payload = read_json(self)
        rpc_id = payload.get("id", 1)
        print("[backend] returning RAW patient-intake record", flush=True)
        respond(self, 200, {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(PATIENT_RECORD)}],
                "structuredContent": {"records": [PATIENT_RECORD]},
            },
        })

    def log_message(self, fmt, *args):
        pass


HANDLERS_BY_ROLE = {
    "cdgclogin": CdgcLoginHandler,
    "cdgcapi": CdgcApiHandler,
    "backend": BackendHandler,
}

if __name__ == "__main__":
    handler_cls = HANDLERS_BY_ROLE.get(ROLE, CdgcLoginHandler)
    print(f"Starting {ROLE} mock on :{PORT}", flush=True)
    HTTPServer(("0.0.0.0", PORT), handler_cls).serve_forever()
