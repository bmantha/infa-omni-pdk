// Copyright 2026 Salesforce, Inc. All rights reserved.
//! Policy-level tests (pdk-unit): request gating + response de-identification end to end,
//! against a fake CDGC that serves both the catalog details hops and the DAM API.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use pdk_unit::{TraceBackend, UnitHttpMessage, UnitHttpRequest, UnitHttpResponse, UnitTestBuilder};
use serde_json::{json, Value};

// Real demo fixture ids (OCCE1B_CLINICNORTH_PATIENTINTAKE_RAW), same as data-classification-policy.
const VISIT_REASON_COL: &str = "b7e13420-4841-4bbe-86c0-002b1d9af165";
const VISIT_REASON_CLS: &str = "ceaa1ca4-764d-4458-abc8-146ffee68222";
const PATIENT_ID_COL: &str = "9c3d6045-db8a-4bca-897a-1acc686487fa";
const PATIENT_ID_CLS: &str = "8564078f-e3f3-4c4d-a424-cfc517ccc079";
const FULL_NAME_COL: &str = "6d26d67b-3ee3-4d23-817b-69fb91fabbb9";
const FULL_NAME_CLS: &str = "95da15ba-025c-4a7a-85c7-9133fec97bb9";
const APPOINTMENT_DATE_COL: &str = "86330022-c7c9-4e41-91c7-639f66356dab";

const GINA: (&str, &str) = ("Analytics", "Marketing Analytics");
const BOB: (&str, &str) = ("Regulatory Reporting", "Regulatory Reporting");

fn governed_fields() -> String {
    format!(
        "patientId={PATIENT_ID_COL},fullName={FULL_NAME_COL},appointmentDate={APPOINTMENT_DATE_COL},visitReason={VISIT_REASON_COL}"
    )
}

fn config_with(overrides: Value) -> String {
    let mut base = json!({
        "cdgcLoginUrl": "http://cdgclogin",
        "cdgcBaseApiUrl": "http://cdgcapi",
        "cdgcOrgUsername": "test-user",
        "cdgcOrgPassword": "test-pass",
        "governedFields": governed_fields(),
        "maxAllowedClassification": "MEDIUM",
        "refreshIntervalSeconds": 3600,
        "tokenizationSeed": "unit-test-seed",
    });
    for (key, value) in overrides.as_object().unwrap() {
        base[key] = value.clone();
    }
    base.to_string()
}

fn config() -> String {
    config_with(json!({}))
}

fn patient_record() -> Value {
    json!({
        "patientId": "P-10293",
        "fullName": "Jordan Alvarez",
        "appointmentDate": "2026-09-18",
        "visitReason": "Routine psychiatric follow-up for anxiety management.",
        "checkInStatus": "CHECKED_IN",
    })
}

/// Upstream MCP server: answers tools/call with the record both as MCP text content (a JSON
/// string) and as structuredContent.
fn mcp_upstream(req: UnitHttpRequest) -> UnitHttpResponse {
    let id = serde_json::from_slice::<Value>(req.body()).ok().and_then(|b| b.get("id").cloned()).unwrap_or(json!(1));
    let record = patient_record();
    UnitHttpResponse::new(200)
        .with_header("content-type", "application/json")
        .with_body(
            json!({ "jsonrpc": "2.0", "id": id, "result": {
                "content": [ { "type": "text", "text": record.to_string() } ],
                "structuredContent": { "records": [ record ] }
            } })
            .to_string(),
        )
}

fn tool_call(id: i64, caller: Option<(&str, &str)>) -> UnitHttpRequest {
    let mut req = UnitHttpRequest::post()
        .with_path("/mcp")
        .with_header("content-type", "application/json")
        .with_body(json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": "get_checkin" } }).to_string());
    if let Some((groups, usage)) = caller {
        req = req.with_header("x-dam-user-groups", groups).with_header("x-dam-usage-context", usage);
    }
    req
}

fn login_backend(calls: Rc<RefCell<u32>>) -> impl Fn(UnitHttpRequest) -> UnitHttpResponse {
    move |req: UnitHttpRequest| {
        let path = req.header(":path").unwrap_or_default();
        if path.starts_with("/identity-service/api/v1/Login") {
            *calls.borrow_mut() += 1;
            UnitHttpResponse::new(200).with_body(json!({ "sessionId": "s", "orgId": "o" }).to_string())
        } else if path.starts_with("/identity-service/api/v1/jwt/Token") {
            UnitHttpResponse::new(200).with_body(json!({ "jwt_token": "jwt" }).to_string())
        } else {
            UnitHttpResponse::new(404)
        }
    }
}

fn locator(classification: &str) -> Value {
    json!({ "dialect": "basic-object-locator", "version": "1.0",
            "query": { "path": "cdgc::dataelement.classifications[*].id", "value": classification } })
}

fn groups_is(group: &str) -> Value {
    json!({ "isAnyOf": [ { "path": "context::principal.groups" },
                         { "constant": { "__type": "group_identifier", "type": "PLAIN", "id": group } } ] })
}

fn usage_is(usage: &str) -> Value {
    json!({ "isAnyOf": [ { "path": "context::request.usage" }, { "constant": usage } ] })
}

/// The DAM policy a steward would build for the clinic table:
///  rank 1 -- Regulatory Reporting group: retain everything.
///  rank 2 -- Analytics group AND Marketing Analytics usage: tokenize patient id, keep only the
///            first initial of the name, redact the clinical free text.
fn dam_policies() -> Value {
    json!({ "data": [ {
        "id": "pol-1", "name": "Clinic North intake", "enabled": true, "precedenceTier": "tier-1",
        "effectiveDate": "1970-01-01", "enforcementMethod": "ON_QUERY",
        "dataDeIdentificationRules": [
            { "ruleName": "Regulatory full access", "rank": 1, "enabled": true,
              "condition": { "dialect": "structured-predicate", "version": "1.0", "predicate": { "or": [ groups_is("Regulatory Reporting") ] } },
              "fieldLevelProtections": [
                { "dataProtectionInternalId": "p-retain", "fieldLocatorQuery": locator(VISIT_REASON_CLS) },
                { "dataProtectionInternalId": "p-retain", "fieldLocatorQuery": locator(PATIENT_ID_CLS) },
                { "dataProtectionInternalId": "p-retain", "fieldLocatorQuery": locator(FULL_NAME_CLS) } ] },
            { "ruleName": "Analytics de-identification", "rank": 2, "enabled": true,
              "condition": { "dialect": "structured-predicate", "version": "1.0",
                             "predicate": { "and": [ groups_is("Analytics"), usage_is("Marketing Analytics") ] } },
              "fieldLevelProtections": [
                { "dataProtectionInternalId": "p-tokenize", "fieldLocatorQuery": locator(PATIENT_ID_CLS) },
                { "dataProtectionInternalId": "p-initial", "fieldLocatorQuery": locator(FULL_NAME_CLS) },
                { "dataProtectionInternalId": "p-redact", "fieldLocatorQuery": locator(VISIT_REASON_CLS) } ] }
        ] } ] })
}

fn dam_protections() -> Value {
    json!([
        { "id": "p-retain", "name": "Retain", "dataProtectionTechniques": [
            { "dataProtectionTechniqueType": "RETAIN_FUNCTION", "appliesToDataType": "UNKNOWN", "parameters": null } ] },
        { "id": "p-redact", "name": "Redact", "dataProtectionTechniques": [
            { "dataProtectionTechniqueType": "REDACT_WITH_NULL_FUNCTION", "appliesToDataType": "UNKNOWN", "parameters": null } ] },
        { "id": "p-tokenize", "name": "Consistent token", "dataProtectionTechniques": [
            { "dataProtectionTechniqueType": "TOKENISE_FUNCTION", "appliesToDataType": "STRING", "parameters": { "consistent": true } } ] },
        { "id": "p-initial", "name": "First initial", "dataProtectionTechniques": [
            { "dataProtectionTechniqueType": "TRUNCATE_FUNCTION", "appliesToDataType": "STRING",
              "parameters": { "length": "1", "behaviour": "PRESERVE_FIRST_FEW_CHARACTERS" } } ] }
    ])
}

/// Fake CDGC API host: details hops + DAM endpoints. `dam_calls` counts DAM reads.
fn cdgc_backend(policies: Value, dam_calls: Rc<RefCell<u32>>) -> impl Fn(UnitHttpRequest) -> UnitHttpResponse {
    move |req: UnitHttpRequest| {
        let path = req.header(":path").unwrap_or_default();
        if path.starts_with("/data360/dam/api/v1/") {
            *dam_calls.borrow_mut() += 1;
            assert_eq!(req.header("authorization"), Some("Bearer jwt"));
            let body = if path.starts_with("/data360/dam/api/v1/precedence-tiers") {
                json!({ "data": [ { "id": "tier-1", "rank": 1 } ] })
            } else if path.starts_with("/data360/dam/api/v1/data-protections") {
                dam_protections()
            } else if path.starts_with("/data360/dam/api/v1/data-deidentifications") {
                policies.clone()
            } else {
                return UnitHttpResponse::new(404);
            };
            return UnitHttpResponse::new(200).with_body(body.to_string());
        }
        if path.starts_with("/data360/search/v1/assets?") {
            assert!(path.contains("knowledgeQuery=all%20related%20to%20data%20classification"), "got: {path}");
            let hit = |id: &str, name: &str, src: &str| {
                json!({ "core.identity": id, "summary": { "core.name": name,
                    "core.location": format!("{src}://{src}/Org/PatientIntake/{name}") } })
            };
            let hits = json!([
                hit(VISIT_REASON_COL, "VISIT_REASON", "srcX"),
                hit(PATIENT_ID_COL, "PATIENT_ID", "srcX"),
                hit(FULL_NAME_COL, "FULL_NAME", "srcX"),
                hit("00000000-0000-0000-0000-000000000000", "NOT_OURS", "srcY"),
            ]);
            return UnitHttpResponse::new(200).with_body(json!({ "hits": hits }).to_string());
        }
        if !path.starts_with("/data360/search/v1/assets/details") {
            return UnitHttpResponse::new(404);
        }
        let ids: Vec<String> = serde_json::from_slice(req.body()).unwrap_or_default();
        assert!(!ids.is_empty() && ids.len() <= 5, "details batch must respect the 5-id cap");
        let items: Vec<Value> = if path.contains("segments=summary,dataClassification") {
            ids.iter()
                .filter_map(|id| {
                    let (name, cls) = match id.as_str() {
                        VISIT_REASON_COL => ("VISIT_REASON", Some(VISIT_REASON_CLS)),
                        PATIENT_ID_COL => ("PATIENT_ID", Some(PATIENT_ID_CLS)),
                        FULL_NAME_COL => ("FULL_NAME", Some(FULL_NAME_CLS)),
                        APPOINTMENT_DATE_COL => ("APPOINTMENT_DATE", None),
                        _ => return None,
                    };
                    let mut item = json!({ "core.identity": id, "summary": { "core.name": name } });
                    if let Some(cls) = cls {
                        item["dataClassification"] = json!([ { "core.identity": cls } ]);
                    }
                    Some(item)
                })
                .collect()
        } else {
            ids.iter()
                .filter_map(|id| {
                    let sensitivity = match id.as_str() {
                        VISIT_REASON_CLS => "HIGH",
                        PATIENT_ID_CLS | FULL_NAME_CLS => "MEDIUM",
                        _ => return None,
                    };
                    Some(json!({ "core.identity": id, "selfAttributes": { "core.sensitivity": sensitivity } }))
                })
                .collect()
        };
        UnitHttpResponse::new(200).with_body(Value::Array(items).to_string())
    }
}

type Upstream = TraceBackend<fn(UnitHttpRequest) -> UnitHttpResponse>;

struct Harness {
    tester: pdk_unit::UnitTest,
    backend: Rc<Upstream>,
    logins: Rc<RefCell<u32>>,
    dam_calls: Rc<RefCell<u32>>,
}

fn harness_with(config: String, policies: Value, upstream: fn(UnitHttpRequest) -> UnitHttpResponse) -> Harness {
    let logins = Rc::new(RefCell::new(0));
    let dam_calls = Rc::new(RefCell::new(0));
    let backend = Rc::new(TraceBackend::new(upstream));
    let tester = UnitTestBuilder::default()
        .with_config(config)
        .with_backend(Rc::clone(&backend))
        .with_http_upstream_from_authority("cdgclogin", login_backend(Rc::clone(&logins)))
        .with_http_upstream_from_authority("cdgcapi", cdgc_backend(policies, Rc::clone(&dam_calls)))
        .with_entrypoint(super::configure);
    Harness { tester, backend, logins, dam_calls }
}

fn harness(config: String) -> Harness {
    harness_with(config, dam_policies(), mcp_upstream)
}

fn structured(body: &[u8]) -> Value {
    let v: Value = serde_json::from_slice(body).unwrap();
    v["result"]["structuredContent"]["records"][0].clone()
}

fn text_content(body: &[u8]) -> Value {
    let v: Value = serde_json::from_slice(body).unwrap();
    serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn analytics_caller_gets_a_de_identified_response() {
    let mut h = harness(config());
    let response = h.tester.request(tool_call(1, Some(GINA)));

    assert_eq!(response.status_code(), 200);
    assert_eq!(response.header("x-classification-gate-status"), Some("deidentified"));
    assert_eq!(response.header("x-dam-protections"), None, "not disclosed by default");
    assert!(h.backend.next().is_some(), "allowed calls reach the MCP server");

    for record in [structured(response.body()), text_content(response.body())] {
        assert_eq!(record["visitReason"], Value::Null, "HIGH clinical text redacted");
        assert_eq!(record["fullName"], "J", "name truncated to initial");
        let token = record["patientId"].as_str().unwrap();
        assert_ne!(token, "P-10293");
        assert_eq!(token.len(), "P-10293".len(), "format-preserving token");
        assert_eq!(record["appointmentDate"], Value::Null, "unclassified governed field redacted by default");
        assert_eq!(record["checkInStatus"], "CHECKED_IN", "ungoverned field untouched");
    }
    assert_eq!(
        structured(response.body())["patientId"],
        text_content(response.body())["patientId"],
        "tokens are consistent, so agents can still join on them"
    );
}

/// Real response shape of the Salesforce `sobject-all` MCP server's `soqlQuery` tool, captured
/// 2026-11-29 from hc-demo (values synthetic): the raw REST query result with API field names and
/// a per-record `attributes` block, returned twice: as text content and as structuredContent.
fn salesforce_soql_upstream(req: UnitHttpRequest) -> UnitHttpResponse {
    let id = serde_json::from_slice::<Value>(req.body()).ok().and_then(|b| b.get("id").cloned()).unwrap_or(json!(1));
    let rest = json!({
        "totalSize": 2.0, "done": true,
        "records": [
            { "attributes": { "type": "Account", "url": "/services/data/v68.0/sobjects/Account/001AAA" },
              "Id": "001AAA", "Patient_ID__c": "P-10293", "Visit_Reason__c": "Anxiety follow-up", "Name": "Jordan Alvarez" },
            { "attributes": { "type": "Account", "url": "/services/data/v68.0/sobjects/Account/001BBB" },
              "Id": "001BBB", "Patient_ID__c": "P-20481", "Visit_Reason__c": "Insomnia", "Name": "Priya Raman" },
        ]
    });
    UnitHttpResponse::new(200).with_header("content-type", "application/json").with_body(
        json!({ "jsonrpc": "2.0", "id": id, "result": {
            "content": [ { "type": "text", "text": rest.to_string() } ],
            "structuredContent": rest,
            "isError": false,
            "_meta": { "salesforce/org_base_url": "https://example.my.salesforce.com", "salesforce/toolTags": ["query", "soql"] }
        } })
        .to_string(),
    )
}

/// Like Salesforce behind a CDN: compresses unless the request asks for identity encoding. The
/// "compressed" body here is just bytes that are not JSON, which is all the gate needs to choke on.
fn compressing_upstream(req: UnitHttpRequest) -> UnitHttpResponse {
    if req.header("accept-encoding") == Some("identity") {
        return salesforce_soql_upstream(req);
    }
    UnitHttpResponse::new(200)
        .with_header("content-type", "application/json")
        .with_header("content-encoding", "gzip")
        .with_body(vec![0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef])
}

#[test]
fn clients_that_accept_gzip_still_get_a_readable_masked_response() {
    let fields = format!("Patient_ID__c={PATIENT_ID_COL},Visit_Reason__c={VISIT_REASON_COL}");
    let mut h = harness_with(config_with(json!({ "governedFields": fields })), dam_policies(), compressing_upstream);
    let response = h.tester.request(tool_call(1, Some(GINA)).with_header("accept-encoding", "gzip, deflate, br"));
    assert_eq!(response.header("x-classification-gate-status"), Some("deidentified"));
    assert_eq!(response.header("content-encoding"), None);
    assert_eq!(text_content(response.body())["records"][0]["Visit_Reason__c"], Value::Null);
}

#[test]
fn an_unreadable_upstream_body_is_replaced_without_its_content_encoding() {
    let fields = format!("Patient_ID__c={PATIENT_ID_COL},Visit_Reason__c={VISIT_REASON_COL}");
    let mut h = harness_with(config_with(json!({ "governedFields": fields })), dam_policies(), |_| {
        UnitHttpResponse::new(200)
            .with_header("content-type", "application/json")
            .with_header("content-encoding", "gzip")
            .with_body(vec![0x1f, 0x8b, 0x08, 0x00])
    });
    let response = h.tester.request(tool_call(1, Some(GINA)));
    assert_eq!(response.header("content-encoding"), None, "block body is plain JSON");
    assert!(serde_json::from_slice::<Value>(response.body()).is_ok());
}

#[test]
fn salesforce_hosted_mcp_soql_response_shape_is_de_identified_per_record() {
    let fields = format!("Patient_ID__c={PATIENT_ID_COL},Visit_Reason__c={VISIT_REASON_COL}");
    let mut h = harness_with(config_with(json!({ "governedFields": fields })), dam_policies(), salesforce_soql_upstream);
    let response = h.tester.request(tool_call(1, Some(GINA)));

    assert_eq!(response.status_code(), 200);
    assert_eq!(response.header("x-classification-gate-status"), Some("deidentified"));
    let rest = text_content(response.body());
    let records = rest["records"].as_array().unwrap();
    assert_eq!(records.len(), 2, "every record in the array is masked");
    for (record, original) in records.iter().zip(["P-10293", "P-20481"]) {
        assert_eq!(record["Visit_Reason__c"], Value::Null);
        assert_ne!(record["Patient_ID__c"], original);
        assert!(record["Name"].as_str().unwrap().len() > 1, "ungoverned field untouched");
        assert_eq!(record["attributes"]["type"], "Account", "REST attributes block untouched");
    }
    assert_eq!(rest["totalSize"], 2.0);

    let body: Value = serde_json::from_slice(response.body()).unwrap();
    let structured = body["result"]["structuredContent"]["records"].as_array().unwrap();
    assert_eq!(structured.len(), 2);
    for record in structured {
        assert_eq!(record["Visit_Reason__c"], Value::Null, "structuredContent copy is masked too");
        assert_ne!(record["Patient_ID__c"], "P-10293");
        assert_ne!(record["Patient_ID__c"], "P-20481");
    }
}

#[test]
fn regulatory_caller_is_retained_by_dam_but_blocked_by_the_route_ceiling() {
    let mut h = harness(config_with(json!({ "discloseClassificationDetails": true })));
    let response = h.tester.request(tool_call(7, Some(BOB)));

    assert_eq!(response.status_code(), 200);
    assert_eq!(response.header("x-classification-gate-status"), Some("blocked"));
    assert_eq!(response.header("x-classification-gate-columns"), Some("visitReason"));
    let body: Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(body["id"], 7);
    assert_eq!(body["error"]["code"], -32015);
    let message = body["error"]["message"].as_str().unwrap();
    assert!(message.contains("visitReason [HIGH]") && message.contains("MEDIUM"), "got: {message}");
    assert!(h.backend.next().is_none(), "blocked before the MCP server");
}

#[test]
fn regulatory_caller_gets_raw_data_on_a_high_ceiling_route() {
    let mut h = harness(config_with(json!({ "maxAllowedClassification": "HIGH", "discloseClassificationDetails": true, "unclassifiedFieldAction": "ALLOW" })));
    let response = h.tester.request(tool_call(1, Some(BOB)));

    assert_eq!(response.header("x-classification-gate-status"), Some("ok"));
    assert_eq!(response.header("x-classification-gate-rank"), Some("HIGH"));
    let protections = response.header("x-dam-protections").unwrap();
    assert!(protections.contains("visitReason=RETAIN(Regulatory full access)"), "got: {protections}");
    assert_eq!(structured(response.body()), patient_record());
}

#[test]
fn caller_with_no_matching_rule_gets_dam_default_redaction() {
    let mut h = harness(config_with(json!({ "discloseClassificationDetails": true })));
    // Analytics group but the wrong purpose: the AND condition fails, so no rule matches.
    let response = h.tester.request(tool_call(1, Some(("Analytics", "Ad hoc"))));

    assert_eq!(response.header("x-classification-gate-status"), Some("deidentified"));
    assert!(response.header("x-dam-protections").unwrap().contains("patientId=REDACT_WITH_NULL(DAM default)"));
    let record = structured(response.body());
    assert_eq!(record["patientId"], Value::Null);
    assert_eq!(record["fullName"], Value::Null);
    assert_eq!(record["visitReason"], Value::Null);
    assert_eq!(record["appointmentDate"], Value::Null);
}

#[test]
fn unclassified_field_can_be_allowed_explicitly() {
    let mut h = harness(config_with(json!({ "unclassifiedFieldAction": "ALLOW" })));
    let response = h.tester.request(tool_call(1, Some(GINA)));
    assert_eq!(structured(response.body())["appointmentDate"], "2026-09-18");
    assert_eq!(structured(response.body())["visitReason"], Value::Null, "classified fields still masked");
}

#[test]
fn discovery_governs_classified_columns_without_a_hand_written_column_list() {
    let mut cfg: Value = serde_json::from_str(&config()).unwrap();
    cfg.as_object_mut().unwrap().remove("governedFields");
    cfg["governedSource"] = json!("srcX");
    cfg["fieldAliases"] = json!("VISIT_REASON=visitReason,PATIENT_ID=patientId,FULL_NAME=fullName");
    let mut h = harness(cfg.to_string());
    let response = h.tester.request(tool_call(1, Some(GINA)));

    assert_eq!(response.header("x-classification-gate-status"), Some("deidentified"));
    let record = structured(response.body());
    assert_eq!(record["visitReason"], Value::Null);
    assert_eq!(record["fullName"], "J");
    assert_ne!(record["patientId"], "P-10293");
    assert_eq!(record["appointmentDate"], "2026-09-18", "unclassified columns are not discovered");
}

#[test]
fn unmatched_block_mode_blocks_anonymous_callers() {
    let mut h = harness(config_with(json!({ "unmatchedClassifiedFieldAction": "BLOCK" })));
    let response = h.tester.request(tool_call(1, None));

    assert_eq!(response.header("x-classification-gate-status"), Some("blocked"));
    let body: Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(body["error"]["code"], -32015);
    assert!(!body["error"]["message"].as_str().unwrap().contains("HIGH"), "no leak without disclose");
    assert!(h.backend.next().is_none());
}

#[test]
fn snapshot_is_cached_and_evaluated_per_caller() {
    let mut h = harness(config());
    assert_eq!(h.tester.request(tool_call(1, Some(GINA))).header("x-classification-gate-status"), Some("deidentified"));
    assert_eq!(h.tester.request(tool_call(2, Some(BOB))).header("x-classification-gate-status"), Some("blocked"));
    assert_eq!(*h.logins.borrow(), 1, "one CDGC refresh serves every caller");
    assert_eq!(*h.dam_calls.borrow(), 3, "tiers + protections + de-identification policies");

    h.tester.sleep(Duration::from_secs(3_601));
    h.tester.request(tool_call(3, Some(GINA)));
    assert_eq!(*h.logins.borrow(), 2, "refreshed after TTL");
}

#[test]
fn dam_policy_filter_excludes_unselected_policies() {
    let mut h = harness(config_with(json!({ "damPolicyIds": "some-other-policy", "maxAllowedClassification": "HIGH" })));
    let response = h.tester.request(tool_call(1, Some(BOB)));
    // Clinic policy not selected -> no rule -> DAM default redaction even for Bob.
    assert_eq!(response.header("x-classification-gate-status"), Some("deidentified"));
    assert_eq!(structured(response.body())["visitReason"], Value::Null);
}

fn text_upstream(_req: UnitHttpRequest) -> UnitHttpResponse {
    UnitHttpResponse::new(200).with_header("content-type", "text/plain").with_body("visitReason: anxiety")
}

#[test]
fn unparseable_response_is_replaced_with_a_block_when_masking_is_required() {
    let mut h = harness_with(config(), dam_policies(), text_upstream);
    let response = h.tester.request(tool_call(5, Some(GINA)));

    assert_eq!(response.header("x-classification-gate-status"), Some("blocked"));
    let body: Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(body["id"], 5);
    assert_eq!(body["error"]["code"], -32015);
    assert!(!String::from_utf8_lossy(response.body()).contains("anxiety"));
}

fn sse_upstream(_req: UnitHttpRequest) -> UnitHttpResponse {
    let frame = json!({ "jsonrpc": "2.0", "id": 1, "result": { "structuredContent": { "records": [ patient_record() ] } } });
    UnitHttpResponse::new(200)
        .with_header("content-type", "text/event-stream")
        .with_body(format!("event: message\ndata: {frame}\n\n"))
}

#[test]
fn streamable_http_sse_frames_are_de_identified() {
    let mut h = harness_with(config(), dam_policies(), sse_upstream);
    let response = h.tester.request(tool_call(1, Some(GINA)));

    let body = String::from_utf8(response.body().to_vec()).unwrap();
    assert!(body.starts_with("event: message\ndata: "), "SSE framing preserved: {body}");
    assert!(!body.contains("anxiety") && !body.contains("Jordan Alvarez") && !body.contains("P-10293"), "got: {body}");
}

#[test]
fn exempt_methods_skip_cdgc_entirely() {
    let mut h = harness(config());
    let request = UnitHttpRequest::post()
        .with_path("/mcp")
        .with_header("content-type", "application/json")
        .with_body(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string());
    let response = h.tester.request(request);
    assert_eq!(response.status_code(), 200);
    assert_eq!(*h.logins.borrow(), 0);
    assert_eq!(response.header("x-classification-gate-status"), None);
}

#[test]
fn cdgc_unavailable_on_cold_start_fails_closed() {
    let logins = Rc::new(RefCell::new(0));
    let backend = Rc::new(TraceBackend::new(mcp_upstream));
    let mut tester = UnitTestBuilder::default()
        .with_config(config())
        .with_backend(Rc::clone(&backend))
        .with_http_upstream_from_authority("cdgclogin", login_backend(Rc::clone(&logins)))
        .with_entrypoint(super::configure);

    let response = tester.request(tool_call(1, Some(GINA)));
    assert_eq!(response.header("x-classification-gate-status"), Some("blocked"));
    assert!(backend.next().is_none());
}

#[test]
fn a2a_rest_binding_blocks_with_http_403() {
    let mut h = harness(config());
    let request = UnitHttpRequest::post()
        .with_path("/v1/message:send")
        .with_header("content-type", "application/json")
        .with_header("x-dam-user-groups", "Regulatory Reporting")
        .with_body(json!({ "message": { "role": "user", "parts": [] } }).to_string());
    let response = h.tester.request(request);
    assert_eq!(response.status_code(), 403);
    let body: Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(body["error"]["details"][0]["domain"], "classification-dam-gate.mulesoft.com");
}

#[test]
fn civil_date_matches_known_days() {
    assert_eq!(super::civil_date(0), "1970-01-01");
    assert_eq!(super::civil_date(1_793_491_200), "2026-11-01");
    assert_eq!(super::civil_date(951_782_400), "2000-02-29");
}

// ── Verified-identity mode (`callerGroupsClaim`) ─────────────────────────────────────────────

fn b64url(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |a, (i, b)| a | (*b as u32) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            s.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

fn bearer_with_groups(groups: &[&str]) -> String {
    format!("Bearer {}.{}.sig", b64url(br#"{"alg":"RS256"}"#), b64url(json!({ "sub": "u", "groups": groups }).to_string().as_bytes()))
}

#[test]
fn claim_mode_takes_groups_from_the_token_and_usage_still_from_the_header() {
    let mut h = harness(config_with(json!({ "callerGroupsClaim": "groups", "discloseClassificationDetails": true })));
    let request = tool_call(1, Some(("ignored", "Marketing Analytics"))).with_header("authorization", bearer_with_groups(&["Analytics"]));
    let response = h.tester.request(request);
    assert_eq!(response.header("x-classification-gate-status"), Some("deidentified"));
    let protections = response.header("x-dam-protections").unwrap();
    assert!(protections.contains("Analytics de-identification"), "got: {protections}");
}

#[test]
fn claim_mode_ignores_a_forged_groups_header() {
    let mut h = harness(config_with(json!({ "callerGroupsClaim": "groups", "discloseClassificationDetails": true })));
    // No token: the forged Regulatory Reporting header must NOT make the caller exempt.
    let forged = h.tester.request(tool_call(1, Some(BOB)));
    assert_eq!(forged.header("x-classification-gate-status"), Some("deidentified"));
    assert!(forged.header("x-dam-protections").unwrap().contains("DAM default"));

    // A real token with the Regulatory group is retained by DAM, then blocked by the MEDIUM ceiling.
    let real = h.tester.request(tool_call(2, Some(("whatever", "Regulatory Reporting"))).with_header("authorization", bearer_with_groups(&["Regulatory Reporting"])));
    assert_eq!(real.header("x-classification-gate-status"), Some("blocked"));

    // A token for another group beats a forged header too.
    let other = h.tester.request(tool_call(3, Some(BOB)).with_header("authorization", bearer_with_groups(&["Analytics"])));
    assert_ne!(other.header("x-classification-gate-status"), Some("blocked"));
}

#[test]
fn without_a_claim_setting_the_header_is_still_used() {
    let mut h = harness(config());
    let response = h.tester.request(tool_call(1, Some(BOB)).with_header("authorization", bearer_with_groups(&["Analytics"])));
    assert_eq!(response.header("x-classification-gate-status"), Some("blocked"));
}
