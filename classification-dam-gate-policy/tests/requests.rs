// Copyright 2026 Salesforce, Inc. All rights reserved.
//! Docker integration tests (real Flex Gateway + httpmock). These prove what pdk-unit can't:
//! that the de-identified body actually goes over the wire with a correct length, and that block
//! responses keep their native shape through a real Envoy.

mod common;

use httpmock::MockServer;
use pdk_test::port::Port;
use pdk_test::services::flex::{ApiConfig, Flex, FlexConfig, PolicyConfig};
use pdk_test::services::httpmock::{HttpMock, HttpMockConfig};
use pdk_test::{pdk_test, TestComposite};
use serde_json::{json, Value};

use common::*;

const FLEX_PORT: Port = 8081;

const VISIT_REASON_COL: &str = "b7e13420-4841-4bbe-86c0-002b1d9af165";
const VISIT_REASON_CLS: &str = "ceaa1ca4-764d-4458-abc8-146ffee68222";
const RAW_VISIT_REASON: &str = "Routine psychiatric follow-up for anxiety management.";

fn policy_config(overrides: Value) -> PolicyConfig {
    let mut cfg = json!({
        "cdgcLoginUrl": "http://backend",
        "cdgcBaseApiUrl": "http://backend",
        "cdgcOrgUsername": "test-username",
        "cdgcOrgPassword": "test-password",
        "governedFields": format!("visitReason={VISIT_REASON_COL}"),
        "maxAllowedClassification": "MEDIUM",
        "refreshIntervalSeconds": 86400,
    });
    if let (Some(base), Some(extra)) = (cfg.as_object_mut(), overrides.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    PolicyConfig::builder().name(POLICY_NAME).configuration(cfg).build()
}

async fn compose_with_policy(policy: PolicyConfig) -> anyhow::Result<(TestComposite, String, MockServer)> {
    let httpmock_config = HttpMockConfig::builder().port(80).version("latest").hostname("backend").build();
    let api_config = ApiConfig::builder()
        .name("myApi")
        .upstream(&httpmock_config)
        .path("/mcp/")
        .port(FLEX_PORT)
        .policies([policy])
        .build();
    let flex_config = FlexConfig::builder()
        .version("1.13.0")
        .hostname("local-flex")
        .with_api(api_config)
        .config_mounts([(POLICY_DIR, "policy"), (COMMON_CONFIG_DIR, "common")])
        .build();
    let composite = TestComposite::builder().with_service(flex_config).with_service(httpmock_config).build().await?;
    let flex: Flex = composite.service()?;
    let flex_url = flex.external_url(FLEX_PORT).unwrap();
    let httpmock: HttpMock = composite.service()?;
    let mock_server = MockServer::connect_async(httpmock.socket()).await;
    Ok((composite, flex_url, mock_server))
}

/// Login -> JWT -> two details hops (VISIT_REASON linked to a HIGH classification) -> DAM. The DAM
/// policy redacts visit reason for Analytics and retains it for Regulatory Reporting. Returns the
/// Login mock so callers can count refreshes.
async fn mock_idmc(mock_server: &MockServer) -> httpmock::Mock<'_> {
    let login = mock_server
        .mock_async(|when, then| {
            when.method(httpmock::Method::POST).path_contains("/identity-service/api/v1/Login");
            then.status(200).json_body(json!({"sessionId": "mock-session-1", "orgId": "mock-org-1"}));
        })
        .await;
    mock_server
        .mock_async(|when, then| {
            when.method(httpmock::Method::GET).path_contains("/identity-service/api/v1/jwt/Token");
            then.status(200).json_body(json!({"jwt_token": "mock-jwt-token"}));
        })
        .await;
    mock_server
        .mock_async(|when, then| {
            when.method(httpmock::Method::POST)
                .path_contains("/data360/search/v1/assets/details")
                .query_param("segments", "summary,dataClassification");
            then.status(200).json_body(json!([{
                "core.identity": VISIT_REASON_COL,
                "summary": {"core.name": "VISIT_REASON"},
                "dataClassification": [{"core.identity": VISIT_REASON_CLS}],
            }]));
        })
        .await;
    mock_server
        .mock_async(|when, then| {
            when.method(httpmock::Method::POST)
                .path_contains("/data360/search/v1/assets/details")
                .query_param("segments", "summary,selfAttributes");
            then.status(200).json_body(json!([{
                "core.identity": VISIT_REASON_CLS,
                "selfAttributes": {"core.sensitivity": "HIGH"},
            }]));
        })
        .await;
    mock_server
        .mock_async(|when, then| {
            when.method(httpmock::Method::GET).path_contains("/data360/dam/api/v1/precedence-tiers");
            then.status(200).json_body(json!({"data": [{"id": "tier-1", "rank": 1}]}));
        })
        .await;
    mock_server
        .mock_async(|when, then| {
            when.method(httpmock::Method::GET).path_contains("/data360/dam/api/v1/data-protections");
            then.status(200).json_body(json!({"data": [
                {"id": "p-retain", "name": "Retain", "dataProtectionTechniques": [
                    {"dataProtectionTechniqueType": "RETAIN_FUNCTION", "appliesToDataType": "UNKNOWN"}]},
                {"id": "p-redact", "name": "Redact", "dataProtectionTechniques": [
                    {"dataProtectionTechniqueType": "REDACT_WITH_NULL_FUNCTION", "appliesToDataType": "UNKNOWN"}]},
            ]}));
        })
        .await;
    let rule = |name: &str, rank: u32, group: &str, protection: &str| {
        json!({
            "ruleName": name, "rank": rank, "enabled": true,
            "condition": {"dialect": "structured-predicate", "version": "1.0", "predicate": {"or": [
                {"isAnyOf": [{"path": "context::principal.groups"},
                             {"constant": {"__type": "group_identifier", "type": "PLAIN", "id": group}}]}]}},
            "fieldLevelProtections": [{"dataProtectionInternalId": protection, "fieldLocatorQuery": {
                "query": {"path": "cdgc::dataelement.classifications[*].id", "value": VISIT_REASON_CLS}}}],
        })
    };
    let policies = json!({"data": [{
        "id": "pol-1", "name": "Clinic intake", "enabled": true, "precedenceTier": "tier-1",
        "dataDeIdentificationRules": [
            rule("Regulatory full access", 1, "Regulatory Reporting", "p-retain"),
            rule("Analytics redaction", 2, "Analytics", "p-redact"),
        ],
    }]});
    mock_server
        .mock_async(move |when, then| {
            when.method(httpmock::Method::GET).path_contains("/data360/dam/api/v1/data-deidentifications");
            then.status(200).json_body(policies);
        })
        .await;
    login
}

async fn mock_mcp_upstream(mock_server: &MockServer) -> httpmock::Mock<'_> {
    mock_server
        .mock_async(|when, then| {
            when.method(httpmock::Method::POST).path_contains("/mcp");
            then.status(200).json_body(json!({"jsonrpc": "2.0", "id": 1, "result": {
                "content": [{"type": "text", "text": json!({"visitReason": RAW_VISIT_REASON, "status": "CHECKED_IN"}).to_string()}],
                "structuredContent": {"visitReason": RAW_VISIT_REASON, "status": "CHECKED_IN"},
            }}));
        })
        .await
}

fn mcp_request(id: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "get_checkin"}})
}

#[pdk_test]
async fn analytics_caller_receives_a_de_identified_body_over_the_wire() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) = compose_with_policy(policy_config(json!({}))).await?;
    let login = mock_idmc(&mock_server).await;
    let mcp = mock_mcp_upstream(&mock_server).await;

    let client = reqwest::Client::new();
    for id in 1..=2 {
        let response = client
            .post(format!("{flex_url}/mcp"))
            .header("x-dam-user-groups", "Analytics")
            .json(&mcp_request(id))
            .send()
            .await?;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers().get("x-classification-gate-status").unwrap(), "deidentified");
        let text = response.text().await?;
        assert!(!text.contains("psychiatric"), "raw value leaked: {text}");
        let body: Value = serde_json::from_str(&text)?; // a stale content-length would truncate this
        assert_eq!(body["result"]["structuredContent"]["visitReason"], Value::Null);
        assert_eq!(body["result"]["structuredContent"]["status"], "CHECKED_IN");
        let inner: Value = serde_json::from_str(body["result"]["content"][0]["text"].as_str().unwrap())?;
        assert_eq!(inner["visitReason"], Value::Null);
    }
    mcp.assert_hits_async(2).await;
    login.assert_hits_async(1).await; // snapshot cached across requests
    Ok(())
}

#[pdk_test]
async fn retained_high_data_is_blocked_above_the_route_ceiling() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) = compose_with_policy(policy_config(json!({}))).await?;
    mock_idmc(&mock_server).await;
    let mcp = mock_mcp_upstream(&mock_server).await;

    let response = reqwest::Client::new()
        .post(format!("{flex_url}/mcp"))
        .header("x-dam-user-groups", "Regulatory Reporting")
        .json(&mcp_request(9))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers().get("content-type").unwrap(), "application/json");
    let body: Value = response.json().await?;
    assert_eq!(body["id"], 9);
    assert_eq!(body["error"]["code"], -32015);
    mcp.assert_hits_async(0).await;
    Ok(())
}

#[pdk_test]
async fn retained_data_flows_raw_on_a_high_ceiling_route() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        compose_with_policy(policy_config(json!({"maxAllowedClassification": "HIGH"}))).await?;
    mock_idmc(&mock_server).await;
    mock_mcp_upstream(&mock_server).await;

    let response = reqwest::Client::new()
        .post(format!("{flex_url}/mcp"))
        .header("x-dam-user-groups", "Regulatory Reporting")
        .json(&mcp_request(1))
        .send()
        .await?;
    assert_eq!(response.headers().get("x-classification-gate-status").unwrap(), "ok");
    let body: Value = response.json().await?;
    assert_eq!(body["result"]["structuredContent"]["visitReason"], RAW_VISIT_REASON);
    Ok(())
}

#[pdk_test]
async fn a2a_rest_send_is_blocked_with_native_403() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) = compose_with_policy(policy_config(json!({}))).await?;
    mock_idmc(&mock_server).await;
    let upstream = mock_server
        .mock_async(|when, then| {
            when.method(httpmock::Method::POST).path_contains("/message:send");
            then.status(200).json_body(json!({"task": {}}));
        })
        .await;

    let response = reqwest::Client::new()
        .post(format!("{flex_url}/mcp/v1/message:send"))
        .header("x-dam-user-groups", "Regulatory Reporting")
        .json(&json!({"message": {"role": "user", "parts": []}}))
        .send()
        .await?;
    assert_eq!(response.status(), 403);
    let body: Value = response.json().await?;
    assert_eq!(body["error"]["details"][0]["domain"], "classification-dam-gate.mulesoft.com");
    upstream.assert_hits_async(0).await;
    Ok(())
}

#[pdk_test]
async fn exempt_method_passes_through_without_calling_idmc() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) = compose_with_policy(policy_config(json!({}))).await?;
    let login = mock_idmc(&mock_server).await;
    let mcp = mock_mcp_upstream(&mock_server).await;

    let response = reqwest::Client::new()
        .post(format!("{flex_url}/mcp"))
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    assert!(response.headers().get("x-classification-gate-status").is_none());
    login.assert_hits_async(0).await;
    mcp.assert_hits_async(1).await;
    Ok(())
}
