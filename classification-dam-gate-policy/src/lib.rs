// Copyright 2026 Salesforce, Inc. All rights reserved.
//! IDMC Classification Gate with Data Access Management.
//!
//! The classification counterpart of `data-classification-policy`, extended so that the gate
//! consults Informatica CDGC **Data Access Management** before deciding:
//!
//! 1. **Know the data** -- each governed response field maps to a CDGC column; its linked
//!    classifications and their `core.sensitivity` (LOW/MEDIUM/HIGH) are resolved (two batched
//!    hops, same as the classification gate).
//! 2. **Apply the rules** -- the published DAM data de-identification policies are evaluated
//!    for the caller's user groups and usage context (headers set by a trusted upstream policy).
//!    First matching rule per field wins; a classified field with no rule gets DAM's default
//!    (redact with null) unless `unmatchedClassifiedFieldAction: BLOCK`.
//! 3. **Guard the route** -- whatever would leave the gateway UNMASKED is held to the route's
//!    `maxAllowedClassification`. A HIGH field DAM tokenizes no longer counts; a HIGH field DAM
//!    retains still does. Above the ceiling the whole call is blocked before it reaches upstream.
//! 4. **Enforce** -- on the response, the chosen techniques are applied to every occurrence of
//!    the governed fields (JSON, JSON embedded in MCP text content, SSE `data:` frames).
//!
//! Runtime design (cache-aside in PDK DataStorage, single-flight refresh lock, ~10s budget on
//! the inline CDGC chain, fail-closed defaults, MCP/A2A request classification and rejection
//! shapes) is inherited from data-classification-policy / dq-gate-policy.
mod claims;
mod dam;
mod generated;
mod mask;

use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, Result};
use pdk::data_storage::{DataStorage, DataStorageBuilder, DataStorageError, StoreMode};
use pdk::hl::timer::Clock;
use pdk::hl::*;
use pdk::logger;
use pdk::policy_violation::PolicyViolations;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::dam::{CallerContext, DamRule, Protection};
use crate::generated::config::Config;
use crate::mask::MaskOutcome;

const CACHE_NAMESPACE: &str = "classification-dam-gate-cache";
const REFRESH_LOCK_NAMESPACE: &str = "classification-dam-gate-refresh-lock";

const CACHE_KEY_PREFIX: &str = "classification-dam-v2-";
const REFRESH_LOCK_KEY_PREFIX: &str = "classification-dam-v2-refresh-lock-";
const REFRESH_LOCK_TTL_SECONDS: i64 = 30;
const REFRESH_LOCK_TTL_MS: u32 = (REFRESH_LOCK_TTL_SECONDS as u32) * 1000;
/// Long-lived so a last-known-good snapshot outlives `refreshIntervalSeconds` for fail-open.
const CACHE_STORE_MIN_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000; // 30 days
const CAS_MAX_RETRIES: u32 = 3;

const DEFAULT_TIMEOUT_MS: i64 = 5_000;
/// Overall cap on the inline refresh chain: Login + JWT + detail hops + 3 DAM reads.
const CDGC_REFRESH_BUDGET_MS: i64 = 10_000;
const DEFAULT_REFRESH_INTERVAL_SECONDS: i64 = 3_600;
const DEFAULT_MAX_STALE_SECONDS: i64 = 86_400;

/// CDGC's batched details endpoint caps at 5 ids per call (verified live).
const CDGC_BATCH_CHUNK_SIZE: usize = 5;
/// DAM list endpoints default to 500 records; one page is read (documented limitation).
const DAM_API_PREFIX: &str = "/data360/dam/api/v1";
const DAM_PAGE_LIMIT: u32 = 500;

/// Block codes are disjoint from every other gate in this monorepo (dq-gate -32008/-32010,
/// data-classification -32011/-32012, freshness reserved -32013/-32014) so a client can tell
/// which gate fired when several are stacked on one route.
const JSONRPC_BLOCK_ERROR_CODE: i64 = -32015;
const A2A_BLOCK_ERROR_CODE: i64 = -32016;
const A2A_REST_BLOCK_HTTP_STATUS: u32 = 403;
const A2A_ERROR_REASON: &str = "UNMASKED_CLASSIFICATION_ABOVE_ALLOWED";
const A2A_ERROR_DOMAIN: &str = "classification-dam-gate.mulesoft.com";

const HEADER_STATUS: &str = "x-classification-gate-status";
const HEADER_RANK: &str = "x-classification-gate-rank";
const HEADER_COLUMNS: &str = "x-classification-gate-columns";
const HEADER_PROTECTIONS: &str = "x-dam-protections";

const DEFAULT_GROUPS_HEADER: &str = "x-dam-user-groups";
const DEFAULT_USAGE_HEADER: &str = "x-dam-usage-context";

/// MCP handshake, discovery, and administrative methods that must always pass through ungated --
/// identical trigger surface to dq-gate-policy (see its src/lib.rs for the full rationale): a
/// client establishing/enumerating a connection must never be blocked, and control/helper calls
/// touch no governed asset data so gating them on a classification tier would be semantically
/// wrong. Gating is reserved for the content-bearing methods that actually read governed column
/// data: `tools/call`, `resources/read`, `prompts/get`.
const EXEMPT_METHODS: &[&str] = &[
    "initialize",
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "prompts/list",
    "ping",
    "logging/setLevel",
    "completion/complete",
];

// ── A2A (Agent2Agent) method vocabulary -- identical to dq-gate-policy's, see its src/lib.rs ──

const A2A_V03_SEND: &str = "message/send";
const A2A_V03_STREAM: &str = "message/stream";
const A2A_V1_SEND: &str = "SendMessage";
const A2A_V1_STREAM: &str = "SendStreamingMessage";

const A2A_HOUSEKEEPING_METHODS: &[&str] = &[
    // v0.3.0 (slash-style)
    "tasks/get",
    "tasks/list",
    "tasks/cancel",
    "tasks/resubscribe",
    "tasks/pushNotificationConfig/set",
    "tasks/pushNotificationConfig/get",
    "tasks/pushNotificationConfig/list",
    "tasks/pushNotificationConfig/delete",
    "agent/getAuthenticatedExtendedCard",
    "agent/card",
    "agent/capabilities",
    // v1.0 (PascalCase)
    "GetTask",
    "ListTasks",
    "CancelTask",
    "SubscribeToTask",
    "CreateTaskPushNotificationConfig",
    "GetTaskPushNotificationConfig",
    "ListTaskPushNotificationConfigs",
    "DeleteTaskPushNotificationConfig",
    "GetExtendedAgentCard",
    "GetAgentCard",
];

/// One governed column as resolved from CDGC.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct ColumnInfo {
    id: String,
    name: String,
    /// Worst sensitivity across its classifications: 0 = unclassified, 1 LOW, 2 MEDIUM, 3 HIGH.
    rank: u8,
    classification_ids: Vec<String>,
}

/// Everything the per-request decision needs, cached as one DataStorage entry: the governed
/// columns' classifications AND the DAM rule set, refreshed together.
#[derive(Serialize, Deserialize, Clone)]
struct CachedGovernance {
    timestamp: i64,
    columns: Vec<ColumnInfo>,
    /// Resolved `(responseField, columnId)` pairs the gate enforces: explicit `governedFields`
    /// plus columns found by discovery, one entry per response field.
    fields: Vec<(String, String)>,
    rules: Vec<DamRule>,
}

/// A field named in a block message / header.
#[derive(Clone, Debug)]
struct ColumnRank {
    name: String,
    rank: u8,
}

#[derive(Serialize, Deserialize, Clone)]
struct RefreshLock {
    acquired_at: i64,
}

#[derive(Deserialize)]
struct CdgcLoginResponse {
    #[serde(rename = "sessionId")]
    session_id: String,
    #[serde(rename = "orgId")]
    org_id: String,
}

#[derive(Deserialize)]
struct CdgcJwtResponse {
    jwt_token: String,
}

#[derive(Deserialize)]
struct ClassificationRef {
    #[serde(rename = "core.identity")]
    core_identity: String,
}

#[derive(Deserialize, Default)]
struct Summary {
    #[serde(rename = "core.name")]
    name: Option<String>,
}

/// Column `dataClassification` segment. `core_identity: None` = CDGC could not resolve the id
/// (config error, never "unclassified"); a missing `dataClassification` key = unclassified.
#[derive(Deserialize, Default)]
struct AssetClassificationSegment {
    #[serde(rename = "core.identity")]
    core_identity: Option<String>,
    #[serde(rename = "summary", default)]
    summary: Summary,
    #[serde(rename = "dataClassification", default)]
    data_classification: Vec<ClassificationRef>,
}

#[derive(Deserialize, Default)]
struct SelfAttributes {
    #[serde(rename = "core.sensitivity")]
    sensitivity: Option<String>,
}

#[derive(Deserialize, Default)]
struct ClassificationSensitivity {
    #[serde(rename = "core.identity")]
    core_identity: Option<String>,
    #[serde(rename = "selfAttributes", default)]
    self_attributes: SelfAttributes,
}

/// Why a call (or a response) was blocked -- drives the client-facing message.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BlockReason {
    Ceiling,
    Unknown,
    Unmaskable,
}

/// Request -> response hand-off.
enum GateData {
    Evaluated {
        status: &'static str,
        rank: Option<u8>,
        /// response field -> protection to apply; empty = nothing to mask.
        protections: Vec<(String, Protection)>,
        /// `field=TECHNIQUE` summary for `x-dam-protections` (disclose only).
        summary: Option<String>,
        protocol: GateProtocol,
        rpc_id: Option<Value>,
    },
    Skipped,
}

// ── Shared timing/encoding helpers -- identical to dq-gate-policy's, protocol/score agnostic ──

fn elapsed_ms(start: SystemTime, now: SystemTime) -> i64 {
    now.duration_since(start)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn next_call_timeout(per_call_ms: i64, elapsed_ms: i64) -> Option<Duration> {
    let remaining = CDGC_REFRESH_BUDGET_MS - elapsed_ms;
    if remaining <= 0 {
        return None;
    }
    Some(Duration::from_millis(remaining.min(per_call_ms.max(0)) as u64))
}

fn unix_seconds(time: SystemTime) -> i64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn nonce_from_time(now: SystemTime) -> String {
    now.duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_nanos().to_string())
        .unwrap_or_else(|_| "0".to_string())
}

// ── Config helpers ───────────────────────────────────────────────────────────────────────────

/// Parses `governedFields` (`field=columnId,...`) into ordered, field-deduped pairs. Entries
/// without `=` or with an empty side are ignored (and logged once at fetch time via the empty
/// check).
fn parse_governed_fields(config: &Config) -> Vec<(String, String)> {
    let mut seen = HashSet::new();
    config
        .governed_fields
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .filter_map(|entry| {
            let (field, column) = entry.split_once('=')?;
            let (field, column) = (field.trim(), column.trim());
            (!field.is_empty() && !column.is_empty()).then(|| (field.to_string(), column.to_string()))
        })
        .filter(|(field, _)| seen.insert(field.to_ascii_lowercase()))
        .collect()
}

fn governed_column_ids(config: &Config) -> Vec<String> {
    let mut seen = HashSet::new();
    parse_governed_fields(config)
        .into_iter()
        .map(|(_, column)| column)
        .filter(|column| seen.insert(column.clone()))
        .collect()
}

fn selected_policies(config: &Config) -> Vec<String> {
    dam::split_csv(config.dam_policy_ids.as_deref())
}

fn rank_of(sensitivity: &str) -> Option<u8> {
    match sensitivity {
        "LOW" => Some(1),
        "MEDIUM" => Some(2),
        "HIGH" => Some(3),
        _ => None,
    }
}

fn rank_label(rank: u8) -> &'static str {
    match rank {
        1 => "LOW",
        2 => "MEDIUM",
        3 => "HIGH",
        _ => "UNCLASSIFIED",
    }
}

/// Cache identity = the governed column set + the DAM policy selection (sorted), hashed so the
/// DataStorage key stays short regardless of how many columns a route governs.
fn cache_identity(config: &Config) -> String {
    let discovery = format!(
        "{}|{}|{}",
        config.governed_source.as_deref().unwrap_or_default().trim(),
        dam::split_csv(config.governed_objects.as_deref()).join(",").to_ascii_lowercase(),
        config.field_aliases.as_deref().unwrap_or_default().trim()
    );
    let mut columns = governed_column_ids(config);
    columns.sort();
    let mut policies: Vec<String> = selected_policies(config).iter().map(|p| p.to_ascii_lowercase()).collect();
    policies.sort();
    let digest = mask::sha256(format!("{}|{}|{}", columns.join(","), policies.join(","), discovery).as_bytes());
    mask::hex(&digest[..12])
}

fn cache_key(config: &Config) -> String {
    format!("{CACHE_KEY_PREFIX}{}", cache_identity(config))
}

fn refresh_lock_key(config: &Config) -> String {
    format!("{REFRESH_LOCK_KEY_PREFIX}{}", cache_identity(config))
}

fn cache_store_ttl_ms(config: &Config) -> u32 {
    let refresh_secs = config
        .refresh_interval_seconds
        .unwrap_or(DEFAULT_REFRESH_INTERVAL_SECONDS)
        .max(0) as u64;
    let derived_ms = refresh_secs.saturating_mul(2).saturating_mul(1000);
    derived_ms.max(CACHE_STORE_MIN_TTL_MS).min(u32::MAX as u64) as u32
}

/// `yyyy-mm-dd` (UTC) for DAM `effectiveDate` / `endDate` checks (civil-from-days).
fn civil_date(unix_secs: i64) -> String {
    let z = unix_secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}")
}

// ── The decision ─────────────────────────────────────────────────────────────────────────────

/// Per-request outcome of evaluating the cached governance snapshot for one caller.
#[derive(Debug)]
struct Decision {
    /// Worst rank among fields that would leave UNMASKED.
    residual_rank: u8,
    /// Fields whose unmasked rank exceeds the ceiling.
    offending: Vec<ColumnRank>,
    /// Fields to mask on the response and how.
    protections: Vec<(String, Protection)>,
    /// `field=TECHNIQUE` for every governed field (for logs / disclosure).
    summary: Vec<String>,
    /// Audit trail for logs only (never sent to the client): `field[CLASSIFICATION]=outcome`.
    record: Vec<String>,
}

fn decide(gov: &CachedGovernance, config: &Config, ctx: &CallerContext) -> Result<Decision> {
    let ceiling = rank_of(&config.max_allowed_classification).unwrap_or(2);
    let unmatched_blocks = config
        .unmatched_classified_field_action
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("BLOCK"));

    let unclassified_allowed = config
        .unclassified_field_action
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("ALLOW"));

    let mut decision = Decision { residual_rank: 0, offending: Vec::new(), protections: Vec::new(), summary: Vec::new(), record: Vec::new() };
    for (field, column_id) in &gov.fields {
        let column = gov
            .columns
            .iter()
            .find(|c| &c.id == column_id)
            .ok_or_else(|| anyhow!("governed column '{column_id}' missing from cached snapshot"))?;

        let (residual, label) = if column.classification_ids.is_empty() {
            if unclassified_allowed {
                (0, "UNCLASSIFIED(allowed)".to_string())
            } else {
                decision.protections.push((field.clone(), Protection::default_redact()));
                (0, "REDACT_WITH_NULL(unclassified)".to_string())
            }
        } else {
            match dam::protection_for(&gov.rules, &column.classification_ids, ctx) {
                Some((rule, protection)) if protection.may_retain() => {
                    // Counts toward the ceiling at full rank; if allowed, still apply the
                    // protection so its non-RETAIN techniques (e.g. UNKNOWN -> null) take effect.
                    if protection.techniques.iter().any(|t| t.kind != "RETAIN_FUNCTION") {
                        decision.protections.push((field.clone(), protection.clone()));
                    }
                    (column.rank, format!("RETAIN({})", rule.rule_name))
                }
                Some((rule, protection)) => {
                    decision.protections.push((field.clone(), protection.clone()));
                    (0, format!("{}({})", protection.label(), rule.rule_name))
                }
                None if unmatched_blocks => (column.rank, "NO_RULE".to_string()),
                None => {
                    decision.protections.push((field.clone(), Protection::default_redact()));
                    (0, "REDACT_WITH_NULL(DAM default)".to_string())
                }
            }
        };
        decision.record.push(format!("{field}[{}]={label}", rank_label(column.rank)));
        decision.summary.push(format!("{field}={label}"));
        decision.residual_rank = decision.residual_rank.max(residual);
        if residual > ceiling {
            decision.offending.push(ColumnRank { name: field.clone(), rank: residual });
        }
    }
    Ok(decision)
}

// ── Block-response shaping ───────────────────────────────────────────────────────────────────

fn block_message(reason: BlockReason, disclose: bool, rank: Option<u8>, offending: &[ColumnRank], config: &Config) -> String {
    match (reason, disclose) {
        (BlockReason::Unmaskable, _) => {
            "Blocked by Classification Gate (DAM): the response could not be de-identified as required by data access policy".to_string()
        }
        (BlockReason::Unknown, true) => {
            "Blocked by Classification Gate (DAM): no classification / data access policy result is available yet".to_string()
        }
        (BlockReason::Ceiling, true) => {
            let mut message = format!(
                "Blocked by Classification Gate (DAM): unmasked data of tier {} exceeds this route's maxAllowedClassification {}",
                rank.map(rank_label).unwrap_or("?"),
                config.max_allowed_classification
            );
            if !offending.is_empty() {
                let fields = offending
                    .iter()
                    .map(|c| format!("{} [{}]", c.name, rank_label(c.rank)))
                    .collect::<Vec<_>>()
                    .join(", ");
                message.push_str(&format!(" (fields not de-identified by DAM for this caller: {fields})"));
            }
            message
        }
        (_, false) => {
            "Blocked by Classification Gate (DAM): the requested data is not permitted on this route for this caller".to_string()
        }
    }
}

/// (HTTP status, headers, body) for a block, in the protocol's native error shape.
fn block_parts(
    reason: BlockReason,
    protocol: GateProtocol,
    rpc_id: Option<Value>,
    rank: Option<u8>,
    offending: &[ColumnRank],
    config: &Config,
) -> (u32, Vec<(String, String)>, Vec<u8>) {
    let disclose = config.disclose_classification_details.unwrap_or(false);
    let message = block_message(reason, disclose, rank, offending, config);

    let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
    if disclose {
        if let Some(rank) = rank {
            headers.push((HEADER_RANK.to_string(), rank_label(rank).to_string()));
        }
        if !offending.is_empty() {
            let fields = offending.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(",");
            headers.push((HEADER_COLUMNS.to_string(), fields));
        }
    }
    headers.push((HEADER_STATUS.to_string(), "blocked".to_string()));

    let mut metadata = serde_json::Map::new();
    if disclose {
        if let Some(rank) = rank {
            metadata.insert("tier".to_string(), Value::String(rank_label(rank).to_string()));
        }
        metadata.insert("maxAllowedClassification".to_string(), Value::String(config.max_allowed_classification.clone()));
        if !offending.is_empty() {
            metadata.insert(
                "fields".to_string(),
                Value::Array(offending.iter().map(|c| Value::String(c.name.clone())).collect()),
            );
        }
    }
    let error_info = serde_json::json!({
        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
        "reason": A2A_ERROR_REASON,
        "domain": A2A_ERROR_DOMAIN,
        "metadata": Value::Object(metadata),
    });

    let (status, body) = match protocol {
        GateProtocol::Mcp => (
            200,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": rpc_id.unwrap_or(Value::Null),
                "error": { "code": JSONRPC_BLOCK_ERROR_CODE, "message": message },
            }),
        ),
        GateProtocol::A2a(A2aBinding::JsonRpc(version)) => {
            let mut error = serde_json::Map::new();
            error.insert("code".to_string(), serde_json::json!(A2A_BLOCK_ERROR_CODE));
            error.insert("message".to_string(), Value::String(message));
            match version {
                A2aVersion::V1_0 => {
                    error.insert("data".to_string(), serde_json::json!([error_info]));
                }
                A2aVersion::V0_3 if disclose => {
                    error.insert("data".to_string(), Value::String(A2A_ERROR_REASON.to_string()));
                }
                A2aVersion::V0_3 => {}
            }
            (
                200,
                serde_json::json!({ "jsonrpc": "2.0", "id": rpc_id.unwrap_or(Value::Null), "error": Value::Object(error) }),
            )
        }
        GateProtocol::A2a(A2aBinding::Rest) => (
            A2A_REST_BLOCK_HTTP_STATUS,
            serde_json::json!({
                "error": { "code": A2A_REST_BLOCK_HTTP_STATUS, "message": message, "details": [error_info] }
            }),
        ),
    };
    (status, headers, serde_json::to_vec(&body).unwrap_or_default())
}

fn build_block_response(
    reason: BlockReason,
    protocol: GateProtocol,
    rpc_id: Option<Value>,
    rank: Option<u8>,
    offending: &[ColumnRank],
    config: &Config,
) -> Response {
    let (status, headers, body) = block_parts(reason, protocol, rpc_id, rank, offending, config);
    Response::new(status).with_headers(headers).with_body(body)
}

// ── MCP/A2A recognition -- identical to dq-gate-policy's, see its src/lib.rs for full rationale ──

fn is_notification_method(method: &str) -> bool {
    method.starts_with("notifications/")
}

fn parse_jsonrpc_call(body: &[u8]) -> Option<(String, Option<Value>)> {
    let json: Value = serde_json::from_slice(body).ok()?;
    let obj = json.as_object()?;
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return None;
    }
    let method = obj.get("method")?.as_str()?.to_string();
    let id = obj.get("id").cloned();
    Some((method, id))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum A2aVersion {
    V0_3,
    V1_0,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum A2aBinding {
    JsonRpc(A2aVersion),
    Rest,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum GateProtocol {
    Mcp,
    A2a(A2aBinding),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RequestClass {
    Gated(GateProtocol),
    Exempt,
}

fn classify_jsonrpc_method(method: &str) -> RequestClass {
    match method {
        A2A_V03_SEND | A2A_V03_STREAM => {
            RequestClass::Gated(GateProtocol::A2a(A2aBinding::JsonRpc(A2aVersion::V0_3)))
        }
        A2A_V1_SEND | A2A_V1_STREAM => {
            RequestClass::Gated(GateProtocol::A2a(A2aBinding::JsonRpc(A2aVersion::V1_0)))
        }
        _ if A2A_HOUSEKEEPING_METHODS.contains(&method) => RequestClass::Exempt,
        _ if EXEMPT_METHODS.contains(&method) => RequestClass::Exempt,
        _ => RequestClass::Gated(GateProtocol::Mcp),
    }
}

fn a2a_rest_send_path(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    let last_segment = path.rsplit('/').next().unwrap_or(path);
    matches!(
        last_segment,
        "message:send" | "message:stream" | "message:sendStream"
    )
}
// ── Cache/lock plumbing -- identical structure to dq-gate-policy's, see its src/lib.rs ────────

/// The snapshot is stored as a JSON **string**: Flex's DataStorage encodes values with bincode,
/// which cannot round-trip the `serde_json::Value` fields inside DAM rules (conditions, technique
/// parameters) -- `deserialize_any is not supported`. pdk-unit's storage does not reproduce this,
/// so tests/requests.rs covers it against a real gateway.
async fn read_cached<S: DataStorage>(store: &S, key: &str) -> Option<CachedGovernance> {
    match store.get::<String>(key).await {
        Ok(Some((raw, _version))) => match serde_json::from_str::<CachedGovernance>(&raw) {
            Ok(cached) => Some(cached),
            Err(err) => {
                logger::warn!("Discarding unreadable cached governance snapshot: {err}");
                None
            }
        },
        Ok(None) => None,
        Err(err) => {
            logger::warn!("Failed to read cached governance snapshot from data storage: {err}");
            None
        }
    }
}

async fn write_cached<S: DataStorage>(store: &S, key: &str, cached: &CachedGovernance) {
    let raw = match serde_json::to_string(cached) {
        Ok(raw) => raw,
        Err(err) => {
            logger::warn!("Failed to serialize governance snapshot: {err}");
            return;
        }
    };
    for _ in 0..CAS_MAX_RETRIES {
        match store.get::<String>(key).await {
            Ok(Some((_, version))) => match store.store(key, &StoreMode::Cas(version), &raw).await {
                Ok(()) => return,
                Err(DataStorageError::CasMismatch) => continue,
                Err(err) => {
                    logger::warn!("Failed to persist refreshed governance snapshot: {err}");
                    return;
                }
            },
            Ok(None) => match store.store(key, &StoreMode::Absent, &raw).await {
                Ok(()) => return,
                Err(DataStorageError::CasMismatch) => continue,
                Err(err) => {
                    logger::warn!("Failed to persist refreshed governance snapshot: {err}");
                    return;
                }
            },
            Err(err) => {
                logger::warn!("Failed to read governance snapshot before persisting refresh: {err}");
                return;
            }
        }
    }
    logger::warn!("Exhausted CAS retries persisting refreshed governance snapshot for key '{key}'");
}

async fn try_acquire_refresh_lock<S: DataStorage>(
    lock_store: &S,
    key: &str,
    now: i64,
) -> Result<bool, DataStorageError> {
    let entry = RefreshLock { acquired_at: now };
    match lock_store.store(key, &StoreMode::Absent, &entry).await {
        Ok(()) => Ok(true),
        Err(DataStorageError::CasMismatch) => match lock_store.get::<RefreshLock>(key).await? {
            Some((existing, version)) => {
                if now - existing.acquired_at < REFRESH_LOCK_TTL_SECONDS {
                    Ok(false)
                } else {
                    match lock_store.store(key, &StoreMode::Cas(version), &entry).await {
                        Ok(()) => Ok(true),
                        Err(DataStorageError::CasMismatch) => Ok(false),
                        Err(err) => Err(err),
                    }
                }
            }
            None => match lock_store.store(key, &StoreMode::Absent, &entry).await {
                Ok(()) => Ok(true),
                Err(DataStorageError::CasMismatch) => Ok(false),
                Err(err) => Err(err),
            },
        },
        Err(err) => Err(err),
    }
}

// ── CDGC client ──────────────────────────────────────────────────────────────────────────────

/// Logs in and exchanges for a JWT -- identical sequence to dq-gate-policy's (see its
/// `fetch_cdgc_score` for the full inline commentary on the budget/timeout clamping and the
/// deliberate no-token-reuse posture). Returns `(login, jwt, elapsed-so-far tracked via `start`)`.
async fn cdgc_login_and_jwt(
    client: &HttpClient,
    config: &Config,
    clock: &Clock,
    start: SystemTime,
    per_call_ms: i64,
) -> Result<(CdgcLoginResponse, CdgcJwtResponse)> {
    let login_body = serde_json::to_vec(&serde_json::json!({
        "username": config.cdgc_org_username,
        "password": config.cdgc_org_password,
    }))?;

    let login_timeout = next_call_timeout(per_call_ms, elapsed_ms(start, clock.now())).ok_or_else(|| {
        anyhow!("CDGC refresh exceeded {CDGC_REFRESH_BUDGET_MS}ms latency budget before Login")
    })?;
    let login_response = client
        .request(&config.cdgc_login_url)
        .path("/identity-service/api/v1/Login")
        .headers(vec![("Content-Type", "application/json")])
        .body(&login_body)
        .timeout(login_timeout)
        .post()
        .await
        .map_err(|err| anyhow!("CDGC login failed: {err}"))?;

    if login_response.status_code() >= 300 {
        // Status code only -- never the body, which echoes sessionId/credential detail.
        return Err(anyhow!("CDGC login returned status {}", login_response.status_code()));
    }
    let login: CdgcLoginResponse = serde_json::from_slice(login_response.body())
        .map_err(|err| anyhow!("Failed to parse CDGC login response: {err}"))?;

    let nonce = percent_encode(&nonce_from_time(clock.now()));
    let jwt_path = format!("/identity-service/api/v1/jwt/Token?client_id=idmc_api&nonce={nonce}");
    let cookie = format!("USER_SESSION={}", login.session_id);
    let jwt_timeout = next_call_timeout(per_call_ms, elapsed_ms(start, clock.now())).ok_or_else(|| {
        anyhow!("CDGC refresh exceeded {CDGC_REFRESH_BUDGET_MS}ms latency budget before JWT fetch")
    })?;
    let jwt_response = client
        .request(&config.cdgc_login_url)
        .path(&jwt_path)
        .headers(vec![
            ("cookie", cookie.as_str()),
            ("IDS-SESSION-ID", login.session_id.as_str()),
        ])
        .timeout(jwt_timeout)
        .get()
        .await
        .map_err(|err| anyhow!("CDGC JWT fetch failed: {err}"))?;

    if jwt_response.status_code() >= 300 {
        return Err(anyhow!("CDGC JWT fetch returned status {}", jwt_response.status_code()));
    }
    let jwt: CdgcJwtResponse = serde_json::from_slice(jwt_response.body())
        .map_err(|err| anyhow!("Failed to parse CDGC JWT response: {err}"))?;

    Ok((login, jwt))
}

/// Fetches, for one chunk of ids (at most [`CDGC_BATCH_CHUNK_SIZE`]), the `segments` requested
/// from the batched `data360/search/v1/assets/details` endpoint, and returns the response indexed
/// by `core.identity` so the caller can detect which of the *requested* ids CDGC could not
/// resolve (a config error) vs. simply had an empty segment (e.g. unclassified).
async fn fetch_details_batch(
    client: &HttpClient,
    config: &Config,
    authorization: &str,
    org_id: &str,
    segments: &str,
    ids: &[String],
    timeout: Duration,
) -> Result<Vec<Value>> {
    let path = format!("/data360/search/v1/assets/details?scheme=internal&segments={segments}");
    let body = serde_json::to_vec(ids)?;
    let response = client
        .request(&config.cdgc_base_api_url)
        .path(&path)
        .headers(vec![
            ("Authorization", authorization),
            ("X-INFA-ORG-ID", org_id),
            ("Content-Type", "application/json"),
        ])
        .body(&body)
        .timeout(timeout)
        .post()
        .await
        .map_err(|err| anyhow!("CDGC details batch fetch failed (segments={segments}): {err}"))?;

    if response.status_code() >= 300 {
        return Err(anyhow!(
            "CDGC details batch fetch returned status {} (segments={segments})",
            response.status_code()
        ));
    }
    serde_json::from_slice(response.body())
        .map_err(|err| anyhow!("Failed to parse CDGC details batch response (segments={segments}): {err}"))
}

/// `GET {cdgcBaseApiUrl}/data360/dam/api/v1/{resource}?offset=0&limit=500`.
async fn dam_get(
    client: &HttpClient,
    config: &Config,
    authorization: &str,
    org_id: &str,
    resource: &str,
    timeout: Duration,
) -> Result<Value> {
    let path = format!("{DAM_API_PREFIX}/{resource}?offset=0&limit={DAM_PAGE_LIMIT}");
    let response = client
        .request(&config.cdgc_base_api_url)
        .path(&path)
        .headers(vec![
            ("Authorization", authorization),
            ("X-INFA-ORG-ID", org_id),
            ("Accept", "application/json"),
        ])
        .timeout(timeout)
        .get()
        .await
        .map_err(|err| anyhow!("DAM {resource} fetch failed: {err}"))?;
    if response.status_code() >= 300 {
        return Err(anyhow!("DAM {resource} fetch returned status {}", response.status_code()));
    }
    serde_json::from_slice(response.body()).map_err(|err| anyhow!("Failed to parse DAM {resource} response: {err}"))
}

/// A classified column found by discovery.
#[derive(Debug, PartialEq)]
struct DiscoveredColumn {
    id: String,
    name: String,
}

/// Keeps the search hits that belong to `source` (and, if given, to one of `objects`).
/// `core.location` looks like `<sourceId>://<sourceId>/<org>/<Object>/<Field>`.
fn select_discovered(hits: &[Value], source: &str, objects: &[String]) -> Vec<DiscoveredColumn> {
    let prefix = format!("{}://", source.trim());
    hits.iter()
        .filter_map(|hit| {
            let id = hit.get("core.identity")?.as_str()?;
            let summary = hit.get("summary")?;
            let name = summary.get("core.name")?.as_str()?;
            let location = summary.get("core.location")?.as_str()?;
            let path = location.strip_prefix(&prefix)?;
            let object = path.rsplit('/').nth(1)?;
            let in_scope = objects.is_empty() || objects.iter().any(|o| o.eq_ignore_ascii_case(object));
            in_scope.then(|| DiscoveredColumn { id: id.to_string(), name: name.to_string() })
        })
        .collect()
}

/// `columnName=responseField` aliases, keyed by lower-cased column name.
fn parse_aliases(config: &Config) -> HashMap<String, String> {
    config
        .field_aliases
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .filter_map(|entry| {
            let (column, field) = entry.split_once('=')?;
            let (column, field) = (column.trim(), field.trim());
            (!column.is_empty() && !field.is_empty()).then(|| (column.to_ascii_lowercase(), field.to_string()))
        })
        .collect()
}

/// Final `(responseField, columnId)` list: explicit entries win for their field; otherwise
/// among columns sharing a response field (case-insensitive) the strictest rank wins.
fn resolve_fields(
    explicit: &[(String, String)],
    discovered: &[(String, String)],
    rank_of_column: &HashMap<String, u8>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = explicit.to_vec();
    let mut taken: HashSet<String> = explicit.iter().map(|(f, _)| f.to_ascii_lowercase()).collect();
    let mut best: Vec<(String, String)> = Vec::new();
    for (field, column) in discovered {
        if taken.contains(&field.to_ascii_lowercase()) {
            continue;
        }
        match best.iter_mut().find(|(f, _)| f.eq_ignore_ascii_case(field)) {
            Some(existing) => {
                let new_rank = rank_of_column.get(column).copied().unwrap_or(0);
                let old_rank = rank_of_column.get(&existing.1).copied().unwrap_or(0);
                if new_rank > old_rank {
                    *existing = (field.clone(), column.clone());
                }
            }
            None => best.push((field.clone(), column.clone())),
        }
    }
    for (f, _) in &best {
        taken.insert(f.to_ascii_lowercase());
    }
    out.extend(best);
    out
}

/// Discovery: which columns in `governedSource` carry a data classification. One search for
/// "all related to data classification" (paged), filtered client-side by location.
async fn discover_columns(
    client: &HttpClient,
    config: &Config,
    authorization: &str,
    org_id: &str,
    timeout: Duration,
) -> Result<Vec<DiscoveredColumn>> {
    // CDGC rejects search page sizes above 100 with HTTP 400, so page by 100.
    const PAGE: usize = 100;
    const MAX_PAGES: usize = 10;
    let source = config.governed_source.as_deref().unwrap_or_default().trim().to_string();
    let objects = dam::split_csv(config.governed_objects.as_deref());
    let mut found = Vec::new();
    for page in 0..MAX_PAGES {
        let body = serde_json::to_vec(&serde_json::json!({ "from": page * PAGE, "size": PAGE, "totalHits": false }))?;
        let response = client
            .request(&config.cdgc_base_api_url)
            .path("/data360/search/v1/assets?knowledgeQuery=all%20related%20to%20data%20classification&segments=summary")
            .headers(vec![
                ("Authorization", authorization),
                ("X-INFA-ORG-ID", org_id),
                ("Content-Type", "application/json"),
            ])
            .body(&body)
            .timeout(timeout)
            .post()
            .await
            .map_err(|err| anyhow!("CDGC discovery search failed: {err}"))?;
        if response.status_code() >= 300 {
            return Err(anyhow!("CDGC discovery search returned status {}", response.status_code()));
        }
        let parsed: Value = serde_json::from_slice(response.body())
            .map_err(|err| anyhow!("Failed to parse CDGC discovery response: {err}"))?;
        let hits = parsed.get("hits").and_then(Value::as_array).cloned().unwrap_or_default();
        found.extend(select_discovered(&hits, &source, &objects));
        if hits.len() < PAGE {
            return Ok(found);
        }
    }
    Err(anyhow!("CDGC discovery exceeded {MAX_PAGES} pages of classified assets; narrow governedSource/governedObjects"))
}

/// Live refresh: Login -> JWT -> column classifications (hop 1) -> classification sensitivity
/// (hop 2) -> DAM precedence tiers, data protections, data de-identification policies. Every
/// call is clamped to the remaining [`CDGC_REFRESH_BUDGET_MS`]. Any unresolvable configured id
/// or failed read fails the whole refresh (fail-closed / last-known-good semantics apply).
async fn fetch_governance(
    client: &HttpClient,
    config: &Config,
    clock: &Clock,
) -> Result<(Vec<ColumnInfo>, Vec<(String, String)>, Vec<DamRule>)> {
    let start = clock.now();
    let per_call_ms = config.timeout.unwrap_or(DEFAULT_TIMEOUT_MS);
    let budget = |what: &str| {
        next_call_timeout(per_call_ms, elapsed_ms(start, clock.now()))
            .ok_or_else(|| anyhow!("CDGC refresh exceeded {CDGC_REFRESH_BUDGET_MS}ms latency budget before {what}"))
    };

    let explicit = parse_governed_fields(config);
    let discovery_on = config.governed_source.as_deref().is_some_and(|s| !s.trim().is_empty());
    if explicit.is_empty() && !discovery_on {
        return Err(anyhow!("neither governedFields nor governedSource resolved to any governed columns"));
    }

    let (login, jwt) = cdgc_login_and_jwt(client, config, clock, start, per_call_ms).await?;
    let authorization = format!("Bearer {}", jwt.jwt_token);

    let mut discovered_pairs: Vec<(String, String)> = Vec::new();
    if discovery_on {
        let aliases = parse_aliases(config);
        let timeout = budget("the classified-column discovery search")?;
        for column in discover_columns(client, config, &authorization, &login.org_id, timeout).await? {
            let field = aliases.get(&column.name.to_ascii_lowercase()).cloned().unwrap_or(column.name);
            discovered_pairs.push((field, column.id));
        }
        if discovered_pairs.is_empty() && explicit.is_empty() {
            return Err(anyhow!(
                "discovery found no classified columns in governedSource '{}'",
                config.governed_source.as_deref().unwrap_or_default()
            ));
        }
    }
    let mut seen_ids = HashSet::new();
    let column_ids: Vec<String> = explicit
        .iter()
        .chain(discovered_pairs.iter())
        .map(|(_, id)| id.clone())
        .filter(|id| seen_ids.insert(id.clone()))
        .collect();

    // Hop 1: column -> classification ids + name.
    let mut columns: HashMap<String, (String, Vec<String>)> = HashMap::new();
    let mut distinct_classifications: HashSet<String> = HashSet::new();
    for chunk in column_ids.chunks(CDGC_BATCH_CHUNK_SIZE) {
        let timeout = budget("a dataClassification batch")?;
        let raw = fetch_details_batch(client, config, &authorization, &login.org_id, "summary,dataClassification", chunk, timeout).await?;
        let mut by_id: HashMap<String, AssetClassificationSegment> = raw
            .into_iter()
            .map(serde_json::from_value::<AssetClassificationSegment>)
            .collect::<serde_json::Result<Vec<_>>>()
            .map_err(|err| anyhow!("Failed to parse dataClassification batch entry: {err}"))?
            .into_iter()
            .filter_map(|s| s.core_identity.clone().map(|id| (id, s)))
            .collect();
        for column_id in chunk {
            let segment = by_id.remove(column_id).ok_or_else(|| {
                anyhow!("CDGC could not resolve configured column asset id '{column_id}' from governedFields")
            })?;
            let refs: Vec<String> = segment.data_classification.into_iter().map(|r| r.core_identity).collect();
            distinct_classifications.extend(refs.iter().cloned());
            columns.insert(column_id.clone(), (segment.summary.name.unwrap_or_else(|| column_id.clone()), refs));
        }
    }

    // Hop 2: classification -> sensitivity rank.
    let mut classification_rank: HashMap<String, u8> = HashMap::new();
    let classification_ids: Vec<String> = distinct_classifications.into_iter().collect();
    for chunk in classification_ids.chunks(CDGC_BATCH_CHUNK_SIZE) {
        let timeout = budget("a selfAttributes batch")?;
        let raw = fetch_details_batch(client, config, &authorization, &login.org_id, "summary,selfAttributes", chunk, timeout).await?;
        let mut by_id: HashMap<String, ClassificationSensitivity> = raw
            .into_iter()
            .map(serde_json::from_value::<ClassificationSensitivity>)
            .collect::<serde_json::Result<Vec<_>>>()
            .map_err(|err| anyhow!("Failed to parse selfAttributes batch entry: {err}"))?
            .into_iter()
            .filter_map(|s| s.core_identity.clone().map(|id| (id, s)))
            .collect();
        for classification_id in chunk {
            let entry = by_id
                .remove(classification_id)
                .ok_or_else(|| anyhow!("CDGC could not resolve linked classification asset id '{classification_id}'"))?;
            let sensitivity = entry
                .self_attributes
                .sensitivity
                .ok_or_else(|| anyhow!("CDGC classification asset '{classification_id}' has no core.sensitivity value"))?;
            let rank = rank_of(&sensitivity).ok_or_else(|| {
                anyhow!("CDGC classification asset '{classification_id}' has unrecognized core.sensitivity '{sensitivity}'")
            })?;
            classification_rank.insert(classification_id.clone(), rank);
        }
    }

    // DAM: tiers + protections resolve the references inside the de-identification policies.
    let tiers = dam::parse_tiers(&dam_get(client, config, &authorization, &login.org_id, "precedence-tiers", budget("DAM precedence-tiers")?).await?);
    let protections =
        dam::parse_protections(&dam_get(client, config, &authorization, &login.org_id, "data-protections", budget("DAM data-protections")?).await?);
    let policies = dam_get(client, config, &authorization, &login.org_id, "data-deidentifications", budget("DAM data-deidentifications")?).await?;
    let today = civil_date(unix_seconds(clock.now()));
    let rules = dam::parse_rules(&policies, &tiers, &protections, &selected_policies(config), &today);

    let infos: Vec<ColumnInfo> = column_ids
        .iter()
        .map(|id| {
            let (name, classification_ids) = columns.remove(id).unwrap_or_default();
            let rank = classification_ids.iter().filter_map(|c| classification_rank.get(c).copied()).max().unwrap_or(0);
            ColumnInfo { id: id.clone(), name, rank, classification_ids }
        })
        .collect();
    let rank_by_column: HashMap<String, u8> = infos.iter().map(|c| (c.id.clone(), c.rank)).collect();
    let fields = resolve_fields(&explicit, &discovered_pairs, &rank_by_column);
    logger::info!(
        "Fetched governance snapshot: {} column(s) [{}], {} DAM rule(s) from {} tier(s) / {} protection(s)",
        infos.len(),
        infos.iter().map(|c| format!("{}={}", c.name, rank_label(c.rank))).collect::<Vec<_>>().join(", "),
        rules.len(),
        tiers.len(),
        protections.len()
    );
    Ok((infos, fields, rules))
}

/// Lazy TTL cache-aside with a single-flight refresh lock -- same structure as the sibling gates.
/// A last-known-good snapshot may only be served after a failed refresh while it is younger
/// than `max_stale`; beyond that it is treated as unknown (so `blockOnUnknown` applies).
fn snapshot_within_max_stale(snapshot_timestamp: i64, now: i64, max_stale: i64) -> bool {
    now - snapshot_timestamp <= max_stale
}

async fn resolve_governance<S: DataStorage>(
    client: &HttpClient,
    config: &Config,
    store: &S,
    lock_store: &S,
    clock: &Clock,
) -> Option<CachedGovernance> {
    let key = cache_key(config);
    let refresh_interval = config.refresh_interval_seconds.unwrap_or(DEFAULT_REFRESH_INTERVAL_SECONDS).max(0);
    let fail_open = config.fail_open_on_cdgc_error.unwrap_or(true);

    let cached = read_cached(store, &key).await;
    let now = unix_seconds(clock.now());
    let is_stale = cached.as_ref().is_none_or(|c| now - c.timestamp > refresh_interval);
    if !is_stale {
        return cached;
    }

    let lock_acquired = match try_acquire_refresh_lock(lock_store, &refresh_lock_key(config), now).await {
        Ok(acquired) => acquired,
        Err(err) => {
            logger::warn!("Failed to acquire refresh lock: {err}; proceeding with refresh");
            true
        }
    };
    if !lock_acquired {
        logger::info!("Governance refresh already in progress elsewhere; serving existing cached value");
        return cached;
    }

    match fetch_governance(client, config, clock).await {
        Ok((columns, fields, rules)) => {
            let fresh = CachedGovernance { timestamp: now, columns, fields, rules };
            write_cached(store, &key, &fresh).await;
            Some(fresh)
        }
        Err(err) => {
            logger::warn!("CDGC governance refresh failed: {err}");
            let max_stale = config.max_stale_seconds.unwrap_or(DEFAULT_MAX_STALE_SECONDS).max(0);
            if fail_open {
                cached.filter(|c| snapshot_within_max_stale(c.timestamp, now, max_stale))
            } else {
                None
            }
        }
    }
}

thread_local! {
    static UNGATED_BYPASS_LOGGED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[allow(clippy::too_many_arguments)]
async fn request_filter<S: DataStorage>(
    request_state: RequestState,
    config: &Config,
    client: &HttpClient,
    store: &S,
    lock_store: &S,
    clock: &Clock,
    violations: &PolicyViolations,
) -> Flow<GateData> {
    let state = request_state.into_headers_body_state().await;

    let request_method = state.handler().header(":method").unwrap_or_default();
    let content_type = state.handler().header("content-type").unwrap_or_default();
    if !request_method.eq_ignore_ascii_case("POST") || !content_type.to_ascii_lowercase().contains("application/json") {
        return Flow::Continue(GateData::Skipped);
    }
    let body = if state.contains_body() { state.handler().body() } else { Vec::new() };

    let (protocol, rpc_id) = match parse_jsonrpc_call(&body) {
        Some((method, rpc_id)) => {
            if is_notification_method(&method) || rpc_id.is_none() {
                return Flow::Continue(GateData::Skipped);
            }
            match classify_jsonrpc_method(&method) {
                RequestClass::Exempt => {
                    logger::debug!("Method '{method}' is exempt from gating");
                    return Flow::Continue(GateData::Skipped);
                }
                RequestClass::Gated(protocol) => (protocol, rpc_id),
            }
        }
        None => {
            let path = state.handler().header(":path").unwrap_or_default();
            if !a2a_rest_send_path(&path) {
                return Flow::Continue(GateData::Skipped);
            }
            (GateProtocol::A2a(A2aBinding::Rest), None)
        }
    };

    // The gate has to read the upstream body to de-identify it, and cannot inflate gzip/br. Ask the
    // upstream for an uncompressed response; otherwise any client that advertises compression
    // (browsers, Node, most MCP SDKs) would make every gated response unreadable and be blocked.
    state.handler().set_header("accept-encoding", "identity");

    let groups_header = config.caller_groups_header.as_deref().unwrap_or(DEFAULT_GROUPS_HEADER);
    let usage_header = config.usage_context_header.as_deref().unwrap_or(DEFAULT_USAGE_HEADER);
    let mut ctx = CallerContext::from_header_values(state.handler().header(groups_header), state.handler().header(usage_header));
    if let Some(claim) = config.caller_groups_claim.as_deref().filter(|c| !c.is_empty()) {
        // Verified-identity mode: the header is never consulted (a client could forge it).
        ctx.groups = claims::groups_from_authorization(state.handler().header("authorization").as_deref(), claim);
    }

    let decision = match resolve_governance(client, config, store, lock_store, clock).await {
        Some(gov) => decide(&gov, config, &ctx),
        None => Err(anyhow!("no governance snapshot available")),
    };

    let decision = match decision {
        Ok(decision) => decision,
        Err(err) => {
            if config.block_on_unknown.unwrap_or(true) {
                logger::warn!("Blocking request: {err} (fail-closed; blockOnUnknown=true)");
                violations.generate_policy_violation();
                return Flow::Break(build_block_response(BlockReason::Unknown, protocol, rpc_id, None, &[], config));
            }
            if UNGATED_BYPASS_LOGGED.with(|logged| !logged.replace(true)) {
                logger::warn!("Classification Gate (DAM) BYPASS: {err}; passing traffic UNGATED (blockOnUnknown=false). Warned once per worker.");
            }
            return Flow::Continue(GateData::Skipped);
        }
    };

    let ceiling = rank_of(&config.max_allowed_classification).unwrap_or(2);
    logger::info!(
        "DAM decision for groups={:?} usage={:?}: {} (residual unmasked tier {}, ceiling {})",
        ctx.groups,
        ctx.usages,
        decision.record.join(", "),
        rank_label(decision.residual_rank),
        config.max_allowed_classification
    );

    if decision.residual_rank > ceiling {
        logger::warn!(
            "Blocking request: unmasked fields exceed ceiling {}: {}",
            config.max_allowed_classification,
            decision.offending.iter().map(|c| format!("{} [{}]", c.name, rank_label(c.rank))).collect::<Vec<_>>().join(", ")
        );
        violations.generate_policy_violation();
        return Flow::Break(build_block_response(
            BlockReason::Ceiling,
            protocol,
            rpc_id,
            Some(decision.residual_rank),
            &decision.offending,
            config,
        ));
    }

    let disclose = config.disclose_classification_details.unwrap_or(false);
    Flow::Continue(GateData::Evaluated {
        status: if decision.protections.is_empty() { "ok" } else { "deidentified" },
        rank: disclose.then_some(decision.residual_rank),
        protections: decision.protections,
        summary: disclose.then(|| decision.summary.join(",")),
        protocol,
        rpc_id,
    })
}

async fn response_filter(
    response_state: ResponseState,
    request_data: RequestData<GateData>,
    config: &Config,
    violations: &PolicyViolations,
) {
    let RequestData::Continue(GateData::Evaluated { status, rank, protections, summary, protocol, rpc_id }) = request_data else {
        return;
    };

    let annotate = |handler: &dyn HeadersHandler| {
        handler.set_header(HEADER_STATUS, status);
        if let Some(rank) = rank {
            handler.set_header(HEADER_RANK, rank_label(rank));
        }
        if let Some(summary) = &summary {
            handler.set_header(HEADER_PROTECTIONS, summary);
        }
    };

    if protections.is_empty() {
        let state = response_state.into_headers_state().await;
        annotate(state.handler());
        return;
    }

    let state = response_state.into_headers_body_state().await;
    let handler = state.handler();
    let upstream_status: u32 = handler.header(":status").and_then(|s| s.parse().ok()).unwrap_or(200);
    let content_type = handler.header("content-type").unwrap_or_default();
    let body = handler.body();
    let fields: HashMap<String, Protection> = protections.into_iter().collect();
    let seed = config.tokenization_seed.as_deref().unwrap_or_default();

    match mask::mask_body(&body, &content_type, &fields, seed) {
        MaskOutcome::Masked(masked, count) => match handler.set_body(&masked) {
            Ok(()) => {
                handler.remove_header("content-length");
                handler.remove_header("content-encoding");
                annotate(handler);
                logger::info!("De-identified {count} governed value(s) in the upstream response");
            }
            Err(err) => {
                logger::warn!("Failed to write de-identified response body: {err}");
                replace_with_block(handler, config, violations, protocol, rpc_id);
            }
        },
        MaskOutcome::Unchanged => annotate(handler),
        MaskOutcome::Unparseable if (200..300).contains(&upstream_status) && config.fail_closed_on_unmaskable_response.unwrap_or(true) => {
            logger::warn!("Upstream response ('{content_type}') could not be parsed for de-identification; replacing it with a block (failClosedOnUnmaskableResponse=true)");
            replace_with_block(handler, config, violations, protocol, rpc_id);
        }
        MaskOutcome::Unparseable => {
            logger::warn!("Upstream response ('{content_type}', status {upstream_status}) could not be parsed for de-identification; forwarding as-is");
            annotate(handler);
        }
    }
}

fn replace_with_block(
    handler: &dyn HeadersBodyHandler,
    config: &Config,
    violations: &PolicyViolations,
    protocol: GateProtocol,
    rpc_id: Option<Value>,
) {
    violations.generate_policy_violation();
    let (status, headers, body) = block_parts(BlockReason::Unmaskable, protocol, rpc_id, None, &[], config);
    if handler.set_body(&body).is_err() {
        logger::warn!("Failed to replace unmaskable response body; clearing it");
        let _ = handler.set_body(b"{}");
    }
    handler.remove_header("content-length");
    // The replacement body is plain JSON; a leftover upstream `content-encoding: gzip` would make
    // clients fail to decode the block.
    handler.remove_header("content-encoding");
    for (name, value) in headers {
        handler.set_header(&name, &value);
    }
    handler.set_header(":status", &status.to_string());
}

async fn launch_policy<S: DataStorage>(
    launcher: Launcher,
    config: &Config,
    client: &HttpClient,
    store: &S,
    lock_store: &S,
    clock: &Clock,
    violations: &PolicyViolations,
) -> Result<()> {
    let filter = on_request(|rs| request_filter(rs, config, client, store, lock_store, clock, violations))
        .on_response(|rs, rd| response_filter(rs, rd, config, violations));
    launcher.launch(filter).await?;
    Ok(())
}

#[entrypoint]
async fn configure(
    launcher: Launcher,
    Configuration(bytes): Configuration,
    client: HttpClient,
    storage_builder: DataStorageBuilder,
    clock: Clock,
    violations: PolicyViolations,
) -> Result<()> {
    let config: Config = serde_json::from_slice(&bytes)
        .map_err(|err| anyhow!("Failed to parse configuration '{}'. Cause: {}", String::from_utf8_lossy(&bytes), err))?;

    if config.distributed.unwrap_or(false) {
        let store = storage_builder.remote(CACHE_NAMESPACE, cache_store_ttl_ms(&config));
        let lock_store = storage_builder.remote(REFRESH_LOCK_NAMESPACE, REFRESH_LOCK_TTL_MS);
        launch_policy(launcher, &config, &client, &store, &lock_store, &clock, &violations).await
    } else {
        let store = storage_builder.local(CACHE_NAMESPACE);
        let lock_store = storage_builder.local(REFRESH_LOCK_NAMESPACE);
        launch_policy(launcher, &config, &client, &store, &lock_store, &clock, &violations).await
    }
}

#[cfg(test)]
mod test;

#[cfg(test)]
mod discovery_tests {
    use super::*;

    fn hit(id: &str, name: &str, location: &str) -> Value {
        serde_json::json!({ "core.identity": id, "summary": { "core.name": name, "core.location": location } })
    }

    #[test]
    fn discovery_filters_by_source_and_object() {
        let hits = vec![
            hit("1", "SSN__pc", "src1://src1/Org/Account/SSN__pc"),
            hit("2", "Phone", "src1://src1/Org/Contact/Phone"),
            hit("3", "Other", "src2://src2/Org/Account/Other"),
        ];
        assert_eq!(select_discovered(&hits, "src1", &[]).len(), 2);
        let only = select_discovered(&hits, "src1", &["account".to_string()]);
        assert_eq!(only, vec![DiscoveredColumn { id: "1".into(), name: "SSN__pc".into() }]);
        assert!(select_discovered(&hits, "nope", &[]).is_empty());
    }

    #[test]
    fn collisions_resolve_to_the_strictest_and_explicit_wins() {
        let ranks: HashMap<String, u8> = [("a", 1u8), ("b", 3), ("c", 2)].iter().map(|(k, v)| (k.to_string(), *v)).collect();
        let discovered = vec![("Phone".to_string(), "a".to_string()), ("phone".to_string(), "b".to_string()), ("Zip".to_string(), "c".to_string())];
        let out = resolve_fields(&[], &discovered, &ranks);
        assert_eq!(out, vec![("phone".to_string(), "b".to_string()), ("Zip".to_string(), "c".to_string())]);
        let explicit = vec![("PHONE".to_string(), "a".to_string())];
        let out = resolve_fields(&explicit, &discovered, &ranks);
        assert_eq!(out, vec![("PHONE".to_string(), "a".to_string()), ("Zip".to_string(), "c".to_string())]);
    }
}

#[cfg(test)]
mod max_stale_tests {
    use super::snapshot_within_max_stale;

    #[test]
    fn snapshot_older_than_the_cap_is_not_served() {
        assert!(snapshot_within_max_stale(1_000, 1_000 + 86_400, 86_400));
        assert!(!snapshot_within_max_stale(1_000, 1_000 + 86_401, 86_400));
        assert!(!snapshot_within_max_stale(1_000, 1_001, 0));
    }
}
