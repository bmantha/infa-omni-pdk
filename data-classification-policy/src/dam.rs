// Copyright 2026 Salesforce, Inc. All rights reserved.
//! CDGC Data Access Management (DAM) **coverage**: which classification ids are masked by an
//! active, enforced DAM policy. Used by `aboveCeilingAction: ALLOW_IF_DAM_COVERED`, where a column
//! above the route's ceiling is allowed only if DAM governs it. The masking itself is done by the
//! enforcement point (e.g. Snowflake via pushdown), never by this policy.
//!
//! Pure functions only (no I/O). Shapes verified live (2026-11-01) against
//! `GET /data360/dam/api/v1/{data-protections,data-deidentifications}`:
//!
//! * list envelope `{items, offset, limit, totalCount}` ([`list_items`] also accepts a bare array);
//! * a policy carries `enabled`, `assetLifecycle` ("Published"), `enforcementMethod` (an array,
//!   e.g. `["ON_QUERY"]`), `effectiveDate` / `endDate` (`yyyy-mm-dd` or null), `condition`, and
//!   `dataDeIdentificationRules[]`;
//! * each rule's `fieldLevelProtections[]` bind a `dataProtectionInternalId` to a classification
//!   via `fieldLocatorQuery.query = {path: "cdgc::dataelement.classifications[*].id", value}`;
//! * live policies carry no asset scope: they apply to every column with the classification.
//!
//! Precedence and rule conditions are deliberately NOT evaluated: coverage asks "does some
//! enforced rule mask this classification?", not "what does this caller get?" -- the latter is
//! the enforcement point's job.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

const RETAIN: &str = "RETAIN_FUNCTION";
const PUBLISHED: &str = "PUBLISHED";

/// Keys a policy might use for an asset scope. None appear live; if one is present and non-empty
/// the policy may not apply to this route's table, so it is not counted as coverage.
const ASSET_SCOPE_KEYS: &[&str] = &["queries", "assetQueries", "assetScope", "scope"];

const ENVELOPE_KEYS: &[&str] = &["items", "data", "content", "results", "records"];

/// Extracts the assets from a DAM list response: a bare array or a known envelope key.
pub fn list_items(body: &Value) -> &[Value] {
    match body {
        Value::Array(items) => items,
        Value::Object(obj) => ENVELOPE_KEYS
            .iter()
            .find_map(|key| obj.get(*key).and_then(Value::as_array))
            .map(Vec::as_slice)
            .unwrap_or(&[]),
        _ => &[],
    }
}

/// `(items on this page, totalCount)` -- lets the caller warn when a list is truncated.
pub fn page_counts(body: &Value) -> (usize, Option<u64>) {
    (list_items(body).len(), body.get("totalCount").and_then(Value::as_u64))
}

fn asset_id(item: &Value) -> Option<&str> {
    ["id", "internalId", "core.identity"].iter().find_map(|key| item.get(*key).and_then(Value::as_str))
}

fn reference_id(value: Option<&Value>) -> Option<&str> {
    match value? {
        Value::String(s) if !s.is_empty() => Some(s),
        obj @ Value::Object(_) => asset_id(obj),
        _ => None,
    }
}

/// Upper-cased with separators removed, so `PUSHDOWN`, `push_down` and `Push-Down` compare equal.
fn normalize(value: &str) -> String {
    value.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect()
}

pub fn split_csv(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// `data-protections` -> protection id -> whether it masks. A protection masks only when it has
/// techniques and **none** of them is `RETAIN_FUNCTION`: live protections are per data type (e.g.
/// "Retain value" = `UNKNOWN -> REDACT_WITH_NULL` + `STRING/INTEGER/... -> RETAIN`), so a single
/// retained data type means real values can leave unmasked.
pub fn parse_protections(body: &Value) -> HashMap<String, bool> {
    list_items(body)
        .iter()
        .filter_map(|item| {
            let id = asset_id(item)?;
            let kinds: Vec<&str> = item
                .get("dataProtectionTechniques")
                .and_then(Value::as_array)
                .map(|list| list.iter().filter_map(|t| t.get("dataProtectionTechniqueType")?.as_str()).collect())
                .unwrap_or_default();
            let masks = !kinds.is_empty() && !kinds.contains(&RETAIN);
            Some((id.to_string(), masks))
        })
        .collect()
}

/// Which policies count toward coverage.
pub struct CoverageFilter<'a> {
    /// `damPolicyIds` (ids, external ids or names; empty = all).
    pub policy_ids: &'a [String],
    /// `damEnforcementMethods` -- at least one must appear in the policy's `enforcementMethod`.
    pub enforcement_methods: &'a [String],
    /// Today as `yyyy-mm-dd`, for `effectiveDate` / `endDate`.
    pub today: &'a str,
}

/// The coverage result: covered classification ids, plus why each other policy was skipped (for
/// the refresh log, so an operator can see e.g. that a policy is still `ON_QUERY`).
#[derive(Debug, Default)]
pub struct Coverage {
    pub covered: HashSet<String>,
    pub counted_policies: Vec<String>,
    pub skipped_policies: Vec<(String, String)>,
}

fn skip_reason(policy: &Value, filter: &CoverageFilter) -> Option<String> {
    if !filter.policy_ids.is_empty() {
        let candidates: Vec<String> = ["id", "internalId", "externalId", "name"]
            .iter()
            .filter_map(|k| policy.get(*k).and_then(Value::as_str))
            .map(str::to_ascii_lowercase)
            .collect();
        if !filter.policy_ids.iter().any(|s| candidates.contains(&s.to_ascii_lowercase())) {
            return Some("not in damPolicyIds".to_string());
        }
    }
    if policy.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Some("not enabled".to_string());
    }
    if let Some(lifecycle) = policy.get("assetLifecycle").and_then(Value::as_str) {
        if normalize(lifecycle) != PUBLISHED {
            return Some(format!("lifecycle {lifecycle}"));
        }
    }
    let date = |key: &str| policy.get(key).and_then(Value::as_str).filter(|d| !d.is_empty());
    if date("effectiveDate").is_some_and(|d| d > filter.today) {
        return Some("not yet effective".to_string());
    }
    if date("endDate").is_some_and(|d| d < filter.today) {
        return Some("ended".to_string());
    }
    let methods: Vec<String> = match policy.get("enforcementMethod") {
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).map(normalize).collect(),
        Some(Value::String(s)) => vec![normalize(s)],
        _ => Vec::new(),
    };
    if !filter.enforcement_methods.iter().any(|m| methods.contains(&normalize(m))) {
        return Some(format!("enforcement method {methods:?}"));
    }
    let scoped = ASSET_SCOPE_KEYS.iter().any(|key| match policy.get(*key) {
        None | Some(Value::Null) => false,
        Some(Value::Array(list)) => !list.is_empty(),
        Some(Value::Object(obj)) => !obj.is_empty(),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    });
    if scoped {
        return Some("asset-scoped (scope not evaluated by the gateway)".to_string());
    }
    None
}

/// The classification id a `fieldLocatorQuery` targets, if it is a classification locator.
fn locator_classification(field_protection: &Value) -> Option<&str> {
    let query = field_protection.get("fieldLocatorQuery")?.get("query")?;
    if !query.get("path")?.as_str()?.contains("classifications") {
        return None;
    }
    query.get("value")?.as_str()
}

/// Classification ids masked by at least one enabled rule of a counted policy. A protection id
/// that doesn't resolve counts as **not** masking -- the gateway can't vouch for it.
pub fn coverage(policies: &Value, protections: &HashMap<String, bool>, filter: &CoverageFilter) -> Coverage {
    let mut result = Coverage::default();
    for policy in list_items(policies) {
        let name = policy.get("name").and_then(Value::as_str).or_else(|| asset_id(policy)).unwrap_or("unnamed policy");
        if let Some(reason) = skip_reason(policy, filter) {
            result.skipped_policies.push((name.to_string(), reason));
            continue;
        }
        result.counted_policies.push(name.to_string());
        let rules = policy.get("dataDeIdentificationRules").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
        for rule in rules.iter().filter(|r| r.get("enabled").and_then(Value::as_bool) != Some(false)) {
            let field_protections = rule.get("fieldLevelProtections").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
            for fp in field_protections {
                let Some(classification) = locator_classification(fp) else { continue };
                let masks = reference_id(fp.get("dataProtectionInternalId"))
                    .or_else(|| reference_id(fp.get("dataProtection")))
                    .and_then(|id| protections.get(id).copied())
                    .unwrap_or(false);
                if masks {
                    result.covered.insert(classification.to_string());
                }
            }
        }
    }
    result
}

/// `yyyy-mm-dd` (UTC) for a unix timestamp -- Howard Hinnant's days-from-civil inverse.
pub fn civil_date(unix_seconds: i64) -> String {
    let days = unix_seconds.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CLS_SSN: &str = "9eb85680-f8af-45da-ae5c-11aa4808e9cd";
    const CLS_VISIT: &str = "ceaa1ca4-764d-4458-abc8-146ffee68222";

    fn protections() -> Value {
        json!({ "items": [
            { "id": "p-redact", "name": "Redact with NULL",
              "dataProtectionTechniques": [{ "dataProtectionTechniqueType": "REDACT_WITH_NULL_FUNCTION", "appliesToDataType": "UNKNOWN" }] },
            { "id": "p-retain", "name": "Retain value", "dataProtectionTechniques": [
                { "dataProtectionTechniqueType": "REDACT_WITH_NULL_FUNCTION", "appliesToDataType": "UNKNOWN" },
                { "dataProtectionTechniqueType": "RETAIN_FUNCTION", "appliesToDataType": "STRING" }] },
            { "id": "p-empty", "name": "No techniques", "dataProtectionTechniques": [] }
        ], "offset": 0, "limit": 500, "totalCount": 3 })
    }

    fn locator(cls: &str) -> Value {
        json!({ "dialect": "basic-object-locator", "version": "1.0",
                "query": { "path": "cdgc::dataelement.classifications[*].id", "value": cls } })
    }

    fn policy(overrides: Value, protections: &[(&str, &str)]) -> Value {
        let mut base = json!({
            "id": "dam-1", "name": "Clinic intake", "enabled": true, "assetLifecycle": "Published",
            "enforcementMethod": ["PUSHDOWN"], "effectiveDate": null, "endDate": null, "condition": null,
            "dataDeIdentificationRules": [{ "ruleName": "Analytics", "rank": 1, "enabled": true, "condition": null,
                "fieldLevelProtections": protections.iter()
                    .map(|(cls, p)| json!({ "dataProtectionInternalId": p, "fieldLocatorQuery": locator(cls) }))
                    .collect::<Vec<_>>() }]
        });
        for (k, v) in overrides.as_object().unwrap() {
            base[k] = v.clone();
        }
        base
    }

    fn run(policies: Vec<Value>, methods: &[&str]) -> Coverage {
        let methods: Vec<String> = methods.iter().map(|s| s.to_string()).collect();
        let filter = CoverageFilter { policy_ids: &[], enforcement_methods: &methods, today: "2026-11-01" };
        coverage(&json!({ "items": policies }), &parse_protections(&protections()), &filter)
    }

    #[test]
    fn retain_or_empty_protections_do_not_mask() {
        let parsed = parse_protections(&protections());
        assert_eq!(parsed.get("p-redact"), Some(&true));
        assert_eq!(parsed.get("p-retain"), Some(&false));
        assert_eq!(parsed.get("p-empty"), Some(&false));
    }

    #[test]
    fn masking_rule_on_enforced_published_policy_covers() {
        let result = run(vec![policy(json!({}), &[(CLS_SSN, "p-redact"), (CLS_VISIT, "p-retain")])], &["PUSHDOWN"]);
        assert!(result.covered.contains(CLS_SSN));
        assert!(!result.covered.contains(CLS_VISIT), "a retain protection is not coverage");
        assert_eq!(result.counted_policies, vec!["Clinic intake"]);
    }

    #[test]
    fn unresolved_protection_is_not_coverage() {
        let result = run(vec![policy(json!({}), &[(CLS_SSN, "p-deleted"), (CLS_VISIT, "")])], &["PUSHDOWN"]);
        assert!(result.covered.is_empty());
    }

    #[test]
    fn enforcement_method_must_match_ignoring_case_and_separators() {
        let on_query = policy(json!({ "enforcementMethod": ["ON_QUERY"] }), &[(CLS_SSN, "p-redact")]);
        let skipped = run(vec![on_query.clone()], &["PUSHDOWN"]);
        assert!(skipped.covered.is_empty());
        assert!(skipped.skipped_policies[0].1.contains("ONQUERY"), "{:?}", skipped.skipped_policies);
        assert!(run(vec![on_query], &["on-query"]).covered.contains(CLS_SSN));
        let string_form = policy(json!({ "enforcementMethod": "Push_Down" }), &[(CLS_SSN, "p-redact")]);
        assert!(run(vec![string_form], &["PUSHDOWN"]).covered.contains(CLS_SSN));
    }

    #[test]
    fn inactive_policies_are_skipped() {
        for overrides in [
            json!({ "enabled": false }),
            json!({ "enabled": null }),
            json!({ "assetLifecycle": "Draft" }),
            json!({ "effectiveDate": "2026-12-01" }),
            json!({ "endDate": "2026-10-31" }),
            json!({ "queries": [{ "query": "tables in catalog source X" }] }),
        ] {
            let result = run(vec![policy(overrides.clone(), &[(CLS_SSN, "p-redact")])], &["PUSHDOWN"]);
            assert!(result.covered.is_empty(), "should skip {overrides}");
            assert_eq!(result.skipped_policies.len(), 1);
        }
        let in_window = policy(json!({ "effectiveDate": "2026-11-01", "endDate": "2026-11-01" }), &[(CLS_SSN, "p-redact")]);
        assert!(run(vec![in_window], &["PUSHDOWN"]).covered.contains(CLS_SSN), "dates are inclusive");
    }

    #[test]
    fn disabled_rule_and_non_classification_locator_are_ignored() {
        let mut p = policy(json!({}), &[(CLS_SSN, "p-redact")]);
        p["dataDeIdentificationRules"][0]["enabled"] = json!(false);
        assert!(run(vec![p], &["PUSHDOWN"]).covered.is_empty());

        let mut p = policy(json!({}), &[(CLS_SSN, "p-redact")]);
        p["dataDeIdentificationRules"][0]["fieldLevelProtections"][0]["fieldLocatorQuery"]["query"]["path"] =
            json!("cdgc::dataelement.name");
        assert!(run(vec![p], &["PUSHDOWN"]).covered.is_empty());
    }

    #[test]
    fn policy_id_filter_matches_id_or_name() {
        let protections = parse_protections(&protections());
        let policies = json!([policy(json!({}), &[(CLS_SSN, "p-redact")])]);
        let methods = vec!["PUSHDOWN".to_string()];
        for (ids, expected) in [(vec!["dam-1"], true), (vec!["clinic INTAKE"], true), (vec!["other"], false)] {
            let ids: Vec<String> = ids.into_iter().map(str::to_string).collect();
            let filter = CoverageFilter { policy_ids: &ids, enforcement_methods: &methods, today: "2026-11-01" };
            assert_eq!(coverage(&policies, &protections, &filter).covered.contains(CLS_SSN), expected, "{ids:?}");
        }
    }

    #[test]
    fn list_items_and_page_counts() {
        assert_eq!(list_items(&json!([1, 2])).len(), 2);
        assert_eq!(list_items(&json!({ "items": [1] })).len(), 1);
        assert!(list_items(&json!({ "message": "error" })).is_empty());
        assert_eq!(page_counts(&json!({ "items": [1], "totalCount": 600 })), (1, Some(600)));
    }

    #[test]
    fn civil_date_matches_known_days() {
        assert_eq!(civil_date(0), "1970-01-01");
        assert_eq!(civil_date(1_793_491_200), "2026-11-01");
        assert_eq!(civil_date(951_782_400), "2000-02-29");
    }

    /// Opt-in: `DAM_LIVE_DIR=/tmp/dam-live cargo test --lib live_dam -- --ignored --nocapture`
    /// against data-protections.json / data-deidentifications.json saved OUTSIDE the repo.
    #[test]
    #[ignore]
    fn live_dam_coverage_parses() {
        let dir = std::env::var("DAM_LIVE_DIR").expect("set DAM_LIVE_DIR");
        let read = |name: &str| -> Value {
            serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{name}")).unwrap()).unwrap()
        };
        let protections = parse_protections(&read("data-protections.json"));
        let policies = read("data-deidentifications.json");
        assert!(!protections.is_empty() && !list_items(&policies).is_empty());
        for methods in [vec!["PUSHDOWN".to_string()], vec!["ON_QUERY".to_string()]] {
            let filter = CoverageFilter { policy_ids: &[], enforcement_methods: &methods, today: "2026-11-01" };
            let result = coverage(&policies, &protections, &filter);
            println!("{methods:?}: counted {:?}, skipped {:?}, {} classifications covered",
                result.counted_policies, result.skipped_policies, result.covered.len());
        }
    }
}
