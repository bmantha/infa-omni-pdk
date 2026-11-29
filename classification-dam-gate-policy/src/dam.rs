// Copyright 2026 Salesforce, Inc. All rights reserved.
//! CDGC Data Access Management (DAM) model + rule evaluation.
//!
//! Pure functions only (no I/O), so the whole evaluation path is unit-testable. The shapes parsed
//! here follow the October 2026 CDGC API Reference, chapter "Manage data access assets":
//!
//! * `GET /data360/dam/api/v1/precedence-tiers`        -> tier id -> `rank` + `policyOrdering`
//! * `GET /data360/dam/api/v1/data-protections`        -> protection id -> `dataProtectionTechniques[]`
//! * `GET /data360/dam/api/v1/data-deidentifications`  -> policies -> `dataDeIdentificationRules[]`
//!
//! A rule's `condition` is a `structured-predicate` over `context::principal.groups` and
//! `context::request.usage`; its `fieldLevelProtections[]` bind a data protection to a
//! **classification id** via a `basic-object-locator` on `cdgc::dataelement.classifications[*].id`.
//!
//! The list response envelope is not documented; verified live (2026-11-01) as
//! `{items, offset, limit, totalCount}`. [`list_items`] also accepts a bare array or other common
//! envelope keys. Re-check an org with `playground/probe-dam-api.sh`.
//!
//! Evaluation order mirrors DAM's documented semantics: precedence tiers by ascending rank, then
//! policies in the tier's `policyOrdering`, then rules by `rank`; the **first** rule whose conditions match and that protects
//! one of the field's classifications wins for that field.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One data de-identification technique inside a data protection, e.g.
/// `{TOKENISE_FUNCTION, STRING, {"consistent": true}}`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Technique {
    pub kind: String,
    pub applies_to: String,
    pub params: Value,
}

/// A DAM data protection: a named bundle of per-data-type techniques.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Protection {
    pub name: String,
    pub techniques: Vec<Technique>,
}

impl Protection {
    /// DAM's documented default for a classified field that no rule covers: redact with null.
    pub fn default_redact() -> Self {
        Protection {
            name: "DAM default (redact with null)".to_string(),
            techniques: vec![Technique {
                kind: "REDACT_WITH_NULL_FUNCTION".to_string(),
                applies_to: "UNKNOWN".to_string(),
                params: Value::Null,
            }],
        }
    }

    /// True when every technique leaves the value as-is -- i.e. the field leaves the gateway
    /// unmasked and must still count toward the route's sensitivity ceiling.
    /// True if ANY technique retains the value. Live protections are per data type, e.g.
    /// "Retain value" = `UNKNOWN -> REDACT_WITH_NULL` + `STRING/INTEGER/DATE/... -> RETAIN`, so
    /// "all techniques retain" would treat it as masked and let raw data skip the ceiling.
    pub fn may_retain(&self) -> bool {
        self.techniques.iter().any(|t| t.kind == "RETAIN_FUNCTION")
    }

    /// Short label for headers/logs, e.g. `TOKENISE` or `RETAIN`.
    pub fn label(&self) -> String {
        let mut kinds: Vec<&str> = self
            .techniques
            .iter()
            .map(|t| t.kind.trim_end_matches("_FUNCTION"))
            .collect();
        kinds.dedup();
        kinds.join("|")
    }
}

/// A flattened, cacheable DAM de-identification rule with its evaluation-order keys.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DamRule {
    pub policy_name: String,
    pub rule_name: String,
    pub tier_rank: i64,
    pub policy_order: usize,
    pub rule_rank: i64,
    #[serde(default)]
    pub policy_condition: Option<Value>,
    #[serde(default)]
    pub condition: Option<Value>,
    /// (classification id, protection) pairs from `fieldLevelProtections`.
    pub protections: Vec<(String, Protection)>,
}

/// Who is asking and why -- the two contextual attributes DAM rule conditions are written on.
#[derive(Clone, Debug, Default)]
pub struct CallerContext {
    pub groups: Vec<String>,
    pub usages: Vec<String>,
}

impl CallerContext {
    pub fn from_header_values(groups: Option<String>, usages: Option<String>) -> Self {
        CallerContext { groups: split_csv(groups.as_deref()), usages: split_csv(usages.as_deref()) }
    }
}

pub fn split_csv(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

// ── Response parsing ─────────────────────────────────────────────────────────────────────────

const ENVELOPE_KEYS: &[&str] = &[
    "data",
    "items",
    "content",
    "results",
    "records",
    "dataDeIdentifications",
    "dataProtections",
    "precedenceTiers",
];

/// Extracts the list of assets from a DAM list response, tolerating a bare array, a known
/// envelope key, or (last resort) the first array-valued field.
pub fn list_items(body: &Value) -> Vec<Value> {
    match body {
        Value::Array(items) => items.clone(),
        Value::Object(obj) => {
            for key in ENVELOPE_KEYS {
                if let Some(Value::Array(items)) = obj.get(*key) {
                    return items.clone();
                }
            }
            if let Some(items) = obj.values().find_map(Value::as_array) {
                return items.clone();
            }
            if obj.contains_key("name") {
                return vec![body.clone()];
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

/// The asset's internal id under whichever key the API uses.
pub fn asset_id(item: &Value) -> Option<String> {
    ["id", "internalId", "core.identity", "identity"]
        .iter()
        .find_map(|key| item.get(*key).and_then(Value::as_str))
        .map(str::to_string)
}

fn as_i64(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn reference_id(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        obj @ Value::Object(_) => asset_id(obj),
        _ => None,
    }
}

/// Parsed `precedence-tiers`: tier id -> rank, and policy id -> its position in its tier's
/// `policyOrdering` (verified live: the de-identification list order does NOT follow it).
#[derive(Debug, Default)]
pub struct Tiers {
    pub rank: HashMap<String, i64>,
    pub policy_position: HashMap<String, usize>,
}

impl Tiers {
    pub fn len(&self) -> usize {
        self.rank.len()
    }
}

pub fn parse_tiers(body: &Value) -> Tiers {
    let mut tiers = Tiers::default();
    for tier in list_items(body).iter() {
        let Some(id) = asset_id(tier) else { continue };
        if let Some(rank) = as_i64(tier.get("rank")) {
            tiers.rank.insert(id, rank);
        }
        if let Some(ordering) = tier.get("policyOrdering").and_then(Value::as_array) {
            for (position, policy) in ordering.iter().enumerate() {
                if let Some(policy_id) = reference_id(Some(policy)) {
                    tiers.policy_position.entry(policy_id).or_insert(position);
                }
            }
        }
    }
    tiers
}

/// `data-protections` list -> protection id -> [`Protection`]. `parameters` may arrive as an
/// object (documented examples) or a JSON-encoded string (documented field type) -- both accepted.
pub fn parse_protections(body: &Value) -> HashMap<String, Protection> {
    list_items(body)
        .iter()
        .filter_map(|item| {
            let id = asset_id(item)?;
            let name = item.get("name").and_then(Value::as_str).unwrap_or(&id).to_string();
            let techniques = item
                .get("dataProtectionTechniques")
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(|t| {
                            let kind = t.get("dataProtectionTechniqueType")?.as_str()?.to_string();
                            let applies_to = t
                                .get("appliesToDataType")
                                .and_then(Value::as_str)
                                .unwrap_or("UNKNOWN")
                                .to_string();
                            let params = match t.get("parameters") {
                                Some(Value::String(s)) => serde_json::from_str(s).unwrap_or(Value::Null),
                                Some(v) => v.clone(),
                                None => Value::Null,
                            };
                            Some(Technique { kind, applies_to, params })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some((id, Protection { name, techniques }))
        })
        .collect()
}

/// Whether `policy` is selected by the route's `damPolicyIds` filter (empty filter = all).
fn policy_selected(policy: &Value, selected: &[String]) -> bool {
    if selected.is_empty() {
        return true;
    }
    let candidates: Vec<String> = ["id", "internalId", "name", "externalId"]
        .iter()
        .filter_map(|k| policy.get(*k).and_then(Value::as_str))
        .map(str::to_ascii_lowercase)
        .collect();
    selected.iter().any(|s| candidates.contains(&s.to_ascii_lowercase()))
}

/// `effectiveDate` / `endDate` are `yyyy-mm-dd`, so lexicographic comparison is date comparison.
fn in_effect(policy: &Value, today: &str) -> bool {
    let starts_ok = policy
        .get("effectiveDate")
        .and_then(Value::as_str)
        .is_none_or(|d| d.is_empty() || d <= today);
    let ends_ok = policy
        .get("endDate")
        .and_then(Value::as_str)
        .is_none_or(|d| d.is_empty() || d >= today);
    starts_ok && ends_ok
}

/// The classification id a `fieldLocatorQuery` targets, if it is a classification locator.
fn locator_classification(protection: &Value) -> Option<String> {
    let query = protection.get("fieldLocatorQuery")?.get("query")?;
    let path = query.get("path")?.as_str()?;
    if !path.contains("classifications") {
        return None;
    }
    query.get("value")?.as_str().map(str::to_string)
}

/// `data-deidentifications` list -> ordered, flattened [`DamRule`]s. Disabled / out-of-effect /
/// unselected policies and disabled rules are dropped. A protection id that does not resolve
/// (including the empty `""` id seen in the documented example) degrades to redact-with-null --
/// DAM's own rule is that an unavailable technique is replaced by an equal or stronger one.
pub fn parse_rules(
    body: &Value,
    tiers: &Tiers,
    protections: &HashMap<String, Protection>,
    selected_policies: &[String],
    today: &str,
) -> Vec<DamRule> {
    let mut rules = Vec::new();
    for (list_position, policy) in list_items(body).iter().enumerate() {
        if policy.get("enabled").and_then(Value::as_bool) == Some(false)
            || !in_effect(policy, today)
            || !policy_selected(policy, selected_policies)
        {
            continue;
        }
        let policy_name = policy.get("name").and_then(Value::as_str).unwrap_or("unnamed policy").to_string();
        let tier_rank = reference_id(policy.get("precedenceTier"))
            .and_then(|id| tiers.rank.get(&id).copied())
            .unwrap_or(i64::MAX);
        // The tier's policyOrdering decides precedence; policies it doesn't list go after the
        // listed ones, in API list order.
        let policy_order = asset_id(policy)
            .and_then(|id| tiers.policy_position.get(&id).copied())
            .unwrap_or(1_000_000 + list_position);
        let policy_condition = policy.get("condition").filter(|c| !c.is_null()).cloned();

        let Some(policy_rules) = policy.get("dataDeIdentificationRules").and_then(Value::as_array) else {
            continue;
        };
        for rule in policy_rules {
            if rule.get("enabled").and_then(Value::as_bool) == Some(false) {
                continue;
            }
            let field_protections: Vec<(String, Protection)> = rule
                .get("fieldLevelProtections")
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(|fp| {
                            let classification = locator_classification(fp)?;
                            let protection = reference_id(fp.get("dataProtectionInternalId"))
                                .or_else(|| reference_id(fp.get("dataProtection")))
                                .and_then(|id| protections.get(&id).cloned())
                                .unwrap_or_else(Protection::default_redact);
                            Some((classification, protection))
                        })
                        .collect()
                })
                .unwrap_or_default();
            if field_protections.is_empty() {
                continue;
            }
            rules.push(DamRule {
                policy_name: policy_name.clone(),
                rule_name: rule.get("ruleName").and_then(Value::as_str).unwrap_or("unnamed rule").to_string(),
                tier_rank,
                policy_order,
                rule_rank: as_i64(rule.get("rank")).unwrap_or(i64::MAX),
                policy_condition: policy_condition.clone(),
                condition: rule.get("condition").filter(|c| !c.is_null()).cloned(),
                protections: field_protections,
            });
        }
    }
    rules.sort_by_key(|r| (r.tier_rank, r.policy_order, r.rule_rank));
    rules
}

// ── Condition evaluation ─────────────────────────────────────────────────────────────────────

/// Values a predicate operand resolves to for this caller, or `None` when the operand is
/// *unknown* to the gateway: a context path it cannot see, an unrecognized operand shape, or
/// the caller's groups when the request carried no identity at all. "Unknown" is not "empty":
/// negations (`isNotAnyOf`, `isNull`, `not`) over an unknown value must not turn into a match,
/// or a rule written to RETAIN data for "everyone except X" would release it to anonymous
/// callers. Only a definite `true` ever makes a rule match.
fn operand_values(operand: &Value, ctx: &CallerContext) -> Option<Vec<String>> {
    if let Some(path) = operand.get("path").and_then(Value::as_str) {
        return match path {
            "context::principal.groups" if ctx.groups.is_empty() => None,
            "context::principal.groups" => Some(ctx.groups.clone()),
            // A request with no declared usage is a known, empty usage.
            "context::request.usage" => Some(ctx.usages.clone()),
            _ => None,
        };
    }
    operand.get("constant").map(constant_strings)
}

fn constant_strings(constant: &Value) -> Vec<String> {
    match constant {
        Value::String(s) => vec![s.clone()],
        Value::Array(items) => items.iter().flat_map(constant_strings).collect(),
        Value::Object(obj) => ["id", "name", "externalId", "value"]
            .iter()
            .filter_map(|k| obj.get(*k).and_then(Value::as_str))
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn intersects(left: &[String], right: &[String]) -> bool {
    left.iter().any(|l| right.iter().any(|r| l.eq_ignore_ascii_case(r)))
}

/// Resolves `[lhs, rhs...]` to (left values, right values); `None` if any operand is unknown.
fn resolve_sides(list: &[Value], ctx: &CallerContext) -> Option<(Vec<String>, Vec<String>)> {
    let (lhs, rest) = list.split_first()?;
    let left = operand_values(lhs, ctx)?;
    let mut right = Vec::new();
    for operand in rest {
        right.extend(operand_values(operand, ctx)?);
    }
    Some((left, right))
}

/// Three-valued predicate evaluation: `Some(true)` / `Some(false)` / `None` (unknown).
fn eval_predicate(node: &Value, ctx: &CallerContext) -> Option<bool> {
    let obj = node.as_object()?;
    let Some((op, args)) = obj.iter().next() else {
        return Some(true); // `{}` = no constraint
    };
    let list = args.as_array().map(Vec::as_slice).unwrap_or_default();
    match op.as_str() {
        "and" => {
            let results: Vec<Option<bool>> = list.iter().map(|n| eval_predicate(n, ctx)).collect();
            if results.contains(&Some(false)) {
                Some(false)
            } else if results.contains(&None) {
                None
            } else {
                Some(true)
            }
        }
        "or" => {
            if list.is_empty() {
                return Some(true);
            }
            let results: Vec<Option<bool>> = list.iter().map(|n| eval_predicate(n, ctx)).collect();
            if results.contains(&Some(true)) {
                Some(true)
            } else if results.contains(&None) {
                None
            } else {
                Some(false)
            }
        }
        "not" => eval_predicate(args, ctx).map(|b| !b),
        "isAnyOf" | "equals" | "eq" | "in" => resolve_sides(list, ctx).map(|(l, r)| intersects(&l, &r)),
        "isNotAnyOf" | "isNoneOf" | "notIn" => resolve_sides(list, ctx).map(|(l, r)| !intersects(&l, &r)),
        "isNull" => operand_values(list.first()?, ctx).map(|v| v.is_empty()),
        "isNotNull" => operand_values(list.first()?, ctx).map(|v| !v.is_empty()),
        _ => None,
    }
}

/// Evaluates a DAM `condition` object (`{dialect, version, predicate}`) or a bare predicate.
/// Absent / null condition = always applies.
pub fn condition_matches(condition: Option<&Value>, ctx: &CallerContext) -> bool {
    match condition {
        None | Some(Value::Null) => true,
        Some(c) => match c.get("predicate") {
            Some(predicate) => eval_predicate(predicate, ctx) == Some(true),
            None if c.get("dialect").is_some() => true,
            None => eval_predicate(c, ctx) == Some(true),
        },
    }
}

/// The first rule (in DAM evaluation order) that matches the caller and protects one of
/// `classification_ids`, with the protection it applies.
pub fn protection_for<'a>(
    rules: &'a [DamRule],
    classification_ids: &[String],
    ctx: &CallerContext,
) -> Option<(&'a DamRule, &'a Protection)> {
    rules.iter().find_map(|rule| {
        if !condition_matches(rule.policy_condition.as_ref(), ctx) || !condition_matches(rule.condition.as_ref(), ctx) {
            return None;
        }
        rule.protections
            .iter()
            .find(|(classification, _)| classification_ids.iter().any(|c| c == classification))
            .map(|(_, protection)| (rule, protection))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn groups_condition(group: &str) -> Value {
        json!({
            "dialect": "structured-predicate", "version": "1.0",
            "predicate": { "or": [ { "isAnyOf": [
                { "path": "context::principal.groups" },
                { "constant": { "__type": "group_identifier", "type": "PLAIN", "id": group } }
            ] } ] }
        })
    }

    fn usage_condition(usage: &str) -> Value {
        json!({
            "dialect": "structured-predicate", "version": "1.0",
            "predicate": { "and": [ { "isAnyOf": [
                { "path": "context::request.usage" }, { "constant": usage }
            ] } ] }
        })
    }

    fn ctx(groups: &[&str], usages: &[&str]) -> CallerContext {
        CallerContext {
            groups: groups.iter().map(|s| s.to_string()).collect(),
            usages: usages.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn group_and_usage_predicates_match_case_insensitively() {
        assert!(condition_matches(Some(&groups_condition("Analytics")), &ctx(&["analytics"], &[])));
        assert!(!condition_matches(Some(&groups_condition("Analytics")), &ctx(&["Regulatory"], &[])));
        assert!(condition_matches(Some(&usage_condition("Marketing")), &ctx(&[], &["marketing"])));
        assert!(!condition_matches(Some(&usage_condition("Marketing")), &ctx(&[], &[])));
        assert!(condition_matches(None, &ctx(&[], &[])));
    }

    #[test]
    fn unknown_operator_or_path_never_matches() {
        let c = json!({ "predicate": { "regexMatch": [ { "path": "context::principal.groups" }, { "constant": ".*" } ] } });
        assert!(!condition_matches(Some(&c), &ctx(&["anything"], &[])));
        let c = json!({ "predicate": { "isAnyOf": [ { "path": "context::principal.department" }, { "constant": "x" } ] } });
        assert!(!condition_matches(Some(&c), &ctx(&["x"], &["x"])));
    }

    #[test]
    fn negation_and_null_checks() {
        let c = json!({ "predicate": { "isNotAnyOf": [ { "path": "context::principal.groups" }, { "constant": "Contractors" } ] } });
        assert!(condition_matches(Some(&c), &ctx(&["Analytics"], &[])));
        assert!(!condition_matches(Some(&c), &ctx(&["contractors"], &[])));
        let c = json!({ "predicate": { "isNull": [ { "path": "context::request.usage" } ] } });
        assert!(condition_matches(Some(&c), &ctx(&[], &[])));
    }

    #[test]
    fn unknown_values_never_turn_a_negation_into_a_match() {
        // Negating an unknown path must not match.
        let c = json!({ "predicate": { "isNotAnyOf": [ { "path": "context::principal.department" }, { "constant": "x" } ] } });
        assert!(!condition_matches(Some(&c), &ctx(&["a"], &["u"])));
        // not(<unknown operator>) must not match.
        let c = json!({ "predicate": { "not": { "regexMatch": [ { "path": "context::principal.groups" }, { "constant": ".*" } ] } } });
        assert!(!condition_matches(Some(&c), &ctx(&["a"], &[])));
        // not(isAnyOf on unknown path) must not match.
        let c = json!({ "predicate": { "not": { "isAnyOf": [ { "path": "context::principal.department" }, { "constant": "x" } ] } } });
        assert!(!condition_matches(Some(&c), &ctx(&["a"], &[])));
        // Anonymous caller (no groups) must not satisfy group negations or null checks.
        let c = json!({ "predicate": { "isNotAnyOf": [ { "path": "context::principal.groups" }, { "constant": "Contractors" } ] } });
        assert!(!condition_matches(Some(&c), &ctx(&[], &[])));
        let c = json!({ "predicate": { "isNull": [ { "path": "context::principal.groups" } ] } });
        assert!(!condition_matches(Some(&c), &ctx(&[], &[])));
        let c = json!({ "predicate": { "isNotNull": [ { "path": "context::principal.department" } ] } });
        assert!(!condition_matches(Some(&c), &ctx(&["a"], &[])));
    }

    #[test]
    fn unknown_does_not_poison_a_definite_false_in_and() {
        let c = json!({ "predicate": { "and": [
            { "isAnyOf": [ { "path": "context::principal.groups" }, { "constant": "Analytics" } ] },
            { "isNotAnyOf": [ { "path": "context::principal.department" }, { "constant": "x" } ] } ] } });
        assert!(!condition_matches(Some(&c), &ctx(&["Analytics"], &[])));
    }

    fn fixture() -> (Value, Value, Value) {
        let tiers = json!({ "data": [ { "id": "tier-hi", "rank": 1 }, { "id": "tier-lo", "rank": 10 } ] });
        let protections = json!([
            { "id": "p-tok", "name": "Tokenize", "dataProtectionTechniques": [
                { "dataProtectionTechniqueType": "TOKENISE_FUNCTION", "appliesToDataType": "STRING", "parameters": "{\"consistent\": true}" } ] },
            { "id": "p-retain", "name": "Retain", "dataProtectionTechniques": [
                { "dataProtectionTechniqueType": "RETAIN_FUNCTION", "appliesToDataType": "UNKNOWN", "parameters": null } ] }
        ]);
        let policies = json!([
            { "name": "Low tier analytics", "enabled": true, "precedenceTier": "tier-lo",
              "dataDeIdentificationRules": [ { "ruleName": "analytics-tokenize", "rank": 1, "enabled": true,
                "condition": groups_condition("Analytics"),
                "fieldLevelProtections": [ { "dataProtectionInternalId": "p-tok",
                  "fieldLocatorQuery": { "dialect": "basic-object-locator", "version": "1.0",
                    "query": { "path": "cdgc::dataelement.classifications[*].id", "value": "cls-visit" } } } ] } ] },
            { "name": "High tier regulatory", "enabled": true, "precedenceTier": { "id": "tier-hi" },
              "dataDeIdentificationRules": [ { "ruleName": "regulatory-retain", "rank": 1,
                "condition": groups_condition("Regulatory"),
                "fieldLevelProtections": [ { "dataProtectionInternalId": "p-retain",
                  "fieldLocatorQuery": { "query": { "path": "cdgc::dataelement.classifications[*].id", "value": "cls-visit" } } } ] } ] },
            { "name": "Disabled", "enabled": false, "dataDeIdentificationRules": [] },
            { "name": "Expired", "endDate": "2020-01-01", "dataDeIdentificationRules": [ { "ruleName": "x",
                "fieldLevelProtections": [ { "dataProtectionInternalId": "p-retain",
                  "fieldLocatorQuery": { "query": { "path": "cdgc::dataelement.classifications[*].id", "value": "cls-visit" } } } ] } ] }
        ]);
        (tiers, protections, policies)
    }

    #[test]
    fn rules_are_flattened_filtered_and_ordered_by_tier() {
        let (tiers, protections, policies) = fixture();
        let rules = parse_rules(&policies, &parse_tiers(&tiers), &parse_protections(&protections), &[], "2026-11-01");
        let names: Vec<&str> = rules.iter().map(|r| r.rule_name.as_str()).collect();
        assert_eq!(names, vec!["regulatory-retain", "analytics-tokenize"]);
        assert_eq!(rules[1].protections[0].1.techniques[0].params, json!({ "consistent": true }));
    }

    #[test]
    fn first_matching_rule_wins_per_caller() {
        let (tiers, protections, policies) = fixture();
        let rules = parse_rules(&policies, &parse_tiers(&tiers), &parse_protections(&protections), &[], "2026-11-01");
        let cls = vec!["cls-visit".to_string()];

        let (rule, p) = protection_for(&rules, &cls, &ctx(&["Analytics"], &[])).unwrap();
        assert_eq!(rule.rule_name, "analytics-tokenize");
        assert_eq!(p.label(), "TOKENISE");

        let (_, p) = protection_for(&rules, &cls, &ctx(&["Regulatory", "Analytics"], &[])).unwrap();
        assert!(p.may_retain(), "higher-precedence tier must win");

        assert!(protection_for(&rules, &cls, &ctx(&["Nobody"], &[])).is_none());
        assert!(protection_for(&rules, &["other".to_string()], &ctx(&["Analytics"], &[])).is_none());
    }

    #[test]
    fn policy_filter_and_unresolved_protection() {
        let (tiers, protections, mut policies) = fixture();
        policies[0]["dataDeIdentificationRules"][0]["fieldLevelProtections"][0]["dataProtectionInternalId"] = json!("");
        let rules = parse_rules(
            &policies,
            &parse_tiers(&tiers),
            &parse_protections(&protections),
            &["low tier analytics".to_string()],
            "2026-11-01",
        );
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].protections[0].1, Protection::default_redact());
    }

    #[test]
    fn tier_policy_ordering_beats_list_order() {
        // Shape verified live: the list returns policy B first, the tier orders A before B.
        let tiers = json!({ "items": [ { "id": "t", "rank": 100, "policyOrdering": ["pol-a", "pol-b"] } ] });
        let rule = |name: &str| json!({ "ruleName": name, "rank": 1, "enabled": true,
            "fieldLevelProtections": [ { "dataProtectionInternalId": "p", "fieldLocatorQuery": {
                "query": { "path": "cdgc::dataelement.classifications[*].id", "value": "cls" } } } ] });
        let policies = json!({ "items": [
            { "id": "pol-b", "name": "B", "enabled": true, "precedenceTier": "t", "dataDeIdentificationRules": [ rule("b") ] },
            { "id": "pol-unordered", "name": "U", "enabled": true, "precedenceTier": "t", "dataDeIdentificationRules": [ rule("u") ] },
            { "id": "pol-a", "name": "A", "enabled": true, "precedenceTier": "t", "dataDeIdentificationRules": [ rule("a") ] },
        ] });
        let rules = parse_rules(&policies, &parse_tiers(&tiers), &HashMap::new(), &[], "2026-11-01");
        let order: Vec<&str> = rules.iter().map(|r| r.rule_name.as_str()).collect();
        assert_eq!(order, ["a", "b", "u"]);
    }

    /// Opt-in check against real IDMC responses saved to a directory OUTSIDE the repo:
    /// `DAM_LIVE_DIR=/tmp/dam-live cargo test --lib live_dam -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_dam_responses_parse() {
        let dir = std::env::var("DAM_LIVE_DIR").expect("set DAM_LIVE_DIR");
        let read = |name: &str| -> Value {
            serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{name}.json")).unwrap()).unwrap()
        };
        let tiers = parse_tiers(&read("precedence-tiers"));
        let protections = parse_protections(&read("data-protections"));
        let raw = read("data-deidentifications");
        let rules = parse_rules(&raw, &tiers, &protections, &[], "2026-11-01");
        println!("{} tier(s), {} protection(s), {} rule(s) in evaluation order:", tiers.len(), protections.len(), rules.len());
        for r in &rules {
            let kinds: std::collections::BTreeSet<String> = r.protections.iter().map(|(_, p)| p.label()).collect();
            println!("  [{} #{} r{}] {} / {} -> {} field locators, {:?}", r.tier_rank, r.policy_order, r.rule_rank,
                     r.policy_name, r.rule_name, r.protections.len(), kinds);
        }
        assert!(!protections.is_empty() && !rules.is_empty());
        let expected: usize = list_items(&raw).iter()
            .filter(|p| p.get("enabled").and_then(Value::as_bool) != Some(false))
            .map(|p| p["dataDeIdentificationRules"].as_array().map_or(0, |r| r.len())).sum();
        assert_eq!(rules.len(), expected, "every enabled rule should parse");
        for r in &rules {
            for (_, p) in &r.protections {
                assert_ne!(p.name, Protection::default_redact().name, "unresolved protection in {}", r.rule_name);
            }
        }
    }


    #[test]
    fn per_type_retain_counts_as_retained() {
        let live_shape = json!({ "items": [ { "id": "p", "name": "Retain value", "dataProtectionTechniques": [
            { "dataProtectionTechniqueType": "REDACT_WITH_NULL_FUNCTION", "appliesToDataType": "UNKNOWN" },
            { "dataProtectionTechniqueType": "RETAIN_FUNCTION", "appliesToDataType": "STRING" },
            { "dataProtectionTechniqueType": "RETAIN_FUNCTION", "appliesToDataType": "DATE" } ] } ] });
        assert!(parse_protections(&live_shape)["p"].may_retain());
        assert!(!Protection::default_redact().may_retain());
    }

}
