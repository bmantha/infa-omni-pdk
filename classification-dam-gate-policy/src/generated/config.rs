use serde::Deserialize;
#[derive(Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(alias = "blockOnUnknown")]
    pub block_on_unknown: Option<bool>,
    #[serde(alias = "callerGroupsClaim")]
    pub caller_groups_claim: Option<String>,
    #[serde(alias = "callerGroupsHeader")]
    pub caller_groups_header: Option<String>,
    #[serde(
        alias = "cdgcBaseApiUrl",
        deserialize_with = "pdk::serde::deserialize_service"
    )]
    pub cdgc_base_api_url: pdk::hl::Service,
    #[serde(
        alias = "cdgcLoginUrl",
        deserialize_with = "pdk::serde::deserialize_service"
    )]
    pub cdgc_login_url: pdk::hl::Service,
    #[serde(alias = "cdgcOrgPassword")]
    pub cdgc_org_password: String,
    #[serde(alias = "cdgcOrgUsername")]
    pub cdgc_org_username: String,
    #[serde(alias = "damPolicyIds")]
    pub dam_policy_ids: Option<String>,
    #[serde(alias = "discloseClassificationDetails")]
    pub disclose_classification_details: Option<bool>,
    #[serde(alias = "distributed")]
    pub distributed: Option<bool>,
    #[serde(alias = "failClosedOnUnmaskableResponse")]
    pub fail_closed_on_unmaskable_response: Option<bool>,
    #[serde(alias = "failOpenOnCdgcError")]
    pub fail_open_on_cdgc_error: Option<bool>,
    #[serde(alias = "fieldAliases")]
    pub field_aliases: Option<String>,
    #[serde(alias = "governedFields")]
    pub governed_fields: Option<String>,
    #[serde(alias = "governedObjects")]
    pub governed_objects: Option<String>,
    #[serde(alias = "governedSource")]
    pub governed_source: Option<String>,
    #[serde(alias = "maxAllowedClassification")]
    pub max_allowed_classification: String,
    #[serde(alias = "maxStaleSeconds")]
    pub max_stale_seconds: Option<i64>,
    #[serde(alias = "refreshIntervalSeconds")]
    pub refresh_interval_seconds: Option<i64>,
    #[serde(alias = "timeout")]
    pub timeout: Option<i64>,
    #[serde(alias = "tokenizationSeed")]
    pub tokenization_seed: Option<String>,
    #[serde(alias = "unclassifiedFieldAction")]
    pub unclassified_field_action: Option<String>,
    #[serde(alias = "unmatchedClassifiedFieldAction")]
    pub unmatched_classified_field_action: Option<String>,
    #[serde(alias = "usageContextHeader")]
    pub usage_context_header: Option<String>,
}
#[pdk::hl::entrypoint_flex]
fn init(abi: &dyn pdk::flex_abi::api::FlexAbi) -> Result<(), anyhow::Error> {
    let config: Config = serde_json::from_slice(abi.get_configuration())
        .map_err(|err| {
            anyhow::anyhow!(
                "Failed to parse configuration '{}'. Cause: {}",
                String::from_utf8_lossy(abi.get_configuration()), err
            )
        })?;
    abi.service_create(config.cdgc_base_api_url)?;
    abi.service_create(config.cdgc_login_url)?;
    abi.setup()?;
    Ok(())
}
