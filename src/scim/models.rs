//! SCIM 2.0 schema constants, internal records, and JSON request/response models.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const SCHEMA_LIST_RESPONSE: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const SCHEMA_ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
pub const SCIM_CONTENT_TYPE: &str = "application/scim+json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScimSnapshot {
    pub users: BTreeMap<String, ScimUserRecord>,
    pub groups: BTreeMap<String, ScimGroupRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimUserRecord {
    pub id: String,
    pub external_id: Option<String>,
    pub user_name: String,
    pub display_name: String,
    pub email: String,
    pub active: bool,
    pub extra_groups: BTreeSet<String>,
}

impl ScimUserRecord {
    pub fn subject(&self) -> &str {
        self.external_id.as_deref().unwrap_or(self.id.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimGroupRecord {
    pub id: String,
    pub display_name: String,
    pub member_user_ids: BTreeSet<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimUserPayload {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub external_id: Option<String>,
    #[serde(default)]
    pub user_name: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub name: Option<ScimNamePayload>,
    #[serde(default)]
    pub emails: Vec<ScimEmailPayload>,
    #[serde(default)]
    pub active: Option<bool>,
    #[serde(default)]
    pub groups: Vec<ScimGroupRefPayload>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimNamePayload {
    #[serde(default)]
    pub formatted: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ScimEmailPayload {
    pub value: String,
    #[serde(default)]
    pub primary: bool,
}

#[derive(Debug, Deserialize)]
pub struct ScimGroupRefPayload {
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub display: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimGroupPayload {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub members: Vec<ScimMemberPayload>,
}

#[derive(Debug, Deserialize)]
pub struct ScimMemberPayload {
    pub value: String,
}

#[derive(Debug, Deserialize)]
pub struct ScimPatchRequest {
    #[serde(rename = "Operations", alias = "operations", default)]
    pub operations: Vec<ScimPatchOperation>,
}

#[derive(Debug, Deserialize)]
pub struct ScimPatchOperation {
    pub op: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub value: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct ScimErrorBody {
    pub schemas: Vec<&'static str>,
    pub status: String,
    pub detail: String,
}

pub fn build_user_record(
    id: String,
    user_name: String,
    payload: ScimUserPayload,
) -> ScimUserRecord {
    let display_name = payload
        .display_name
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            payload.name.and_then(|n| {
                n.formatted.filter(|s| !s.trim().is_empty()).or_else(|| {
                    match (n.given_name, n.family_name) {
                        (Some(g), Some(f)) => Some(format!("{g} {f}").trim().to_owned()),
                        (Some(g), None) => Some(g),
                        (None, Some(f)) => Some(f),
                        (None, None) => None,
                    }
                })
            })
        })
        .unwrap_or_else(|| user_name.clone());

    let email = pick_primary_email(&payload.emails).unwrap_or_default();
    let extra_groups = payload
        .groups
        .into_iter()
        .filter_map(|g| g.display.or(g.value))
        .filter(|s| !s.trim().is_empty())
        .collect();

    ScimUserRecord {
        id,
        external_id: payload.external_id.filter(|s| !s.trim().is_empty()),
        user_name,
        display_name,
        email,
        active: payload.active.unwrap_or(true),
        extra_groups,
    }
}

pub fn pick_primary_email(emails: &[ScimEmailPayload]) -> Option<String> {
    emails
        .iter()
        .find(|e| e.primary && !e.value.trim().is_empty())
        .or_else(|| emails.iter().find(|e| !e.value.trim().is_empty()))
        .map(|e| e.value.clone())
}
