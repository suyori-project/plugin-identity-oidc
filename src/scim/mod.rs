//! Inbound SCIM 2.0 (RFC 7643 / RFC 7644) handler for `/Users` and `/Groups`.
//!
//! Canonical principal persistence is owned by `suyori-core` (via the `upserted_principals` and
//! `deactivated_subjects` delta fields on [`HandleScimResponse`]). [`ScimStore`] maintains the
//! SCIM directory projection needed to serve compliant SCIM 2.0 responses and optionally persists
//! that projection atomically to a JSON snapshot file when `SCIM_STATE_FILE` is configured.

mod filter;
mod groups;
mod models;
mod users;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};
use suyori_contracts::suyori::plugin::v1::{HandleScimResponse, IdentityPrincipal};
use suyori_plugin_sdk::SecretString;

use crate::claims::constant_time_eq;

use self::filter::split_path_and_query;
use self::models::{
    SCHEMA_ERROR, SCIM_CONTENT_TYPE, ScimErrorBody, ScimGroupRecord, ScimSnapshot, ScimUserRecord,
};

/// SCIM 2.0 directory state used to render compliant responses and emit canonical principal deltas.
#[derive(Debug, Default)]
pub struct ScimStore {
    pub(super) users: BTreeMap<String, ScimUserRecord>,
    pub(super) groups: BTreeMap<String, ScimGroupRecord>,
    state_path: Option<PathBuf>,
}

impl ScimStore {
    /// Load SCIM directory state from an optional JSON snapshot file, or start empty in memory.
    pub fn open_or_default(state_path: Option<PathBuf>) -> Self {
        let Some(path) = state_path else {
            return Self::default();
        };

        let snapshot = match fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<ScimSnapshot>(&bytes) {
                Ok(snap) => snap,
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "failed to parse SCIM state snapshot; starting with empty projection"
                    );
                    ScimSnapshot::default()
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => ScimSnapshot::default(),
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "failed to read SCIM state snapshot; starting with empty projection"
                );
                ScimSnapshot::default()
            }
        };

        Self {
            users: snapshot.users,
            groups: snapshot.groups,
            state_path: Some(path),
        }
    }

    /// Handle an inbound SCIM 2.0 request and return the HTTP response plus principal sync deltas.
    pub fn handle_request(
        &mut self,
        configured_token: Option<&SecretString>,
        method: &str,
        raw_path: &str,
        query_string: &str,
        body: &[u8],
        headers: &HashMap<String, String>,
    ) -> HandleScimResponse {
        let Some(expected_token) = configured_token else {
            return scim_error(503, "SCIM provisioning is not enabled");
        };

        if !verify_bearer_header(headers, expected_token) {
            return scim_error(401, "Invalid or missing SCIM bearer token");
        }

        let (prefix, normalized_path, query) = split_path_and_query(raw_path, query_string);
        let segments: Vec<&str> = normalized_path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();

        let method_upper = method.trim().to_ascii_uppercase();
        let query_ref = query.as_deref();

        match (method_upper.as_str(), segments.as_slice()) {
            ("GET", ["ServiceProviderConfig"]) => json_response(
                200,
                json!({
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                    "patch": { "supported": true },
                    "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
                    "filter": { "supported": true, "maxResults": 200 },
                    "changePassword": { "supported": false },
                    "sort": { "supported": false },
                    "etag": { "supported": false }
                }),
                Vec::new(),
                Vec::new(),
            ),
            ("GET", ["Users"]) => self.list_users(query_ref),
            ("POST", ["Users"]) => self.create_user(prefix, body),
            ("GET", ["Users", id]) => self.get_user(id),
            ("PUT", ["Users", id]) => self.replace_user(id, body),
            ("PATCH", ["Users", id]) => self.patch_user(id, body),
            ("DELETE", ["Users", id]) => self.delete_user(id),
            ("GET", ["Groups"]) => self.list_groups(query_ref),
            ("POST", ["Groups"]) => self.create_group(prefix, body),
            ("GET", ["Groups", id]) => self.get_group(id),
            ("PUT", ["Groups", id]) => self.replace_group(id, body),
            ("PATCH", ["Groups", id]) => self.patch_group(id, body),
            ("DELETE", ["Groups", id]) => self.delete_group(id),
            (_, ["Users"] | ["Users", _] | ["Groups"] | ["Groups", _]) => {
                scim_error(405, "Method not allowed for SCIM resource")
            }
            _ => scim_error(404, "SCIM resource not found"),
        }
    }

    pub(super) fn persist(&self) {
        let Some(path) = &self.state_path else {
            return;
        };

        let snapshot = ScimSnapshot {
            users: self.users.clone(),
            groups: self.groups.clone(),
        };
        let Ok(bytes) = serde_json::to_vec(&snapshot) else {
            tracing::error!("failed to serialize SCIM state snapshot");
            return;
        };

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = fs::create_dir_all(parent)
        {
            tracing::error!(
                path = %parent.display(),
                error = %err,
                "failed to create SCIM state parent directory"
            );
            return;
        }

        let tmp_path = path.with_extension(format!("tmp.{}", std::process::id()));
        if let Err(err) = fs::write(&tmp_path, bytes) {
            tracing::error!(
                path = %tmp_path.display(),
                error = %err,
                "failed to write temporary SCIM state snapshot"
            );
            return;
        }
        if let Err(err) = fs::rename(&tmp_path, path) {
            tracing::error!(
                path = %path.display(),
                error = %err,
                "failed to atomically replace SCIM state snapshot"
            );
            let _ = fs::remove_file(&tmp_path);
        }
    }
}

fn verify_bearer_header(headers: &HashMap<String, String>, expected: &SecretString) -> bool {
    let Some(auth_val) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str())
    else {
        return false;
    };

    let Some(token) = auth_val
        .strip_prefix("Bearer ")
        .or_else(|| auth_val.strip_prefix("bearer "))
    else {
        return false;
    };

    constant_time_eq(token.trim().as_bytes(), expected.expose().as_bytes())
}

pub(super) fn json_response(
    status_code: u32,
    payload: Value,
    upserted_principals: Vec<IdentityPrincipal>,
    deactivated_subjects: Vec<String>,
) -> HandleScimResponse {
    let body = serde_json::to_vec(&payload).unwrap_or_default();
    let headers = [("Content-Type".to_owned(), SCIM_CONTENT_TYPE.to_owned())]
        .into_iter()
        .collect();
    HandleScimResponse {
        status_code,
        body,
        upserted_principals,
        deactivated_subjects,
        headers,
        ..Default::default()
    }
}

pub(super) fn json_response_with_location(
    status_code: u32,
    payload: Value,
    upserted_principals: Vec<IdentityPrincipal>,
    deactivated_subjects: Vec<String>,
    location: &str,
) -> HandleScimResponse {
    let body = serde_json::to_vec(&payload).unwrap_or_default();
    let headers = [
        ("Content-Type".to_owned(), SCIM_CONTENT_TYPE.to_owned()),
        ("Location".to_owned(), location.to_owned()),
    ]
    .into_iter()
    .collect();
    HandleScimResponse {
        status_code,
        body,
        upserted_principals,
        deactivated_subjects,
        headers,
        ..Default::default()
    }
}

pub(super) fn scim_error(status_code: u32, detail: &str) -> HandleScimResponse {
    let err = ScimErrorBody {
        schemas: vec![SCHEMA_ERROR],
        status: status_code.to_string(),
        detail: detail.to_owned(),
    };
    let body = serde_json::to_vec(&err).unwrap_or_default();
    let headers = [("Content-Type".to_owned(), SCIM_CONTENT_TYPE.to_owned())]
        .into_iter()
        .collect();
    HandleScimResponse {
        status_code,
        body,
        upserted_principals: Vec::new(),
        deactivated_subjects: Vec::new(),
        headers,
        ..Default::default()
    }
}
