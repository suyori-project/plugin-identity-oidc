//! Inbound SCIM 2.0 (RFC 7643 / RFC 7644) handler for `/Users` and `/Groups`.
//!
//! Canonical principal persistence is owned by `suyori-core` (via the `upserted_principals` and
//! `deactivated_subjects` delta fields on [`HandleScimResponse`]). [`ScimStore`] maintains the
//! SCIM directory projection needed to serve compliant SCIM 2.0 responses and optionally persists
//! that projection atomically to a JSON snapshot file when `SCIM_STATE_FILE` is configured.

mod filter;
mod groups;
mod models;
mod patch;
mod storage;
mod users;

use std::collections::HashMap;
use std::path::PathBuf;

use serde_json::{Value, json};
use suyori_contracts::suyori::plugin::v1::{HandleScimResponse, IdentityPrincipal};
use suyori_plugin_sdk::SecretString;

use crate::claims::constant_time_eq;

use self::filter::split_path_and_query;
use self::models::{SCHEMA_ERROR, SCIM_CONTENT_TYPE, ScimErrorBody, ScimSnapshot};

/// SCIM 2.0 directory state used to render compliant responses and emit canonical principal deltas.
#[derive(Debug, Default)]
pub struct ScimStore {
    directory: storage::Directory,
    write_failed: bool,
}

impl ScimStore {
    /// Use memory only when no directory path has been configured. A failed
    /// load keeps the configured store unavailable until the file is restored.
    pub fn open_or_default(state_path: Option<PathBuf>) -> Self {
        Self {
            directory: storage::Directory::open(state_path),
            write_failed: false,
        }
    }

    pub(crate) fn available(&self) -> bool {
        !self.write_failed && self.directory.available()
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

        let method = method.trim().to_ascii_uppercase();
        let write = matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
        let result = self.directory.transaction(write, |snapshot| {
            snapshot.dispatch(&method, raw_path, query_string, body)
        });
        match result {
            Ok(response) => {
                if write && (200..300).contains(&response.status_code) {
                    self.write_failed = false;
                }
                response
            }
            Err(err) => {
                if write && err.kind() != std::io::ErrorKind::WouldBlock {
                    self.write_failed = true;
                }
                scim_error(503, "SCIM directory unavailable")
            }
        }
    }
}

impl ScimSnapshot {
    fn dispatch(
        &mut self,
        method: &str,
        raw_path: &str,
        query_string: &str,
        body: &[u8],
    ) -> HandleScimResponse {
        let (prefix, normalized_path, query) = split_path_and_query(raw_path, query_string);
        let segments: Vec<&str> = normalized_path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();

        let query_ref = query.as_deref();

        match (method, segments.as_slice()) {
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
}

fn verify_bearer_header(headers: &HashMap<String, String>, expected: &SecretString) -> bool {
    let mut values = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"));
    let (Some((_, value)), None) = (values.next(), values.next()) else {
        return false;
    };
    let Some((scheme, payload)) = value.split_once(' ') else {
        return false;
    };
    let token = payload.trim();
    scheme.eq_ignore_ascii_case("bearer")
        && !token.is_empty()
        && constant_time_eq(token.as_bytes(), expected.expose().as_bytes())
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
    let kind = (status_code == 409).then_some("uniqueness");
    scim_typed_error(status_code, kind, detail)
}

fn scim_typed_error(
    status_code: u32,
    scim_type: Option<&'static str>,
    detail: &str,
) -> HandleScimResponse {
    let err = ScimErrorBody {
        scim_type,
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
