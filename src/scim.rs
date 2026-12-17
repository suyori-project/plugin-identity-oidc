//! Inbound SCIM 2.0 (RFC 7643 / RFC 7644) handler for `/Users` and `/Groups`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use suyori_contracts::suyori::plugin::v1::{HandleScimResponse, IdentityPrincipal};
use suyori_plugin_sdk::SecretString;
use uuid::Uuid;

const SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const SCHEMA_LIST_RESPONSE: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const SCHEMA_ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// In-memory SCIM 2.0 directory state used to render compliant responses and emit canonical deltas.
#[derive(Debug, Default)]
pub struct ScimStore {
    users: BTreeMap<String, ScimUserRecord>,
    groups: BTreeMap<String, ScimGroupRecord>,
}

#[derive(Debug, Clone)]
struct ScimUserRecord {
    id: String,
    external_id: Option<String>,
    user_name: String,
    display_name: String,
    email: String,
    active: bool,
    extra_groups: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct ScimGroupRecord {
    id: String,
    display_name: String,
    member_user_ids: BTreeSet<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimUserPayload {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    external_id: Option<String>,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    name: Option<ScimNamePayload>,
    #[serde(default)]
    emails: Vec<ScimEmailPayload>,
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    groups: Vec<ScimGroupRefPayload>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimNamePayload {
    #[serde(default)]
    formatted: Option<String>,
    #[serde(default)]
    given_name: Option<String>,
    #[serde(default)]
    family_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ScimEmailPayload {
    value: String,
    #[serde(default)]
    primary: bool,
}

#[derive(Debug, Deserialize)]
struct ScimGroupRefPayload {
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    display: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimGroupPayload {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    members: Vec<ScimMemberPayload>,
}

#[derive(Debug, Deserialize)]
struct ScimMemberPayload {
    value: String,
}

#[derive(Debug, Deserialize)]
struct ScimPatchRequest {
    #[serde(rename = "Operations", alias = "operations", default)]
    operations: Vec<ScimPatchOperation>,
}

#[derive(Debug, Deserialize)]
struct ScimPatchOperation {
    op: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    value: Option<Value>,
}

#[derive(Debug, Serialize)]
struct ScimErrorBody {
    schemas: Vec<&'static str>,
    status: String,
    detail: String,
}

impl ScimStore {
    /// Handle an inbound SCIM 2.0 request and return the HTTP response plus principal sync deltas.
    pub fn handle_request(
        &mut self,
        configured_token: Option<&SecretString>,
        method: &str,
        raw_path: &str,
        body: &[u8],
        headers: &HashMap<String, String>,
    ) -> HandleScimResponse {
        let Some(expected_token) = configured_token else {
            return scim_error(503, "SCIM provisioning is not enabled");
        };

        if !verify_bearer_header(headers, expected_token) {
            return scim_error(401, "Invalid or missing SCIM bearer token");
        }

        let (normalized_path, query) = split_path_and_query(raw_path);
        let segments: Vec<&str> = normalized_path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();

        let method_upper = method.trim().to_ascii_uppercase();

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
            ("GET", ["Users"]) => self.list_users(query),
            ("POST", ["Users"]) => self.create_user(body),
            ("GET", ["Users", id]) => self.get_user(id),
            ("PUT", ["Users", id]) => self.replace_user(id, body),
            ("PATCH", ["Users", id]) => self.patch_user(id, body),
            ("DELETE", ["Users", id]) => self.delete_user(id),
            ("GET", ["Groups"]) => self.list_groups(),
            ("POST", ["Groups"]) => self.create_group(body),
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

    fn list_users(&self, query: Option<&str>) -> HandleScimResponse {
        let filter = query.and_then(parse_eq_filter);
        let resources: Vec<Value> = self
            .users
            .values()
            .filter(|u| match &filter {
                Some((attr, val)) => match attr.as_str() {
                    "username" => u.user_name.eq_ignore_ascii_case(val),
                    "externalid" => u
                        .external_id
                        .as_deref()
                        .is_some_and(|ext| ext == val.as_str()),
                    "id" => u.id == *val,
                    _ => true,
                },
                None => true,
            })
            .map(|u| self.render_user(u))
            .collect();

        let total = resources.len();
        json_response(
            200,
            json!({
                "schemas": [SCHEMA_LIST_RESPONSE],
                "totalResults": total,
                "startIndex": 1,
                "itemsPerPage": total,
                "Resources": resources
            }),
            Vec::new(),
            Vec::new(),
        )
    }

    fn get_user(&self, id: &str) -> HandleScimResponse {
        match self.users.get(id) {
            Some(user) => json_response(200, self.render_user(user), Vec::new(), Vec::new()),
            None => scim_error(404, "SCIM user not found"),
        }
    }

    fn create_user(&mut self, body: &[u8]) -> HandleScimResponse {
        let mut payload: ScimUserPayload = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(err) => return scim_error(400, &format!("Invalid SCIM User payload: {err}")),
        };

        let Some(user_name) = payload
            .user_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
        else {
            return scim_error(400, "SCIM User requires non-empty `userName`");
        };

        if self
            .users
            .values()
            .any(|existing| existing.user_name.eq_ignore_ascii_case(&user_name))
        {
            return scim_error(409, "SCIM user with this userName already exists");
        }

        let id = payload
            .id
            .take()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        let record = build_user_record(id.clone(), user_name, payload);
        let deactivated = if record.active {
            Vec::new()
        } else {
            vec![record.subject().to_owned()]
        };
        let rendered = self.render_user(&record);
        let principal = self.user_to_principal(&record);
        self.users.insert(id, record);

        json_response(201, rendered, vec![principal], deactivated)
    }

    fn replace_user(&mut self, id: &str, body: &[u8]) -> HandleScimResponse {
        if !self.users.contains_key(id) {
            return scim_error(404, "SCIM user not found");
        }

        let payload: ScimUserPayload = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(err) => return scim_error(400, &format!("Invalid SCIM User payload: {err}")),
        };

        let Some(user_name) = payload
            .user_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
        else {
            return scim_error(400, "SCIM User requires non-empty `userName`");
        };

        let record = build_user_record(id.to_owned(), user_name, payload);
        let deactivated = if record.active {
            Vec::new()
        } else {
            vec![record.subject().to_owned()]
        };
        let rendered = self.render_user(&record);
        let principal = self.user_to_principal(&record);
        self.users.insert(id.to_owned(), record);

        json_response(200, rendered, vec![principal], deactivated)
    }

    fn patch_user(&mut self, id: &str, body: &[u8]) -> HandleScimResponse {
        let Some(mut user) = self.users.get(id).cloned() else {
            return scim_error(404, "SCIM user not found");
        };

        let patch: ScimPatchRequest = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(err) => return scim_error(400, &format!("Invalid SCIM PatchOp payload: {err}")),
        };

        for op in patch.operations {
            let op_name = op.op.to_ascii_lowercase();
            let path_lower = op.path.as_deref().map(str::to_ascii_lowercase);
            match (op_name.as_str(), path_lower.as_deref(), op.value) {
                ("replace" | "add", Some("active"), Some(Value::Bool(active))) => {
                    user.active = active;
                }
                ("replace" | "add", Some("username"), Some(Value::String(v))) => {
                    if !v.trim().is_empty() {
                        user.user_name = v;
                    }
                }
                ("replace" | "add", Some("displayname"), Some(Value::String(v))) => {
                    user.display_name = v;
                }
                ("replace" | "add", Some("externalid"), Some(Value::String(v))) => {
                    user.external_id = (!v.trim().is_empty()).then_some(v);
                }
                ("replace" | "add", Some("emails"), Some(val)) => {
                    if let Ok(emails) = serde_json::from_value::<Vec<ScimEmailPayload>>(val)
                        && let Some(email) = pick_primary_email(&emails)
                    {
                        user.email = email;
                    }
                }
                ("replace" | "add", None, Some(Value::Object(map))) => {
                    if let Some(active) = map.get("active").and_then(Value::as_bool) {
                        user.active = active;
                    }
                    if let Some(v) = map.get("userName").and_then(Value::as_str)
                        && !v.trim().is_empty()
                    {
                        user.user_name = v.to_owned();
                    }
                    if let Some(v) = map.get("displayName").and_then(Value::as_str) {
                        user.display_name = v.to_owned();
                    }
                    if let Some(v) = map.get("externalId").and_then(Value::as_str) {
                        user.external_id = (!v.trim().is_empty()).then_some(v.to_owned());
                    }
                    if let Some(emails_val) = map.get("emails")
                        && let Ok(emails) =
                            serde_json::from_value::<Vec<ScimEmailPayload>>(emails_val.clone())
                        && let Some(email) = pick_primary_email(&emails)
                    {
                        user.email = email;
                    }
                }
                ("remove", Some("externalid"), _) => {
                    user.external_id = None;
                }
                _ => {}
            }
        }

        let deactivated = if user.active {
            Vec::new()
        } else {
            vec![user.subject().to_owned()]
        };
        let rendered = self.render_user(&user);
        let principal = self.user_to_principal(&user);
        self.users.insert(id.to_owned(), user);

        json_response(200, rendered, vec![principal], deactivated)
    }

    fn delete_user(&mut self, id: &str) -> HandleScimResponse {
        let Some(removed) = self.users.remove(id) else {
            return scim_error(404, "SCIM user not found");
        };

        for group in self.groups.values_mut() {
            group.member_user_ids.remove(id);
        }

        HandleScimResponse {
            status_code: 204,
            body: Vec::new(),
            upserted_principals: Vec::new(),
            deactivated_subjects: vec![removed.subject().to_owned()],
            ..Default::default()
        }
    }

    fn list_groups(&self) -> HandleScimResponse {
        let resources: Vec<Value> = self.groups.values().map(|g| self.render_group(g)).collect();
        let total = resources.len();
        json_response(
            200,
            json!({
                "schemas": [SCHEMA_LIST_RESPONSE],
                "totalResults": total,
                "startIndex": 1,
                "itemsPerPage": total,
                "Resources": resources
            }),
            Vec::new(),
            Vec::new(),
        )
    }

    fn get_group(&self, id: &str) -> HandleScimResponse {
        match self.groups.get(id) {
            Some(group) => json_response(200, self.render_group(group), Vec::new(), Vec::new()),
            None => scim_error(404, "SCIM group not found"),
        }
    }

    fn create_group(&mut self, body: &[u8]) -> HandleScimResponse {
        let payload: ScimGroupPayload = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(err) => return scim_error(400, &format!("Invalid SCIM Group payload: {err}")),
        };

        let Some(display_name) = payload
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
        else {
            return scim_error(400, "SCIM Group requires non-empty `displayName`");
        };

        let id = payload
            .id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        let member_user_ids: BTreeSet<String> = payload
            .members
            .into_iter()
            .map(|m| m.value)
            .filter(|v| !v.trim().is_empty())
            .collect();

        let group = ScimGroupRecord {
            id: id.clone(),
            display_name,
            member_user_ids: member_user_ids.clone(),
        };
        let rendered = self.render_group(&group);
        self.groups.insert(id, group);

        let upserted = self.principals_for_user_ids(&member_user_ids);
        json_response(201, rendered, upserted, Vec::new())
    }

    fn replace_group(&mut self, id: &str, body: &[u8]) -> HandleScimResponse {
        let Some(previous) = self.groups.get(id).cloned() else {
            return scim_error(404, "SCIM group not found");
        };

        let payload: ScimGroupPayload = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(err) => return scim_error(400, &format!("Invalid SCIM Group payload: {err}")),
        };

        let Some(display_name) = payload
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
        else {
            return scim_error(400, "SCIM Group requires non-empty `displayName`");
        };

        let member_user_ids: BTreeSet<String> = payload
            .members
            .into_iter()
            .map(|m| m.value)
            .filter(|v| !v.trim().is_empty())
            .collect();

        let affected: BTreeSet<String> = previous
            .member_user_ids
            .union(&member_user_ids)
            .cloned()
            .collect();

        let group = ScimGroupRecord {
            id: id.to_owned(),
            display_name,
            member_user_ids,
        };
        let rendered = self.render_group(&group);
        self.groups.insert(id.to_owned(), group);

        let upserted = self.principals_for_user_ids(&affected);
        json_response(200, rendered, upserted, Vec::new())
    }

    fn patch_group(&mut self, id: &str, body: &[u8]) -> HandleScimResponse {
        let Some(mut group) = self.groups.get(id).cloned() else {
            return scim_error(404, "SCIM group not found");
        };

        let patch: ScimPatchRequest = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(err) => return scim_error(400, &format!("Invalid SCIM PatchOp payload: {err}")),
        };

        let mut affected = group.member_user_ids.clone();

        for op in patch.operations {
            let op_name = op.op.to_ascii_lowercase();
            let path = op.path.unwrap_or_default();
            let path_lower = path.to_ascii_lowercase();

            match op_name.as_str() {
                "add" if path_lower == "members" => {
                    for member_id in extract_member_ids(op.value) {
                        affected.insert(member_id.clone());
                        group.member_user_ids.insert(member_id);
                    }
                }
                "replace" if path_lower == "members" => {
                    group.member_user_ids.clear();
                    for member_id in extract_member_ids(op.value) {
                        affected.insert(member_id.clone());
                        group.member_user_ids.insert(member_id);
                    }
                }
                "replace" if path_lower == "displayname" => {
                    if let Some(Value::String(name)) = op.value
                        && !name.trim().is_empty()
                    {
                        group.display_name = name;
                    }
                }
                "remove" if path_lower.starts_with("members") => {
                    if let Some(target_id) = extract_member_filter_id(&path) {
                        affected.insert(target_id.clone());
                        group.member_user_ids.remove(&target_id);
                    } else {
                        let to_remove = extract_member_ids(op.value);
                        if to_remove.is_empty() {
                            group.member_user_ids.clear();
                        } else {
                            for member_id in to_remove {
                                affected.insert(member_id.clone());
                                group.member_user_ids.remove(&member_id);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        let rendered = self.render_group(&group);
        self.groups.insert(id.to_owned(), group);

        let upserted = self.principals_for_user_ids(&affected);
        json_response(200, rendered, upserted, Vec::new())
    }

    fn delete_group(&mut self, id: &str) -> HandleScimResponse {
        let Some(removed) = self.groups.remove(id) else {
            return scim_error(404, "SCIM group not found");
        };

        let upserted = self.principals_for_user_ids(&removed.member_user_ids);
        HandleScimResponse {
            status_code: 204,
            body: Vec::new(),
            upserted_principals: upserted,
            deactivated_subjects: Vec::new(),
            ..Default::default()
        }
    }

    fn user_groups(&self, user: &ScimUserRecord) -> Vec<String> {
        let mut names = user.extra_groups.clone();
        for group in self.groups.values() {
            if group.member_user_ids.contains(&user.id) {
                names.insert(group.display_name.clone());
            }
        }
        names.into_iter().collect()
    }

    fn user_to_principal(&self, user: &ScimUserRecord) -> IdentityPrincipal {
        let mut claims: HashMap<String, String> = HashMap::new();
        claims.insert("scim_id".to_owned(), user.id.clone());
        if let Some(ext) = &user.external_id {
            claims.insert("external_id".to_owned(), ext.clone());
        }

        IdentityPrincipal {
            external_subject: user.subject().to_owned(),
            username: user.user_name.clone(),
            display_name: user.display_name.clone(),
            email: user.email.clone(),
            active: user.active,
            groups: self.user_groups(user),
            claims: claims.into_iter().collect(),
            ..Default::default()
        }
    }

    fn principals_for_user_ids(&self, user_ids: &BTreeSet<String>) -> Vec<IdentityPrincipal> {
        user_ids
            .iter()
            .filter_map(|uid| self.users.get(uid))
            .map(|u| self.user_to_principal(u))
            .collect()
    }

    fn render_user(&self, user: &ScimUserRecord) -> Value {
        let groups: Vec<Value> = self
            .groups
            .values()
            .filter(|g| g.member_user_ids.contains(&user.id))
            .map(|g| json!({ "value": g.id, "display": g.display_name }))
            .collect();

        let emails: Vec<Value> = if user.email.is_empty() {
            Vec::new()
        } else {
            vec![json!({ "value": user.email, "primary": true })]
        };

        let mut obj = json!({
            "schemas": [SCHEMA_USER],
            "id": user.id,
            "userName": user.user_name,
            "displayName": user.display_name,
            "active": user.active,
            "emails": emails,
            "groups": groups,
            "meta": {
                "resourceType": "User"
            }
        });
        if let (Some(ext), Value::Object(map)) = (&user.external_id, &mut obj) {
            map.insert("externalId".to_owned(), Value::String(ext.clone()));
        }
        obj
    }

    fn render_group(&self, group: &ScimGroupRecord) -> Value {
        let members: Vec<Value> = group
            .member_user_ids
            .iter()
            .map(|uid| {
                let display = self
                    .users
                    .get(uid)
                    .map(|u| u.display_name.clone())
                    .unwrap_or_default();
                json!({ "value": uid, "display": display })
            })
            .collect();

        json!({
            "schemas": [SCHEMA_GROUP],
            "id": group.id,
            "displayName": group.display_name,
            "members": members,
            "meta": {
                "resourceType": "Group"
            }
        })
    }
}

impl ScimUserRecord {
    fn subject(&self) -> &str {
        self.external_id.as_deref().unwrap_or(self.id.as_str())
    }
}

fn build_user_record(id: String, user_name: String, payload: ScimUserPayload) -> ScimUserRecord {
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

fn pick_primary_email(emails: &[ScimEmailPayload]) -> Option<String> {
    emails
        .iter()
        .find(|e| e.primary && !e.value.trim().is_empty())
        .or_else(|| emails.iter().find(|e| !e.value.trim().is_empty()))
        .map(|e| e.value.clone())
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

fn constant_time_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    let mut diff = lhs.len() ^ rhs.len();
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= usize::from(a ^ b);
    }
    diff == 0
}

fn split_path_and_query(raw_path: &str) -> (&str, Option<&str>) {
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_path, None),
    };
    let trimmed = path
        .strip_prefix("/scim/v2")
        .or_else(|| path.strip_prefix("/v2"))
        .unwrap_or(path);
    (trimmed, query)
}

fn parse_eq_filter(query: &str) -> Option<(String, String)> {
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        if k == "filter" {
            let parts: Vec<&str> = v.splitn(3, ' ').collect();
            if parts.len() == 3 && parts[1].eq_ignore_ascii_case("eq") {
                let attr = parts[0].trim().to_ascii_lowercase();
                let val = parts[2].trim().trim_matches('"').to_owned();
                return Some((attr, val));
            }
        }
    }
    None
}

fn extract_member_ids(value: Option<Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .into_iter()
            .filter_map(|item| match item {
                Value::String(s) => Some(s),
                Value::Object(map) => map
                    .get("value")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                _ => None,
            })
            .filter(|s| !s.trim().is_empty())
            .collect(),
        Some(Value::Object(map)) => map
            .get("value")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(|s| vec![s.to_owned()])
            .unwrap_or_default(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s],
        _ => Vec::new(),
    }
}

fn extract_member_filter_id(path: &str) -> Option<String> {
    let start = path.find('[')?;
    let end = path.rfind(']')?;
    if end <= start {
        return None;
    }
    let expr = &path[start + 1..end];
    let parts: Vec<&str> = expr.splitn(3, ' ').collect();
    if parts.len() == 3
        && parts[0].eq_ignore_ascii_case("value")
        && parts[1].eq_ignore_ascii_case("eq")
    {
        return Some(parts[2].trim().trim_matches('"').to_owned());
    }
    None
}

fn json_response(
    status_code: u32,
    payload: Value,
    upserted_principals: Vec<IdentityPrincipal>,
    deactivated_subjects: Vec<String>,
) -> HandleScimResponse {
    let body = serde_json::to_vec(&payload).unwrap_or_default();
    HandleScimResponse {
        status_code,
        body,
        upserted_principals,
        deactivated_subjects,
        ..Default::default()
    }
}

fn scim_error(status_code: u32, detail: &str) -> HandleScimResponse {
    let err = ScimErrorBody {
        schemas: vec![SCHEMA_ERROR],
        status: status_code.to_string(),
        detail: detail.to_owned(),
    };
    let body = serde_json::to_vec(&err).unwrap_or_default();
    HandleScimResponse {
        status_code,
        body,
        upserted_principals: Vec::new(),
        deactivated_subjects: Vec::new(),
        ..Default::default()
    }
}
