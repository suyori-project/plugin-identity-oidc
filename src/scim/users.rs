//! SCIM 2.0 `/Users` CRUD, PATCH, rendering, and `IdentityPrincipal` projection.

use std::collections::{BTreeSet, HashMap};

use serde_json::{Value, json};
use suyori_contracts::suyori::plugin::v1::{HandleScimResponse, IdentityPrincipal};
use uuid::Uuid;

use super::filter::{paginate, parse_scim_query};
use super::models::{
    SCHEMA_LIST_RESPONSE, SCHEMA_USER, ScimUserPayload, ScimUserRecord, build_user_record,
};
use super::{ScimSnapshot, json_response, json_response_with_location, scim_error};

impl ScimSnapshot {
    pub(super) fn list_users(&self, query: Option<&str>) -> HandleScimResponse {
        let Some(parsed) =
            parse_scim_query(query, &["username", "externalid", "id", "emails.value"])
        else {
            return super::scim_typed_error(400, Some("invalidFilter"), "Unsupported SCIM filter");
        };
        let matched: Vec<Value> = self
            .users
            .values()
            .filter(|u| match &parsed.filter {
                Some(f) => match f.attr.as_str() {
                    "username" => u.user_name.eq_ignore_ascii_case(&f.value),
                    "externalid" => u
                        .external_id
                        .as_deref()
                        .is_some_and(|ext| ext == f.value.as_str()),
                    "id" => u.id == f.value,
                    "emails.value" => u.email.eq_ignore_ascii_case(&f.value),
                    _ => false,
                },
                None => true,
            })
            .map(|u| self.render_user(u))
            .collect();

        let (total, start_index, resources) = paginate(matched, parsed.start_index, parsed.count);
        let items_per_page = resources.len();
        json_response(
            200,
            json!({
                "schemas": [SCHEMA_LIST_RESPONSE],
                "totalResults": total,
                "startIndex": start_index,
                "itemsPerPage": items_per_page,
                "Resources": resources
            }),
            Vec::new(),
            Vec::new(),
        )
    }

    pub(super) fn get_user(&self, id: &str) -> HandleScimResponse {
        match self.users.get(id) {
            Some(user) => json_response(200, self.render_user(user), Vec::new(), Vec::new()),
            None => scim_error(404, "SCIM user not found"),
        }
    }

    pub(super) fn create_user(&mut self, prefix: &str, body: &[u8]) -> HandleScimResponse {
        let payload: ScimUserPayload = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(_) => return scim_error(400, "Invalid SCIM User payload"),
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

        let id = Uuid::new_v4().to_string();

        let record = build_user_record(id.clone(), user_name, payload);
        let deactivated = if record.active {
            Vec::new()
        } else {
            vec![record.subject().to_owned()]
        };
        let rendered = self.render_user(&record);
        let principal = self.user_to_principal(&record);
        let location = format!("{prefix}/Users/{id}");
        self.users.insert(id, record);

        json_response_with_location(201, rendered, vec![principal], deactivated, &location)
    }

    pub(super) fn replace_user(&mut self, id: &str, body: &[u8]) -> HandleScimResponse {
        let Some(previous) = self.users.get(id) else {
            return scim_error(404, "SCIM user not found");
        };

        let payload: ScimUserPayload = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(_) => return scim_error(400, "Invalid SCIM User payload"),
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

        // externalId is the OIDC subject binding. An omitted binding or
        // activation flag on PUT must not transfer or re-enable the account.
        let mut payload = payload;
        if payload.external_id.is_some() && payload.external_id != previous.external_id {
            return super::patch::PatchError::Immutable.response();
        }
        payload.external_id = previous.external_id.clone();
        payload.active = Some(payload.active.unwrap_or(previous.active));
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

    pub(super) fn patch_user(&mut self, id: &str, body: &[u8]) -> HandleScimResponse {
        let Some(mut user) = self.users.get(id).cloned() else {
            return scim_error(404, "SCIM user not found");
        };

        if let Err(error) = super::patch::patch_user(&mut user, body) {
            return error.response();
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

    pub(super) fn delete_user(&mut self, id: &str) -> HandleScimResponse {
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

    pub(super) fn user_groups(&self, user: &ScimUserRecord) -> Vec<String> {
        let mut names = BTreeSet::new();
        for group in self.groups.values() {
            if group.member_user_ids.contains(&user.id) {
                names.insert(group.display_name.clone());
            }
        }
        names.into_iter().collect()
    }

    pub(super) fn user_to_principal(&self, user: &ScimUserRecord) -> IdentityPrincipal {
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
            groups: if user.active {
                self.user_groups(user)
            } else {
                Vec::new()
            },
            claims: claims.into_iter().collect(),
            ..Default::default()
        }
    }

    pub(super) fn principals_for_user_ids(
        &self,
        user_ids: &BTreeSet<String>,
    ) -> Vec<IdentityPrincipal> {
        user_ids
            .iter()
            .filter_map(|uid| self.users.get(uid))
            .map(|u| self.user_to_principal(u))
            .collect()
    }

    pub(super) fn render_user(&self, user: &ScimUserRecord) -> Value {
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
}
