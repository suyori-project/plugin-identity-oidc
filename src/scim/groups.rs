//! SCIM 2.0 `/Groups` CRUD, PATCH, and rendering.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use suyori_contracts::suyori::plugin::v1::HandleScimResponse;
use uuid::Uuid;

use super::filter::{paginate, parse_scim_query};
use super::models::{SCHEMA_GROUP, SCHEMA_LIST_RESPONSE, ScimGroupPayload, ScimGroupRecord};
use super::{ScimSnapshot, json_response, json_response_with_location, scim_error};

impl ScimSnapshot {
    pub(super) fn list_groups(&self, query: Option<&str>) -> HandleScimResponse {
        let Some(parsed) = parse_scim_query(query, &["id", "displayname"]) else {
            return super::scim_typed_error(400, Some("invalidFilter"), "Unsupported SCIM filter");
        };
        let matched: Vec<Value> = self
            .groups
            .values()
            .filter(|g| match &parsed.filter {
                Some(f) => match f.attr.as_str() {
                    "displayname" => g.display_name.eq_ignore_ascii_case(&f.value),
                    "id" => g.id == f.value,
                    _ => false,
                },
                None => true,
            })
            .map(|g| self.render_group(g))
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

    pub(super) fn get_group(&self, id: &str) -> HandleScimResponse {
        match self.groups.get(id) {
            Some(group) => json_response(200, self.render_group(group), Vec::new(), Vec::new()),
            None => scim_error(404, "SCIM group not found"),
        }
    }

    pub(super) fn create_group(&mut self, prefix: &str, body: &[u8]) -> HandleScimResponse {
        let payload: ScimGroupPayload = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(_) => return scim_error(400, "Invalid SCIM Group payload"),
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

        let id = Uuid::new_v4().to_string();

        if payload.members.iter().any(|m| {
            m.kind
                .as_ref()
                .is_some_and(|t| !t.eq_ignore_ascii_case("user"))
        }) {
            return scim_error(400, "Group members must reference users");
        }
        let member_user_ids: BTreeSet<String> =
            payload.members.into_iter().map(|m| m.value).collect();

        let group = ScimGroupRecord {
            id: id.clone(),
            display_name,
            member_user_ids: member_user_ids.clone(),
        };
        let rendered = self.render_group(&group);
        let location = format!("{prefix}/Groups/{id}");
        self.groups.insert(id, group);

        let upserted = self.principals_for_user_ids(&member_user_ids);
        json_response_with_location(201, rendered, upserted, Vec::new(), &location)
    }

    pub(super) fn replace_group(&mut self, id: &str, body: &[u8]) -> HandleScimResponse {
        let Some(previous) = self.groups.get(id).cloned() else {
            return scim_error(404, "SCIM group not found");
        };

        let payload: ScimGroupPayload = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(_) => return scim_error(400, "Invalid SCIM Group payload"),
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

        if payload.members.iter().any(|m| {
            m.kind
                .as_ref()
                .is_some_and(|t| !t.eq_ignore_ascii_case("user"))
        }) {
            return scim_error(400, "Group members must reference users");
        }
        let member_user_ids: BTreeSet<String> =
            payload.members.into_iter().map(|m| m.value).collect();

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

    pub(super) fn patch_group(&mut self, id: &str, body: &[u8]) -> HandleScimResponse {
        let Some(mut group) = self.groups.get(id).cloned() else {
            return scim_error(404, "SCIM group not found");
        };

        let mut affected = group.member_user_ids.clone();
        if let Err(error) =
            super::patch::patch_group(&mut group, body, |member| self.users.contains_key(member))
        {
            return error.response();
        }
        affected.extend(group.member_user_ids.iter().cloned());

        let rendered = self.render_group(&group);
        self.groups.insert(id.to_owned(), group);

        let upserted = self.principals_for_user_ids(&affected);
        json_response(200, rendered, upserted, Vec::new())
    }

    pub(super) fn delete_group(&mut self, id: &str) -> HandleScimResponse {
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

    pub(super) fn render_group(&self, group: &ScimGroupRecord) -> Value {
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
