//! SCIM 2.0 `/Groups` CRUD, PATCH, and rendering.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use suyori_contracts::suyori::plugin::v1::HandleScimResponse;
use uuid::Uuid;

use super::filter::{extract_member_filter_id, extract_member_ids, paginate, parse_scim_query};
use super::models::{
    SCHEMA_GROUP, SCHEMA_LIST_RESPONSE, ScimGroupPayload, ScimGroupRecord, ScimPatchRequest,
};
use super::{ScimStore, json_response, json_response_with_location, scim_error};

impl ScimStore {
    pub(super) fn list_groups(&self, query: Option<&str>) -> HandleScimResponse {
        let parsed = parse_scim_query(query);
        let matched: Vec<Value> = self
            .groups
            .values()
            .filter(|g| match &parsed.filter {
                Some(f) => match f.attr.as_str() {
                    "displayname" => g.display_name.eq_ignore_ascii_case(&f.value),
                    "id" => g.id == f.value,
                    _ => true,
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
        let location = format!("{prefix}/Groups/{id}");
        self.groups.insert(id, group);
        self.persist();

        let upserted = self.principals_for_user_ids(&member_user_ids);
        json_response_with_location(201, rendered, upserted, Vec::new(), &location)
    }

    pub(super) fn replace_group(&mut self, id: &str, body: &[u8]) -> HandleScimResponse {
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
        self.persist();

        let upserted = self.principals_for_user_ids(&affected);
        json_response(200, rendered, upserted, Vec::new())
    }

    pub(super) fn patch_group(&mut self, id: &str, body: &[u8]) -> HandleScimResponse {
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
        self.persist();

        let upserted = self.principals_for_user_ids(&affected);
        json_response(200, rendered, upserted, Vec::new())
    }

    pub(super) fn delete_group(&mut self, id: &str) -> HandleScimResponse {
        let Some(removed) = self.groups.remove(id) else {
            return scim_error(404, "SCIM group not found");
        };
        self.persist();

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
