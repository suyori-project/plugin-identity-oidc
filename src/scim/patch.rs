//! Validate every operation before publishing a modified User or Group.
use std::collections::BTreeSet;

use serde_json::Value;
use suyori_contracts::suyori::plugin::v1::HandleScimResponse;

use super::models::{
    ScimEmailPayload, ScimGroupRecord, ScimPatchRequest, ScimUserRecord, pick_primary_email,
};

#[derive(Clone, Copy)]
pub(super) enum PatchError {
    Invalid,
    Path,
    Immutable,
    NoTarget,
    Syntax,
}

use PatchError::*;

impl PatchError {
    pub(super) fn response(self) -> HandleScimResponse {
        let (kind, reason) = match self {
            Invalid => ("invalidValue", "Invalid value for SCIM attribute"),
            Path => ("invalidPath", "Unsupported SCIM attribute path"),
            Immutable => ("mutability", "Attribute cannot be changed here"),
            NoTarget => ("noTarget", "Operation did not match any member"),
            Syntax => ("invalidSyntax", "Invalid SCIM PATCH operation"),
        };
        super::scim_typed_error(400, Some(kind), reason)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Change {
    Add,
    Replace,
    Remove,
}

fn operations(
    body: &[u8],
    mut apply: impl FnMut(Change, &str, Option<Value>) -> Result<(), PatchError>,
) -> Result<(), PatchError> {
    let request: ScimPatchRequest = serde_json::from_slice(body).map_err(|_| Syntax)?;
    if request.operations.is_empty() {
        return Err(Syntax);
    }
    for operation in request.operations {
        let change = match operation.op.to_ascii_lowercase().as_str() {
            "add" => Change::Add,
            "replace" => Change::Replace,
            "remove" => Change::Remove,
            _ => return Err(Syntax),
        };
        match (operation.path, operation.value) {
            (Some(path), value) if !path.trim().is_empty() => apply(change, path.trim(), value)?,
            (None, Some(Value::Object(map))) if change != Change::Remove && !map.is_empty() => {
                for (key, value) in map {
                    apply(change, &key, Some(value))?
                }
            }
            _ => return Err(Syntax),
        }
    }
    Ok(())
}

fn text(value: Option<&Value>) -> Result<String, PatchError> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .ok_or(Invalid)
}

pub(super) fn patch_user(user: &mut ScimUserRecord, body: &[u8]) -> Result<(), PatchError> {
    operations(body, |change, path, value| {
        let path = path.to_ascii_lowercase();
        let value = value.as_ref();
        if change == Change::Remove {
            match path.as_str() {
                "displayname" => user.display_name.clear(),
                "emails" => user.email.clear(),
                "id" | "groups" | "externalid" | "username" | "active" => return Err(Immutable),
                _ => return Err(Path),
            }
            return Ok(());
        }
        match path.as_str() {
            "active" => user.active = value.and_then(Value::as_bool).ok_or(Invalid)?,
            "username" => user.user_name = text(value)?,
            "displayname" => {
                user.display_name = value.and_then(Value::as_str).ok_or(Invalid)?.to_owned()
            }
            "externalid" if user.external_id.as_deref() == Some(text(value)?.as_str()) => (),
            "id" | "groups" | "externalid" => return Err(Immutable),
            "emails" => {
                let emails: Vec<ScimEmailPayload> =
                    serde_json::from_value(value.ok_or(Invalid)?.clone()).map_err(|_| Invalid)?;
                if emails.iter().any(|e| e.value.trim().is_empty()) {
                    return Err(Invalid);
                }
                user.email = pick_primary_email(&emails).unwrap_or_default();
            }
            _ => return Err(Path),
        }
        Ok(())
    })
}

fn members(value: Value) -> Result<BTreeSet<String>, PatchError> {
    let items = match value {
        Value::Array(items) => items,
        Value::Object(_) => vec![value],
        _ => return Err(Invalid),
    };
    items
        .into_iter()
        .map(|v| {
            if v.get("type")
                .is_some_and(|t| !t.as_str().is_some_and(|x| x.eq_ignore_ascii_case("User")))
            {
                return Err(Invalid);
            }
            text(v.get("value"))
        })
        .collect()
}

fn member_filter(path: &str) -> Result<String, PatchError> {
    let (attr, expr) = path.split_once('[').ok_or(Path)?;
    if !attr.eq_ignore_ascii_case("members") {
        return Err(Path);
    }
    let expr = expr.strip_suffix(']').ok_or(Path)?.trim();
    let (field, rest) = expr.split_once(char::is_whitespace).ok_or(Path)?;
    let (op, raw) = rest
        .trim_start()
        .split_once(char::is_whitespace)
        .ok_or(Path)?;
    if !field.eq_ignore_ascii_case("value") || !op.eq_ignore_ascii_case("eq") {
        return Err(Path);
    }
    let target: String = serde_json::from_str(raw.trim()).map_err(|_| Path)?;
    if target.is_empty() {
        return Err(Path);
    }
    Ok(target)
}

pub(super) fn patch_group(
    group: &mut ScimGroupRecord,
    body: &[u8],
    known: impl Fn(&str) -> bool,
) -> Result<(), PatchError> {
    operations(body, |change, path, value| {
        let ids = &mut group.member_user_ids;
        match (change, path.to_ascii_lowercase().as_str()) {
            (_, "id") | (Change::Remove, "displayname") => return Err(Immutable),
            (_, "displayname") => group.display_name = text(value.as_ref())?,
            (Change::Remove, "members") => {
                if let Some(value) = value {
                    let remove = members(value)?;
                    if remove.is_empty() {
                        return Err(Invalid);
                    }
                    for member in remove {
                        if !ids.remove(&member) {
                            return Err(NoTarget);
                        }
                    }
                } else {
                    ids.clear();
                }
            }
            (Change::Remove, _) => {
                let target = member_filter(path)?;
                if !ids.remove(&target) {
                    return Err(NoTarget);
                }
            }
            (Change::Replace, "members") => {
                *ids = members(value.ok_or(Invalid)?)?;
                if ids.iter().any(|id| !known(id)) {
                    return Err(Invalid);
                }
            }
            (Change::Add, "members") => {
                let add = members(value.ok_or(Invalid)?)?;
                if add.is_empty() || add.iter().any(|id| !known(id)) {
                    return Err(Invalid);
                }
                ids.extend(add);
            }
            _ => return Err(Path),
        }
        Ok(())
    })
}
