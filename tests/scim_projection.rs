//! Consistency checks for multiple writers sharing one directory, including old snapshots.

use serde_json::{Value, json};
use std::{collections::HashMap, fs};
use suyori_contracts::suyori::plugin::v1::HandleScimResponse;
use suyori_plugin_identity_oidc::{OidcPluginConfig, scim::ScimStore};
use uuid::Uuid;

fn authorize(dir: &tempfile::TempDir) -> (OidcPluginConfig, HashMap<String, String>) {
    let credential = Uuid::new_v4().to_string();
    let file = dir.path().join("credential");
    fs::write(&file, &credential).expect("prepare temporary authorization");
    let config = OidcPluginConfig::new("http://127.0.0.1:9", "test")
        .with_scim_bearer_token_file(&format!("file://{}", file.display()))
        .expect("read file");
    let headers = HashMap::from([("Authorization".into(), format!("Bearer {credential}"))]);
    (config, headers)
}

#[test]
fn writers_reload_state_and_reject_conflicts_without_publishing_changes() {
    let dir = tempfile::tempdir().expect("private fixture directory");
    let path = dir.path().join("directory.json");
    let (config, headers) = authorize(&dir);
    let mut first = ScimStore::open_or_default(Some(path.clone()));
    let mut second = ScimStore::open_or_default(Some(path.clone()));
    let call = |store: &mut ScimStore, method, route: &str, body: Value| -> HandleScimResponse {
        store.handle_request(
            config.scim_bearer_token.as_ref(),
            method,
            route,
            "",
            &serde_json::to_vec(&body).expect("body"),
            &headers,
        )
    };
    let a = call(
        &mut first,
        "POST",
        "/Users",
        json!({"userName":"first","externalId":"a"}),
    );
    let b = call(
        &mut second,
        "POST",
        "/Users",
        json!({"userName":"second","externalId":"b"}),
    );
    assert_eq!((a.status_code, b.status_code), (201, 201));
    let parsed: Value = serde_json::from_slice(&b.body).expect("second user");
    let route = format!("/Users/{}", parsed["id"].as_str().expect("id"));
    let saved = fs::read(&path).expect("read initial state");
    for (code, body) in [
        (
            409,
            json!({"Operations":[{"op":"replace","path":"userName","value":"FIRST"}]}),
        ),
        (
            400,
            json!({"Operations":[{"op":"add","path":"groups","value":[{"display":"operator"}]}]}),
        ),
        (
            400,
            json!({"Operations":[{"op":"remove","path":"externalId"}]}),
        ),
        (
            400,
            json!({"Operations":[{"op":"replace","value":{"active":"false"}}]}),
        ),
        (400, json!({"Operations":[]})),
    ] {
        let invalid = call(&mut first, "PATCH", &route, body);
        assert_eq!(invalid.status_code, code);
        assert!(invalid.upserted_principals.is_empty() && invalid.deactivated_subjects.is_empty());
        assert_eq!(fs::read(&path).expect("state preserved"), saved);
    }
    let all = call(&mut first, "GET", "/Users", Value::Null);
    assert_eq!(
        serde_json::from_slice::<Value>(&all.body).expect("results")["totalResults"],
        2
    );
    fs::remove_file(&path).expect("simulate removed mount");
    assert_eq!(
        call(&mut second, "GET", "/Users", Value::Null).status_code,
        503
    );
    assert_eq!(
        call(&mut first, "DELETE", &route, Value::Null).status_code,
        503
    );
    assert!(!path.exists());
    fs::write(&path, &saved).expect("restore");
    assert_eq!(
        call(&mut second, "DELETE", &route, Value::Null).deactivated_subjects,
        ["b"]
    );
    assert_eq!(
        call(&mut first, "GET", &route, Value::Null).status_code,
        404
    );
}

#[test]
fn old_user_group_attributes_do_not_survive_as_role_grants() {
    let dir = tempfile::tempdir().expect("private fixture directory");
    let (config, headers) = authorize(&dir);
    let path = dir.path().join("directory.json");
    let legacy = json!({"users":{"1":{"id":"1","external_id":"subject","user_name":"old",
        "display_name":"Test","email":"","active":true,"extra_groups":["operators"]}},
        "groups":{"g":{"id":"g","display_name":"members","member_user_ids":["1"]}}});
    fs::write(&path, legacy.to_string()).expect("legacy snapshot");
    let mut directory = ScimStore::open_or_default(Some(path.clone()));
    let body = br#"{"Operations":[{"op":"replace","path":"displayName","value":"updated"}]}"#;
    let update = directory.handle_request(
        config.scim_bearer_token.as_ref(),
        "PATCH",
        "/Users/1",
        "",
        body,
        &headers,
    );
    assert_eq!(update.status_code, 200);
    assert_eq!(update.upserted_principals[0].groups, ["members"]);
    assert!(
        !fs::read_to_string(&path)
            .expect("snapshot")
            .contains("extra_groups")
    );
    let mut corrupt = legacy;
    corrupt["groups"]["g"]["member_user_ids"] = json!(["missing"]);
    fs::write(&path, corrupt.to_string()).expect("inconsistent snapshot");
    let result = directory.handle_request(
        config.scim_bearer_token.as_ref(),
        "PATCH",
        "/Users/1",
        "",
        body,
        &headers,
    );
    assert_eq!(result.status_code, 503);
    assert!(result.upserted_principals.is_empty());
    assert_eq!(
        fs::read_to_string(&path).expect("unchanged"),
        corrupt.to_string()
    );
}
