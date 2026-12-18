//! Inbound SCIM 2.0 CRUD, `query_string` filtering/pagination, headers, and persistence tests.

mod common;

use serde_json::{Value, json};
use suyori_contracts::suyori::plugin::v1::HandleScimRequest;
use suyori_plugin_identity_oidc::OidcPluginConfig;

use common::{identity_client, write_temp_secret};

#[tokio::test]
async fn scim_query_string_filtering_pagination_headers_and_crud_work() {
    let (dir_scim, scim_token_uri) = write_temp_secret("scim-crud", "scim-bearer-val");
    let config = OidcPluginConfig::new("http://127.0.0.1:9", "suyori-web")
        .with_scim_bearer_token_file(&scim_token_uri)
        .expect("load scim token");

    let client = identity_client(config);
    let auth_headers: suyori_contracts::buffa::__private::HashMap<String, String> = [(
        "Authorization".to_owned(),
        "Bearer scim-bearer-val".to_owned(),
    )]
    .into_iter()
    .collect();

    // Unauthorized request rejected with 401 + application/scim+json Content-Type
    let unauth = client
        .handle_scim(HandleScimRequest {
            method: "GET".into(),
            path: "/Users".into(),
            ..Default::default()
        })
        .await
        .expect("scim unauth")
        .into_view()
        .to_owned_message();
    assert_eq!(unauth.status_code, 401);
    assert_eq!(
        unauth.headers.get("Content-Type").map(String::as_str),
        Some("application/scim+json")
    );

    // POST /Users -> 201 + Content-Type + Location + upserted_principals
    let create_bob_body = serde_json::to_vec(&json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "externalId": "idp-sub-bob",
        "userName": "bob",
        "displayName": "Bob Viewer",
        "active": true,
        "emails": [{ "value": "bob@example.invalid", "primary": true }]
    }))
    .expect("encode user");

    let created = client
        .handle_scim(HandleScimRequest {
            method: "POST".into(),
            path: "/scim/v2/Users".into(),
            body: create_bob_body,
            headers: auth_headers.clone(),
            ..Default::default()
        })
        .await
        .expect("create user")
        .into_view()
        .to_owned_message();
    assert_eq!(created.status_code, 201);
    assert_eq!(
        created.headers.get("Content-Type").map(String::as_str),
        Some("application/scim+json")
    );
    let created_json: Value = serde_json::from_slice(&created.body).expect("parse user JSON");
    let user_id = created_json["id"]
        .as_str()
        .expect("user id string")
        .to_owned();
    assert_eq!(
        created.headers.get("Location").map(String::as_str),
        Some(format!("/scim/v2/Users/{user_id}").as_str())
    );
    assert_eq!(created.upserted_principals.len(), 1);
    assert_eq!(
        created.upserted_principals[0].external_subject,
        "idp-sub-bob"
    );

    // Create a second user to test query_string filtering & pagination
    let create_carol_body = serde_json::to_vec(&json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "externalId": "idp-sub-carol",
        "userName": "carol",
        "displayName": "Carol Viewer",
        "active": true,
        "emails": [{ "value": "carol@example.invalid", "primary": true }]
    }))
    .expect("encode carol");
    let created_carol = client
        .handle_scim(HandleScimRequest {
            method: "POST".into(),
            path: "/Users".into(),
            body: create_carol_body,
            headers: auth_headers.clone(),
            ..Default::default()
        })
        .await
        .expect("create carol")
        .into_view()
        .to_owned_message();
    assert_eq!(created_carol.status_code, 201);

    // GET /Users with separate query_string filter
    let filtered = client
        .handle_scim(HandleScimRequest {
            method: "GET".into(),
            path: "/Users".into(),
            query_string: "filter=userName%20eq%20%22bob%22".into(),
            headers: auth_headers.clone(),
            ..Default::default()
        })
        .await
        .expect("list users with query_string")
        .into_view()
        .to_owned_message();
    assert_eq!(filtered.status_code, 200);
    assert_eq!(
        filtered.headers.get("Content-Type").map(String::as_str),
        Some("application/scim+json")
    );
    let filtered_json: Value = serde_json::from_slice(&filtered.body).expect("parse filtered JSON");
    assert_eq!(filtered_json["totalResults"], 1);
    assert_eq!(filtered_json["Resources"][0]["userName"], "bob");

    // GET /Users with startIndex=2&count=1 pagination
    let paged = client
        .handle_scim(HandleScimRequest {
            method: "GET".into(),
            path: "/Users".into(),
            query_string: "startIndex=2&count=1".into(),
            headers: auth_headers.clone(),
            ..Default::default()
        })
        .await
        .expect("paginated users")
        .into_view()
        .to_owned_message();
    assert_eq!(paged.status_code, 200);
    let paged_json: Value = serde_json::from_slice(&paged.body).expect("parse paged JSON");
    assert_eq!(paged_json["totalResults"], 2);
    assert_eq!(paged_json["startIndex"], 2);
    assert_eq!(paged_json["itemsPerPage"], 1);

    // PUT /Users/{id} -> 200 updates displayName and email
    let replace_user_body = serde_json::to_vec(&json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "externalId": "idp-sub-bob",
        "userName": "bob",
        "displayName": "Bob Updated",
        "active": true,
        "emails": [{ "value": "bob.updated@example.invalid", "primary": true }]
    }))
    .expect("encode replace user");
    let replaced = client
        .handle_scim(HandleScimRequest {
            method: "PUT".into(),
            path: format!("/Users/{user_id}"),
            body: replace_user_body,
            headers: auth_headers.clone(),
            ..Default::default()
        })
        .await
        .expect("replace user")
        .into_view()
        .to_owned_message();
    assert_eq!(replaced.status_code, 200);
    assert_eq!(replaced.upserted_principals[0].display_name, "Bob Updated");

    // POST /Groups with member -> 201 + Location + member principal updated
    let create_group_body = serde_json::to_vec(&json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        "displayName": "suyori_admins",
        "members": [{ "value": user_id }]
    }))
    .expect("encode group");
    let group_resp = client
        .handle_scim(HandleScimRequest {
            method: "POST".into(),
            path: "/Groups".into(),
            body: create_group_body,
            headers: auth_headers.clone(),
            ..Default::default()
        })
        .await
        .expect("create group")
        .into_view()
        .to_owned_message();
    assert_eq!(group_resp.status_code, 201);
    assert_eq!(
        group_resp.headers.get("Content-Type").map(String::as_str),
        Some("application/scim+json")
    );
    let group_json: Value = serde_json::from_slice(&group_resp.body).expect("parse group JSON");
    let group_id = group_json["id"]
        .as_str()
        .expect("group id string")
        .to_owned();
    assert_eq!(
        group_resp.headers.get("Location").map(String::as_str),
        Some(format!("/Groups/{group_id}").as_str())
    );
    assert_eq!(
        group_resp.upserted_principals[0].groups,
        vec!["suyori_admins".to_owned()]
    );

    // PATCH /Groups/{id} remove member
    let patch_group_body = serde_json::to_vec(&json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{
            "op": "Remove",
            "path": format!("members[value eq \"{user_id}\"]")
        }]
    }))
    .expect("encode group patch");
    let group_patched = client
        .handle_scim(HandleScimRequest {
            method: "PATCH".into(),
            path: format!("/Groups/{group_id}"),
            body: patch_group_body,
            headers: auth_headers.clone(),
            ..Default::default()
        })
        .await
        .expect("patch group")
        .into_view()
        .to_owned_message();
    assert_eq!(group_patched.status_code, 200);
    assert!(group_patched.upserted_principals[0].groups.is_empty());

    // PATCH /Users/{id} -> active: false emits deactivated_subjects
    let patch_body = serde_json::to_vec(&json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{ "op": "Replace", "path": "active", "value": false }]
    }))
    .expect("encode patch");
    let patched = client
        .handle_scim(HandleScimRequest {
            method: "PATCH".into(),
            path: format!("/Users/{user_id}"),
            body: patch_body,
            headers: auth_headers.clone(),
            ..Default::default()
        })
        .await
        .expect("patch user")
        .into_view()
        .to_owned_message();
    assert_eq!(patched.status_code, 200);
    assert_eq!(patched.deactivated_subjects, vec!["idp-sub-bob".to_owned()]);
    assert!(!patched.upserted_principals[0].active);

    // DELETE /Users/{id} -> 204 + deactivated_subjects
    let deleted = client
        .handle_scim(HandleScimRequest {
            method: "DELETE".into(),
            path: format!("/Users/{user_id}"),
            headers: auth_headers,
            ..Default::default()
        })
        .await
        .expect("delete user")
        .into_view()
        .to_owned_message();
    assert_eq!(deleted.status_code, 204);
    assert_eq!(deleted.deactivated_subjects, vec!["idp-sub-bob".to_owned()]);

    let _ = std::fs::remove_dir_all(&dir_scim);
}

#[tokio::test]
async fn scim_state_file_persists_directory_projection_across_restarts() {
    let (dir_scim, scim_token_uri) = write_temp_secret("scim-persist", "persist-bearer-val");
    let state_file = dir_scim.join("scim-state.json");

    let auth_headers: suyori_contracts::buffa::__private::HashMap<String, String> = [(
        "Authorization".to_owned(),
        "Bearer persist-bearer-val".to_owned(),
    )]
    .into_iter()
    .collect();

    // First plugin instance creates a user
    let config_1 = OidcPluginConfig::new("http://127.0.0.1:9", "suyori-web")
        .with_scim_bearer_token_file(&scim_token_uri)
        .expect("load scim token")
        .with_scim_state_file(&state_file);
    let client_1 = identity_client(config_1);

    let body = serde_json::to_vec(&json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "externalId": "idp-sub-durable",
        "userName": "durable",
        "displayName": "Durable User",
        "active": true
    }))
    .expect("encode user");
    let created = client_1
        .handle_scim(HandleScimRequest {
            method: "POST".into(),
            path: "/Users".into(),
            body,
            headers: auth_headers.clone(),
            ..Default::default()
        })
        .await
        .expect("create durable user")
        .into_view()
        .to_owned_message();
    assert_eq!(created.status_code, 201);

    // Second fresh plugin instance loads the persisted snapshot from disk
    let config_2 = OidcPluginConfig::new("http://127.0.0.1:9", "suyori-web")
        .with_scim_bearer_token_file(&scim_token_uri)
        .expect("load scim token")
        .with_scim_state_file(&state_file);
    let client_2 = identity_client(config_2);

    let listed = client_2
        .handle_scim(HandleScimRequest {
            method: "GET".into(),
            path: "/Users".into(),
            query_string: "filter=userName%20eq%20%22durable%22".into(),
            headers: auth_headers,
            ..Default::default()
        })
        .await
        .expect("list persisted user")
        .into_view()
        .to_owned_message();
    assert_eq!(listed.status_code, 200);
    let listed_json: Value = serde_json::from_slice(&listed.body).expect("parse list");
    assert_eq!(listed_json["totalResults"], 1);
    assert_eq!(listed_json["Resources"][0]["externalId"], "idp-sub-durable");

    let _ = std::fs::remove_dir_all(&dir_scim);
}
