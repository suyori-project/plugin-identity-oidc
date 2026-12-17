//! Integration tests for `suyori-plugin-identity-oidc` against a loopback mock OIDC IdP.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router as AxumRouter};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::Uri;
use serde_json::{Value, json};
use suyori_contracts::connectrpc::client::{ClientConfig, ServiceTransport};
use suyori_contracts::connectrpc::{ConnectRpcService, Protocol};
use suyori_contracts::suyori::plugin::v1::{
    CompleteAuthorizationRequest, GetIdentityCapabilitiesRequest, HandleScimRequest,
    IdentityPluginServiceClient, PollDeviceFlowRequest, StartAuthorizationRequest,
    StartDeviceFlowRequest, ValidateCredentialRequest,
};
use suyori_plugin_identity_oidc::{OidcPluginConfig, build_router};
use suyori_plugin_sdk::conformance::assert_plugin_conformance;
use tokio::net::TcpListener;
use url::Url;

#[derive(Clone)]
struct MockIdpState {
    issuer: String,
    expected_client_secret: String,
    device_polls: Arc<AtomicUsize>,
}

fn synthetic_jwt(claims: &Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("encode claims"));
    format!("{header}.{payload}.sig")
}

async fn spawn_mock_idp(expected_client_secret: &str) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock IdP");
    let addr = listener.local_addr().expect("read local addr");
    let issuer = format!("http://{addr}");

    let state = MockIdpState {
        issuer: issuer.clone(),
        expected_client_secret: expected_client_secret.to_owned(),
        device_polls: Arc::new(AtomicUsize::new(0)),
    };

    let app = AxumRouter::new()
        .route("/.well-known/openid-configuration", get(mock_discovery))
        .route("/oauth/token", post(mock_token))
        .route("/oauth/device", post(mock_device))
        .route("/oauth/userinfo", get(mock_userinfo))
        .route("/oauth/introspect", post(mock_introspect))
        .with_state(state);

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (issuer, handle)
}

async fn mock_discovery(State(state): State<MockIdpState>) -> Json<Value> {
    Json(json!({
        "issuer": state.issuer,
        "authorization_endpoint": format!("{}/oauth/authorize", state.issuer),
        "token_endpoint": format!("{}/oauth/token", state.issuer),
        "userinfo_endpoint": format!("{}/oauth/userinfo", state.issuer),
        "device_authorization_endpoint": format!("{}/oauth/device", state.issuer),
        "introspection_endpoint": format!("{}/oauth/introspect", state.issuer),
        "jwks_uri": format!("{}/.well-known/jwks.json", state.issuer),
    }))
}

async fn mock_token(
    State(state): State<MockIdpState>,
    Form(form): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    if form.get("client_secret").map(String::as_str) != Some(state.expected_client_secret.as_str())
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_client" })),
        );
    }

    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            if form.get("code").map(String::as_str) != Some("auth-code-ok")
                || form.get("code_verifier").map(String::as_str) != Some("pkce-verifier-ok")
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_grant" })),
                );
            }
            let id_token = synthetic_jwt(&json!({
                "iss": state.issuer,
                "sub": "oidc-sub-alice",
                "preferred_username": "alice",
                "name": "Alice Example",
                "email": "alice@example.invalid",
                "groups": ["suyori_admins"]
            }));
            (
                StatusCode::OK,
                Json(json!({
                    "access_token": "oidc-access-alice",
                    "refresh_token": "oidc-refresh-alice",
                    "id_token": id_token,
                    "expires_in": 3600
                })),
            )
        }
        Some("urn:ietf:params:oauth:grant-type:device_code") => {
            if form.get("device_code").map(String::as_str) != Some("dev-code-1") {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "expired_token" })),
                );
            }
            let count = state.device_polls.fetch_add(1, Ordering::SeqCst);
            if count == 0 {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "authorization_pending" })),
                );
            }
            let id_token = synthetic_jwt(&json!({
                "iss": state.issuer,
                "sub": "oidc-sub-tv",
                "preferred_username": "livingroom",
                "name": "Living Room TV",
                "groups": ["suyori_users"]
            }));
            (
                StatusCode::OK,
                Json(json!({
                    "access_token": "oidc-access-tv",
                    "refresh_token": "oidc-refresh-tv",
                    "id_token": id_token,
                    "expires_in": 1800
                })),
            )
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unsupported_grant_type" })),
        ),
    }
}

async fn mock_device(
    State(state): State<MockIdpState>,
    Form(_form): Form<HashMap<String, String>>,
) -> Json<Value> {
    Json(json!({
        "device_code": "dev-code-1",
        "user_code": "ABCD-EFGH",
        "verification_uri": format!("{}/activate", state.issuer),
        "verification_uri_complete": format!("{}/activate?user_code=ABCD-EFGH", state.issuer),
        "expires_in": 600,
        "interval": 5
    }))
}

async fn mock_userinfo(headers: HeaderMap) -> (StatusCode, Json<Value>) {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    match auth {
        "Bearer oidc-access-alice" => (
            StatusCode::OK,
            Json(json!({
                "sub": "oidc-sub-alice",
                "preferred_username": "alice",
                "name": "Alice Example",
                "email": "alice@example.invalid",
                "groups": ["suyori_admins", "suyori_users"]
            })),
        ),
        "Bearer oidc-access-tv" => (
            StatusCode::OK,
            Json(json!({
                "sub": "oidc-sub-tv",
                "preferred_username": "livingroom",
                "name": "Living Room TV",
                "groups": ["suyori_users"]
            })),
        ),
        _ => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_token" })),
        ),
    }
}

async fn mock_introspect(
    State(state): State<MockIdpState>,
    Form(form): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    if form.get("client_secret").map(String::as_str) != Some(state.expected_client_secret.as_str())
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_client" })),
        );
    }

    match form.get("token").map(String::as_str) {
        Some("oidc-access-alice") => (
            StatusCode::OK,
            Json(json!({
                "active": true,
                "sub": "oidc-sub-alice",
                "username": "alice",
                "exp": 1900000000
            })),
        ),
        _ => (StatusCode::OK, Json(json!({ "active": false }))),
    }
}

fn identity_client(
    config: OidcPluginConfig,
) -> IdentityPluginServiceClient<ServiceTransport<ConnectRpcService>> {
    let router = build_router(config);
    let transport = ServiceTransport::new(ConnectRpcService::new(router));
    let base_uri: Uri = "http://localhost".parse().expect("valid synthetic URI");
    let client_cfg = ClientConfig::new(base_uri).with_protocol(Protocol::Connect);
    IdentityPluginServiceClient::new(transport, client_cfg)
}

fn write_temp_secret(name: &str, value: &str) -> (std::path::PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("suyori-oidc-test-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("secret");
    std::fs::write(&path, format!("{value}\n")).expect("write temp secret");
    let uri = format!("file://{}", path.display());
    (dir, uri)
}

#[tokio::test]
async fn plugin_conformance_passes_against_mock_idp() {
    let (issuer, handle) = spawn_mock_idp("mock-client-val").await;
    let (dir, secret_uri) = write_temp_secret("conformance", "mock-client-val");

    let config = OidcPluginConfig::new(issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read client secret file");

    assert_plugin_conformance(build_router(config))
        .await
        .expect("plugin conformance must pass");

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn oidc_pkce_device_flow_and_validation_work_end_to_end() {
    let (issuer, handle) = spawn_mock_idp("mock-client-val").await;
    let (dir_client, client_secret_uri) = write_temp_secret("client", "mock-client-val");
    let (dir_scim, scim_token_uri) = write_temp_secret("scim", "mock-scim-val");

    let config = OidcPluginConfig::new(&issuer, "suyori-web")
        .with_client_secret_file(&client_secret_uri)
        .expect("read client secret")
        .with_scim_bearer_token_file(&scim_token_uri)
        .expect("read scim token");

    let debug_repr = format!("{config:?}");
    assert!(!debug_repr.contains("mock-client-val"));
    assert!(!debug_repr.contains("mock-scim-val"));

    let client = identity_client(config);

    // 1. Capabilities
    let caps = client
        .get_identity_capabilities(GetIdentityCapabilitiesRequest::default())
        .await
        .expect("capabilities RPC")
        .into_view()
        .to_owned_message()
        .capabilities
        .into_option()
        .expect("capabilities present");
    assert!(caps.supports_oidc_pkce);
    assert!(caps.supports_device_flow);
    assert!(caps.supports_inbound_scim);
    assert!(caps.supports_group_claims);

    // 2. StartAuthorization (PKCE S256)
    let auth_resp = client
        .start_authorization(StartAuthorizationRequest {
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            state: "state-xyz".into(),
            code_challenge: "challenge-abc".into(),
            code_challenge_method: "S256".into(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            ..Default::default()
        })
        .await
        .expect("start_authorization")
        .into_view()
        .to_owned_message();
    let parsed_url = Url::parse(&auth_resp.authorization_url).expect("valid auth URL");
    let query: HashMap<String, String> = parsed_url.query_pairs().into_owned().collect();
    assert_eq!(query.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(
        query.get("client_id").map(String::as_str),
        Some("suyori-web")
    );
    assert_eq!(
        query.get("code_challenge").map(String::as_str),
        Some("challenge-abc")
    );
    assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(query.get("state").map(String::as_str), Some("state-xyz"));

    // 3. CompleteAuthorization
    let complete = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect("complete_authorization")
        .into_view()
        .to_owned_message();
    assert_eq!(complete.access_token, "oidc-access-alice");
    assert_eq!(complete.refresh_token, "oidc-refresh-alice");
    assert!(complete.expires_at.is_set());
    let principal = complete.principal.into_option().expect("principal present");
    assert_eq!(principal.external_subject, "oidc-sub-alice");
    assert_eq!(principal.username, "alice");
    assert_eq!(principal.email, "alice@example.invalid");
    assert!(principal.groups.contains(&"suyori_admins".to_owned()));
    assert!(principal.groups.contains(&"suyori_users".to_owned()));

    // 4. Device flow: start -> pending -> authorized
    let dev_start = client
        .start_device_flow(StartDeviceFlowRequest {
            scopes: vec!["openid".into(), "profile".into()],
            ..Default::default()
        })
        .await
        .expect("start_device_flow")
        .into_view()
        .to_owned_message();
    assert_eq!(dev_start.device_code, "dev-code-1");
    assert_eq!(dev_start.user_code, "ABCD-EFGH");
    assert_eq!(dev_start.poll_interval_seconds, 5);

    let poll_pending = client
        .poll_device_flow(PollDeviceFlowRequest {
            device_code: dev_start.device_code.clone(),
            ..Default::default()
        })
        .await
        .expect("poll_device_flow pending")
        .into_view()
        .to_owned_message();
    assert!(poll_pending.pending);
    assert!(!poll_pending.authorized);

    let poll_done = client
        .poll_device_flow(PollDeviceFlowRequest {
            device_code: dev_start.device_code,
            ..Default::default()
        })
        .await
        .expect("poll_device_flow authorized")
        .into_view()
        .to_owned_message();
    assert!(!poll_done.pending);
    assert!(poll_done.authorized);
    assert_eq!(poll_done.access_token, "oidc-access-tv");
    assert_eq!(
        poll_done
            .principal
            .into_option()
            .expect("device principal")
            .external_subject,
        "oidc-sub-tv"
    );

    // 5. ValidateCredential: valid & invalid
    let valid_cred = client
        .validate_credential(ValidateCredentialRequest {
            bearer_token: "oidc-access-alice".into(),
            ..Default::default()
        })
        .await
        .expect("validate valid credential")
        .into_view()
        .to_owned_message();
    assert!(valid_cred.valid);
    assert_eq!(
        valid_cred
            .expires_at
            .into_option()
            .expect("exp timestamp")
            .seconds,
        1_900_000_000
    );
    assert_eq!(
        valid_cred
            .principal
            .into_option()
            .expect("validated principal")
            .external_subject,
        "oidc-sub-alice"
    );

    let invalid_cred = client
        .validate_credential(ValidateCredentialRequest {
            bearer_token: "revoked-token".into(),
            ..Default::default()
        })
        .await
        .expect("validate invalid credential")
        .into_view()
        .to_owned_message();
    assert!(!invalid_cred.valid);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir_client);
    let _ = std::fs::remove_dir_all(&dir_scim);
}

#[tokio::test]
async fn scim_provisioning_group_updates_and_deactivation_work() {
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

    // Unauthorized request rejected with 401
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

    // POST /Users -> 201 + upserted_principals
    let create_user_body = serde_json::to_vec(&json!({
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
            body: create_user_body,
            headers: auth_headers.clone(),
            ..Default::default()
        })
        .await
        .expect("create user")
        .into_view()
        .to_owned_message();
    assert_eq!(created.status_code, 201);
    assert_eq!(created.upserted_principals.len(), 1);
    assert_eq!(
        created.upserted_principals[0].external_subject,
        "idp-sub-bob"
    );
    assert_eq!(created.upserted_principals[0].email, "bob@example.invalid");
    assert!(created.deactivated_subjects.is_empty());

    let created_json: Value = serde_json::from_slice(&created.body).expect("parse user JSON");
    let user_id = created_json["id"]
        .as_str()
        .expect("user id string")
        .to_owned();

    // GET /Users with filter
    let listed = client
        .handle_scim(HandleScimRequest {
            method: "GET".into(),
            path: "/Users?filter=userName%20eq%20%22bob%22".into(),
            headers: auth_headers.clone(),
            ..Default::default()
        })
        .await
        .expect("list users")
        .into_view()
        .to_owned_message();
    assert_eq!(listed.status_code, 200);
    let listed_json: Value = serde_json::from_slice(&listed.body).expect("parse list JSON");
    assert_eq!(listed_json["totalResults"], 1);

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
    assert_eq!(
        replaced.upserted_principals[0].email,
        "bob.updated@example.invalid"
    );

    // POST /Groups with member -> updates member's principal groups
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
    assert_eq!(group_resp.upserted_principals.len(), 1);
    assert_eq!(
        group_resp.upserted_principals[0].groups,
        vec!["suyori_admins".to_owned()]
    );
    let group_json: Value = serde_json::from_slice(&group_resp.body).expect("parse group JSON");
    let group_id = group_json["id"]
        .as_str()
        .expect("group id string")
        .to_owned();

    // PATCH /Groups/{id} remove member -> updates principal groups to empty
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
    assert_eq!(group_patched.upserted_principals.len(), 1);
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
