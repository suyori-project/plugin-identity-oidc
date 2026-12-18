//! End-to-end OIDC PKCE + nonce, RefreshToken, client_secret_basic/post, device flow, and TTL tests.

mod common;

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use suyori_contracts::connectrpc::ErrorCode;
use suyori_contracts::suyori::plugin::v1::{
    CompleteAuthorizationRequest, GetIdentityCapabilitiesRequest, PollDeviceFlowRequest,
    RefreshTokenRequest, StartAuthorizationRequest, StartDeviceFlowRequest,
};
use suyori_plugin_identity_oidc::{HEADER_DEVICE_SLOW_DOWN, OidcPluginConfig, TokenAuthMethod};
use url::Url;

use common::{TestSigningKey, identity_client, spawn_mock_idp, write_temp_secret};

#[tokio::test]
async fn pkce_nonce_refresh_token_and_client_secret_basic_work_end_to_end() {
    let key = TestSigningKey::generate_rs256("rsa-flow");
    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", key.clone()).await;
    let (dir_client, client_secret_uri) = write_temp_secret("client", "mock-client-val");
    let (dir_scim, scim_token_uri) = write_temp_secret("scim", "mock-scim-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&client_secret_uri)
        .expect("read client secret")
        .with_scim_bearer_token_file(&scim_token_uri)
        .expect("read scim token");

    let debug_repr = format!("{config:?}");
    assert!(!debug_repr.contains("mock-client-val"));
    assert!(!debug_repr.contains("mock-scim-val"));
    assert_eq!(config.token_auth_method, TokenAuthMethod::ClientSecretBasic);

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

    // 2. StartAuthorization includes PKCE S256 and nonce
    let auth_resp = client
        .start_authorization(StartAuthorizationRequest {
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            state: "state-xyz".into(),
            code_challenge: "challenge-abc".into(),
            code_challenge_method: "S256".into(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            nonce: "nonce-e2e-789".into(),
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
    assert_eq!(
        query.get("nonce").map(String::as_str),
        Some("nonce-e2e-789")
    );

    // 3. CompleteAuthorization verifies client_secret_basic + RS256 id_token + nonce
    idp.set_next_nonce(Some("nonce-e2e-789")).await;
    let complete = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            expected_nonce: "nonce-e2e-789".into(),
            ..Default::default()
        })
        .await
        .expect("complete_authorization")
        .into_view()
        .to_owned_message();
    assert_eq!(complete.access_token, "oidc-access-alice");
    assert_eq!(complete.refresh_token, "oidc-refresh-alice");
    assert!(complete.expires_at.is_set());
    assert!(idp.token_basic_auth_seen.load(Ordering::SeqCst) >= 1);
    assert_eq!(idp.token_post_auth_seen.load(Ordering::SeqCst), 0);

    let principal = complete.principal.into_option().expect("principal present");
    assert_eq!(principal.external_subject, "oidc-sub-alice");
    assert_eq!(principal.username, "alice");
    assert_eq!(principal.email, "alice@example.invalid");
    assert!(principal.groups.contains(&"suyori_admins".to_owned()));
    assert!(principal.groups.contains(&"suyori_users".to_owned()));

    // 4. RefreshToken rotates tokens and verifies returned id_token via JWKS
    let refreshed = client
        .refresh_token(RefreshTokenRequest {
            refresh_token: complete.refresh_token,
            ..Default::default()
        })
        .await
        .expect("refresh_token")
        .into_view()
        .to_owned_message();
    assert_eq!(refreshed.access_token, "oidc-access-alice-rotated");
    assert_eq!(refreshed.refresh_token, "oidc-refresh-alice-rotated");
    assert!(refreshed.expires_at.is_set());
    assert_eq!(
        refreshed
            .principal
            .into_option()
            .expect("refreshed principal")
            .external_subject,
        "oidc-sub-alice"
    );

    // 5. RefreshToken with forged id_token is rejected as Unauthenticated
    let attacker = TestSigningKey::generate_rs256("rsa-flow");
    idp.set_next_id_token(attacker.sign(&idp.standard_claims("oidc-sub-alice", None)))
        .await;
    let err = client
        .refresh_token(RefreshTokenRequest {
            refresh_token: "oidc-refresh-alice".into(),
            ..Default::default()
        })
        .await
        .expect_err("forged refresh id_token must fail");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir_client);
    let _ = std::fs::remove_dir_all(&dir_scim);
}

#[tokio::test]
async fn client_secret_post_fallback_authenticates_with_form_credentials() {
    let key = TestSigningKey::generate_rs256("rsa-post");
    let (idp, handle) = spawn_mock_idp("suyori-web", "post-secret-val", key).await;
    *idp.expected_auth_method.write().await = TokenAuthMethod::ClientSecretPost;
    let (dir, secret_uri) = write_temp_secret("post-secret", "post-secret-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read secret")
        .with_token_auth_method(TokenAuthMethod::ClientSecretPost);
    let client = identity_client(config);

    let completed = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect("client_secret_post succeeds")
        .into_view()
        .to_owned_message();
    assert_eq!(completed.access_token, "oidc-access-alice");
    assert_eq!(idp.token_basic_auth_seen.load(Ordering::SeqCst), 0);
    assert_eq!(idp.token_post_auth_seen.load(Ordering::SeqCst), 1);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn device_flow_surfaces_slow_down_distinctly_before_authorization() {
    let key = TestSigningKey::generate_rs256("rsa-device");
    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", key).await;
    *idp.include_slow_down.write().await = true;
    let (dir, secret_uri) = write_temp_secret("device", "mock-client-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read secret");
    let client = identity_client(config);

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

    // Poll 1: authorization_pending -> pending=true, no slow-down header
    let poll_pending_resp = client
        .poll_device_flow(PollDeviceFlowRequest {
            device_code: dev_start.device_code.clone(),
            ..Default::default()
        })
        .await
        .expect("poll_device_flow pending");
    assert!(
        poll_pending_resp
            .headers()
            .get(HEADER_DEVICE_SLOW_DOWN)
            .is_none()
    );
    let poll_pending = poll_pending_resp.into_view().to_owned_message();
    assert!(poll_pending.pending);
    assert!(!poll_pending.authorized);

    // Poll 2: slow_down -> pending=true AND distinct slow-down + retry-after headers (+5s -> 10s)
    let poll_slow_resp = client
        .poll_device_flow(PollDeviceFlowRequest {
            device_code: dev_start.device_code.clone(),
            ..Default::default()
        })
        .await
        .expect("poll_device_flow slow_down");
    assert_eq!(
        poll_slow_resp
            .headers()
            .get(HEADER_DEVICE_SLOW_DOWN)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        poll_slow_resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok()),
        Some("10")
    );
    let poll_slow = poll_slow_resp.into_view().to_owned_message();
    assert!(poll_slow.pending);
    assert!(!poll_slow.authorized);

    // Poll 3: authorized -> verified RS256 id_token + principal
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

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn discovery_document_cache_respects_ttl() {
    let key = TestSigningKey::generate_rs256("rsa-ttl");
    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", key).await;

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_discovery_cache_ttl(Duration::from_millis(80));
    let client = identity_client(config);

    // First two calls within TTL share 1 discovery fetch
    client
        .get_identity_capabilities(GetIdentityCapabilitiesRequest::default())
        .await
        .expect("caps 1");
    client
        .get_identity_capabilities(GetIdentityCapabilitiesRequest::default())
        .await
        .expect("caps 2");
    assert_eq!(idp.discovery_fetches.load(Ordering::SeqCst), 1);

    // After TTL elapses, next call refreshes discovery
    tokio::time::sleep(Duration::from_millis(120)).await;
    client
        .get_identity_capabilities(GetIdentityCapabilitiesRequest::default())
        .await
        .expect("caps 3");
    assert_eq!(idp.discovery_fetches.load(Ordering::SeqCst), 2);

    handle.abort();
}

#[tokio::test]
async fn refresh_token_without_id_token_resolves_principal_via_userinfo() {
    let key = TestSigningKey::generate_rs256("rsa-refresh-noid");
    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", key).await;
    *idp.omit_refresh_id_token.write().await = true;
    let (dir, secret_uri) = write_temp_secret("refresh-noid", "mock-client-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read secret");
    let client = identity_client(config);

    let refreshed = client
        .refresh_token(RefreshTokenRequest {
            refresh_token: "oidc-refresh-alice".into(),
            ..Default::default()
        })
        .await
        .expect("refresh without id_token succeeds via userinfo")
        .into_view()
        .to_owned_message();
    assert_eq!(refreshed.access_token, "oidc-access-alice-rotated");
    assert_eq!(
        refreshed
            .principal
            .into_option()
            .expect("principal from userinfo")
            .external_subject,
        "oidc-sub-alice"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
