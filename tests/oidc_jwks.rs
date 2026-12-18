//! Cryptographic JWKS verification, key rotation, conformance, and `/healthz` tests.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use suyori_contracts::connectrpc::ErrorCode;
use suyori_contracts::suyori::plugin::v1::{
    CompleteAuthorizationRequest, ValidateCredentialRequest,
};
use suyori_plugin_identity_oidc::{OidcPluginConfig, build_axum_router, build_router};
use suyori_plugin_sdk::bind_axum;
use suyori_plugin_sdk::conformance::assert_plugin_conformance;

use common::{
    TestSigningKey, hs256_jwt, identity_client, now_unix_secs, spawn_mock_idp,
    unsigned_alg_none_jwt, write_temp_secret,
};

#[tokio::test]
async fn plugin_conformance_and_axum_healthz_pass_against_mock_idp() {
    let key = TestSigningKey::generate_rs256("rsa-conformance");
    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", key).await;
    let (dir, secret_uri) = write_temp_secret("conformance", "mock-client-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read client secret file");

    // 1. Full SDK conformance (including GetIdentityCapabilities)
    assert_plugin_conformance(build_router(config.clone()))
        .await
        .expect("plugin conformance must pass");

    // 2. Axum router + /healthz probe over loopback TCP
    let axum_router = build_axum_router(config);
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let bound = bind_axum(addr, axum_router).await.expect("bind axum");
    let bound_addr = bound.local_addr();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        let _ = bound
            .serve_until(async move {
                let _ = rx.await;
            })
            .await;
    });

    let tls = suyori_plugin_sdk::default_tls_client_config().expect("default tls config");
    let http = reqwest::Client::builder()
        .use_preconfigured_tls((*tls).clone())
        .build()
        .expect("build test http client");
    let resp = http
        .get(format!("http://{bound_addr}/healthz"))
        .send()
        .await
        .expect("GET /healthz");
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.expect("healthz JSON");
    assert_eq!(body["state"], "healthy");
    assert_eq!(body["details"]["jwks_configured"], "true");

    let _ = tx.send(());
    let _ = srv_handle.await;
    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn valid_rs256_es256_and_eddsa_id_tokens_pass_jwks_verification() {
    let rsa_key = TestSigningKey::generate_rs256("key-rsa");
    let ec_key = TestSigningKey::generate_es256("key-ec");
    let ed_key = TestSigningKey::generate_eddsa("key-ed");

    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", rsa_key.clone()).await;
    *idp.jwks_keys.write().await =
        vec![rsa_key.jwk.clone(), ec_key.jwk.clone(), ed_key.jwk.clone()];
    let (dir, secret_uri) = write_temp_secret("algs", "mock-client-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read secret");
    let client = identity_client(config);

    for (label, key) in [("RS256", rsa_key), ("ES256", ec_key), ("EdDSA", ed_key)] {
        let nonce = format!("nonce-{label}");
        let claims = idp.standard_claims("oidc-sub-alice", Some(&nonce));
        idp.set_next_id_token(key.sign(&claims)).await;

        let resp = client
            .complete_authorization(CompleteAuthorizationRequest {
                code: "auth-code-ok".into(),
                redirect_uri: "https://suyori.example.invalid/callback".into(),
                code_verifier: "pkce-verifier-ok".into(),
                expected_nonce: nonce,
                ..Default::default()
            })
            .await
            .unwrap_or_else(|e| panic!("{label} verification failed: {e}"))
            .into_view()
            .to_owned_message();
        let principal = resp.principal.into_option().expect("principal present");
        assert_eq!(principal.external_subject, "oidc-sub-alice");
    }

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn forged_signature_is_rejected_as_unauthenticated() {
    let provider_key = TestSigningKey::generate_rs256("rsa-legit");
    let attacker_key = TestSigningKey::generate_rs256("rsa-legit"); // same kid, DIFFERENT private key!
    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", provider_key).await;
    let (dir, secret_uri) = write_temp_secret("forged", "mock-client-val");

    let forged_jwt = attacker_key.sign(&idp.standard_claims("oidc-sub-alice", None));
    idp.set_next_id_token(forged_jwt).await;

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read secret");
    let client = identity_client(config);

    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect_err("forged JWT must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn unsigned_alg_none_and_symmetric_hs256_jwts_are_rejected_as_unauthenticated() {
    let provider_key = TestSigningKey::generate_rs256("rsa-1");
    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", provider_key).await;
    let (dir, secret_uri) = write_temp_secret("alg-none", "mock-client-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read secret");
    let client = identity_client(config);

    // 1. alg: "none"
    let claims = idp.standard_claims("oidc-sub-alice", None);
    idp.set_next_id_token(unsigned_alg_none_jwt(&claims)).await;
    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect_err("alg:none JWT must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    // 2. HS256 symmetric token (even if kid matches RSA key!)
    let sym_jwt = hs256_jwt(&claims, b"attacker-secret", Some("rsa-1"));
    idp.set_next_id_token(sym_jwt).await;
    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect_err("HS256 JWT must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn expired_exp_and_future_nbf_jwts_are_rejected_as_unauthenticated() {
    let provider_key = TestSigningKey::generate_rs256("rsa-time");
    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", provider_key.clone()).await;
    let (dir, secret_uri) = write_temp_secret("time", "mock-client-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read secret");
    let client = identity_client(config);
    let now = now_unix_secs();

    // 1. Expired beyond 30s skew
    let expired = provider_key.sign(&json!({
        "iss": idp.issuer,
        "sub": "oidc-sub-alice",
        "aud": "suyori-web",
        "exp": now - 120,
    }));
    idp.set_next_id_token(expired).await;
    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect_err("expired JWT must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    // 2. Future nbf beyond 30s skew
    let immature = provider_key.sign(&json!({
        "iss": idp.issuer,
        "sub": "oidc-sub-alice",
        "aud": "suyori-web",
        "nbf": now + 120,
        "exp": now + 3600,
    }));
    idp.set_next_id_token(immature).await;
    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect_err("future nbf JWT must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn wrong_issuer_wrong_aud_and_multi_aud_azp_are_enforced() {
    let provider_key = TestSigningKey::generate_rs256("rsa-aud");
    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", provider_key.clone()).await;
    let (dir, secret_uri) = write_temp_secret("aud", "mock-client-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read secret");
    let client = identity_client(config);
    let now = now_unix_secs();

    // 1. Wrong issuer
    let wrong_iss = provider_key.sign(&json!({
        "iss": "https://evil-issuer.example.invalid",
        "sub": "oidc-sub-alice",
        "aud": "suyori-web",
        "exp": now + 3600,
    }));
    idp.set_next_id_token(wrong_iss).await;
    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect_err("wrong iss must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    // 2. Wrong aud
    let wrong_aud = provider_key.sign(&json!({
        "iss": idp.issuer,
        "sub": "oidc-sub-alice",
        "aud": "some-other-client",
        "exp": now + 3600,
    }));
    idp.set_next_id_token(wrong_aud).await;
    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect_err("wrong aud must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    // 3. Multi-valued aud WITHOUT azp -> rejected
    let multi_aud_no_azp = provider_key.sign(&json!({
        "iss": idp.issuer,
        "sub": "oidc-sub-alice",
        "aud": ["suyori-web", "another-service"],
        "exp": now + 3600,
    }));
    idp.set_next_id_token(multi_aud_no_azp).await;
    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect_err("multi-aud without azp must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    // 4. Multi-valued aud WITH matching azp -> accepted
    let multi_aud_ok = provider_key.sign(&json!({
        "iss": idp.issuer,
        "sub": "oidc-sub-alice",
        "aud": ["suyori-web", "another-service"],
        "azp": "suyori-web",
        "exp": now + 3600,
    }));
    idp.set_next_id_token(multi_aud_ok).await;
    let ok = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect("multi-aud with matching azp must succeed")
        .into_view()
        .to_owned_message();
    assert_eq!(
        ok.principal
            .into_option()
            .expect("principal")
            .external_subject,
        "oidc-sub-alice"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mismatched_and_missing_nonce_are_rejected_as_unauthenticated() {
    let provider_key = TestSigningKey::generate_rs256("rsa-nonce");
    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", provider_key.clone()).await;
    let (dir, secret_uri) = write_temp_secret("nonce", "mock-client-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read secret");
    let client = identity_client(config);

    // 1. Mismatched nonce
    idp.set_next_nonce(Some("wrong-nonce")).await;
    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            expected_nonce: "expected-nonce-123".into(),
            ..Default::default()
        })
        .await
        .expect_err("mismatched nonce must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    // 2. Missing nonce when expected_nonce provided
    idp.set_next_nonce(None).await;
    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            expected_nonce: "expected-nonce-123".into(),
            ..Default::default()
        })
        .await
        .expect_err("missing nonce must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn key_rotation_triggers_single_jwks_refresh_and_unknown_kid_fails() {
    let key_v1 = TestSigningKey::generate_rs256("rsa-v1");
    let key_v2 = TestSigningKey::generate_rs256("rsa-v2");
    let unknown_key = TestSigningKey::generate_rs256("rsa-unknown");

    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", key_v1).await;
    let (dir, secret_uri) = write_temp_secret("rotation", "mock-client-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read secret");
    let client = identity_client(config);

    // 1. Initial call fetches JWKS once and caches key_v1
    let first = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect("v1 key succeeds")
        .into_view()
        .to_owned_message();
    assert_eq!(
        first
            .principal
            .into_option()
            .expect("principal")
            .external_subject,
        "oidc-sub-alice"
    );
    assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 1);

    // 2. Second call uses cached JWKS (no additional fetch)
    client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect("cached v1 key succeeds");
    assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 1);

    // 3. Rotate IdP signing key to rsa-v2 -> triggers 1 forced JWKS refresh and succeeds!
    idp.rotate_key(key_v2).await;
    let rotated = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect("rotated v2 key succeeds after refresh")
        .into_view()
        .to_owned_message();
    assert_eq!(
        rotated
            .principal
            .into_option()
            .expect("principal")
            .external_subject,
        "oidc-sub-alice"
    );
    assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 2);

    // 4. Unknown kid triggers 1 refresh then fails with Unauthenticated
    let bad_jwt = unknown_key.sign(&idp.standard_claims("oidc-sub-alice", None));
    idp.set_next_id_token(bad_jwt).await;
    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect_err("unknown kid must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);
    assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 3);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn validate_credential_verifies_jwt_via_jwks_and_opaque_via_introspection() {
    let provider_key = TestSigningKey::generate_eddsa("ed-cred");
    let attacker_key = TestSigningKey::generate_eddsa("ed-cred");
    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", provider_key.clone()).await;
    let (dir, secret_uri) = write_temp_secret("validate-cred", "mock-client-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read secret");
    let client = identity_client(config);

    // 1. Valid EdDSA bearer JWT verified cryptographically via JWKS
    let claims = idp.standard_claims("oidc-sub-alice", None);
    let valid_jwt = provider_key.sign(&claims);
    let jwt_res = client
        .validate_credential(ValidateCredentialRequest {
            bearer_token: valid_jwt,
            ..Default::default()
        })
        .await
        .expect("validate signed JWT")
        .into_view()
        .to_owned_message();
    assert!(jwt_res.valid);
    assert!(jwt_res.expires_at.is_set());
    assert_eq!(
        jwt_res
            .principal
            .into_option()
            .expect("principal")
            .external_subject,
        "oidc-sub-alice"
    );

    // 2. Forged JWT -> valid=false (never decoded unverified)
    let forged = attacker_key.sign(&claims);
    let forged_res = client
        .validate_credential(ValidateCredentialRequest {
            bearer_token: forged,
            ..Default::default()
        })
        .await
        .expect("validate forged JWT")
        .into_view()
        .to_owned_message();
    assert!(!forged_res.valid);

    // 3. Unsigned alg:none JWT -> valid=false
    let none_res = client
        .validate_credential(ValidateCredentialRequest {
            bearer_token: unsigned_alg_none_jwt(&claims),
            ..Default::default()
        })
        .await
        .expect("validate alg:none JWT")
        .into_view()
        .to_owned_message();
    assert!(!none_res.valid);

    // 4. Valid opaque access token -> validated via RFC 7662 introspection + /userinfo
    let opaque_ok = client
        .validate_credential(ValidateCredentialRequest {
            bearer_token: "oidc-access-alice".into(),
            ..Default::default()
        })
        .await
        .expect("validate opaque token")
        .into_view()
        .to_owned_message();
    assert!(opaque_ok.valid);
    assert_eq!(
        opaque_ok.expires_at.into_option().expect("exp").seconds,
        1_900_000_000
    );

    // 5. Revoked opaque token -> valid=false
    let opaque_revoked = client
        .validate_credential(ValidateCredentialRequest {
            bearer_token: "revoked-token".into(),
            ..Default::default()
        })
        .await
        .expect("validate revoked opaque token")
        .into_view()
        .to_owned_message();
    assert!(!opaque_revoked.valid);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn malformed_jwt_and_userinfo_subject_mismatch_are_rejected() {
    let provider_key = TestSigningKey::generate_rs256("rsa-edge");
    let (idp, handle) = spawn_mock_idp("suyori-web", "mock-client-val", provider_key).await;
    let (dir, secret_uri) = write_temp_secret("edge", "mock-client-val");

    let config = OidcPluginConfig::new(&idp.issuer, "suyori-web")
        .with_client_secret_file(&secret_uri)
        .expect("read secret");
    let client = identity_client(config);

    // 1. Malformed non-3-segment JWT -> Unauthenticated
    idp.set_next_id_token("not-a-valid-jwt".into()).await;
    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect_err("malformed id_token must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    // 2. Subject confusion: valid id_token sub != /userinfo sub -> Unauthenticated
    *idp.userinfo_sub_override.write().await = Some("oidc-sub-impostor".into());
    let err = client
        .complete_authorization(CompleteAuthorizationRequest {
            code: "auth-code-ok".into(),
            redirect_uri: "https://suyori.example.invalid/callback".into(),
            code_verifier: "pkce-verifier-ok".into(),
            ..Default::default()
        })
        .await
        .expect_err("userinfo sub mismatch must be rejected");
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
