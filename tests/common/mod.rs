//! Shared loopback mock OIDC IdP backed by real RS256, ES256, and EdDSA keypairs.

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RSA_PKCS1_SHA256,
    RsaPublicKeyComponents,
};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router as AxumRouter};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::Uri;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use suyori_contracts::connectrpc::client::{ClientConfig, ServiceTransport};
use suyori_contracts::connectrpc::{ConnectRpcService, Protocol};
use suyori_contracts::suyori::plugin::v1::IdentityPluginServiceClient;
use suyori_plugin_identity_oidc::{OidcPluginConfig, TokenAuthMethod, build_router};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

/// Real cryptographic signing keypair paired with its public JWK representation.
#[derive(Clone)]
pub struct TestSigningKey {
    pub kid: String,
    pub alg_name: &'static str,
    pub jwk: Value,
    kind: TestKeyKind,
}

#[derive(Clone)]
enum TestKeyKind {
    Rsa256(Arc<RsaKeyPair>),
    Es256(Arc<Vec<u8>>),
    EdDsa(Arc<Vec<u8>>),
}

impl TestSigningKey {
    pub fn generate_rs256(kid: &str) -> Self {
        let kp = RsaKeyPair::generate(KeySize::Rsa2048).expect("generate 2048-bit RSA keypair");
        let components = RsaPublicKeyComponents::<Vec<u8>>::from(kp.public_key());
        let jwk = json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": URL_SAFE_NO_PAD.encode(&components.n),
            "e": URL_SAFE_NO_PAD.encode(&components.e),
        });
        Self {
            kid: kid.to_owned(),
            alg_name: "RS256",
            jwk,
            kind: TestKeyKind::Rsa256(Arc::new(kp)),
        }
    }

    pub fn generate_es256(kid: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("generate P-256 ECDSA keypair");
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .expect("parse P-256 keypair");
        let pub_bytes = kp.public_key().as_ref();
        assert_eq!(pub_bytes[0], 0x04, "expected uncompressed EC point");
        let (x, y) = pub_bytes[1..].split_at(32);
        let jwk = json!({
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(x),
            "y": URL_SAFE_NO_PAD.encode(y),
        });
        Self {
            kid: kid.to_owned(),
            alg_name: "ES256",
            jwk,
            kind: TestKeyKind::Es256(Arc::new(pkcs8.as_ref().to_vec())),
        }
    }

    pub fn generate_eddsa(kid: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate Ed25519 keypair");
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse Ed25519 keypair");
        let pub_bytes = kp.public_key().as_ref();
        let jwk = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(pub_bytes),
        });
        Self {
            kid: kid.to_owned(),
            alg_name: "EdDSA",
            jwk,
            kind: TestKeyKind::EdDsa(Arc::new(pkcs8.as_ref().to_vec())),
        }
    }

    pub fn sign(&self, claims: &Value) -> String {
        match &self.kind {
            TestKeyKind::Rsa256(kp) => {
                let header_json = json!({
                    "alg": "RS256",
                    "typ": "JWT",
                    "kid": self.kid,
                });
                let header_b64 = URL_SAFE_NO_PAD
                    .encode(serde_json::to_vec(&header_json).expect("encode header"));
                let claims_b64 =
                    URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("encode claims"));
                let signing_input = format!("{header_b64}.{claims_b64}");
                let mut sig = vec![0u8; kp.public_modulus_len()];
                let rng = SystemRandom::new();
                kp.sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
                    .expect("RS256 sign");
                let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);
                format!("{signing_input}.{sig_b64}")
            }
            TestKeyKind::Es256(pkcs8) => {
                let mut header = Header::new(Algorithm::ES256);
                header.kid = Some(self.kid.clone());
                let key = EncodingKey::from_ec_der(pkcs8);
                encode(&header, claims, &key).expect("ES256 sign")
            }
            TestKeyKind::EdDsa(pkcs8) => {
                let mut header = Header::new(Algorithm::EdDSA);
                header.kid = Some(self.kid.clone());
                let key = EncodingKey::from_ed_der(pkcs8);
                encode(&header, claims, &key).expect("EdDSA sign")
            }
        }
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs()
}

pub fn unsigned_alg_none_jwt(claims: &Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("encode claims"));
    format!("{header}.{payload}.")
}

pub fn hs256_jwt(claims: &Value, secret: &[u8], kid: Option<&str>) -> String {
    let mut header = Header::new(Algorithm::HS256);
    header.kid = kid.map(ToOwned::to_owned);
    let key = EncodingKey::from_secret(secret).expect("HS256 key");
    encode(&header, claims, &key).expect("HS256 sign")
}

/// Mutable state backing the loopback mock OIDC IdP.
#[derive(Clone)]
pub struct MockIdpController {
    pub issuer: String,
    pub client_id: String,
    pub expected_client_secret: String,
    pub expected_auth_method: Arc<RwLock<TokenAuthMethod>>,
    pub jwks_keys: Arc<RwLock<Vec<Value>>>,
    pub active_key: Arc<RwLock<TestSigningKey>>,
    pub next_id_token_override: Arc<RwLock<Option<String>>>,
    pub omit_refresh_id_token: Arc<RwLock<bool>>,
    pub userinfo_sub_override: Arc<RwLock<Option<String>>>,
    pub next_nonce: Arc<RwLock<Option<String>>>,
    pub include_slow_down: Arc<RwLock<bool>>,
    pub device_polls: Arc<AtomicUsize>,
    pub jwks_fetches: Arc<AtomicUsize>,
    pub discovery_fetches: Arc<AtomicUsize>,
    pub token_basic_auth_seen: Arc<AtomicUsize>,
    pub token_post_auth_seen: Arc<AtomicUsize>,
}

impl MockIdpController {
    pub fn standard_claims(&self, sub: &str, nonce: Option<&str>) -> Value {
        let now = now_unix_secs();
        let mut obj = json!({
            "iss": self.issuer,
            "sub": sub,
            "aud": self.client_id,
            "iat": now,
            "exp": now + 3600,
            "preferred_username": "alice",
            "name": "Alice Example",
            "email": "alice@example.invalid",
            "groups": ["suyori_admins"]
        });
        if let (Some(n), Value::Object(map)) = (nonce, &mut obj) {
            map.insert("nonce".to_owned(), Value::String(n.to_owned()));
        }
        obj
    }

    pub async fn rotate_key(&self, new_key: TestSigningKey) {
        *self.jwks_keys.write().await = vec![new_key.jwk.clone()];
        *self.active_key.write().await = new_key;
    }

    pub async fn set_next_id_token(&self, jwt: String) {
        *self.next_id_token_override.write().await = Some(jwt);
    }

    pub async fn set_next_nonce(&self, nonce: Option<&str>) {
        *self.next_nonce.write().await = nonce.map(ToOwned::to_owned);
    }
}

pub async fn spawn_mock_idp(
    client_id: &str,
    expected_client_secret: &str,
    initial_key: TestSigningKey,
) -> (MockIdpController, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock IdP");
    let addr = listener.local_addr().expect("read local addr");
    let issuer = format!("http://{addr}");

    let controller = MockIdpController {
        issuer,
        client_id: client_id.to_owned(),
        expected_client_secret: expected_client_secret.to_owned(),
        expected_auth_method: Arc::new(RwLock::new(TokenAuthMethod::ClientSecretBasic)),
        jwks_keys: Arc::new(RwLock::new(vec![initial_key.jwk.clone()])),
        active_key: Arc::new(RwLock::new(initial_key)),
        next_id_token_override: Arc::new(RwLock::new(None)),
        omit_refresh_id_token: Arc::new(RwLock::new(false)),
        userinfo_sub_override: Arc::new(RwLock::new(None)),
        next_nonce: Arc::new(RwLock::new(None)),
        include_slow_down: Arc::new(RwLock::new(false)),
        device_polls: Arc::new(AtomicUsize::new(0)),
        jwks_fetches: Arc::new(AtomicUsize::new(0)),
        discovery_fetches: Arc::new(AtomicUsize::new(0)),
        token_basic_auth_seen: Arc::new(AtomicUsize::new(0)),
        token_post_auth_seen: Arc::new(AtomicUsize::new(0)),
    };

    let app = AxumRouter::new()
        .route("/.well-known/openid-configuration", get(mock_discovery))
        .route("/.well-known/jwks.json", get(mock_jwks))
        .route("/oauth/token", post(mock_token))
        .route("/oauth/device", post(mock_device))
        .route("/oauth/userinfo", get(mock_userinfo))
        .route("/oauth/introspect", post(mock_introspect))
        .with_state(controller.clone());

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (controller, handle)
}

async fn mock_discovery(State(state): State<MockIdpController>) -> Json<Value> {
    state.discovery_fetches.fetch_add(1, Ordering::SeqCst);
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

async fn mock_jwks(State(state): State<MockIdpController>) -> Json<Value> {
    state.jwks_fetches.fetch_add(1, Ordering::SeqCst);
    let keys = state.jwks_keys.read().await.clone();
    Json(json!({ "keys": keys }))
}

async fn verify_client_auth(
    state: &MockIdpController,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
) -> bool {
    let expected_method = *state.expected_auth_method.read().await;
    let encoded_id: String =
        url::form_urlencoded::byte_serialize(state.client_id.as_bytes()).collect();
    let encoded_secret: String =
        url::form_urlencoded::byte_serialize(state.expected_client_secret.as_bytes()).collect();
    let expected_basic = format!(
        "Basic {}",
        STANDARD.encode(format!("{encoded_id}:{encoded_secret}").as_bytes())
    );

    let auth_header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    match expected_method {
        TokenAuthMethod::ClientSecretBasic => {
            if auth_header.as_deref() == Some(expected_basic.as_str())
                && !form.contains_key("client_secret")
            {
                state.token_basic_auth_seen.fetch_add(1, Ordering::SeqCst);
                true
            } else {
                false
            }
        }
        TokenAuthMethod::ClientSecretPost => {
            if auth_header.is_none()
                && form.get("client_id").map(String::as_str) == Some(state.client_id.as_str())
                && form.get("client_secret").map(String::as_str)
                    == Some(state.expected_client_secret.as_str())
            {
                state.token_post_auth_seen.fetch_add(1, Ordering::SeqCst);
                true
            } else {
                false
            }
        }
    }
}

async fn mock_token(
    State(state): State<MockIdpController>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    if !verify_client_auth(&state, &headers, &form).await {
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
            let id_token =
                if let Some(override_jwt) = state.next_id_token_override.write().await.take() {
                    override_jwt
                } else {
                    let nonce = state.next_nonce.read().await.clone();
                    let claims = state.standard_claims("oidc-sub-alice", nonce.as_deref());
                    state.active_key.read().await.sign(&claims)
                };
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
        Some("refresh_token") => {
            if form.get("refresh_token").map(String::as_str) != Some("oidc-refresh-alice") {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_grant" })),
                );
            }
            if *state.omit_refresh_id_token.read().await {
                return (
                    StatusCode::OK,
                    Json(json!({
                        "access_token": "oidc-access-alice-rotated",
                        "refresh_token": "oidc-refresh-alice-rotated",
                        "expires_in": 7200
                    })),
                );
            }
            let id_token =
                if let Some(override_jwt) = state.next_id_token_override.write().await.take() {
                    override_jwt
                } else {
                    let claims = state.standard_claims("oidc-sub-alice", None);
                    state.active_key.read().await.sign(&claims)
                };
            (
                StatusCode::OK,
                Json(json!({
                    "access_token": "oidc-access-alice-rotated",
                    "refresh_token": "oidc-refresh-alice-rotated",
                    "id_token": id_token,
                    "expires_in": 7200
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
            let slow_down = *state.include_slow_down.read().await;
            if count == 0 {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "authorization_pending" })),
                );
            }
            if slow_down && count == 1 {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "slow_down" })),
                );
            }
            let now = now_unix_secs();
            let claims = json!({
                "iss": state.issuer,
                "sub": "oidc-sub-tv",
                "aud": state.client_id,
                "iat": now,
                "exp": now + 1800,
                "preferred_username": "livingroom",
                "name": "Living Room TV",
                "groups": ["suyori_users"]
            });
            let id_token = state.active_key.read().await.sign(&claims);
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
    State(state): State<MockIdpController>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    if !verify_client_auth(&state, &headers, &form).await {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_client" })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "device_code": "dev-code-1",
            "user_code": "ABCD-EFGH",
            "verification_uri": format!("{}/activate", state.issuer),
            "verification_uri_complete": format!("{}/activate?user_code=ABCD-EFGH", state.issuer),
            "expires_in": 600,
            "interval": 5
        })),
    )
}

async fn mock_userinfo(
    State(state): State<MockIdpController>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    let sub_override = state.userinfo_sub_override.read().await.clone();

    match auth {
        "Bearer oidc-access-alice" | "Bearer oidc-access-alice-rotated" => (
            StatusCode::OK,
            Json(json!({
                "sub": sub_override.unwrap_or_else(|| "oidc-sub-alice".to_owned()),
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
    State(state): State<MockIdpController>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    if !verify_client_auth(&state, &headers, &form).await {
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

pub fn identity_client(
    config: OidcPluginConfig,
) -> IdentityPluginServiceClient<ServiceTransport<ConnectRpcService>> {
    let router = build_router(config);
    let transport = ServiceTransport::new(ConnectRpcService::new(router));
    let base_uri: Uri = "http://localhost".parse().expect("valid synthetic URI");
    let client_cfg = ClientConfig::new(base_uri).with_protocol(Protocol::Connect);
    IdentityPluginServiceClient::new(transport, client_cfg)
}

pub fn write_temp_secret(name: &str, value: &str) -> (std::path::PathBuf, String) {
    let dir = std::env::temp_dir().join(format!(
        "suyori-oidc-test-{}-{}-{}",
        std::process::id(),
        name,
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("secret");
    std::fs::write(&path, format!("{value}\n")).expect("write temp secret");
    let uri = format!("file://{}", path.display());
    (dir, uri)
}
