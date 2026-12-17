//! OpenID Connect protocol client (Discovery, PKCE S256, Device Flow, UserInfo, Introspection).

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;
use suyori_contracts::buffa_types::google::protobuf::Timestamp;
use suyori_contracts::suyori::plugin::v1::IdentityPrincipal;
use thiserror::Error;
use url::Url;

use crate::config::OidcPluginConfig;

/// Cached OIDC Provider Metadata from `/.well-known/openid-configuration`.
#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscoveryMetadata {
    /// Canonical issuer identifier.
    pub issuer: String,
    /// OAuth 2.0 authorization endpoint URL.
    pub authorization_endpoint: String,
    /// OAuth 2.0 token endpoint URL.
    pub token_endpoint: String,
    /// Optional OIDC UserInfo endpoint URL.
    pub userinfo_endpoint: Option<String>,
    /// Optional RFC 8628 Device Authorization endpoint URL.
    pub device_authorization_endpoint: Option<String>,
    /// Optional RFC 7662 Token Introspection endpoint URL.
    pub introspection_endpoint: Option<String>,
    /// Optional JSON Web Key Set URI.
    pub jwks_uri: Option<String>,
}

/// OAuth 2.0 / OIDC token endpoint JSON response.
#[derive(Debug, Clone, Deserialize)]
pub struct TokenEndpointResponse {
    /// Issued bearer access token.
    pub access_token: String,
    /// Optional refresh token.
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Optional OIDC ID token JWT.
    #[serde(default)]
    pub id_token: Option<String>,
    /// Optional token lifetime in seconds.
    #[serde(default)]
    pub expires_in: Option<u64>,
}

/// OAuth 2.0 error body returned by token endpoints (including RFC 8628 device polling errors).
#[derive(Debug, Clone, Deserialize)]
pub struct OAuthErrorResponse {
    /// Standard OAuth2 error code (e.g., `authorization_pending`, `slow_down`, `expired_token`).
    pub error: String,
    /// Optional human-readable error description.
    #[serde(default)]
    pub error_description: Option<String>,
}

/// RFC 8628 device authorization endpoint JSON response.
#[derive(Debug, Clone, Deserialize)]
pub struct DeviceAuthorizationResponse {
    /// Device verification code.
    pub device_code: String,
    /// End-user verification code.
    pub user_code: String,
    /// End-user verification URI.
    pub verification_uri: String,
    /// Optional verification URI embedding the user code.
    #[serde(default)]
    pub verification_uri_complete: Option<String>,
    /// Lifetime in seconds of the `device_code` and `user_code`.
    pub expires_in: u32,
    /// Minimum polling interval in seconds (defaults to 5 per RFC 8628).
    #[serde(default)]
    pub interval: Option<u32>,
}

/// Errors raised during OIDC protocol interactions.
#[derive(Debug, Error)]
pub enum OidcError {
    /// Caller supplied invalid input parameters.
    #[error("invalid OIDC request parameter: {0}")]
    InvalidArgument(String),

    /// Requested OIDC capability is not supported by the provider discovery metadata.
    #[error("OIDC provider does not support capability: {0}")]
    Unsupported(String),

    /// Upstream HTTP or TLS failure.
    #[error("OIDC HTTP request failed: {0}")]
    Http(String),

    /// Provider rejected credentials or authorization grant.
    #[error("OIDC authentication failed: {0}")]
    Unauthorized(String),

    /// Provider returned malformed JSON or missing required OIDC claims.
    #[error("invalid OIDC response: {0}")]
    InvalidResponse(String),
}

/// Outcome of polling an RFC 8628 device authorization token endpoint.
#[derive(Debug, Clone)]
pub enum DevicePollOutcome {
    /// End-user has not completed authorization yet (`authorization_pending` or `slow_down`).
    Pending,
    /// End-user denied authorization or device code expired.
    Denied,
    /// Authorization succeeded and tokens were issued.
    Authorized(TokenEndpointResponse),
}

/// Fetch OIDC discovery metadata from `{issuer_url}/.well-known/openid-configuration`.
pub async fn fetch_discovery(
    client: &reqwest::Client,
    issuer_url: &str,
) -> Result<OidcDiscoveryMetadata, OidcError> {
    let discovery_url = format!(
        "{}/.well-known/openid-configuration",
        issuer_url.trim_end_matches('/')
    );
    let response = client
        .get(&discovery_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|err| OidcError::Http(format!("discovery request failed: {err}")))?;

    if !response.status().is_success() {
        return Err(OidcError::Http(format!(
            "discovery endpoint returned HTTP {}",
            response.status().as_u16()
        )));
    }

    let metadata: OidcDiscoveryMetadata = response
        .json()
        .await
        .map_err(|err| OidcError::InvalidResponse(format!("invalid discovery JSON: {err}")))?;

    if metadata.authorization_endpoint.trim().is_empty()
        || metadata.token_endpoint.trim().is_empty()
    {
        return Err(OidcError::InvalidResponse(
            "discovery document missing authorization_endpoint or token_endpoint".into(),
        ));
    }

    Ok(metadata)
}

/// Construct a PKCE S256 OIDC authorization URL from discovery metadata.
pub fn build_authorization_url(
    discovery: &OidcDiscoveryMetadata,
    config: &OidcPluginConfig,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    scopes: &[String],
) -> Result<String, OidcError> {
    if redirect_uri.trim().is_empty() {
        return Err(OidcError::InvalidArgument(
            "redirect_uri must not be empty".into(),
        ));
    }

    let mut url = Url::parse(&discovery.authorization_endpoint).map_err(|err| {
        OidcError::InvalidResponse(format!("invalid authorization_endpoint URL: {err}"))
    })?;

    let scope_value = if scopes.is_empty() {
        config.default_scopes.join(" ")
    } else {
        scopes.join(" ")
    };

    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("response_type", "code");
        pairs.append_pair("client_id", &config.client_id);
        pairs.append_pair("redirect_uri", redirect_uri);
        if !scope_value.is_empty() {
            pairs.append_pair("scope", &scope_value);
        }
        if !state.is_empty() {
            pairs.append_pair("state", state);
        }
        if !code_challenge.is_empty() {
            let method = if code_challenge_method.trim().is_empty() {
                "S256"
            } else {
                code_challenge_method
            };
            pairs.append_pair("code_challenge", code_challenge);
            pairs.append_pair("code_challenge_method", method);
        }
    }

    Ok(url.into())
}

/// Exchange an authorization code + PKCE `code_verifier` at the OIDC token endpoint.
pub async fn exchange_authorization_code(
    client: &reqwest::Client,
    discovery: &OidcDiscoveryMetadata,
    config: &OidcPluginConfig,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<TokenEndpointResponse, OidcError> {
    if code.trim().is_empty() {
        return Err(OidcError::InvalidArgument("code must not be empty".into()));
    }
    if redirect_uri.trim().is_empty() {
        return Err(OidcError::InvalidArgument(
            "redirect_uri must not be empty".into(),
        ));
    }

    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", config.client_id.as_str()),
    ];
    if !code_verifier.is_empty() {
        form.push(("code_verifier", code_verifier));
    }
    if let Some(secret) = &config.client_secret {
        form.push(("client_secret", secret.expose()));
    }

    let response = client
        .post(&discovery.token_endpoint)
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|err| OidcError::Http(format!("token exchange failed: {err}")))?;

    let status = response.status();
    if !status.is_success() {
        let detail = response
            .json::<OAuthErrorResponse>()
            .await
            .map(|e| format!("{}: {}", e.error, e.error_description.unwrap_or_default()))
            .unwrap_or_else(|_| format!("HTTP {}", status.as_u16()));
        return Err(OidcError::Unauthorized(detail));
    }

    response
        .json::<TokenEndpointResponse>()
        .await
        .map_err(|err| OidcError::InvalidResponse(format!("invalid token response JSON: {err}")))
}

/// Initiate an RFC 8628 Device Authorization Grant at the provider's device endpoint.
pub async fn start_device_flow(
    client: &reqwest::Client,
    discovery: &OidcDiscoveryMetadata,
    config: &OidcPluginConfig,
    scopes: &[String],
) -> Result<DeviceAuthorizationResponse, OidcError> {
    let endpoint = discovery
        .device_authorization_endpoint
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            OidcError::Unsupported(
                "provider does not advertise device_authorization_endpoint".into(),
            )
        })?;

    let scope_value = if scopes.is_empty() {
        config.default_scopes.join(" ")
    } else {
        scopes.join(" ")
    };

    let mut form: Vec<(&str, &str)> = vec![("client_id", config.client_id.as_str())];
    if !scope_value.is_empty() {
        form.push(("scope", scope_value.as_str()));
    }
    if let Some(secret) = &config.client_secret {
        form.push(("client_secret", secret.expose()));
    }

    let response = client
        .post(endpoint)
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|err| OidcError::Http(format!("device authorization request failed: {err}")))?;

    if !response.status().is_success() {
        return Err(OidcError::Http(format!(
            "device authorization endpoint returned HTTP {}",
            response.status().as_u16()
        )));
    }

    response
        .json::<DeviceAuthorizationResponse>()
        .await
        .map_err(|err| {
            OidcError::InvalidResponse(format!("invalid device authorization response JSON: {err}"))
        })
}

/// Poll the OIDC token endpoint for RFC 8628 device authorization completion.
pub async fn poll_device_flow(
    client: &reqwest::Client,
    discovery: &OidcDiscoveryMetadata,
    config: &OidcPluginConfig,
    device_code: &str,
) -> Result<DevicePollOutcome, OidcError> {
    if device_code.trim().is_empty() {
        return Err(OidcError::InvalidArgument(
            "device_code must not be empty".into(),
        ));
    }

    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("device_code", device_code),
        ("client_id", config.client_id.as_str()),
    ];
    if let Some(secret) = &config.client_secret {
        form.push(("client_secret", secret.expose()));
    }

    let response = client
        .post(&discovery.token_endpoint)
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|err| OidcError::Http(format!("device poll failed: {err}")))?;

    let status = response.status();
    if status.is_success() {
        let token = response
            .json::<TokenEndpointResponse>()
            .await
            .map_err(|err| OidcError::InvalidResponse(format!("invalid token JSON: {err}")))?;
        return Ok(DevicePollOutcome::Authorized(token));
    }

    if status.as_u16() == 400
        && let Ok(err_body) = response.json::<OAuthErrorResponse>().await
    {
        return match err_body.error.as_str() {
            "authorization_pending" | "slow_down" => Ok(DevicePollOutcome::Pending),
            "access_denied" | "expired_token" => Ok(DevicePollOutcome::Denied),
            other => Err(OidcError::Unauthorized(format!(
                "device poll error `{other}`"
            ))),
        };
    }

    Err(OidcError::Http(format!(
        "device poll endpoint returned HTTP {}",
        status.as_u16()
    )))
}

/// Fetch claims from the OIDC `/userinfo` endpoint using an access token.
pub async fn fetch_userinfo(
    client: &reqwest::Client,
    userinfo_endpoint: &str,
    access_token: &str,
) -> Result<Option<serde_json::Map<String, Value>>, OidcError> {
    let response = client
        .get(userinfo_endpoint)
        .bearer_auth(access_token)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|err| OidcError::Http(format!("userinfo request failed: {err}")))?;

    let status = response.status();
    if status.as_u16() == 401 || status.as_u16() == 403 {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(OidcError::Http(format!(
            "userinfo endpoint returned HTTP {}",
            status.as_u16()
        )));
    }

    let body: Value = response
        .json()
        .await
        .map_err(|err| OidcError::InvalidResponse(format!("invalid userinfo JSON: {err}")))?;

    match body {
        Value::Object(map) => Ok(Some(map)),
        _ => Err(OidcError::InvalidResponse(
            "userinfo response was not a JSON object".into(),
        )),
    }
}

/// Validate a bearer token at the provider's RFC 7662 token introspection endpoint.
pub async fn introspect_token(
    client: &reqwest::Client,
    introspection_endpoint: &str,
    config: &OidcPluginConfig,
    bearer_token: &str,
) -> Result<Option<serde_json::Map<String, Value>>, OidcError> {
    let mut form: Vec<(&str, &str)> = vec![
        ("token", bearer_token),
        ("client_id", config.client_id.as_str()),
    ];
    if let Some(secret) = &config.client_secret {
        form.push(("client_secret", secret.expose()));
    }

    let response = client
        .post(introspection_endpoint)
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|err| OidcError::Http(format!("introspection request failed: {err}")))?;

    if response.status().as_u16() == 401 || response.status().as_u16() == 403 {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(OidcError::Http(format!(
            "introspection endpoint returned HTTP {}",
            response.status().as_u16()
        )));
    }

    let body: Value = response
        .json()
        .await
        .map_err(|err| OidcError::InvalidResponse(format!("invalid introspection JSON: {err}")))?;

    let Value::Object(map) = body else {
        return Err(OidcError::InvalidResponse(
            "introspection response was not a JSON object".into(),
        ));
    };

    let active = map.get("active").and_then(Value::as_bool).unwrap_or(false);
    if !active {
        return Ok(None);
    }

    Ok(Some(map))
}

/// Decode the JSON payload claims from a JWT (`header.payload.signature`).
pub fn decode_jwt_payload(jwt: &str) -> Result<serde_json::Map<String, Value>, OidcError> {
    let mut parts = jwt.split('.');
    let _header = parts
        .next()
        .ok_or_else(|| OidcError::InvalidResponse("malformed JWT: missing header".into()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| OidcError::InvalidResponse("malformed JWT: missing payload".into()))?;
    let _sig = parts
        .next()
        .ok_or_else(|| OidcError::InvalidResponse("malformed JWT: missing signature".into()))?;

    let raw = URL_SAFE_NO_PAD.decode(payload_b64).map_err(|err| {
        OidcError::InvalidResponse(format!("invalid base64url JWT payload: {err}"))
    })?;
    let value: Value = serde_json::from_slice(&raw)
        .map_err(|err| OidcError::InvalidResponse(format!("invalid JSON JWT payload: {err}")))?;

    match value {
        Value::Object(map) => Ok(map),
        _ => Err(OidcError::InvalidResponse(
            "JWT payload is not a JSON object".into(),
        )),
    }
}

/// Resolve an [`IdentityPrincipal`] from a token endpoint response using `/userinfo` and/or `id_token` claims.
pub async fn resolve_principal_from_token_response(
    client: &reqwest::Client,
    discovery: &OidcDiscoveryMetadata,
    config: &OidcPluginConfig,
    token_resp: &TokenEndpointResponse,
) -> Result<IdentityPrincipal, OidcError> {
    let mut merged = serde_json::Map::new();

    if let Some(id_token) = &token_resp.id_token {
        let id_claims = decode_jwt_payload(id_token)?;
        if let Some(iss) = id_claims.get("iss").and_then(Value::as_str)
            && iss.trim_end_matches('/') != discovery.issuer.trim_end_matches('/')
        {
            return Err(OidcError::Unauthorized(format!(
                "id_token issuer `{iss}` does not match discovery issuer `{}`",
                discovery.issuer
            )));
        }
        merged.extend(id_claims);
    }

    if let Some(userinfo_url) = discovery
        .userinfo_endpoint
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        && let Some(userinfo_claims) =
            fetch_userinfo(client, userinfo_url, &token_resp.access_token).await?
    {
        merged.extend(userinfo_claims);
    }

    principal_from_claims(&merged, &config.groups_claim)
}

/// Map OIDC JSON claims into a canonical [`IdentityPrincipal`].
pub fn principal_from_claims(
    claims: &serde_json::Map<String, Value>,
    groups_claim: &str,
) -> Result<IdentityPrincipal, OidcError> {
    let external_subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OidcError::InvalidResponse("OIDC claims missing required `sub`".into()))?
        .to_owned();

    let email = claims
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let username = claims
        .get("preferred_username")
        .and_then(Value::as_str)
        .or_else(|| claims.get("username").and_then(Value::as_str))
        .or_else(|| claims.get("nickname").and_then(Value::as_str))
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| (!email.is_empty()).then(|| email.clone()))
        .unwrap_or_else(|| external_subject.clone());

    let display_name = claims
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| username.clone());

    let active = claims
        .get("active")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let mut groups: Vec<String> = Vec::new();
    if let Some(raw_groups) = claims.get(groups_claim) {
        match raw_groups {
            Value::Array(items) => {
                for item in items {
                    if let Some(group) = item.as_str().map(str::trim).filter(|g| !g.is_empty())
                        && !groups.iter().any(|existing| existing == group)
                    {
                        groups.push(group.to_owned());
                    }
                }
            }
            Value::String(single) => {
                let trimmed = single.trim();
                if !trimmed.is_empty() {
                    groups.push(trimmed.to_owned());
                }
            }
            _ => {}
        }
    }

    let mut flat_claims: HashMap<String, String> = HashMap::new();
    for (key, value) in claims {
        match value {
            Value::String(s) => {
                flat_claims.insert(key.clone(), s.clone());
            }
            Value::Bool(b) => {
                flat_claims.insert(key.clone(), b.to_string());
            }
            Value::Number(n) => {
                flat_claims.insert(key.clone(), n.to_string());
            }
            _ => {}
        }
    }

    Ok(IdentityPrincipal {
        external_subject,
        username,
        display_name,
        email,
        active,
        groups,
        claims: flat_claims.into_iter().collect(),
        ..Default::default()
    })
}

/// Convert an `expires_in` delta (seconds from now) into an optional Protobuf `Timestamp`.
pub fn expires_at_from_delta(expires_in_seconds: Option<u64>) -> Option<Timestamp> {
    let delta = expires_in_seconds?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let exp_secs = now_secs.saturating_add(delta);
    Some(Timestamp {
        seconds: i64::try_from(exp_secs).unwrap_or(i64::MAX),
        nanos: 0,
        ..Default::default()
    })
}

/// Extract a Protobuf `Timestamp` from a numeric Unix `exp` claim if present.
pub fn expires_at_from_claims(claims: &serde_json::Map<String, Value>) -> Option<Timestamp> {
    claims
        .get("exp")
        .and_then(Value::as_i64)
        .map(|seconds| Timestamp {
            seconds,
            nanos: 0,
            ..Default::default()
        })
}
