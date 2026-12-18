//! OpenID Connect protocol client (Discovery, PKCE S256, Refresh, Device Flow, UserInfo, Introspection).

mod types;
mod userinfo;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use url::Url;

use crate::config::{OidcPluginConfig, TokenAuthMethod};

pub use self::types::{
    DeviceAuthorizationResponse, DevicePollOutcome, OAuthErrorResponse, OidcDiscoveryMetadata,
    OidcError, TokenEndpointResponse,
};
pub use self::userinfo::{fetch_userinfo, introspect_token, resolve_principal_from_token_response};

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
#[allow(clippy::too_many_arguments)]
pub fn build_authorization_url(
    discovery: &OidcDiscoveryMetadata,
    config: &OidcPluginConfig,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    scopes: &[String],
    nonce: &str,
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
        if !nonce.trim().is_empty() {
            pairs.append_pair("nonce", nonce.trim());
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
    ];
    if !code_verifier.is_empty() {
        form.push(("code_verifier", code_verifier));
    }

    post_token_endpoint(
        client,
        &discovery.token_endpoint,
        config,
        form,
        "token exchange",
    )
    .await
}

/// Exchange a refresh token for a fresh token set at the OIDC token endpoint.
pub async fn refresh_access_token(
    client: &reqwest::Client,
    discovery: &OidcDiscoveryMetadata,
    config: &OidcPluginConfig,
    refresh_token: &str,
) -> Result<TokenEndpointResponse, OidcError> {
    if refresh_token.trim().is_empty() {
        return Err(OidcError::InvalidArgument(
            "refresh_token must not be empty".into(),
        ));
    }

    let form: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];

    post_token_endpoint(
        client,
        &discovery.token_endpoint,
        config,
        form,
        "token refresh",
    )
    .await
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

    let mut form: Vec<(&str, &str)> = Vec::new();
    if !scope_value.is_empty() {
        form.push(("scope", scope_value.as_str()));
    }

    let builder = apply_client_auth(
        client
            .post(endpoint)
            .header(reqwest::header::ACCEPT, "application/json"),
        &mut form,
        config,
    );

    let response =
        builder.form(&form).send().await.map_err(|err| {
            OidcError::Http(format!("device authorization request failed: {err}"))
        })?;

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
    ];

    let builder = apply_client_auth(
        client
            .post(&discovery.token_endpoint)
            .header(reqwest::header::ACCEPT, "application/json"),
        &mut form,
        config,
    );

    let response = builder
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
            "authorization_pending" => Ok(DevicePollOutcome::Pending),
            "slow_down" => Ok(DevicePollOutcome::SlowDown),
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

async fn post_token_endpoint(
    client: &reqwest::Client,
    token_endpoint: &str,
    config: &OidcPluginConfig,
    mut form: Vec<(&str, &str)>,
    operation: &str,
) -> Result<TokenEndpointResponse, OidcError> {
    let builder = apply_client_auth(
        client
            .post(token_endpoint)
            .header(reqwest::header::ACCEPT, "application/json"),
        &mut form,
        config,
    );

    let response = builder
        .form(&form)
        .send()
        .await
        .map_err(|err| OidcError::Http(format!("{operation} failed: {err}")))?;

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

pub(super) fn apply_client_auth<'a>(
    builder: reqwest::RequestBuilder,
    form: &mut Vec<(&'a str, &'a str)>,
    config: &'a OidcPluginConfig,
) -> reqwest::RequestBuilder {
    match (&config.client_secret, config.token_auth_method) {
        (Some(secret), TokenAuthMethod::ClientSecretBasic) => {
            let encoded = encode_basic_client_auth(&config.client_id, secret.expose());
            builder.header(reqwest::header::AUTHORIZATION, format!("Basic {encoded}"))
        }
        (Some(secret), TokenAuthMethod::ClientSecretPost) => {
            form.push(("client_id", config.client_id.as_str()));
            form.push(("client_secret", secret.expose()));
            builder
        }
        (None, _) => {
            form.push(("client_id", config.client_id.as_str()));
            builder
        }
    }
}

fn encode_basic_client_auth(client_id: &str, client_secret: &str) -> String {
    let encoded_id: String = url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
    let encoded_secret: String =
        url::form_urlencoded::byte_serialize(client_secret.as_bytes()).collect();
    let credentials = format!("{encoded_id}:{encoded_secret}");
    STANDARD.encode(credentials.as_bytes())
}
