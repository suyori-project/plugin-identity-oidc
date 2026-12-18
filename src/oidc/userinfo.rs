//! OIDC `/userinfo`, RFC 7662 token introspection, and verified principal resolution.

use serde_json::Value;
use suyori_contracts::buffa_types::google::protobuf::Timestamp;
use suyori_contracts::suyori::plugin::v1::IdentityPrincipal;

use crate::claims::{expires_at_from_claims, looks_like_jwt, principal_from_claims};
use crate::config::OidcPluginConfig;
use crate::jwks::{JwksCache, JwtVerifyOptions};

use super::apply_client_auth;
use super::types::{OidcDiscoveryMetadata, OidcError, TokenEndpointResponse};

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
    let mut form: Vec<(&str, &str)> = vec![("token", bearer_token)];

    let builder = apply_client_auth(
        client
            .post(introspection_endpoint)
            .header(reqwest::header::ACCEPT, "application/json"),
        &mut form,
        config,
    );

    let response = builder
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

/// Cryptographically verify `id_token` (when present) via JWKS and resolve an [`IdentityPrincipal`].
///
/// Never decodes unverified JWT payloads. If `expected_nonce` is provided, a cryptographically
/// verified `id_token` carrying that exact `nonce` is mandatory.
pub async fn resolve_principal_from_token_response(
    client: &reqwest::Client,
    discovery: &OidcDiscoveryMetadata,
    config: &OidcPluginConfig,
    jwks: &JwksCache,
    token_resp: &TokenEndpointResponse,
    expected_nonce: Option<&str>,
) -> Result<(IdentityPrincipal, Option<Timestamp>), OidcError> {
    let mut merged = serde_json::Map::new();
    let mut verified_sub: Option<String> = None;
    let mut verified_exp: Option<Timestamp> = None;
    let mut has_verified_identity = false;

    let required_nonce = expected_nonce.map(str::trim).filter(|s| !s.is_empty());

    if let Some(id_token) = token_resp
        .id_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let jwks_uri = discovery
            .jwks_uri
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                OidcError::Unauthorized(
                    "OIDC discovery missing `jwks_uri`; cannot verify id_token".into(),
                )
            })?;

        let id_claims = jwks
            .verify_jwt(
                client,
                jwks_uri,
                id_token,
                &JwtVerifyOptions {
                    expected_issuer: &discovery.issuer,
                    client_id: &config.client_id,
                    expected_nonce: required_nonce,
                },
            )
            .await?;

        verified_sub = id_claims
            .get("sub")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        verified_exp = expires_at_from_claims(&id_claims);
        merged.extend(id_claims);
        has_verified_identity = true;
    } else if required_nonce.is_some() {
        return Err(OidcError::Unauthorized(
            "token response missing `id_token` required for nonce verification".into(),
        ));
    }

    if let Some(userinfo_url) = discovery
        .userinfo_endpoint
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        && let Some(userinfo_claims) =
            fetch_userinfo(client, userinfo_url, &token_resp.access_token).await?
    {
        if let Some(expected_sub) = verified_sub.as_deref()
            && let Some(ui_sub) = userinfo_claims.get("sub").and_then(Value::as_str)
            && ui_sub != expected_sub
        {
            return Err(OidcError::Unauthorized(
                "userinfo `sub` does not match cryptographically verified id_token `sub`".into(),
            ));
        }
        merged.extend(userinfo_claims);
        has_verified_identity = true;
    }

    if !has_verified_identity
        && looks_like_jwt(&token_resp.access_token)
        && let Some(jwks_uri) = discovery
            .jwks_uri
            .as_deref()
            .filter(|s| !s.trim().is_empty())
    {
        let access_claims = jwks
            .verify_jwt(
                client,
                jwks_uri,
                &token_resp.access_token,
                &JwtVerifyOptions {
                    expected_issuer: &discovery.issuer,
                    client_id: &config.client_id,
                    expected_nonce: None,
                },
            )
            .await?;
        verified_exp = expires_at_from_claims(&access_claims);
        merged.extend(access_claims);
        has_verified_identity = true;
    }

    if !has_verified_identity {
        return Err(OidcError::Unauthorized(
            "unable to obtain cryptographically verified principal claims from token response"
                .into(),
        ));
    }

    let principal = principal_from_claims(&merged, &config.groups_claim)?;
    Ok((principal, verified_exp))
}
