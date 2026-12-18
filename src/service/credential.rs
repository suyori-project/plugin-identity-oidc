//! Bearer credential validation (JWKS cryptographic verification first, then introspection/UserInfo).

use serde_json::Value;
use suyori_contracts::buffa::MessageField;
use suyori_contracts::connectrpc::{ConnectError, Response, ServiceResult};
use suyori_contracts::suyori::plugin::v1::{ValidateCredentialRequest, ValidateCredentialResponse};

use crate::claims::{expires_at_from_claims, principal_from_claims};
use crate::jwks::JwtVerifyOptions;
use crate::oidc::{self, OidcDiscoveryMetadata, OidcError};

use super::{OidcPlugin, map_oidc_error};

impl OidcPlugin {
    pub(super) async fn validate_jwt_credential(
        &self,
        client: &reqwest::Client,
        discovery: &OidcDiscoveryMetadata,
        jwks_uri: &str,
        bearer_token: &str,
    ) -> ServiceResult<ValidateCredentialResponse> {
        let mut verified_claims = match self
            .inner
            .jwks_cache
            .verify_jwt(
                client,
                jwks_uri,
                bearer_token,
                &JwtVerifyOptions {
                    expected_issuer: &discovery.issuer,
                    client_id: &self.inner.config.client_id,
                    expected_nonce: None,
                },
            )
            .await
        {
            Ok(claims) => claims,
            Err(OidcError::Unauthorized(_)) => {
                return Ok(Response::new(ValidateCredentialResponse {
                    valid: false,
                    ..Default::default()
                }));
            }
            Err(other) => return Err(map_oidc_error(other)),
        };

        let verified_sub = verified_claims
            .get("sub")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let expires_at = expires_at_from_claims(&verified_claims);

        if let Some(userinfo_url) = discovery
            .userinfo_endpoint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            && let Ok(Some(userinfo_claims)) =
                oidc::fetch_userinfo(client, userinfo_url, bearer_token).await
        {
            let sub_matches = match (
                verified_sub.as_deref(),
                userinfo_claims.get("sub").and_then(Value::as_str),
            ) {
                (Some(expected), Some(actual)) => expected == actual,
                _ => true,
            };
            if sub_matches {
                verified_claims.extend(userinfo_claims);
            }
        }

        let principal = principal_from_claims(&verified_claims, &self.inner.config.groups_claim)
            .map_err(map_oidc_error)?;

        Ok(Response::new(ValidateCredentialResponse {
            valid: true,
            principal: MessageField::some(principal),
            expires_at: expires_at
                .map(MessageField::some)
                .unwrap_or_else(MessageField::none),
            ..Default::default()
        }))
    }

    pub(super) async fn validate_opaque_credential(
        &self,
        client: &reqwest::Client,
        discovery: &OidcDiscoveryMetadata,
        bearer_token: &str,
    ) -> ServiceResult<ValidateCredentialResponse> {
        let mut merged_claims = serde_json::Map::new();
        let mut validated = false;

        if let Some(introspection_url) = discovery
            .introspection_endpoint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            match oidc::introspect_token(
                client,
                introspection_url,
                &self.inner.config,
                bearer_token,
            )
            .await
            .map_err(map_oidc_error)?
            {
                Some(claims) => {
                    merged_claims.extend(claims);
                    validated = true;
                }
                None => {
                    return Ok(Response::new(ValidateCredentialResponse {
                        valid: false,
                        ..Default::default()
                    }));
                }
            }
        }

        if let Some(userinfo_url) = discovery
            .userinfo_endpoint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            match oidc::fetch_userinfo(client, userinfo_url, bearer_token)
                .await
                .map_err(map_oidc_error)?
            {
                Some(claims) => {
                    merged_claims.extend(claims);
                    validated = true;
                }
                None if !validated => {
                    return Ok(Response::new(ValidateCredentialResponse {
                        valid: false,
                        ..Default::default()
                    }));
                }
                None => {}
            }
        }

        if !validated {
            return Err(ConnectError::failed_precondition(
                "OIDC provider exposes neither introspection_endpoint nor userinfo_endpoint",
            ));
        }

        let expires_at = expires_at_from_claims(&merged_claims);
        let principal = principal_from_claims(&merged_claims, &self.inner.config.groups_claim)
            .map_err(map_oidc_error)?;

        Ok(Response::new(ValidateCredentialResponse {
            valid: true,
            principal: MessageField::some(principal),
            expires_at: expires_at
                .map(MessageField::some)
                .unwrap_or_else(MessageField::none),
            ..Default::default()
        }))
    }
}

pub(super) fn extract_bearer_token(req: &ValidateCredentialRequest) -> Option<String> {
    let direct = req.bearer_token.trim();
    if !direct.is_empty() {
        return Some(direct.to_owned());
    }
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, v)| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}
