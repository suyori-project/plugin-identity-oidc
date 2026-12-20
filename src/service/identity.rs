//! ConnectRPC `IdentityPluginService` implementation for [`OidcPlugin`].

use std::collections::HashMap;

use suyori_contracts::buffa::MessageField;
use suyori_contracts::connectrpc::{
    Encodable, RequestContext, Response, ServiceRequest, ServiceResult,
};
use suyori_contracts::suyori::plugin::v1::{
    CompleteAuthorizationRequest, CompleteAuthorizationResponse, GetIdentityCapabilitiesRequest,
    GetIdentityCapabilitiesResponse, HandleScimRequest, HandleScimResponse, IdentityCapabilities,
    IdentityPluginService, PollDeviceFlowRequest, PollDeviceFlowResponse, RefreshTokenRequest,
    RefreshTokenResponse, StartAuthorizationRequest, StartAuthorizationResponse,
    StartDeviceFlowRequest, StartDeviceFlowResponse, ValidateCredentialRequest,
    ValidateCredentialResponse,
};
use suyori_plugin_sdk::axum::http::header::{HeaderName, HeaderValue};

use crate::claims::{expires_at_from_delta, looks_like_jwt};
use crate::oidc::{self, DevicePollOutcome};

use super::credential::extract_bearer_token;
use super::{HEADER_DEVICE_SLOW_DOWN, OidcPlugin, map_oidc_error};

const DEFAULT_DEVICE_POLL_INTERVAL_SECS: u32 = 5;
const DEVICE_SLOW_DOWN_INCREMENT_SECS: u32 = 5;
const MAX_TRACKED_DEVICE_FLOWS: usize = 1024;

impl IdentityPluginService for OidcPlugin {
    async fn get_identity_capabilities<'a>(
        &'a self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, GetIdentityCapabilitiesRequest>,
    ) -> ServiceResult<impl Encodable<GetIdentityCapabilitiesResponse> + Send + use<'a>> {
        let supports_device_flow = match self.get_discovery(false).await {
            Ok(meta) => meta.device_authorization_endpoint.is_some(),
            Err(_) => true,
        };

        let capabilities = IdentityCapabilities {
            supports_oidc_pkce: true,
            supports_device_flow,
            supports_inbound_scim: self.inner.config.scim_bearer_token.is_some(),
            supports_trusted_headers: false,
            supports_personal_access_tokens: false,
            supports_group_claims: true,
            ..Default::default()
        };

        Ok(Response::new(GetIdentityCapabilitiesResponse {
            capabilities: MessageField::some(capabilities),
            ..Default::default()
        }))
    }

    async fn start_authorization<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, StartAuthorizationRequest>,
    ) -> ServiceResult<impl Encodable<StartAuthorizationResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        let discovery = self.get_discovery(false).await.map_err(map_oidc_error)?;
        let authorization_url = oidc::build_authorization_url(
            &discovery,
            &self.inner.config,
            &req.redirect_uri,
            &req.state,
            &req.code_challenge,
            &req.code_challenge_method,
            &req.scopes,
            &req.nonce,
        )
        .map_err(map_oidc_error)?;

        Ok(Response::new(StartAuthorizationResponse {
            authorization_url,
            ..Default::default()
        }))
    }

    async fn complete_authorization<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, CompleteAuthorizationRequest>,
    ) -> ServiceResult<impl Encodable<CompleteAuthorizationResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        let client = self.http_client()?;
        let discovery = self.get_discovery(false).await.map_err(map_oidc_error)?;

        let token_resp = oidc::exchange_authorization_code(
            client,
            &discovery,
            &self.inner.config,
            &req.code,
            &req.redirect_uri,
            &req.code_verifier,
        )
        .await
        .map_err(map_oidc_error)?;

        let expected_nonce =
            (!req.expected_nonce.trim().is_empty()).then_some(req.expected_nonce.trim());
        let (principal, id_exp) = oidc::resolve_principal_from_token_response(
            client,
            &discovery,
            &self.inner.config,
            &self.inner.jwks_cache,
            &token_resp,
            expected_nonce,
        )
        .await
        .map_err(map_oidc_error)?;

        let expires_at = expires_at_from_delta(token_resp.expires_in)
            .or(id_exp)
            .map(MessageField::some)
            .unwrap_or_else(MessageField::none);

        Ok(Response::new(CompleteAuthorizationResponse {
            principal: MessageField::some(principal),
            access_token: token_resp.access_token,
            refresh_token: token_resp.refresh_token.unwrap_or_default(),
            expires_at,
            ..Default::default()
        }))
    }

    async fn refresh_token<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, RefreshTokenRequest>,
    ) -> ServiceResult<impl Encodable<RefreshTokenResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        let client = self.http_client()?;
        let discovery = self.get_discovery(false).await.map_err(map_oidc_error)?;

        let token_resp =
            oidc::refresh_access_token(client, &discovery, &self.inner.config, &req.refresh_token)
                .await
                .map_err(map_oidc_error)?;

        let (principal, id_exp) = oidc::resolve_principal_from_token_response(
            client,
            &discovery,
            &self.inner.config,
            &self.inner.jwks_cache,
            &token_resp,
            None,
        )
        .await
        .map_err(map_oidc_error)?;

        let expires_at = expires_at_from_delta(token_resp.expires_in)
            .or(id_exp)
            .map(MessageField::some)
            .unwrap_or_else(MessageField::none);

        Ok(Response::new(RefreshTokenResponse {
            principal: MessageField::some(principal),
            access_token: token_resp.access_token,
            refresh_token: token_resp.refresh_token.unwrap_or_default(),
            expires_at,
            ..Default::default()
        }))
    }

    async fn start_device_flow<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, StartDeviceFlowRequest>,
    ) -> ServiceResult<impl Encodable<StartDeviceFlowResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        let client = self.http_client()?;
        let discovery = self.get_discovery(false).await.map_err(map_oidc_error)?;

        let device_resp =
            oidc::start_device_flow(client, &discovery, &self.inner.config, &req.scopes)
                .await
                .map_err(map_oidc_error)?;

        let interval = device_resp
            .interval
            .unwrap_or(DEFAULT_DEVICE_POLL_INTERVAL_SECS);
        {
            let mut intervals = self.inner.device_poll_intervals.write().await;
            if intervals.len() >= MAX_TRACKED_DEVICE_FLOWS {
                intervals.clear();
            }
            intervals.insert(device_resp.device_code.clone(), interval);
        }

        Ok(Response::new(StartDeviceFlowResponse {
            device_code: device_resp.device_code,
            user_code: device_resp.user_code,
            verification_uri: device_resp.verification_uri,
            verification_uri_complete: device_resp.verification_uri_complete.unwrap_or_default(),
            expires_in_seconds: device_resp.expires_in,
            poll_interval_seconds: interval,
            ..Default::default()
        }))
    }

    async fn poll_device_flow<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, PollDeviceFlowRequest>,
    ) -> ServiceResult<impl Encodable<PollDeviceFlowResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        let client = self.http_client()?;
        let discovery = self.get_discovery(false).await.map_err(map_oidc_error)?;

        match oidc::poll_device_flow(client, &discovery, &self.inner.config, &req.device_code)
            .await
            .map_err(map_oidc_error)?
        {
            DevicePollOutcome::Pending => Ok(Response::new(PollDeviceFlowResponse {
                authorized: false,
                pending: true,
                ..Default::default()
            })),
            DevicePollOutcome::SlowDown => {
                let next_interval = self.record_device_slow_down(&req.device_code).await;
                tracing::warn!(
                    recommended_poll_interval_seconds = next_interval,
                    "OIDC device flow returned slow_down; caller should back off polling interval"
                );
                let mut resp = Response::new(PollDeviceFlowResponse {
                    authorized: false,
                    pending: true,
                    ..Default::default()
                });
                resp.headers.append(
                    HeaderName::from_static(HEADER_DEVICE_SLOW_DOWN),
                    HeaderValue::from_static("true"),
                );
                if let Ok(val) = HeaderValue::from_str(&next_interval.to_string()) {
                    resp.headers
                        .append(HeaderName::from_static("retry-after"), val);
                }
                Ok(resp)
            }
            DevicePollOutcome::Denied => {
                self.inner
                    .device_poll_intervals
                    .write()
                    .await
                    .remove(&req.device_code);
                Ok(Response::new(PollDeviceFlowResponse {
                    authorized: false,
                    pending: false,
                    ..Default::default()
                }))
            }
            DevicePollOutcome::Authorized(token_resp) => {
                self.inner
                    .device_poll_intervals
                    .write()
                    .await
                    .remove(&req.device_code);

                let (principal, id_exp) = oidc::resolve_principal_from_token_response(
                    client,
                    &discovery,
                    &self.inner.config,
                    &self.inner.jwks_cache,
                    &token_resp,
                    None,
                )
                .await
                .map_err(map_oidc_error)?;

                let expires_at = expires_at_from_delta(token_resp.expires_in)
                    .or(id_exp)
                    .map(MessageField::some)
                    .unwrap_or_else(MessageField::none);

                Ok(Response::new(PollDeviceFlowResponse {
                    authorized: true,
                    pending: false,
                    principal: MessageField::some(principal),
                    access_token: token_resp.access_token,
                    refresh_token: token_resp.refresh_token.unwrap_or_default(),
                    expires_at,
                    ..Default::default()
                }))
            }
        }
    }

    async fn validate_credential<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, ValidateCredentialRequest>,
    ) -> ServiceResult<impl Encodable<ValidateCredentialResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        let Some(bearer_token) = extract_bearer_token(&req) else {
            return Ok(Response::new(ValidateCredentialResponse {
                valid: false,
                ..Default::default()
            }));
        };

        let client = self.http_client()?;
        let discovery = self.get_discovery(false).await.map_err(map_oidc_error)?;

        if looks_like_jwt(&bearer_token)
            && let Some(jwks_uri) = discovery
                .jwks_uri
                .as_deref()
                .filter(|s| !s.trim().is_empty())
        {
            return self
                .validate_jwt_credential(client, &discovery, jwks_uri, &bearer_token)
                .await;
        }

        self.validate_opaque_credential(client, &discovery, &bearer_token)
            .await
    }

    async fn handle_scim<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, HandleScimRequest>,
    ) -> ServiceResult<impl Encodable<HandleScimResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        let headers: HashMap<String, String> = req.headers.into_iter().collect();
        let inner = self.inner.clone();
        let response = tokio::task::spawn_blocking(move || {
            inner.scim_store.blocking_write().handle_request(
                inner.config.scim_bearer_token.as_ref(),
                &req.method,
                &req.path,
                &req.query_string,
                &req.body,
                &headers,
            )
        })
        .await
        .map_err(|_| {
            suyori_contracts::connectrpc::ConnectError::internal("SCIM directory task failed")
        })?;
        Ok(Response::new(response))
    }
}

impl OidcPlugin {
    async fn record_device_slow_down(&self, device_code: &str) -> u32 {
        let mut intervals = self.inner.device_poll_intervals.write().await;
        let current = intervals
            .get(device_code)
            .copied()
            .unwrap_or(DEFAULT_DEVICE_POLL_INTERVAL_SECS);
        let updated = current.saturating_add(DEVICE_SLOW_DOWN_INCREMENT_SECS);
        if intervals.len() >= MAX_TRACKED_DEVICE_FLOWS {
            intervals.clear();
        }
        intervals.insert(device_code.to_owned(), updated);
        updated
    }
}
