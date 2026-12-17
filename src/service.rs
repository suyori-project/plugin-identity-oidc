//! ConnectRPC `PluginLifecycle` and `IdentityPluginService` implementation for OIDC & SCIM 2.0.

use std::collections::HashMap;
use std::sync::Arc;

use suyori_contracts::CONTRACT_VERSION;
use suyori_contracts::buffa::{EnumValue, MessageField};
use suyori_contracts::buffa_types::google::protobuf::{Struct, value};
use suyori_contracts::connectrpc::{
    ConnectError, Encodable, RequestContext, Response, ServiceRequest, ServiceResult,
};
use suyori_contracts::suyori::plugin::v1::{
    CompleteAuthorizationRequest, CompleteAuthorizationResponse, GetIdentityCapabilitiesRequest,
    GetIdentityCapabilitiesResponse, HandleScimRequest, HandleScimResponse, IdentityCapabilities,
    IdentityPluginService, PluginCategory, PluginManifest, PollDeviceFlowRequest,
    PollDeviceFlowResponse, StartAuthorizationRequest, StartAuthorizationResponse,
    StartDeviceFlowRequest, StartDeviceFlowResponse, ValidateCredentialRequest,
    ValidateCredentialResponse,
};
use suyori_plugin_sdk::{ConfigValidation, HealthReport, ManifestBuilder, PluginLifecycle};
use tokio::sync::RwLock;

use crate::config::OidcPluginConfig;
use crate::oidc::{
    self, DevicePollOutcome, OidcDiscoveryMetadata, OidcError, decode_jwt_payload,
    expires_at_from_claims, expires_at_from_delta, principal_from_claims,
};
use crate::scim::ScimStore;

/// Plugin manifest identifier registered with Suyori Core.
pub const PLUGIN_ID: &str = "identity_oidc";
/// Human-readable display name.
pub const PLUGIN_NAME: &str = "OpenID Connect & SCIM Identity";
/// SPDX license identifier matching the repository `LICENSE`.
pub const PLUGIN_LICENSE_SPDX: &str = "AGPL-3.0-or-later";

/// Suyori Identity plugin backed by OpenID Connect and inbound SCIM 2.0.
#[derive(Clone)]
pub struct OidcPlugin {
    inner: Arc<OidcPluginInner>,
}

struct OidcPluginInner {
    manifest: PluginManifest,
    config: OidcPluginConfig,
    http: Result<reqwest::Client, String>,
    discovery_cache: RwLock<Option<OidcDiscoveryMetadata>>,
    scim_store: RwLock<ScimStore>,
}

impl OidcPlugin {
    /// Create a new [`OidcPlugin`] instance from declarative configuration.
    pub fn new(config: OidcPluginConfig) -> Self {
        let manifest = build_manifest(&config);
        let http = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .user_agent(format!(
                "suyori-plugin-identity-oidc/{}",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .map_err(|err| format!("failed to construct HTTP client: {err}"));

        Self {
            inner: Arc::new(OidcPluginInner {
                manifest,
                config,
                http,
                discovery_cache: RwLock::new(None),
                scim_store: RwLock::new(ScimStore::default()),
            }),
        }
    }

    fn http_client(&self) -> Result<&reqwest::Client, ConnectError> {
        self.inner
            .http
            .as_ref()
            .map_err(|msg| ConnectError::internal(msg.clone()))
    }

    async fn get_discovery(&self, force_refresh: bool) -> Result<OidcDiscoveryMetadata, OidcError> {
        if !force_refresh {
            let guard = self.inner.discovery_cache.read().await;
            if let Some(cached) = guard.as_ref() {
                return Ok(cached.clone());
            }
        }

        let client = self
            .inner
            .http
            .as_ref()
            .map_err(|msg| OidcError::Http(msg.clone()))?;
        let fetched = oidc::fetch_discovery(client, &self.inner.config.issuer_url).await?;
        let mut guard = self.inner.discovery_cache.write().await;
        *guard = Some(fetched.clone());
        Ok(fetched)
    }
}

impl PluginLifecycle for OidcPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.inner.manifest
    }

    async fn health_check(&self) -> HealthReport {
        if let Err(err) = self.inner.config.validate_issuer_url() {
            return HealthReport::unhealthy(format!("invalid OIDC issuer URL: {err}"));
        }

        match self.get_discovery(true).await {
            Ok(meta) => HealthReport::healthy("OIDC discovery document reachable")
                .with_detail("issuer", meta.issuer)
                .with_detail(
                    "device_flow",
                    meta.device_authorization_endpoint.is_some().to_string(),
                )
                .with_detail(
                    "scim_enabled",
                    self.inner.config.scim_bearer_token.is_some().to_string(),
                ),
            Err(err) => HealthReport::unhealthy(format!("OIDC discovery failed: {err}"))
                .with_detail("issuer_url", self.inner.config.issuer_url.clone()),
        }
    }

    async fn validate_config(&self, config: Option<&Struct>) -> ConfigValidation {
        let mut validation = ConfigValidation::ok();

        let issuer_to_check = config
            .and_then(|s| extract_struct_string(s, "issuer_url"))
            .unwrap_or_else(|| self.inner.config.issuer_url.clone());
        let client_id_to_check = config
            .and_then(|s| extract_struct_string(s, "client_id"))
            .unwrap_or_else(|| self.inner.config.client_id.clone());

        if issuer_to_check.trim().is_empty() {
            validation = validation.with_error("issuer_url must not be empty");
        } else if let Err(err) = url::Url::parse(&issuer_to_check) {
            validation = validation.with_error(format!("issuer_url is not a valid URL: {err}"));
        }

        if client_id_to_check.trim().is_empty() {
            validation = validation.with_error("client_id must not be empty");
        }

        if self.inner.config.client_secret.is_none() {
            validation = validation.with_warning(
                "OIDC_CLIENT_SECRET_FILE is not set; operating as a public PKCE client",
            );
        }
        if self.inner.config.scim_bearer_token.is_none() {
            validation = validation.with_warning(
                "SCIM_BEARER_TOKEN_FILE is not set; inbound SCIM 2.0 provisioning is disabled",
            );
        }

        validation
    }
}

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

        let principal = oidc::resolve_principal_from_token_response(
            client,
            &discovery,
            &self.inner.config,
            &token_resp,
        )
        .await
        .map_err(map_oidc_error)?;

        let expires_at = expires_at_from_delta(token_resp.expires_in)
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

        Ok(Response::new(StartDeviceFlowResponse {
            device_code: device_resp.device_code,
            user_code: device_resp.user_code,
            verification_uri: device_resp.verification_uri,
            verification_uri_complete: device_resp.verification_uri_complete.unwrap_or_default(),
            expires_in_seconds: device_resp.expires_in,
            poll_interval_seconds: device_resp.interval.unwrap_or(5),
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
            DevicePollOutcome::Denied => Ok(Response::new(PollDeviceFlowResponse {
                authorized: false,
                pending: false,
                ..Default::default()
            })),
            DevicePollOutcome::Authorized(token_resp) => {
                let principal = oidc::resolve_principal_from_token_response(
                    client,
                    &discovery,
                    &self.inner.config,
                    &token_resp,
                )
                .await
                .map_err(map_oidc_error)?;

                let expires_at = expires_at_from_delta(token_resp.expires_in)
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
        let token = extract_bearer_token(&req);
        let Some(bearer_token) = token else {
            return Ok(Response::new(ValidateCredentialResponse {
                valid: false,
                ..Default::default()
            }));
        };

        let client = self.http_client()?;
        let discovery = self.get_discovery(false).await.map_err(map_oidc_error)?;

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
                &bearer_token,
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
            match oidc::fetch_userinfo(client, userinfo_url, &bearer_token)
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

        let mut expires_at = expires_at_from_claims(&merged_claims);
        if expires_at.is_none()
            && let Ok(jwt_claims) = decode_jwt_payload(&bearer_token)
        {
            expires_at = expires_at_from_claims(&jwt_claims);
        }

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

    async fn handle_scim<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, HandleScimRequest>,
    ) -> ServiceResult<impl Encodable<HandleScimResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        let headers: HashMap<String, String> = req.headers.into_iter().collect();
        let mut store = self.inner.scim_store.write().await;
        let response = store.handle_request(
            self.inner.config.scim_bearer_token.as_ref(),
            &req.method,
            &req.path,
            &req.body,
            &headers,
        );
        Ok(Response::new(response))
    }
}

fn build_manifest(config: &OidcPluginConfig) -> PluginManifest {
    let mut builder = ManifestBuilder::new(
        PLUGIN_ID,
        PLUGIN_NAME,
        env!("CARGO_PKG_VERSION"),
        PLUGIN_LICENSE_SPDX,
    )
    .category(PluginCategory::PLUGIN_CATEGORY_IDENTITY);

    if let Some(host) = config.egress_host_hint() {
        builder = builder.egress_host(host);
    }

    builder.build().unwrap_or_else(|_| PluginManifest {
        id: PLUGIN_ID.to_owned(),
        name: PLUGIN_NAME.to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        contract_version: CONTRACT_VERSION.to_owned(),
        license_spdx: PLUGIN_LICENSE_SPDX.to_owned(),
        categories: vec![EnumValue::from(PluginCategory::PLUGIN_CATEGORY_IDENTITY)],
        ..Default::default()
    })
}

fn extract_bearer_token(req: &ValidateCredentialRequest) -> Option<String> {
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

fn extract_struct_string(st: &Struct, key: &str) -> Option<String> {
    let val = st.fields.get(key)?;
    match &val.kind {
        Some(value::Kind::StringValue(s)) => Some(s.clone()),
        _ => None,
    }
}

fn map_oidc_error(err: OidcError) -> ConnectError {
    match err {
        OidcError::InvalidArgument(msg) => ConnectError::invalid_argument(msg),
        OidcError::Unsupported(msg) => ConnectError::unimplemented(msg),
        OidcError::Unauthorized(msg) => ConnectError::unauthenticated(msg),
        OidcError::Http(msg) => ConnectError::unavailable(msg),
        OidcError::InvalidResponse(msg) => ConnectError::internal(msg),
    }
}
