//! ConnectRPC `PluginLifecycle` and `IdentityPluginService` implementation for OIDC & SCIM 2.0.

mod credential;
mod identity;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use suyori_contracts::CONTRACT_VERSION;
use suyori_contracts::buffa::EnumValue;
use suyori_contracts::buffa_types::google::protobuf::{Struct, value};
use suyori_contracts::connectrpc::ConnectError;
use suyori_contracts::suyori::plugin::v1::{PluginCategory, PluginManifest};
use suyori_plugin_sdk::{ConfigValidation, HealthReport, ManifestBuilder, PluginLifecycle};
use tokio::sync::RwLock;

use crate::config::OidcPluginConfig;
use crate::jwks::JwksCache;
use crate::oidc::{self, OidcDiscoveryMetadata, OidcError};
use crate::scim::ScimStore;

/// Plugin manifest identifier registered with Suyori Core.
pub const PLUGIN_ID: &str = "identity_oidc";
/// Human-readable display name.
pub const PLUGIN_NAME: &str = "OpenID Connect & SCIM Identity";
/// SPDX license identifier matching the repository `LICENSE`.
pub const PLUGIN_LICENSE_SPDX: &str = "AGPL-3.0-or-later";
/// Response header set on `PollDeviceFlow` when the OIDC provider returns RFC 8628 `slow_down`.
pub const HEADER_DEVICE_SLOW_DOWN: &str = "x-suyori-slow-down";

/// Suyori Identity plugin backed by OpenID Connect and inbound SCIM 2.0.
#[derive(Clone)]
pub struct OidcPlugin {
    pub(super) inner: Arc<OidcPluginInner>,
}

pub(super) struct CachedDiscovery {
    pub metadata: OidcDiscoveryMetadata,
    pub fetched_at: Instant,
}

pub(super) struct OidcPluginInner {
    pub manifest: PluginManifest,
    pub config: OidcPluginConfig,
    pub http: Result<reqwest::Client, String>,
    pub discovery_cache: RwLock<Option<CachedDiscovery>>,
    pub jwks_cache: JwksCache,
    pub device_poll_intervals: RwLock<HashMap<String, u32>>,
    pub scim_store: RwLock<ScimStore>,
}

impl OidcPlugin {
    /// Create a new [`OidcPlugin`] instance from declarative configuration.
    pub fn new(config: OidcPluginConfig) -> Self {
        let manifest = build_manifest(&config);
        let http = suyori_plugin_sdk::default_tls_client_config()
            .map_err(|err| format!("failed to construct TLS config: {err}"))
            .and_then(|tls| {
                reqwest::Client::builder()
                    .timeout(config.request_timeout)
                    .use_preconfigured_tls((*tls).clone())
                    .user_agent(format!(
                        "suyori-plugin-identity-oidc/{}",
                        env!("CARGO_PKG_VERSION")
                    ))
                    .build()
                    .map_err(|err| format!("failed to construct HTTP client: {err}"))
            });

        let jwks_cache = JwksCache::new(config.jwks_cache_ttl, config.jwt_clock_skew);
        let scim_store = ScimStore::open_or_default(config.scim_state_file.clone());

        Self {
            inner: Arc::new(OidcPluginInner {
                manifest,
                config,
                http,
                discovery_cache: RwLock::new(None),
                jwks_cache,
                device_poll_intervals: RwLock::new(HashMap::new()),
                scim_store: RwLock::new(scim_store),
            }),
        }
    }

    pub(super) fn http_client(&self) -> Result<&reqwest::Client, ConnectError> {
        self.inner
            .http
            .as_ref()
            .map_err(|msg| ConnectError::internal(msg.clone()))
    }

    pub(super) async fn get_discovery(
        &self,
        force_refresh: bool,
    ) -> Result<OidcDiscoveryMetadata, OidcError> {
        if !force_refresh {
            let guard = self.inner.discovery_cache.read().await;
            if let Some(cached) = guard.as_ref()
                && cached.fetched_at.elapsed() < self.inner.config.discovery_cache_ttl
            {
                return Ok(cached.metadata.clone());
            }
        }

        let client = self
            .inner
            .http
            .as_ref()
            .map_err(|msg| OidcError::Http(msg.clone()))?;
        let fetched = oidc::fetch_discovery(client, &self.inner.config.issuer_url).await?;
        let mut guard = self.inner.discovery_cache.write().await;
        *guard = Some(CachedDiscovery {
            metadata: fetched.clone(),
            fetched_at: Instant::now(),
        });
        Ok(fetched)
    }
}

impl PluginLifecycle for OidcPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.inner.manifest
    }

    async fn health_check(&self) -> HealthReport {
        if self.inner.config.scim_bearer_token.is_some() {
            let inner = self.inner.clone();
            let ready =
                tokio::task::spawn_blocking(move || inner.scim_store.blocking_read().available())
                    .await;
            if !matches!(ready, Ok(true)) {
                return HealthReport::unhealthy("SCIM directory unavailable");
            }
        }
        if let Err(err) = self.inner.config.validate_issuer_url() {
            return HealthReport::unhealthy(format!("invalid OIDC issuer URL: {err}"));
        }

        match self.get_discovery(true).await {
            Ok(meta) => HealthReport::healthy("OIDC discovery document reachable")
                .with_detail("issuer", meta.issuer)
                .with_detail("jwks_configured", meta.jwks_uri.is_some().to_string())
                .with_detail(
                    "token_auth_method",
                    self.inner.config.token_auth_method.as_str().to_owned(),
                )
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

fn extract_struct_string(st: &Struct, key: &str) -> Option<String> {
    let val = st.fields.get(key)?;
    match &val.kind {
        Some(value::Kind::StringValue(s)) => Some(s.clone()),
        _ => None,
    }
}

pub(super) fn map_oidc_error(err: OidcError) -> ConnectError {
    match err {
        OidcError::InvalidArgument(msg) => ConnectError::invalid_argument(msg),
        OidcError::Unsupported(msg) => ConnectError::unimplemented(msg),
        OidcError::Unauthorized(msg) => ConnectError::unauthenticated(msg),
        OidcError::Http(msg) => ConnectError::unavailable(msg),
        OidcError::InvalidResponse(msg) => ConnectError::internal(msg),
    }
}
