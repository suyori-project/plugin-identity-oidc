//! Official Suyori OpenID Connect and SCIM 2.0 identity plugin.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod claims;
pub mod config;
pub mod jwks;
pub mod oidc;
pub mod scim;
pub mod service;

use std::sync::Arc;

use suyori_contracts::connectrpc::Router;
use suyori_contracts::suyori::plugin::v1::IdentityPluginServiceExt;
use suyori_plugin_sdk::PluginServer;

pub use config::{OidcConfigError, OidcPluginConfig, TokenAuthMethod};
pub use service::{
    HEADER_DEVICE_SLOW_DOWN, OidcPlugin, PLUGIN_ID, PLUGIN_LICENSE_SPDX, PLUGIN_NAME,
};

/// Assemble a ConnectRPC [`Router`] exposing `PluginService` and `IdentityPluginService`.
///
/// Suitable for in-memory contract conformance testing or direct ConnectRPC embedding.
pub fn build_router(config: OidcPluginConfig) -> Router {
    let plugin = OidcPlugin::new(config);
    PluginServer::with_lifecycle(plugin.clone())
        .register(|router| Arc::new(plugin).register(router))
        .into_router()
}

/// Assemble an Axum [`suyori_plugin_sdk::axum::Router`] serving `GET /healthz` alongside
/// `PluginService` and `IdentityPluginService`.
///
/// Suitable for standalone deployment via [`suyori_plugin_sdk::bind_axum`] or multiplexed
/// hosting inside `plugin-runner`.
pub fn build_axum_router(config: OidcPluginConfig) -> suyori_plugin_sdk::axum::Router {
    let plugin = OidcPlugin::new(config);
    PluginServer::with_lifecycle(plugin.clone())
        .register(|router| Arc::new(plugin).register(router))
        .into_axum_router()
}
