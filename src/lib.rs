//! Official Suyori OpenID Connect and SCIM 2.0 identity plugin.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod oidc;
pub mod scim;
pub mod service;

use std::sync::Arc;

use suyori_contracts::connectrpc::Router;
use suyori_contracts::suyori::plugin::v1::IdentityPluginServiceExt;
use suyori_plugin_sdk::PluginServer;

pub use config::{OidcConfigError, OidcPluginConfig};
pub use service::{OidcPlugin, PLUGIN_ID, PLUGIN_LICENSE_SPDX, PLUGIN_NAME};

/// Assemble a ConnectRPC [`Router`] exposing `PluginService` and `IdentityPluginService`.
///
/// Suitable for mounting in-process inside `plugin-runner` or testing in memory.
pub fn build_router(config: OidcPluginConfig) -> Router {
    let plugin = OidcPlugin::new(config);
    PluginServer::with_lifecycle(plugin.clone())
        .register(|router| Arc::new(plugin).register(router))
        .into_router()
}
