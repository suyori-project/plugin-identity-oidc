//! Standalone binary entrypoint for `suyori-plugin-identity-oidc`.

#![forbid(unsafe_code)]

use std::env;
use std::net::SocketAddr;
use std::sync::Arc;

use suyori_contracts::suyori::plugin::v1::IdentityPluginServiceExt;
use suyori_plugin_identity_oidc::{OidcPlugin, OidcPluginConfig};
use suyori_plugin_sdk::PluginServer;
use tracing_subscriber::EnvFilter;

const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8081";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    let raw_addr =
        env::var("SUYORI_LISTEN_ADDR").unwrap_or_else(|_| DEFAULT_LISTEN_ADDR.to_owned());
    let addr: SocketAddr = raw_addr
        .parse()
        .map_err(|err| format!("invalid SUYORI_LISTEN_ADDR `{raw_addr}`: {err}"))?;

    let config = OidcPluginConfig::from_env()?;
    let plugin = OidcPlugin::new(config);

    PluginServer::with_lifecycle(plugin.clone())
        .register(|router| Arc::new(plugin).register(router))
        .bind(addr)
        .await?
        .serve_until_signal()
        .await?;

    Ok(())
}
