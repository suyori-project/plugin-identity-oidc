//! Configuration loading for `suyori-plugin-identity-oidc`.

use std::env;
use std::time::Duration;

use suyori_plugin_sdk::{SecretString, read_secret_file};
use thiserror::Error;
use url::Url;

/// Environment variable specifying the OIDC issuer base URL.
pub const ENV_OIDC_ISSUER_URL: &str = "OIDC_ISSUER_URL";
/// Environment variable specifying the OIDC client ID.
pub const ENV_OIDC_CLIENT_ID: &str = "OIDC_CLIENT_ID";
/// Environment variable specifying the `file://` path to the OIDC client secret.
pub const ENV_OIDC_CLIENT_SECRET_FILE: &str = "OIDC_CLIENT_SECRET_FILE";
/// Environment variable specifying the claim name carrying user groups.
pub const ENV_OIDC_GROUPS_CLAIM: &str = "OIDC_GROUPS_CLAIM";
/// Environment variable specifying the `file://` path to the SCIM bearer token.
pub const ENV_SCIM_BEARER_TOKEN_FILE: &str = "SCIM_BEARER_TOKEN_FILE";
/// Environment variable specifying outbound HTTP timeout in milliseconds.
pub const ENV_OIDC_TIMEOUT_MS: &str = "OIDC_TIMEOUT_MS";

/// Default claim name used to extract group memberships from OIDC claims.
pub const DEFAULT_GROUPS_CLAIM: &str = "groups";
/// Default outbound HTTP timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;

/// Errors raised while loading or validating [`OidcPluginConfig`].
#[derive(Debug, Error)]
pub enum OidcConfigError {
    /// Required environment variable is missing or empty.
    #[error("missing required environment variable `{0}`")]
    MissingEnv(&'static str),

    /// Configured URL is syntactically invalid or uses an unsupported scheme.
    #[error("invalid URL for `{field}`: {reason}")]
    InvalidUrl {
        /// Name of the configuration field.
        field: &'static str,
        /// Safe diagnostic description.
        reason: String,
    },

    /// Failed to read a secret file via `suyori_plugin_sdk::read_secret_file`.
    #[error("secret load failure for `{field}`: {source}")]
    SecretRead {
        /// Name of the configuration field.
        field: &'static str,
        /// Underlying SDK secret read error (redacted).
        #[source]
        source: suyori_plugin_sdk::SdkError,
    },

    /// Integer environment variable could not be parsed.
    #[error("invalid integer for `{field}`: {reason}")]
    InvalidInteger {
        /// Name of the configuration field.
        field: &'static str,
        /// Parse error description.
        reason: String,
    },
}

/// Runtime configuration for the OIDC & SCIM 2.0 identity plugin.
#[derive(Debug, Clone)]
pub struct OidcPluginConfig {
    /// Base issuer URL hosting `/.well-known/openid-configuration`.
    pub issuer_url: String,
    /// OAuth2 / OIDC client identifier.
    pub client_id: String,
    /// Optional confidential client secret loaded from a secret file.
    pub client_secret: Option<SecretString>,
    /// Claim key containing user groups (default: `"groups"`).
    pub groups_claim: String,
    /// Optional bearer token protecting inbound SCIM 2.0 requests.
    pub scim_bearer_token: Option<SecretString>,
    /// Default scopes requested when a caller omits scopes.
    pub default_scopes: Vec<String>,
    /// Outbound HTTP request timeout.
    pub request_timeout: Duration,
}

impl OidcPluginConfig {
    /// Construct a configuration with explicit issuer URL and client ID and safe defaults.
    pub fn new(issuer_url: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            issuer_url: issuer_url.into(),
            client_id: client_id.into(),
            client_secret: None,
            groups_claim: DEFAULT_GROUPS_CLAIM.to_owned(),
            scim_bearer_token: None,
            default_scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
                "groups".to_owned(),
            ],
            request_timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
        }
    }

    /// Attach a confidential client secret.
    pub fn with_client_secret(mut self, secret: SecretString) -> Self {
        self.client_secret = Some(secret);
        self
    }

    /// Load a confidential client secret from a `file://` URI or local path.
    pub fn with_client_secret_file(mut self, uri_or_path: &str) -> Result<Self, OidcConfigError> {
        let secret =
            read_secret_file(uri_or_path).map_err(|source| OidcConfigError::SecretRead {
                field: ENV_OIDC_CLIENT_SECRET_FILE,
                source,
            })?;
        self.client_secret = Some(secret);
        Ok(self)
    }

    /// Override the OIDC claim used to extract group memberships.
    pub fn with_groups_claim(mut self, claim: impl Into<String>) -> Self {
        self.groups_claim = claim.into();
        self
    }

    /// Attach a bearer token protecting inbound SCIM 2.0 requests.
    pub fn with_scim_bearer_token(mut self, token: SecretString) -> Self {
        self.scim_bearer_token = Some(token);
        self
    }

    /// Load the SCIM bearer token from a `file://` URI or local path.
    pub fn with_scim_bearer_token_file(
        mut self,
        uri_or_path: &str,
    ) -> Result<Self, OidcConfigError> {
        let token =
            read_secret_file(uri_or_path).map_err(|source| OidcConfigError::SecretRead {
                field: ENV_SCIM_BEARER_TOKEN_FILE,
                source,
            })?;
        self.scim_bearer_token = Some(token);
        Ok(self)
    }

    /// Load configuration from process environment variables and `file://` secret paths.
    pub fn from_env() -> Result<Self, OidcConfigError> {
        let issuer_url = env::var(ENV_OIDC_ISSUER_URL)
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .ok_or(OidcConfigError::MissingEnv(ENV_OIDC_ISSUER_URL))?;

        let client_id = env::var(ENV_OIDC_CLIENT_ID)
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .ok_or(OidcConfigError::MissingEnv(ENV_OIDC_CLIENT_ID))?;

        let mut cfg = Self::new(issuer_url, client_id);

        if let Some(secret_path) = non_empty_env(ENV_OIDC_CLIENT_SECRET_FILE) {
            cfg = cfg.with_client_secret_file(&secret_path)?;
        }

        if let Some(groups_claim) = non_empty_env(ENV_OIDC_GROUPS_CLAIM) {
            cfg.groups_claim = groups_claim;
        }

        if let Some(scim_path) = non_empty_env(ENV_SCIM_BEARER_TOKEN_FILE) {
            cfg = cfg.with_scim_bearer_token_file(&scim_path)?;
        }

        if let Some(raw_timeout) = non_empty_env(ENV_OIDC_TIMEOUT_MS) {
            let ms: u64 = raw_timeout
                .parse()
                .map_err(|err| OidcConfigError::InvalidInteger {
                    field: ENV_OIDC_TIMEOUT_MS,
                    reason: format!("{err}"),
                })?;
            if ms == 0 {
                return Err(OidcConfigError::InvalidInteger {
                    field: ENV_OIDC_TIMEOUT_MS,
                    reason: "must be greater than zero".into(),
                });
            }
            cfg.request_timeout = Duration::from_millis(ms);
        }

        cfg.validate_issuer_url()?;
        Ok(cfg)
    }

    /// Validate that `issuer_url` is an `http` or `https` URL with a host.
    pub fn validate_issuer_url(&self) -> Result<Url, OidcConfigError> {
        let parsed = Url::parse(&self.issuer_url).map_err(|err| OidcConfigError::InvalidUrl {
            field: ENV_OIDC_ISSUER_URL,
            reason: err.to_string(),
        })?;
        match parsed.scheme() {
            "http" | "https" => {}
            other => {
                return Err(OidcConfigError::InvalidUrl {
                    field: ENV_OIDC_ISSUER_URL,
                    reason: format!("unsupported scheme `{other}`"),
                });
            }
        }
        if parsed.host_str().is_none() {
            return Err(OidcConfigError::InvalidUrl {
                field: ENV_OIDC_ISSUER_URL,
                reason: "URL must contain a host".into(),
            });
        }
        Ok(parsed)
    }

    /// Extract an egress host hint from `issuer_url` for the plugin manifest.
    pub fn egress_host_hint(&self) -> Option<String> {
        Url::parse(&self.issuer_url)
            .ok()
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
    }
}

fn non_empty_env(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}
