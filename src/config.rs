//! Configuration loading for `suyori-plugin-identity-oidc`.

use std::env;
use std::path::PathBuf;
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
/// Environment variable specifying the OAuth2 token endpoint client auth method.
pub const ENV_OIDC_TOKEN_AUTH_METHOD: &str = "OIDC_TOKEN_AUTH_METHOD";
/// Environment variable specifying the claim name carrying user groups.
pub const ENV_OIDC_GROUPS_CLAIM: &str = "OIDC_GROUPS_CLAIM";
/// Environment variable specifying the `file://` path to the SCIM bearer token.
pub const ENV_SCIM_BEARER_TOKEN_FILE: &str = "SCIM_BEARER_TOKEN_FILE";
/// Environment variable specifying an optional JSON file path for SCIM directory persistence.
pub const ENV_SCIM_STATE_FILE: &str = "SCIM_STATE_FILE";
/// Environment variable specifying outbound HTTP timeout in milliseconds.
pub const ENV_OIDC_TIMEOUT_MS: &str = "OIDC_TIMEOUT_MS";
/// Environment variable specifying OIDC discovery document cache TTL in seconds.
pub const ENV_OIDC_DISCOVERY_CACHE_TTL_SECS: &str = "OIDC_DISCOVERY_CACHE_TTL_SECS";
/// Environment variable specifying OIDC JWKS cache TTL in seconds.
pub const ENV_OIDC_JWKS_CACHE_TTL_SECS: &str = "OIDC_JWKS_CACHE_TTL_SECS";
/// Environment variable specifying allowed JWT `exp`/`nbf` clock skew in seconds.
pub const ENV_OIDC_JWT_CLOCK_SKEW_SECS: &str = "OIDC_JWT_CLOCK_SKEW_SECS";

/// Default claim name used to extract group memberships from OIDC claims.
pub const DEFAULT_GROUPS_CLAIM: &str = "groups";
/// Default outbound HTTP timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;
/// Default OIDC discovery cache TTL in seconds (15 minutes).
pub const DEFAULT_DISCOVERY_CACHE_TTL_SECS: u64 = 900;
/// Default OIDC JWKS cache TTL in seconds (10 minutes).
pub const DEFAULT_JWKS_CACHE_TTL_SECS: u64 = 600;
/// Default JWT `exp`/`nbf` clock skew tolerance in seconds.
pub const DEFAULT_JWT_CLOCK_SKEW_SECS: u64 = 30;

/// OAuth 2.0 client authentication method used when a confidential `client_secret` is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TokenAuthMethod {
    /// HTTP Basic authentication (`Authorization: Basic ...`) per RFC 6749 §2.3.1 (default).
    #[default]
    ClientSecretBasic,
    /// Form body `client_id` and `client_secret` parameters per RFC 6749 §2.3.1.
    ClientSecretPost,
}

impl TokenAuthMethod {
    /// Parse a token authentication method from an environment variable string.
    pub fn parse(raw: &str) -> Result<Self, OidcConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "client_secret_basic" => Ok(Self::ClientSecretBasic),
            "client_secret_post" => Ok(Self::ClientSecretPost),
            other => Err(OidcConfigError::InvalidValue {
                field: ENV_OIDC_TOKEN_AUTH_METHOD,
                reason: format!(
                    "unsupported method `{other}` (expected `client_secret_basic` or `client_secret_post`)"
                ),
            }),
        }
    }

    /// Canonical OAuth 2.0 / OIDC method name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
        }
    }
}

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

    /// Enumeration or string environment variable had an unrecognized value.
    #[error("invalid value for `{field}`: {reason}")]
    InvalidValue {
        /// Name of the configuration field.
        field: &'static str,
        /// Safe validation reason.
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
    /// Client authentication method when `client_secret` is configured.
    pub token_auth_method: TokenAuthMethod,
    /// Claim key containing user groups (default: `"groups"`).
    pub groups_claim: String,
    /// Optional bearer token protecting inbound SCIM 2.0 requests.
    pub scim_bearer_token: Option<SecretString>,
    /// Optional JSON snapshot file backing the plugin's SCIM directory projection across restarts.
    ///
    /// Canonical user/group persistence remains owned by `suyori-core` via SCIM delta responses.
    pub scim_state_file: Option<PathBuf>,
    /// Default scopes requested when a caller omits scopes.
    pub default_scopes: Vec<String>,
    /// Outbound HTTP request timeout.
    pub request_timeout: Duration,
    /// Cache TTL for the provider's OIDC discovery document.
    pub discovery_cache_ttl: Duration,
    /// Cache TTL for the provider's JSON Web Key Set (`jwks_uri`).
    pub jwks_cache_ttl: Duration,
    /// Allowed clock skew leeway when validating JWT `exp` and `nbf` claims.
    pub jwt_clock_skew: Duration,
}

impl OidcPluginConfig {
    /// Construct a configuration with explicit issuer URL and client ID and safe defaults.
    pub fn new(issuer_url: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            issuer_url: issuer_url.into(),
            client_id: client_id.into(),
            client_secret: None,
            token_auth_method: TokenAuthMethod::ClientSecretBasic,
            groups_claim: DEFAULT_GROUPS_CLAIM.to_owned(),
            scim_bearer_token: None,
            scim_state_file: None,
            default_scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
                "groups".to_owned(),
            ],
            request_timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            discovery_cache_ttl: Duration::from_secs(DEFAULT_DISCOVERY_CACHE_TTL_SECS),
            jwks_cache_ttl: Duration::from_secs(DEFAULT_JWKS_CACHE_TTL_SECS),
            jwt_clock_skew: Duration::from_secs(DEFAULT_JWT_CLOCK_SKEW_SECS),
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

    /// Select the OAuth 2.0 client authentication method (`client_secret_basic` or `client_secret_post`).
    pub fn with_token_auth_method(mut self, method: TokenAuthMethod) -> Self {
        self.token_auth_method = method;
        self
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

    /// Configure an optional file path for durable SCIM directory snapshots.
    pub fn with_scim_state_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.scim_state_file = Some(path.into());
        self
    }

    /// Override the OIDC discovery metadata cache TTL.
    pub fn with_discovery_cache_ttl(mut self, ttl: Duration) -> Self {
        self.discovery_cache_ttl = ttl;
        self
    }

    /// Override the OIDC JWKS cache TTL.
    pub fn with_jwks_cache_ttl(mut self, ttl: Duration) -> Self {
        self.jwks_cache_ttl = ttl;
        self
    }

    /// Override the allowed JWT `exp`/`nbf` clock skew tolerance.
    pub fn with_jwt_clock_skew(mut self, skew: Duration) -> Self {
        self.jwt_clock_skew = skew;
        self
    }

    /// Load configuration from process environment variables and `file://` secret paths.
    pub fn from_env() -> Result<Self, OidcConfigError> {
        let issuer_url = non_empty_env(ENV_OIDC_ISSUER_URL)
            .ok_or(OidcConfigError::MissingEnv(ENV_OIDC_ISSUER_URL))?;
        let client_id = non_empty_env(ENV_OIDC_CLIENT_ID)
            .ok_or(OidcConfigError::MissingEnv(ENV_OIDC_CLIENT_ID))?;

        let mut cfg = Self::new(issuer_url, client_id);

        if let Some(secret_path) = non_empty_env(ENV_OIDC_CLIENT_SECRET_FILE) {
            cfg = cfg.with_client_secret_file(&secret_path)?;
        }
        if let Some(method_raw) = non_empty_env(ENV_OIDC_TOKEN_AUTH_METHOD) {
            cfg.token_auth_method = TokenAuthMethod::parse(&method_raw)?;
        }
        if let Some(groups_claim) = non_empty_env(ENV_OIDC_GROUPS_CLAIM) {
            cfg.groups_claim = groups_claim;
        }
        if let Some(scim_path) = non_empty_env(ENV_SCIM_BEARER_TOKEN_FILE) {
            cfg = cfg.with_scim_bearer_token_file(&scim_path)?;
        }
        if let Some(state_path) = non_empty_env(ENV_SCIM_STATE_FILE) {
            cfg.scim_state_file = Some(PathBuf::from(state_path));
        }
        if let Some(ms) = parse_positive_u64_env(ENV_OIDC_TIMEOUT_MS)? {
            cfg.request_timeout = Duration::from_millis(ms);
        }
        if let Some(secs) = parse_positive_u64_env(ENV_OIDC_DISCOVERY_CACHE_TTL_SECS)? {
            cfg.discovery_cache_ttl = Duration::from_secs(secs);
        }
        if let Some(secs) = parse_positive_u64_env(ENV_OIDC_JWKS_CACHE_TTL_SECS)? {
            cfg.jwks_cache_ttl = Duration::from_secs(secs);
        }
        if let Some(raw_skew) = non_empty_env(ENV_OIDC_JWT_CLOCK_SKEW_SECS) {
            let secs: u64 = raw_skew
                .parse()
                .map_err(|err| OidcConfigError::InvalidInteger {
                    field: ENV_OIDC_JWT_CLOCK_SKEW_SECS,
                    reason: format!("{err}"),
                })?;
            cfg.jwt_clock_skew = Duration::from_secs(secs);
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

fn parse_positive_u64_env(field: &'static str) -> Result<Option<u64>, OidcConfigError> {
    let Some(raw) = non_empty_env(field) else {
        return Ok(None);
    };
    let val: u64 = raw.parse().map_err(|err| OidcConfigError::InvalidInteger {
        field,
        reason: format!("{err}"),
    })?;
    if val == 0 {
        return Err(OidcConfigError::InvalidInteger {
            field,
            reason: "must be greater than zero".into(),
        });
    }
    Ok(Some(val))
}
