//! OpenID Connect / OAuth 2.0 wire types and protocol errors.

use serde::Deserialize;
use thiserror::Error;

/// Cached OIDC Provider Metadata from `/.well-known/openid-configuration`.
#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscoveryMetadata {
    /// Canonical issuer identifier.
    pub issuer: String,
    /// OAuth 2.0 authorization endpoint URL.
    pub authorization_endpoint: String,
    /// OAuth 2.0 token endpoint URL.
    pub token_endpoint: String,
    /// Optional OIDC UserInfo endpoint URL.
    pub userinfo_endpoint: Option<String>,
    /// Optional RFC 8628 Device Authorization endpoint URL.
    pub device_authorization_endpoint: Option<String>,
    /// Optional RFC 7662 Token Introspection endpoint URL.
    pub introspection_endpoint: Option<String>,
    /// Optional JSON Web Key Set URI.
    pub jwks_uri: Option<String>,
}

/// OAuth 2.0 / OIDC token endpoint JSON response.
#[derive(Debug, Clone, Deserialize)]
pub struct TokenEndpointResponse {
    /// Issued bearer access token.
    pub access_token: String,
    /// Optional refresh token.
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Optional OIDC ID token JWT.
    #[serde(default)]
    pub id_token: Option<String>,
    /// Optional token lifetime in seconds.
    #[serde(default)]
    pub expires_in: Option<u64>,
}

/// OAuth 2.0 error body returned by token endpoints (including RFC 8628 device polling errors).
#[derive(Debug, Clone, Deserialize)]
pub struct OAuthErrorResponse {
    /// Standard OAuth2 error code (e.g., `authorization_pending`, `slow_down`, `expired_token`).
    pub error: String,
    /// Optional human-readable error description.
    #[serde(default)]
    pub error_description: Option<String>,
}

/// RFC 8628 device authorization endpoint JSON response.
#[derive(Debug, Clone, Deserialize)]
pub struct DeviceAuthorizationResponse {
    /// Device verification code.
    pub device_code: String,
    /// End-user verification code.
    pub user_code: String,
    /// End-user verification URI.
    pub verification_uri: String,
    /// Optional verification URI embedding the user code.
    #[serde(default)]
    pub verification_uri_complete: Option<String>,
    /// Lifetime in seconds of the `device_code` and `user_code`.
    pub expires_in: u32,
    /// Minimum polling interval in seconds (defaults to 5 per RFC 8628).
    #[serde(default)]
    pub interval: Option<u32>,
}

/// Errors raised during OIDC protocol interactions.
#[derive(Debug, Error)]
pub enum OidcError {
    /// Caller supplied invalid input parameters.
    #[error("invalid OIDC request parameter: {0}")]
    InvalidArgument(String),

    /// Requested OIDC capability is not supported by the provider discovery metadata.
    #[error("OIDC provider does not support capability: {0}")]
    Unsupported(String),

    /// Upstream HTTP or TLS failure.
    #[error("OIDC HTTP request failed: {0}")]
    Http(String),

    /// Provider rejected credentials, authorization grant, or JWT cryptographic verification.
    #[error("OIDC authentication failed: {0}")]
    Unauthorized(String),

    /// Provider returned malformed JSON or missing required OIDC metadata.
    #[error("invalid OIDC response: {0}")]
    InvalidResponse(String),
}

/// Outcome of polling an RFC 8628 device authorization token endpoint.
#[derive(Debug, Clone)]
pub enum DevicePollOutcome {
    /// End-user has not completed authorization yet (`authorization_pending`).
    Pending,
    /// Provider requested polling backoff (`slow_down`, RFC 8628 §3.5: increase interval by 5s).
    SlowDown,
    /// End-user denied authorization or device code expired.
    Denied,
    /// Authorization succeeded and tokens were issued.
    Authorized(TokenEndpointResponse),
}
