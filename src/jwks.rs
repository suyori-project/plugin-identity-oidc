//! Cryptographic JWKS fetching, TTL caching, key rotation refresh, and JWT verification.

use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::RwLock;

use crate::claims::{looks_like_jwt, validate_audience_and_azp, validate_nonce};
use crate::oidc::OidcError;

/// Verification requirements applied when validating a JWT against a provider's JWKS.
#[derive(Debug, Clone, Copy)]
pub struct JwtVerifyOptions<'a> {
    /// Expected `iss` claim (exact match against the OIDC discovery issuer).
    pub expected_issuer: &'a str,
    /// Configured OAuth 2.0 `client_id` required in `aud` (and `azp` when multi-valued).
    pub client_id: &'a str,
    /// Optional expected `nonce` claim to enforce against replay attacks.
    pub expected_nonce: Option<&'a str>,
}

/// TTL-bounded JWKS cache with single-refresh key-rotation fallback on unknown `kid`.
pub struct JwksCache {
    cache: RwLock<Option<CachedJwks>>,
    ttl: Duration,
    clock_skew: Duration,
}

#[derive(Debug, Clone)]
struct CachedJwks {
    jwks_uri: String,
    keys: Vec<Jwk>,
    fetched_at: Instant,
}

#[derive(Debug, Deserialize)]
struct RawJwkSet {
    keys: Vec<Value>,
}

impl JwksCache {
    /// Create a new JWKS cache with the given entry TTL and JWT clock skew tolerance.
    pub fn new(ttl: Duration, clock_skew: Duration) -> Self {
        Self {
            cache: RwLock::new(None),
            ttl,
            clock_skew,
        }
    }

    /// Cryptographically verify a compact JWS (`RS*`, `PS*`, `ES256`, `ES384`, `EdDSA`) against `jwks_uri`.
    ///
    /// Strictly rejects `alg: "none"`, symmetric algorithms (`HS256`/`HS384`/`HS512`), malformed
    /// JWTs, unknown or mismatched `kid`, invalid signatures, expired `exp`, immature `nbf`,
    /// mismatched `iss`, mismatched `aud`/`azp`, and mismatched `nonce`.
    pub async fn verify_jwt(
        &self,
        client: &reqwest::Client,
        jwks_uri: &str,
        token: &str,
        options: &JwtVerifyOptions<'_>,
    ) -> Result<serde_json::Map<String, Value>, OidcError> {
        if jwks_uri.trim().is_empty() {
            return Err(OidcError::Unauthorized(
                "OIDC provider discovery is missing `jwks_uri`; refusing unverified JWT".into(),
            ));
        }

        if !looks_like_jwt(token) {
            return Err(OidcError::Unauthorized("malformed JWT structure".into()));
        }

        let header = decode_header(token)
            .map_err(|err| OidcError::Unauthorized(format!("invalid JWT header: {err}")))?;

        if !is_allowed_asymmetric_alg(header.alg) {
            return Err(OidcError::Unauthorized(format!(
                "JWT algorithm `{:?}` is not permitted for OIDC JWKS verification",
                header.alg
            )));
        }

        let jwk = self
            .resolve_signing_jwk(client, jwks_uri, header.kid.as_deref(), header.alg)
            .await?;

        let decoding_key = DecodingKey::from_jwk(&jwk).map_err(|err| {
            OidcError::Unauthorized(format!("selected JWK cannot construct decoding key: {err}"))
        })?;

        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.leeway = self.clock_skew.as_secs();
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.validate_aud = true;
        validation.set_audience(&[options.client_id]);
        validation.set_issuer(&[options.expected_issuer]);
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);

        let token_data =
            decode::<serde_json::Map<String, Value>>(token, &decoding_key, &validation).map_err(
                |err| OidcError::Unauthorized(format!("JWT verification failed: {err}")),
            )?;

        let claims = token_data.claims;

        let valid_sub = claims
            .get("sub")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !valid_sub {
            return Err(OidcError::Unauthorized(
                "JWT `sub` claim must be a non-empty string".into(),
            ));
        }

        validate_audience_and_azp(&claims, options.client_id)?;

        if let Some(expected_nonce) = options.expected_nonce {
            validate_nonce(&claims, expected_nonce)?;
        }

        Ok(claims)
    }

    async fn resolve_signing_jwk(
        &self,
        client: &reqwest::Client,
        jwks_uri: &str,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> Result<Jwk, OidcError> {
        let (keys, refreshed_now) = self.get_keys(client, jwks_uri, false).await?;
        if let Some(jwk) = select_matching_jwk(&keys, kid, alg) {
            return Ok(jwk);
        }

        // Perform at most one forced JWKS refresh on unknown/rotated `kid`.
        if !refreshed_now {
            let (fresh_keys, _) = self.get_keys(client, jwks_uri, true).await?;
            if let Some(jwk) = select_matching_jwk(&fresh_keys, kid, alg) {
                return Ok(jwk);
            }
        }

        match kid {
            Some(kid_val) => Err(OidcError::Unauthorized(format!(
                "no compatible signing JWK found for kid `{kid_val}` and alg `{alg:?}`"
            ))),
            None => Err(OidcError::Unauthorized(format!(
                "JWT missing `kid` and no unambiguous signing JWK found for alg `{alg:?}`"
            ))),
        }
    }

    async fn get_keys(
        &self,
        client: &reqwest::Client,
        jwks_uri: &str,
        force_refresh: bool,
    ) -> Result<(Vec<Jwk>, bool), OidcError> {
        if !force_refresh {
            let guard = self.cache.read().await;
            if let Some(entry) = guard.as_ref()
                && entry.jwks_uri == jwks_uri
                && entry.fetched_at.elapsed() < self.ttl
            {
                return Ok((entry.keys.clone(), false));
            }
        }

        let keys = fetch_jwks(client, jwks_uri).await?;
        let mut guard = self.cache.write().await;
        *guard = Some(CachedJwks {
            jwks_uri: jwks_uri.to_owned(),
            keys: keys.clone(),
            fetched_at: Instant::now(),
        });
        Ok((keys, true))
    }
}

/// Fetch and filter asymmetric signing keys from an OIDC provider's `jwks_uri`.
pub async fn fetch_jwks(client: &reqwest::Client, jwks_uri: &str) -> Result<Vec<Jwk>, OidcError> {
    let response = client
        .get(jwks_uri)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|err| OidcError::Http(format!("JWKS request failed: {err}")))?;

    if !response.status().is_success() {
        return Err(OidcError::Http(format!(
            "JWKS endpoint returned HTTP {}",
            response.status().as_u16()
        )));
    }

    let raw_set: RawJwkSet = response
        .json()
        .await
        .map_err(|err| OidcError::InvalidResponse(format!("invalid JWKS JSON: {err}")))?;

    let mut usable_keys = Vec::with_capacity(raw_set.keys.len());
    for raw_key in raw_set.keys {
        let Ok(jwk) = serde_json::from_value::<Jwk>(raw_key) else {
            tracing::debug!("skipping unsupported JWK entry in provider JWKS");
            continue;
        };
        if is_usable_asymmetric_signing_jwk(&jwk) {
            usable_keys.push(jwk);
        }
    }

    Ok(usable_keys)
}

/// Only allow asymmetric digital signature algorithms for OIDC JWKS verification.
pub const fn is_allowed_asymmetric_alg(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

fn is_usable_asymmetric_signing_jwk(jwk: &Jwk) -> bool {
    let valid_use = match &jwk.common.public_key_use {
        None => true,
        Some(PublicKeyUse::Signature) => true,
        Some(_) => false,
    };
    if !valid_use {
        return false;
    }

    match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => true,
        AlgorithmParameters::EllipticCurve(ec) => {
            matches!(ec.curve, EllipticCurve::P256 | EllipticCurve::P384)
        }
        AlgorithmParameters::OctetKeyPair(okp) => okp.curve == EllipticCurve::Ed25519,
        _ => false,
    }
}

fn key_alg_to_asymmetric_alg(key_alg: KeyAlgorithm) -> Option<Algorithm> {
    match key_alg {
        KeyAlgorithm::RS256 => Some(Algorithm::RS256),
        KeyAlgorithm::RS384 => Some(Algorithm::RS384),
        KeyAlgorithm::RS512 => Some(Algorithm::RS512),
        KeyAlgorithm::PS256 => Some(Algorithm::PS256),
        KeyAlgorithm::PS384 => Some(Algorithm::PS384),
        KeyAlgorithm::PS512 => Some(Algorithm::PS512),
        KeyAlgorithm::ES256 => Some(Algorithm::ES256),
        KeyAlgorithm::ES384 => Some(Algorithm::ES384),
        KeyAlgorithm::EdDSA => Some(Algorithm::EdDSA),
        _ => None,
    }
}

fn jwk_matches_algorithm(jwk: &Jwk, alg: Algorithm) -> bool {
    if let Some(key_alg) = jwk.common.key_algorithm
        && key_alg_to_asymmetric_alg(key_alg) != Some(alg)
    {
        return false;
    }

    match alg {
        Algorithm::RS256
        | Algorithm::RS384
        | Algorithm::RS512
        | Algorithm::PS256
        | Algorithm::PS384
        | Algorithm::PS512 => matches!(jwk.algorithm, AlgorithmParameters::RSA(_)),
        Algorithm::ES256 => matches!(
            &jwk.algorithm,
            AlgorithmParameters::EllipticCurve(ec) if ec.curve == EllipticCurve::P256
        ),
        Algorithm::ES384 => matches!(
            &jwk.algorithm,
            AlgorithmParameters::EllipticCurve(ec) if ec.curve == EllipticCurve::P384
        ),
        Algorithm::EdDSA => matches!(
            &jwk.algorithm,
            AlgorithmParameters::OctetKeyPair(okp) if okp.curve == EllipticCurve::Ed25519
        ),
        _ => false,
    }
}

fn select_matching_jwk(keys: &[Jwk], kid: Option<&str>, alg: Algorithm) -> Option<Jwk> {
    match kid {
        Some(target_kid) => keys
            .iter()
            .find(|jwk| {
                jwk.common.key_id.as_deref() == Some(target_kid) && jwk_matches_algorithm(jwk, alg)
            })
            .cloned(),
        None => {
            let mut matching = keys.iter().filter(|jwk| jwk_matches_algorithm(jwk, alg));
            let first = matching.next()?;
            if matching.next().is_some() {
                return None;
            }
            Some(first.clone())
        }
    }
}
