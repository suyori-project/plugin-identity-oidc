//! OIDC claim validation and canonical `IdentityPrincipal` projection helpers.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use suyori_contracts::buffa_types::google::protobuf::Timestamp;
use suyori_contracts::suyori::plugin::v1::IdentityPrincipal;

use crate::oidc::OidcError;

/// Constant-time byte slice equality check for bearer tokens and nonces.
pub fn constant_time_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    let mut diff = lhs.len() ^ rhs.len();
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= usize::from(a ^ b);
    }
    diff == 0
}

/// Return `true` when `token` has compact JWS three-segment structure (`header.payload.signature`).
///
/// Treats tokens with an empty signature segment (e.g., `alg: "none"`) as JWT-shaped so they are
/// routed to strict cryptographic verification and explicitly rejected rather than bypassed.
pub fn looks_like_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    let Some(header) = parts.next() else {
        return false;
    };
    let Some(payload) = parts.next() else {
        return false;
    };
    let Some(_sig) = parts.next() else {
        return false;
    };
    parts.next().is_none() && !header.is_empty() && !payload.is_empty()
}

/// Enforce OIDC Core §3.1.3.7 audience (`aud`) and authorized party (`azp`) claim requirements.
///
/// - `aud` must be present and contain `client_id`.
/// - When `aud` is multi-valued (`len > 1`), `azp` must be present and equal `client_id`.
/// - Whenever `azp` is present, it must equal `client_id`.
pub fn validate_audience_and_azp(
    claims: &serde_json::Map<String, Value>,
    client_id: &str,
) -> Result<(), OidcError> {
    let aud_val = claims
        .get("aud")
        .ok_or_else(|| OidcError::Unauthorized("JWT missing required `aud` claim".into()))?;

    let is_multi_valued = match aud_val {
        Value::String(single) => {
            if single != client_id {
                return Err(OidcError::Unauthorized(
                    "JWT `aud` claim does not match configured client_id".into(),
                ));
            }
            false
        }
        Value::Array(items) => {
            if items.is_empty() {
                return Err(OidcError::Unauthorized(
                    "JWT `aud` array must not be empty".into(),
                ));
            }
            let mut matched = false;
            for item in items {
                let Some(aud_entry) = item.as_str() else {
                    return Err(OidcError::Unauthorized(
                        "JWT `aud` array contains non-string element".into(),
                    ));
                };
                if aud_entry == client_id {
                    matched = true;
                }
            }
            if !matched {
                return Err(OidcError::Unauthorized(
                    "JWT `aud` claim does not contain configured client_id".into(),
                ));
            }
            items.len() > 1
        }
        _ => {
            return Err(OidcError::Unauthorized(
                "JWT `aud` claim has invalid JSON type".into(),
            ));
        }
    };

    match claims.get("azp") {
        Some(Value::String(azp)) => {
            if azp != client_id {
                return Err(OidcError::Unauthorized(
                    "JWT `azp` claim does not match configured client_id".into(),
                ));
            }
        }
        Some(_) => {
            return Err(OidcError::Unauthorized(
                "JWT `azp` claim must be a string".into(),
            ));
        }
        None if is_multi_valued => {
            return Err(OidcError::Unauthorized(
                "multi-audience JWT missing required `azp` claim".into(),
            ));
        }
        None => {}
    }

    Ok(())
}

/// Enforce that `claims.nonce` matches `expected_nonce` when an expected nonce was provided.
pub fn validate_nonce(
    claims: &serde_json::Map<String, Value>,
    expected_nonce: &str,
) -> Result<(), OidcError> {
    if expected_nonce.is_empty() {
        return Ok(());
    }
    let Some(actual) = claims.get("nonce").and_then(Value::as_str) else {
        return Err(OidcError::Unauthorized(
            "JWT missing required `nonce` claim".into(),
        ));
    };
    if !constant_time_eq(actual.as_bytes(), expected_nonce.as_bytes()) {
        return Err(OidcError::Unauthorized("JWT `nonce` claim mismatch".into()));
    }
    Ok(())
}

/// Map verified OIDC JSON claims into a canonical [`IdentityPrincipal`].
pub fn principal_from_claims(
    claims: &serde_json::Map<String, Value>,
    groups_claim: &str,
) -> Result<IdentityPrincipal, OidcError> {
    let external_subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OidcError::InvalidResponse("OIDC claims missing required `sub`".into()))?
        .to_owned();

    let email = claims
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let username = claims
        .get("preferred_username")
        .and_then(Value::as_str)
        .or_else(|| claims.get("username").and_then(Value::as_str))
        .or_else(|| claims.get("nickname").and_then(Value::as_str))
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| (!email.is_empty()).then(|| email.clone()))
        .unwrap_or_else(|| external_subject.clone());

    let display_name = claims
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| username.clone());

    let active = claims
        .get("active")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let mut groups: Vec<String> = Vec::new();
    if let Some(raw_groups) = claims.get(groups_claim) {
        match raw_groups {
            Value::Array(items) => {
                for item in items {
                    if let Some(group) = item.as_str().map(str::trim).filter(|g| !g.is_empty())
                        && !groups.iter().any(|existing| existing == group)
                    {
                        groups.push(group.to_owned());
                    }
                }
            }
            Value::String(single) => {
                let trimmed = single.trim();
                if !trimmed.is_empty() {
                    groups.push(trimmed.to_owned());
                }
            }
            _ => {}
        }
    }

    let mut flat_claims: HashMap<String, String> = HashMap::new();
    for (key, value) in claims {
        match value {
            Value::String(s) => {
                flat_claims.insert(key.clone(), s.clone());
            }
            Value::Bool(b) => {
                flat_claims.insert(key.clone(), b.to_string());
            }
            Value::Number(n) => {
                flat_claims.insert(key.clone(), n.to_string());
            }
            _ => {}
        }
    }

    Ok(IdentityPrincipal {
        external_subject,
        username,
        display_name,
        email,
        active,
        groups,
        claims: flat_claims.into_iter().collect(),
        ..Default::default()
    })
}

/// Convert an `expires_in` delta (seconds from now) into an optional Protobuf `Timestamp`.
pub fn expires_at_from_delta(expires_in_seconds: Option<u64>) -> Option<Timestamp> {
    let delta = expires_in_seconds?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let exp_secs = now_secs.saturating_add(delta);
    Some(Timestamp {
        seconds: i64::try_from(exp_secs).unwrap_or(i64::MAX),
        nanos: 0,
        ..Default::default()
    })
}

/// Extract a Protobuf `Timestamp` from a numeric Unix `exp` claim if present.
pub fn expires_at_from_claims(claims: &serde_json::Map<String, Value>) -> Option<Timestamp> {
    claims
        .get("exp")
        .and_then(Value::as_i64)
        .map(|seconds| Timestamp {
            seconds,
            nanos: 0,
            ..Default::default()
        })
}
