# Suyori OIDC & SCIM Identity Plugin

Official OpenID Connect and SCIM 2.0 identity plugin for [Suyori](https://github.com/suyori-project), licensed under `AGPL-3.0-or-later`.

`suyori-plugin-identity-oidc` translates standard OpenID Connect discovery, Authorization Code + PKCE (S256) with `nonce`, token refresh, RFC 8628 Device Authorization Grant, cryptographic JWKS JWT verification, token introspection/UserInfo, and inbound SCIM 2.0 user/group provisioning into Suyori's `IdentityPluginService` ConnectRPC contract.

## Capabilities

- **OIDC Discovery & PKCE (S256)**: Caches `/.well-known/openid-configuration` with configurable TTL (default 15 min), builds authorization URLs with PKCE S256 and `nonce`, exchanges codes, and refreshes tokens via `RefreshToken`.
- **Cryptographic JWKS Verification**: Fetches and caches `jwks_uri` (default 10 min TTL) with single forced refresh on unknown `kid` for key rotation; verifies `RS256`–`RS512`, `PS256`–`PS512`, `ES256`, `ES384`, and `EdDSA` signatures via `aws-lc-rs`; enforces `iss`, `aud` (+ `azp` for multi-audience tokens), `exp`, `nbf`, and `nonce`; strictly rejects `alg: "none"`, symmetric algorithms, and unverified fallbacks.
- **Client Authentication**: Defaults to `client_secret_basic` (RFC 6749 §2.3.1 HTTP Basic auth) when a client secret is configured, with optional `OIDC_TOKEN_AUTH_METHOD=client_secret_post`.
- **Device Authorization Grant (RFC 8628)**: Starts device login flows, polls token endpoints, and surfaces `slow_down` backoff via response metadata (`x-suyori-slow-down` and `retry-after`).
- **Credential Validation**: Cryptographically verifies JWT bearer tokens via JWKS first, or validates opaque access tokens via RFC 7662 introspection and `/userinfo`.
- **Inbound SCIM 2.0**: Handles authenticated `/Users` and `/Groups` `GET` (with `filter`, `startIndex`, `count`), `POST`, `PUT`, `PATCH`, and `DELETE`, returning `Content-Type: application/scim+json` (and `Location` on `201 Created`) alongside canonical principal deltas for Suyori Core. Canonical SCIM principal persistence lives in Suyori Core; `SCIM_STATE_FILE` optionally persists the plugin's local directory projection across restarts.

## Configuration

| Environment Variable | Required | Description |
| --- | --- | --- |
| `SUYORI_LISTEN_ADDR` | No | Listen address (default `0.0.0.0:8081`, serves ConnectRPC + `GET /healthz`) |
| `OIDC_ISSUER_URL` | Yes | Base OIDC issuer URL hosting `/.well-known/openid-configuration` |
| `OIDC_CLIENT_ID` | Yes | OIDC client identifier |
| `OIDC_CLIENT_SECRET_FILE` | No | `file://` path to confidential client secret |
| `OIDC_TOKEN_AUTH_METHOD` | No | `client_secret_basic` (default) or `client_secret_post` |
| `OIDC_GROUPS_CLAIM` | No | Claim name carrying group memberships (default `groups`) |
| `OIDC_DISCOVERY_CACHE_TTL_SECS` | No | Discovery document cache TTL in seconds (default `900`) |
| `OIDC_JWKS_CACHE_TTL_SECS` | No | JWKS cache TTL in seconds (default `600`) |
| `OIDC_JWT_CLOCK_SKEW_SECS` | No | Allowed JWT `exp`/`nbf` clock skew leeway in seconds (default `30`) |
| `SCIM_BEARER_TOKEN_FILE` | No | `file://` path to bearer token protecting inbound SCIM 2.0 requests |
| `SCIM_STATE_FILE` | No | Optional JSON file path for atomic local SCIM projection snapshots |

## Documentation & Contracts

- Operator setup and deployment guides: [`suyori-project/docs`](https://github.com/suyori-project/docs)
- Wire contracts (`suyori.plugin.v1.IdentityPluginService`): [`suyori-project/contracts`](https://github.com/suyori-project/contracts)

## Building and Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```
