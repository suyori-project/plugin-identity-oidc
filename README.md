# Suyori OIDC & SCIM Identity Plugin

Official OpenID Connect and SCIM 2.0 identity plugin for [Suyori](https://github.com/suyori-project), licensed under `AGPL-3.0-or-later`.

`suyori-plugin-identity-oidc` translates standard OpenID Connect discovery, Authorization Code + PKCE (S256) with `nonce`, token refresh, RFC 8628 Device Authorization Grant, cryptographic JWKS JWT verification, token introspection/UserInfo, and inbound SCIM 2.0 user/group provisioning into Suyori's `IdentityPluginService` ConnectRPC contract.

## Capabilities

- **OIDC Discovery & PKCE (S256)**: Caches `/.well-known/openid-configuration` with configurable TTL (default 15 min), builds authorization URLs with PKCE S256 and `nonce`, exchanges codes, and refreshes tokens via `RefreshToken`.
- **Cryptographic JWKS Verification**: Fetches and caches `jwks_uri` (default 10 min TTL) with single forced refresh on unknown `kid` for key rotation; verifies `RS256`–`RS512`, `PS256`–`PS512`, `ES256`, `ES384`, and `EdDSA` signatures via `aws-lc-rs`; enforces `iss`, `aud` (+ `azp` for multi-audience tokens), `exp`, `nbf`, and `nonce`; strictly rejects `alg: "none"`, symmetric algorithms, and unverified fallbacks.
- **Client Authentication**: Defaults to `client_secret_basic` (RFC 6749 §2.3.1 HTTP Basic auth) when a client secret is configured, with optional `OIDC_TOKEN_AUTH_METHOD=client_secret_post`.
- **Device Authorization Grant (RFC 8628)**: Starts device login flows, polls token endpoints, and surfaces `slow_down` backoff via response metadata (`x-suyori-slow-down` and `retry-after`).
- **Credential Validation**: Cryptographically verifies JWT bearer tokens via JWKS first, or validates opaque access tokens via RFC 7662 introspection and `/userinfo`.
- **Inbound SCIM 2.0** translates authenticated User and Group requests into principal changes for Core. The plugin supports GET, POST, PUT, PATCH and DELETE. Lists accept equality filters, `startIndex` and `count`, with at most 200 resources per page.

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

## Provisioning

Set `SCIM_BEARER_TOKEN_FILE` to a mounted credential. Use the OIDC subject as the User's `externalId` when creating an account. The plugin assigns the resource ID and keeps the subject binding stable. Omitting `active` on replacement preserves the existing activation state. Change memberships through [Group resources](https://www.rfc-editor.org/rfc/rfc7643.html#section-4.1.2). The plugin ignores read-only group lists on User creation and replacement.

Core owns accounts, roles and sessions. The adapter needs its own directory projection to answer subsequent SCIM requests. Without `SCIM_STATE_FILE`, that projection lasts only for the current process. For durable provisioning, set it to a JSON file path in a private writable directory on persistent storage. The adapter creates a sibling lock file and atomically replaces the snapshot after a successful change. Multiple writers need the same volume with file locking and atomic rename support.

A busy writer returns 503. Retry the request after the current write finishes. If the snapshot is unreadable or inconsistent, restore a valid backup before retrying. The adapter does not replace a corrupt file with an empty directory.

Run `docker build -t suyori-identity:test .` followed by `python3 -B tests/container_scim.py suyori-identity:test` on Linux to check the adapter across process restarts.
