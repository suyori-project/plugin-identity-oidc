# Suyori OIDC & SCIM Identity Plugin

Official OpenID Connect and SCIM 2.0 identity plugin for [Suyori](https://github.com/suyori-project), licensed under `AGPL-3.0-or-later`.

`suyori-plugin-identity-oidc` translates standard OpenID Connect discovery, Authorization Code + PKCE (S256), RFC 8628 Device Authorization Grant, token validation, and inbound SCIM 2.0 user/group provisioning into Suyori's `IdentityPluginService` ConnectRPC contract.

## Capabilities

- **OIDC Discovery & PKCE (S256)**: Builds authorization URLs and exchanges authorization codes using `.well-known/openid-configuration`.
- **Device Authorization Grant (RFC 8628)**: Starts device login flows and polls token endpoints for TV and headless clients.
- **Credential Validation**: Validates bearer tokens via OIDC token introspection and `/userinfo`.
- **Inbound SCIM 2.0**: Handles authenticated `/Users` and `/Groups` `GET`, `POST`, `PUT`, `PATCH`, and `DELETE` requests, returning canonical principal upserts and deactivations to Suyori Core.

## Configuration

| Environment Variable | Required | Description |
| --- | --- | --- |
| `SUYORI_LISTEN_ADDR` | No | Listen address (default `0.0.0.0:8081`) |
| `OIDC_ISSUER_URL` | Yes | Base OIDC issuer URL hosting `/.well-known/openid-configuration` |
| `OIDC_CLIENT_ID` | Yes | OIDC client identifier |
| `OIDC_CLIENT_SECRET_FILE` | No | `file://` path to confidential client secret |
| `OIDC_GROUPS_CLAIM` | No | Claim name carrying group memberships (default `groups`) |
| `SCIM_BEARER_TOKEN_FILE` | No | `file://` path to bearer token protecting inbound SCIM 2.0 requests |

## Documentation & Contracts

- Operator setup and deployment guides: [`suyori-project/docs`](https://github.com/suyori-project/docs)
- Wire contracts (`suyori.plugin.v1.IdentityPluginService`): [`suyori-project/contracts`](https://github.com/suyori-project/contracts)

## Building and Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```
