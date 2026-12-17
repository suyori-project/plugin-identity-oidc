# Repository Instructions (`plugin-identity-oidc`)

## Scope
Official Suyori identity plugin (`AGPL-3.0-or-later`) implementing `suyori.plugin.v1.PluginService` and `suyori.plugin.v1.IdentityPluginService` over ConnectRPC for OpenID Connect (PKCE S256, RFC 8628 Device Authorization Grant, UserInfo/Introspection) and inbound SCIM 2.0 user/group provisioning.

## Architectural Rules
- Keep this plugin a thin protocol mediator translating OIDC and SCIM 2.0 flows into Suyori v1 contracts; session persistence, RBAC mapping, and profile ownership remain in `suyori-core`.
- Enforce `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, and zero `.unwrap()` / `.expect()` in production library and binary code.
- Load client secrets and SCIM bearer tokens strictly via `file://` secret files (`suyori_plugin_sdk::read_secret_file`) wrapped in `SecretString`; never log secret values.
- Use `rustls` for outbound TLS; avoid OpenSSL dependencies and banned crates (`serde_yml`, `chrono`).
- Expose both `pub fn build_router(config: OidcPluginConfig) -> Router` in `src/lib.rs` (for `plugin-runner`) and a standalone binary in `src/main.rs`.
- Remain strictly protocol-generic and public-safe.

## Validation
Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, and `cargo-deny check`, and sign commits (`git commit -S`).
