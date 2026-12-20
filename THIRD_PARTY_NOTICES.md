# Third-Party Notices

`suyori-project/plugin-identity-oidc` is licensed under `AGPL-3.0-or-later`.

Key direct dependencies (audited via `deny.toml` and `cargo-deny` in CI):
- `suyori-contracts`, `suyori-plugin-sdk` (`MIT OR Apache-2.0`) — Generated Suyori v1 ConnectRPC contracts and plugin runtime SDK
- `reqwest`, `url` (`MIT OR Apache-2.0`) — Async HTTP/TLS client (using `rustls`) and URL handling
- `tokio`, `tracing`, `tracing-subscriber` (`MIT`) — Async runtime and structured logging
- `serde`, `serde_json`, `base64`, `uuid`, `thiserror` (`MIT OR Apache-2.0`) — Serialization, Base64URL decoding, UUID generation, and error types
- `tempfile` (`MIT OR Apache-2.0`) and `rustix` (`Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`) — Atomic SCIM snapshots and Unix file locks
- `axum`, `http` (`MIT`, dev-dependencies) — Loopback mock identity provider used in integration tests
