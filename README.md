# Keycard Rust SDK

Idiomatic Rust crates for Keycard OAuth, protected HTTP resources, MCP, and A2A
delegation. The workspace requires Rust 1.88 or newer.

## Workspace

| Crate | Purpose |
| --- | --- |
| `keycard` | Async and optional blocking OAuth clients, discovery, PKCE, JWT verification, token exchange, impersonation, and refresh |
| `keycard-http` | Framework-neutral bearer authentication and RFC 9728 metadata |
| `keycard-axum` / `keycard-actix-web` | Axum/Tower and Actix Web protected-resource adapters |
| `keycard-mcp` | MCP grant orchestration across downstream resources |
| `keycard-rmcp` | RMCP server context and RMCP-owned client OAuth composition |
| `keycard-a2a` | Agent Card discovery, delegated token exchange, and A2A invocation |

Until the crates are published, consume them directly from GitHub:

```toml
[dependencies]
keycard = { git = "https://github.com/crdant/keycard.rs" }
keycard-axum = { git = "https://github.com/crdant/keycard.rs" }
```

Pin `rev = "<audited-commit>"` in production for reproducible builds. `keycard`
uses rustls by default; select `default-features = false, features =
["native-tls"]` for native TLS. `keycard-a2a` exposes the same TLS choices.

## OAuth exchanges

Configure credentials outside source control, then exchange a caller token
directly for a downstream resource:

```rust,no_run
use keycard::Client;

# async fn run(client_id: String, client_secret: String) -> Result<(), keycard::Error> {
let client = Client::builder("https://<zone-id>.keycard.cloud")
    .basic_auth(client_id, client_secret)
    .build()?;

let downstream = client
    .exchange("caller-access-token")
    .resource("https://api.example.com")
    .scope("records:read")
    .send()
    .await?;
# let _ = downstream;
# Ok(())
# }
```

For an identity resolved from already-verified claims, Keycard's out-of-band
substitute-user exchange avoids accepting an impersonation target from an
untrusted header, body, or tool argument:

```rust,no_run
# async fn run(client: &keycard::Client) -> Result<(), keycard::Error> {
let token = client
    .impersonate("verified-user-id", "https://api.example.com")
    .scope("records:read")
    .send()
    .await?;
# let _ = token;
# Ok(())
# }
```

Use a refresh token returned by an authorization-code or prior refresh grant
without logging or formatting its value:

```rust,no_run
# async fn run(client: &keycard::Client, refresh: keycard::SecretString) -> Result<(), keycard::Error> {
let renewed = client
    .refresh_token(refresh)
    .scope("openid")
    .send()
    .await?;
# let _ = renewed;
# Ok(())
# }
```

## Protected resources and MCP

`keycard-http` verifies bearer tokens independently of a framework. Wrap it in
`keycard_axum::KeycardLayer` or `keycard_actix_web::KeycardAuth` to protect an
Axum/Tower or Actix Web service while serving RFC 9728 metadata publicly.
Both adapters require an explicit externally visible resource URL and never
trust request forwarding headers to construct security metadata.

`keycard-mcp::AuthProvider` exchanges a verified inbound access token for a
`keycard_mcp::Grant`, including per-resource scopes and controlled
substitute-user impersonation. `keycard-rmcp` attaches that request-local access
to RMCP server extensions. Its independent `server`, `client`, `auth`,
transport, and TLS features allow client-only and server-only builds.

For an RMCP client, compose `rmcp::transport::auth::OAuthState` with
`keycard_rmcp::authorized_streamable_http_transport`. RMCP owns protected
resource discovery, DCR, PKCE callback handling, credential storage, and token
refresh. See `crates/keycard-rmcp/examples/client_oauth.rs`; it compiles without
performing browser or network work.

## Secret handling

Secret-bearing SDK types redact `Debug` output, and user-facing error `Display`
implementations redact response diagnostics. `SecretString` intentionally does
not implement `Display`; access requires `expose_secret` or `into_inner`.
These protections reduce accidental logging, but values are ordinary owned
memory and **memory zeroization is not currently guaranteed**.

The clients intentionally do not retry token requests. Apply retry policy only
where it is safe for the operation and environment.

## Release checks

The release-readiness checks are:

```sh
cargo +1.88 check --workspace --all-targets --all-features
cargo test --workspace --all-features
cargo test --workspace --no-default-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps
cargo package --workspace --allow-dirty
cargo semver-checks check-release  # when cargo-semver-checks is installed
```

Before publishing, inspect every generated `.crate` archive. Cargo's workspace
packaging verifies the local crates together in dependency order.
