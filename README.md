# Keycard Rust SDK

An idiomatic Rust SDK for Keycard's OAuth 2.0 primitives. It supports async and
synchronous applications, lazy RFC 8414 discovery, and a fluent request API.

> This initial crate covers the core OAuth flows shared by Keycard's Ruby,
> Python, TypeScript, and Go SDKs. JWT utilities, MCP server middleware, and A2A
> integrations belong in focused crates or later modules built on this core.

## Features

- Authorization-server discovery with issuer validation and caching
- Client credentials grants
- RFC 8693 token exchange
- Keycard substitute-user impersonation
- PKCE generation, authorization URLs, and authorization-code exchange
- RFC 7591 dynamic client registration
- Typed OAuth, HTTP, transport, configuration, and protocol errors
- Endpoint overrides and custom HTTP clients
- Injectable transports, application credentials, and clocks
- Redacted secret values for tokens and client credentials
- Rustls by default; optional native TLS
- Optional synchronous API through the `blocking` feature

## Async usage

```rust,no_run
use keycard::Client;

# async fn run() -> Result<(), keycard::Error> {
let client = Client::builder("https://<zone-id>.keycard.cloud")
    .basic_auth("client-id", "client-secret")
    .build()?;

let token = client
    .exchange("user-access-token")
    .resource("https://api.github.com")
    .scope("repo:read")
    .send()
    .await?;

println!("token type: {}", token.token_type);
# Ok(())
# }
```

## Synchronous usage

Enable the feature:

```toml
[dependencies]
keycard = { version = "0.1", features = ["blocking"] }
```

Then use the matching blocking API:

```rust,no_run
use keycard::blocking::Client;

# fn run() -> Result<(), keycard::Error> {
let client = Client::builder("https://<zone-id>.keycard.cloud")
    .basic_auth("client-id", "client-secret")
    .build()?;

let token = client
    .client_credentials()
    .resource("https://api.github.com")
    .send()?;
# Ok(())
# }
```

## PKCE

```rust
use keycard::{authorize_url, generate_pkce, AuthorizeRequest, Url};

let pkce = generate_pkce();
let request = AuthorizeRequest::new(
    "public-client-id",
    Url::parse("http://127.0.0.1:8080/callback")?,
    &pkce.challenge,
)
.scopes(["openid", "profile"])
.state("csrf-state");

let url = authorize_url(
    &Url::parse("https://issuer.example/authorize")?,
    &request,
);
# Ok::<(), url::ParseError>(())
```

The async and blocking clients intentionally do not retry token requests.
Callers can apply retry policy appropriate to their operation and environment.

## Workspace

The root `keycard` crate contains OAuth primitives. Framework-neutral A2A,
HTTP-authentication, and MCP crates are scaffolded under `crates/` for the next
porting workstreams. See [PORTING.md](PORTING.md) for ownership boundaries and
merge order.
