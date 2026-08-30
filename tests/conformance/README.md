# Transport conformance suite

This directory contains language-neutral wire fixtures and the reusable mock
transport that executes them. The integration entry point is
`tests/keycard_conformance.rs`; it uses only public SDK APIs and never opens a
network socket.

Each JSON fixture contains one or more exchanges with a `request` and
`response`. Requests specify the exact method, URL, headers, and one of `form`,
`json`, or `body`. Responses specify the status, headers, and either `json` or
`body`. Form fields are compared as decoded key/value pairs rather than by
serialization order, and JSON bodies are compared structurally. This keeps
fixtures portable to the other Keycard SDKs and leaves the transport schema
usable for JWT/JWKS and later modules.

Fixtures may contain several exchanges when ordering matters. The mock rejects
unexpected requests and `assert_finished` rejects unconsumed exchanges.

The expected wire behavior follows RFC 8414, RFC 7591, RFC 7636, RFC 8693, and
the official Keycard Ruby, Python, TypeScript, and Go SDKs. Known divergences
should be kept as ignored executable tests rather than changing production code
to make a fixture pass. The initial fixture set has no ignored cases.

## Coverage

| Fixture area | Behavior |
| --- | --- |
| `discovery` | well-known URL, issuer validation, malformed metadata, caching |
| `client_credentials` | Basic authentication and token parsing |
| `token_exchange` | RFC 8693 fields and substitute-user impersonation |
| `registration` | RFC 7591 JSON and initial access token |
| `authorization_code` | public-client code exchange |
| `errors` | OAuth errors and malformed successful responses |
| `overrides` | token and registration endpoint override precedence |
| `pkce.json` | RFC 7636 generation constraints and authorization URL |

Async and blocking clients execute the same client-credentials fixture when
the `blocking` feature is enabled.
