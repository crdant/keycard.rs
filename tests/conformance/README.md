# Conformance fixtures

Conformance work owns this directory. Organize wire fixtures by capability:

```text
tests/conformance/
  fixtures/
    discovery/
    registration/
    client_credentials/
    token_exchange/
    pkce/
    jwt/
```

Each fixture should contain the expected request method, URL, headers and body,
plus the response status, headers and body. Tests should exercise the public
`HttpTransport` boundary so the same cases work without opening sockets and can
be reused by async and blocking clients.
