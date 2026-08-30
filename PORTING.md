# SDK porting workstreams

This repository is structured so the remaining Keycard SDK surface can be
ported on independent branches and worktrees.

## Stable foundation contracts

The OAuth crate owns the contracts consumed by every higher layer:

- `HttpTransport`, `HttpRequest`, and `HttpResponse` for injectable HTTP
- `ApplicationCredential`, `CredentialContext`, and `ClientAuthentication`
- `Clock` for deterministic token and JWT validation
- `SecretString` for values that must not appear in debug output
- OAuth models and typed errors

Changes to these contracts require integration review because they affect more
than one workstream.

## Worktree ownership

| Workstream | Owned paths |
| --- | --- |
| JWT, JWKS, token verification | `src/jwt/**`, `src/jwks/**`, `src/token_verifier.rs` |
| PKCE and native authentication | `src/pkce/**`, `src/challenge.rs` |
| Access context | `src/access_context.rs` |
| A2A protocol and delegation | `crates/keycard-a2a/**` |
| HTTP bearer authentication | `crates/keycard-http/**` |
| MCP grants and orchestration | `crates/keycard-mcp/**` |
| Conformance | `tests/conformance/**` |

The integration owner controls `Cargo.toml`, `Cargo.lock`, top-level exports,
and aggregate documentation. Feature branches should test with their local
lockfile changes but avoid committing `Cargo.lock`; the integration owner
regenerates it after merges.

Async operation implementations and blocking facades live in matching files
under `src/client/` and `src/blocking/`. A workstream adding an OAuth operation
should own one uniquely named file in each directory rather than editing the
module roots.

## Merge order

1. JWT/JWKS, PKCE, AccessContext, A2A protocol, and conformance can start from
   the foundation commit in parallel.
2. Application credentials integrate after the JWT signer contract lands.
3. HTTP bearer authentication integrates after token verification.
4. MCP integrates after credentials, HTTP auth, and AccessContext.
5. Framework adapters integrate after MCP core.

All commits and non-fast-forward merge commits must use the configured Amp SSH
signer.
