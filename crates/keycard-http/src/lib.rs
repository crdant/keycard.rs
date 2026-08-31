//! Framework-neutral protected-resource authentication for Keycard.
//!
//! [`BearerAuthenticator`] parses an HTTP `Authorization` header, delegates
//! verification through [`BearerTokenVerifier`], and returns an [`AuthContext`]
//! suitable for request-local storage. Errors convert to safe [`HttpOutcome`]
//! values without exposing the bearer token or verifier diagnostics.

mod auth;
mod metadata;

pub use auth::{
    AuthContext, AuthenticationError, AuthenticationErrorKind, BearerAuthenticator,
    BearerTokenVerifier, HttpOutcome, VerificationError,
};
pub use metadata::{protected_resource_metadata_url, ProtectedResourceMetadata};
