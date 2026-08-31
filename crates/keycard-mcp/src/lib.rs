//! Framework-neutral MCP authentication and grant orchestration for Keycard.
//!
//! [`AuthProvider`] consumes a bearer token that an adapter has already
//! verified with [`keycard_http::BearerAuthenticator`]. It exchanges that
//! request-local token for the resources in a [`Grant`] and records partial
//! success in Keycard's root [`AccessContext`].
//!
//! This crate intentionally contains no request parsing, route mounting, or
//! dependency on a Rust MCP or web framework.
//!
//! Grants can stack resources and override scopes without performing work
//! until they are passed to an [`AuthProvider`]:
//!
//! ```
//! use keycard_mcp::Grant;
//!
//! let grant = Grant::for_resources(["https://calendar.example", "https://mail.example"])
//!     .scope("profile:read")
//!     .scope_for("https://mail.example", "mail:send");
//! assert_eq!(grant.resources().len(), 2);
//! ```

mod grant;
mod metadata;
mod provider;

pub use grant::Grant;
pub use keycard::{AccessContext, AccessContextStatus};
pub use keycard_http::{protected_resource_metadata_url, ProtectedResourceMetadata};
pub use metadata::MetadataBuilder;
pub use provider::{AuthProvider, AuthProviderBuilder, ProviderError, ProviderErrorKind};
