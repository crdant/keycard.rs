//! OAuth 2.0 primitives for [Keycard](https://www.keycard.ai/).
//!
//! [`Client`] is asynchronous. Enable the `blocking` feature to use the
//! synchronous [`blocking::Client`]. Both clients expose the same fluent
//! request API.
//!
//! ```no_run
//! # async fn example() -> Result<(), keycard::Error> {
//! let client = keycard::Client::builder("https://example.keycard.cloud")
//!     .basic_auth("client-id", "client-secret")
//!     .build()?;
//!
//! let token = client
//!     .exchange("user-access-token")
//!     .resource("https://api.github.com")
//!     .scope("repo:read")
//!     .send()
//!     .await?;
//! # Ok(())
//! # }
//! ```

mod access_context;
mod challenge;
mod client;
mod clock;
mod credential;
mod error;
pub mod jwks;
pub mod jwt;
mod models;
pub mod pkce;
mod protocol;
mod secret;
mod token_verifier;
mod transport;

#[cfg(feature = "blocking")]
pub mod blocking;

pub use access_context::{AccessContext, AccessContextStatus};
pub use challenge::{
    fetch_protected_resource_metadata, parse_resource_metadata_url, resolve_authorization_server,
    ProtectedResourceMetadata, ResolvedAuthorizationServer,
};
pub use client::{
    AuthorizationCodeBuilder, Client, ClientBuilder, ClientCredentialsBuilder,
    ImpersonationBuilder, RefreshTokenBuilder, RegistrationBuilder, TokenExchangeBuilder,
};
pub use clock::{Clock, SystemClock};
pub use credential::{
    ApplicationCredential, ClientAuthentication, ClientSecret, CredentialContext, CredentialError,
    FilePrivateKeyStorage, ManagedRsaKeyring, PrivateKeyStorage, PublicJwk, PublicJwks,
    WebIdentity, JWT_BEARER_ASSERTION_TYPE,
};
pub use error::{
    ConfigurationError, ConfigurationErrorKind, Error, ErrorDetail, HttpError, OAuthError,
    ProtocolError, ProtocolErrorKind, ResourceAccessError, ResponseDiagnostic, Result,
};
pub use http::{HeaderMap, Method, StatusCode};
pub use models::{
    AuthorizationServerMetadata, AuthorizeRequest, ClientRegistration, ClientRegistrationResponse,
    Pkce, TokenResponse,
};
pub use pkce::{
    authorize_url, authorize_url_with_method, generate_code_challenge,
    generate_code_challenge_with_method, generate_code_verifier, generate_pkce,
    generate_pkce_with_method, PkceMethod,
};
#[cfg(feature = "native-auth")]
pub use pkce::{
    BrowserOpener, CallbackServer, DefaultBrowserOpener, NativeAuthenticationBuilder,
    PendingCallback, DEFAULT_AUTHORIZATION_TIMEOUT, DEFAULT_REDIRECT_URI,
};
pub use secret::SecretString;
pub use token_verifier::{AccessToken, TokenVerifier, TokenVerifierBuilder};
pub use transport::{HttpRequest, HttpResponse, HttpTransport, ReqwestTransport};
pub use url::Url;

/// RFC 8693 token-exchange grant type.
pub const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// RFC 8693 access-token type.
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
/// Keycard substitute-user token type used for impersonation.
pub const SUBSTITUTE_USER_TOKEN_TYPE: &str = "urn:keycard:params:oauth:token-type:substitute-user";
