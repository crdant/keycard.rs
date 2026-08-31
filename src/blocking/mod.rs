//! Synchronous client API. Enable the `blocking` crate feature to use it.
//!
//! The blocking client drives the same implementation and models as the async
//! client. Do not call it from an asynchronous runtime; use [`crate::Client`]
//! there instead.

mod authorization_code;
mod client_credentials;
#[cfg(feature = "native-auth")]
mod native_authentication;
mod refresh_token;
mod registration;
mod token_exchange;

use std::{sync::Arc, time::Duration};

use url::Url;

use crate::{ApplicationCredential, AuthorizationServerMetadata, HttpTransport, Result};

pub use authorization_code::AuthorizationCodeBuilder;
pub use client_credentials::ClientCredentialsBuilder;
#[cfg(feature = "native-auth")]
pub use native_authentication::NativeAuthenticationBuilder;
pub use refresh_token::RefreshTokenBuilder;
pub use registration::RegistrationBuilder;
pub use token_exchange::{ImpersonationBuilder, TokenExchangeBuilder};

type Runtime = tokio::runtime::Runtime;

/// Synchronous Keycard OAuth client and entry point for fluent OAuth operations.
#[derive(Clone)]
pub struct Client {
    inner: crate::Client,
    runtime: Arc<Runtime>,
}

/// Fluent configuration for a synchronous [`Client`].
#[must_use = "a client builder does nothing until build is called"]
pub struct ClientBuilder {
    inner: crate::ClientBuilder,
}

impl Client {
    pub fn builder(issuer: impl Into<String>) -> ClientBuilder {
        ClientBuilder {
            inner: crate::Client::builder(issuer),
        }
    }

    pub fn new(issuer: impl Into<String>) -> Result<Self> {
        Self::builder(issuer).build()
    }

    pub fn discover(&self) -> Result<AuthorizationServerMetadata> {
        self.runtime.block_on(self.inner.discover()).cloned()
    }

    pub fn token_endpoint(&self) -> Result<Url> {
        self.runtime.block_on(self.inner.token_endpoint())
    }

    pub fn authorization_endpoint(&self) -> Result<Url> {
        self.runtime.block_on(self.inner.authorization_endpoint())
    }
}

impl ClientBuilder {
    pub fn basic_auth(
        self,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        Self {
            inner: self.inner.basic_auth(client_id, client_secret),
        }
    }

    pub fn credential(self, credential: impl ApplicationCredential + 'static) -> Self {
        Self {
            inner: self.inner.credential(credential),
        }
    }

    pub fn credential_arc(self, credential: Arc<dyn ApplicationCredential>) -> Self {
        Self {
            inner: self.inner.credential_arc(credential),
        }
    }

    pub fn initial_access_token(self, token: impl Into<String>) -> Self {
        Self {
            inner: self.inner.initial_access_token(token),
        }
    }

    pub fn token_endpoint(self, endpoint: Url) -> Self {
        Self {
            inner: self.inner.token_endpoint(endpoint),
        }
    }

    pub fn registration_endpoint(self, endpoint: Url) -> Self {
        Self {
            inner: self.inner.registration_endpoint(endpoint),
        }
    }

    pub fn timeout(self, timeout: Duration) -> Self {
        Self {
            inner: self.inner.timeout(timeout),
        }
    }

    pub fn transport(self, transport: impl HttpTransport + 'static) -> Self {
        Self {
            inner: self.inner.transport(transport),
        }
    }

    pub fn transport_arc(self, transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            inner: self.inner.transport_arc(transport),
        }
    }

    pub fn build(self) -> Result<Client> {
        let runtime = Runtime::new().map_err(|error| {
            crate::Error::configuration(
                crate::ConfigurationErrorKind::RuntimeInitialization,
                format!("failed to create async runtime: {error}"),
            )
        })?;
        Ok(Client {
            inner: self.inner.build()?,
            runtime: Arc::new(runtime),
        })
    }
}
