//! Synchronous client API. Enable the `blocking` crate feature to use it.
//!
//! The blocking client drives the same implementation and models as the async
//! client. Do not call it from an asynchronous runtime; use [`crate::Client`]
//! there instead.

use std::{sync::Arc, time::Duration};

use url::Url;

use crate::{
    AuthorizationServerMetadata, ClientRegistration, ClientRegistrationResponse, Result,
    TokenResponse,
};

/// Synchronous Keycard OAuth client.
#[derive(Clone)]
pub struct Client {
    inner: crate::Client,
    runtime: Arc<tokio::runtime::Runtime>,
}

/// Fluent configuration for a synchronous [`Client`].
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

    pub fn client_credentials(&self) -> ClientCredentialsBuilder {
        ClientCredentialsBuilder {
            inner: self.inner.client_credentials(),
            runtime: self.runtime.clone(),
        }
    }

    pub fn exchange(&self, subject_token: impl Into<String>) -> TokenExchangeBuilder {
        TokenExchangeBuilder {
            inner: self.inner.exchange(subject_token),
            runtime: self.runtime.clone(),
        }
    }

    pub fn impersonate(
        &self,
        user_identifier: impl Into<String>,
        resource: impl Into<String>,
    ) -> ImpersonationBuilder {
        ImpersonationBuilder {
            inner: self.inner.impersonate(user_identifier, resource),
            runtime: self.runtime.clone(),
        }
    }

    pub fn authorization_code(
        &self,
        code: impl Into<String>,
        verifier: impl Into<String>,
        redirect_uri: Url,
    ) -> AuthorizationCodeBuilder {
        AuthorizationCodeBuilder {
            inner: self.inner.authorization_code(code, verifier, redirect_uri),
            runtime: self.runtime.clone(),
        }
    }

    pub fn register(&self, registration: ClientRegistration) -> RegistrationBuilder {
        RegistrationBuilder {
            inner: self.inner.register(registration),
            runtime: self.runtime.clone(),
        }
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

    pub fn build(self) -> Result<Client> {
        let runtime = tokio::runtime::Runtime::new().map_err(|error| {
            crate::Error::Configuration(format!("failed to create async runtime: {error}"))
        })?;
        Ok(Client {
            inner: self.inner.build()?,
            runtime: Arc::new(runtime),
        })
    }
}

pub struct ClientCredentialsBuilder {
    inner: crate::ClientCredentialsBuilder,
    runtime: Arc<tokio::runtime::Runtime>,
}

impl ClientCredentialsBuilder {
    pub fn resource(self, resource: impl Into<String>) -> Self {
        Self {
            inner: self.inner.resource(resource),
            runtime: self.runtime,
        }
    }

    pub fn scope(self, scope: impl Into<String>) -> Self {
        Self {
            inner: self.inner.scope(scope),
            runtime: self.runtime,
        }
    }

    pub fn scopes<I, S>(self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            inner: self.inner.scopes(scopes),
            runtime: self.runtime,
        }
    }

    pub fn client_assertion(
        self,
        assertion: impl Into<String>,
        assertion_type: impl Into<String>,
    ) -> Self {
        Self {
            inner: self.inner.client_assertion(assertion, assertion_type),
            runtime: self.runtime,
        }
    }

    pub fn client_id(self, client_id: impl Into<String>) -> Self {
        Self {
            inner: self.inner.client_id(client_id),
            runtime: self.runtime,
        }
    }

    pub fn send(self) -> Result<TokenResponse> {
        self.runtime.block_on(self.inner.send())
    }
}

pub struct TokenExchangeBuilder {
    inner: crate::TokenExchangeBuilder,
    runtime: Arc<tokio::runtime::Runtime>,
}

impl TokenExchangeBuilder {
    pub fn subject_token_type(self, token_type: impl Into<String>) -> Self {
        Self {
            inner: self.inner.subject_token_type(token_type),
            runtime: self.runtime,
        }
    }

    pub fn resource(self, resource: impl Into<String>) -> Self {
        Self {
            inner: self.inner.resource(resource),
            runtime: self.runtime,
        }
    }

    pub fn audience(self, audience: impl Into<String>) -> Self {
        Self {
            inner: self.inner.audience(audience),
            runtime: self.runtime,
        }
    }

    pub fn scope(self, scope: impl Into<String>) -> Self {
        Self {
            inner: self.inner.scope(scope),
            runtime: self.runtime,
        }
    }

    pub fn scopes<I, S>(self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            inner: self.inner.scopes(scopes),
            runtime: self.runtime,
        }
    }

    pub fn requested_token_type(self, token_type: impl Into<String>) -> Self {
        Self {
            inner: self.inner.requested_token_type(token_type),
            runtime: self.runtime,
        }
    }

    pub fn actor_token(self, token: impl Into<String>, token_type: impl Into<String>) -> Self {
        Self {
            inner: self.inner.actor_token(token, token_type),
            runtime: self.runtime,
        }
    }

    pub fn client_assertion(
        self,
        assertion: impl Into<String>,
        assertion_type: impl Into<String>,
    ) -> Self {
        Self {
            inner: self.inner.client_assertion(assertion, assertion_type),
            runtime: self.runtime,
        }
    }

    pub fn client_id(self, client_id: impl Into<String>) -> Self {
        Self {
            inner: self.inner.client_id(client_id),
            runtime: self.runtime,
        }
    }

    pub fn send(self) -> Result<TokenResponse> {
        self.runtime.block_on(self.inner.send())
    }
}

pub struct ImpersonationBuilder {
    inner: crate::ImpersonationBuilder,
    runtime: Arc<tokio::runtime::Runtime>,
}

impl ImpersonationBuilder {
    pub fn scope(self, scope: impl Into<String>) -> Self {
        Self {
            inner: self.inner.scope(scope),
            runtime: self.runtime,
        }
    }

    pub fn scopes<I, S>(self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            inner: self.inner.scopes(scopes),
            runtime: self.runtime,
        }
    }

    pub fn send(self) -> Result<TokenResponse> {
        self.runtime.block_on(self.inner.send())
    }
}

pub struct AuthorizationCodeBuilder {
    inner: crate::AuthorizationCodeBuilder,
    runtime: Arc<tokio::runtime::Runtime>,
}

impl AuthorizationCodeBuilder {
    pub fn resource(self, resource: impl Into<String>) -> Self {
        Self {
            inner: self.inner.resource(resource),
            runtime: self.runtime,
        }
    }

    pub fn client_id(self, client_id: impl Into<String>) -> Self {
        Self {
            inner: self.inner.client_id(client_id),
            runtime: self.runtime,
        }
    }

    pub fn send(self) -> Result<TokenResponse> {
        self.runtime.block_on(self.inner.send())
    }
}

pub struct RegistrationBuilder {
    inner: crate::RegistrationBuilder,
    runtime: Arc<tokio::runtime::Runtime>,
}

impl RegistrationBuilder {
    pub fn initial_access_token(self, token: impl Into<String>) -> Self {
        Self {
            inner: self.inner.initial_access_token(token),
            runtime: self.runtime,
        }
    }

    pub fn send(self) -> Result<ClientRegistrationResponse> {
        self.runtime.block_on(self.inner.send())
    }
}
