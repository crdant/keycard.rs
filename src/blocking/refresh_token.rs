use std::sync::Arc;

use crate::{Result, SecretString, TokenResponse};

use super::{Client, Runtime};

/// Fluent synchronous refresh-token grant.
#[must_use = "a refresh-token request does nothing until send is called"]
pub struct RefreshTokenBuilder {
    pub(super) inner: crate::RefreshTokenBuilder,
    pub(super) runtime: Arc<Runtime>,
}

impl RefreshTokenBuilder {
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

impl Client {
    /// Starts an OAuth 2.0 refresh-token grant.
    pub fn refresh_token(&self, refresh_token: impl Into<SecretString>) -> RefreshTokenBuilder {
        RefreshTokenBuilder {
            inner: self.inner.refresh_token(refresh_token),
            runtime: self.runtime.clone(),
        }
    }
}
