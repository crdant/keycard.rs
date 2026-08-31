use std::sync::Arc;

use crate::{Result, TokenResponse};

use super::{Client, Runtime};

#[must_use = "a client-credentials request does nothing until send is called"]
pub struct ClientCredentialsBuilder {
    pub(super) inner: crate::ClientCredentialsBuilder,
    pub(super) runtime: Arc<Runtime>,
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

impl Client {
    pub fn client_credentials(&self) -> ClientCredentialsBuilder {
        ClientCredentialsBuilder {
            inner: self.inner.client_credentials(),
            runtime: self.runtime.clone(),
        }
    }
}
