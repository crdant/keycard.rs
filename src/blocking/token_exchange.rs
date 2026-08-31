use std::sync::Arc;

use crate::{Result, TokenResponse};

use super::{Client, Runtime};

#[must_use = "a token-exchange request does nothing until send is called"]
pub struct TokenExchangeBuilder {
    pub(super) inner: crate::TokenExchangeBuilder,
    pub(super) runtime: Arc<Runtime>,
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

#[must_use = "an impersonation request does nothing until send is called"]
pub struct ImpersonationBuilder {
    pub(super) inner: crate::ImpersonationBuilder,
    pub(super) runtime: Arc<Runtime>,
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

impl Client {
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
}
