use std::sync::Arc;

use url::Url;

use crate::{Result, TokenResponse};

use super::{Client, Runtime};

#[must_use = "an authorization-code request does nothing until send is called"]
pub struct AuthorizationCodeBuilder {
    pub(super) inner: crate::AuthorizationCodeBuilder,
    pub(super) runtime: Arc<Runtime>,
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

impl Client {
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
}
