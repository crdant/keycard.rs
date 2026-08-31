use std::{sync::Arc, time::Duration};

use url::Url;

use crate::{BrowserOpener, CallbackServer, PkceMethod, Result, TokenResponse};

use super::{Client, Runtime};

/// Synchronous facade for native browser/loopback authentication.
#[must_use = "a native-authentication request does nothing until send is called"]
pub struct NativeAuthenticationBuilder {
    inner: crate::NativeAuthenticationBuilder,
    runtime: Arc<Runtime>,
}

impl NativeAuthenticationBuilder {
    pub fn redirect_uri(self, redirect_uri: Url) -> Self {
        Self {
            inner: self.inner.redirect_uri(redirect_uri),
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

    pub fn resource(self, resource: impl Into<String>) -> Self {
        Self {
            inner: self.inner.resource(resource),
            runtime: self.runtime,
        }
    }

    pub fn timeout(self, timeout: Duration) -> Self {
        Self {
            inner: self.inner.timeout(timeout),
            runtime: self.runtime,
        }
    }

    pub fn pkce_method(self, method: PkceMethod) -> Self {
        Self {
            inner: self.inner.pkce_method(method),
            runtime: self.runtime,
        }
    }

    pub fn browser_opener(self, opener: impl BrowserOpener + 'static) -> Self {
        Self {
            inner: self.inner.browser_opener(opener),
            runtime: self.runtime,
        }
    }

    pub fn browser_opener_arc(self, opener: Arc<dyn BrowserOpener>) -> Self {
        Self {
            inner: self.inner.browser_opener_arc(opener),
            runtime: self.runtime,
        }
    }

    pub fn callback_server(self, callback: impl CallbackServer + 'static) -> Self {
        Self {
            inner: self.inner.callback_server(callback),
            runtime: self.runtime,
        }
    }

    pub fn callback_server_arc(self, callback: Arc<dyn CallbackServer>) -> Self {
        Self {
            inner: self.inner.callback_server_arc(callback),
            runtime: self.runtime,
        }
    }

    pub fn send(self) -> Result<TokenResponse> {
        self.runtime.block_on(self.inner.send())
    }
}

impl Client {
    /// Starts a synchronous native browser/loopback authorization-code flow.
    pub fn authenticate(&self, client_id: impl Into<String>) -> NativeAuthenticationBuilder {
        NativeAuthenticationBuilder {
            inner: self.inner.authenticate(client_id),
            runtime: self.runtime.clone(),
        }
    }
}
