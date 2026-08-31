use std::sync::Arc;

use crate::{ClientRegistration, ClientRegistrationResponse, Result};

use super::{Client, Runtime};

#[must_use = "a registration request does nothing until send is called"]
pub struct RegistrationBuilder {
    pub(super) inner: crate::RegistrationBuilder,
    pub(super) runtime: Arc<Runtime>,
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

impl Client {
    pub fn register(&self, registration: ClientRegistration) -> RegistrationBuilder {
        RegistrationBuilder {
            inner: self.inner.register(registration),
            runtime: self.runtime.clone(),
        }
    }
}
