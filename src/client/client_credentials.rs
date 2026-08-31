use crate::{Result, TokenResponse};

use super::{push, push_joined, Client};

/// Fluent client-credentials grant.
#[must_use = "a client-credentials request does nothing until send is called"]
pub struct ClientCredentialsBuilder {
    pub(super) client: Client,
    pub(super) resource: Option<String>,
    pub(super) scopes: Vec<String>,
    pub(super) client_assertion: Option<String>,
    pub(super) client_assertion_type: Option<String>,
    pub(super) client_id: Option<String>,
}

impl ClientCredentialsBuilder {
    pub fn resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scopes.push(scope.into());
        self
    }

    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes.extend(scopes.into_iter().map(Into::into));
        self
    }

    pub fn client_assertion(
        mut self,
        assertion: impl Into<String>,
        assertion_type: impl Into<String>,
    ) -> Self {
        self.client_assertion = Some(assertion.into());
        self.client_assertion_type = Some(assertion_type.into());
        self
    }

    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    pub async fn send(self) -> Result<TokenResponse> {
        let mut form = vec![("grant_type", "client_credentials".into())];
        push(&mut form, "resource", self.resource);
        push_joined(&mut form, "scope", self.scopes);
        push(&mut form, "client_assertion", self.client_assertion);
        push(
            &mut form,
            "client_assertion_type",
            self.client_assertion_type,
        );
        push(&mut form, "client_id", self.client_id);
        self.client.post_form(form).await
    }
}

impl Client {
    pub fn client_credentials(&self) -> ClientCredentialsBuilder {
        ClientCredentialsBuilder {
            client: self.clone(),
            resource: None,
            scopes: Vec::new(),
            client_assertion: None,
            client_assertion_type: None,
            client_id: None,
        }
    }
}
