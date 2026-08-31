use crate::{ConfigurationErrorKind, Error, Result, SecretString, TokenResponse};

use super::{push, push_joined, Client};

/// Fluent refresh-token grant.
#[must_use = "a refresh-token request does nothing until send is called"]
pub struct RefreshTokenBuilder {
    pub(super) client: Client,
    pub(super) refresh_token: SecretString,
    pub(super) resource: Option<String>,
    pub(super) scopes: Vec<String>,
    pub(super) client_id: Option<String>,
}

impl RefreshTokenBuilder {
    /// Sets the RFC 8707 resource indicator for the refreshed token.
    pub fn resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    /// Adds a requested scope.
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scopes.push(scope.into());
        self
    }

    /// Adds requested scopes.
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes.extend(scopes.into_iter().map(Into::into));
        self
    }

    /// Sets the public client's ID. Confidential clients configured with an
    /// [`crate::ApplicationCredential`] do not need this form parameter.
    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Sends the refresh-token grant.
    pub async fn send(self) -> Result<TokenResponse> {
        if !self.client.has_credential() && self.client_id.is_none() {
            return Err(Error::configuration(
                ConfigurationErrorKind::MissingRequiredValue,
                "refresh-token grant requires an application credential or client_id",
            ));
        }
        let mut form = vec![
            ("grant_type", "refresh_token".into()),
            ("refresh_token", self.refresh_token.into_inner()),
        ];
        push(&mut form, "resource", self.resource);
        push_joined(&mut form, "scope", self.scopes);
        if !self.client.has_credential() {
            push(&mut form, "client_id", self.client_id);
        }
        self.client.post_form(form).await
    }
}

impl Client {
    /// Starts an OAuth 2.0 refresh-token grant.
    pub fn refresh_token(&self, refresh_token: impl Into<SecretString>) -> RefreshTokenBuilder {
        RefreshTokenBuilder {
            client: self.clone(),
            refresh_token: refresh_token.into(),
            resource: None,
            scopes: Vec::new(),
            client_id: None,
        }
    }
}
