use url::Url;

use crate::{ConfigurationErrorKind, Error, Result, TokenResponse};

use super::{push, Client};

/// Fluent authorization-code exchange.
#[must_use = "an authorization-code request does nothing until send is called"]
pub struct AuthorizationCodeBuilder {
    pub(super) client: Client,
    pub(super) code: String,
    pub(super) verifier: String,
    pub(super) redirect_uri: Url,
    pub(super) resource: Option<String>,
    pub(super) client_id: Option<String>,
}

impl AuthorizationCodeBuilder {
    pub fn resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    /// Sets the public client's ID. Confidential clients configured with
    /// `basic_auth` do not need this form parameter.
    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    pub async fn send(self) -> Result<TokenResponse> {
        if !self.client.has_credential() && self.client_id.is_none() {
            return Err(Error::configuration(
                ConfigurationErrorKind::MissingRequiredValue,
                "authorization-code exchange requires basic auth or client_id",
            ));
        }
        let mut form = vec![
            ("grant_type", "authorization_code".into()),
            ("code", self.code),
            ("code_verifier", self.verifier),
            ("redirect_uri", self.redirect_uri.into()),
        ];
        push(&mut form, "resource", self.resource);
        if !self.client.has_credential() {
            push(&mut form, "client_id", self.client_id);
        }
        self.client.post_form(form).await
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
            client: self.clone(),
            code: code.into(),
            verifier: verifier.into(),
            redirect_uri,
            resource: None,
            client_id: None,
        }
    }
}
