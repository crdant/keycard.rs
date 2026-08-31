use crate::{
    protocol::substitute_user_token, ConfigurationErrorKind, Error, Result, TokenResponse,
    ACCESS_TOKEN_TYPE, SUBSTITUTE_USER_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT,
};

use super::{push, push_joined, Client};

/// Fluent RFC 8693 token exchange.
#[must_use = "a token-exchange request does nothing until send is called"]
pub struct TokenExchangeBuilder {
    pub(super) client: Client,
    pub(super) subject_token: String,
    pub(super) subject_token_type: String,
    pub(super) resource: Option<String>,
    pub(super) audience: Option<String>,
    pub(super) scopes: Vec<String>,
    pub(super) requested_token_type: Option<String>,
    pub(super) actor_token: Option<String>,
    pub(super) actor_token_type: Option<String>,
    pub(super) client_assertion: Option<String>,
    pub(super) client_assertion_type: Option<String>,
    pub(super) client_id: Option<String>,
}

impl TokenExchangeBuilder {
    pub fn subject_token_type(mut self, token_type: impl Into<String>) -> Self {
        self.subject_token_type = token_type.into();
        self
    }

    pub fn resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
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

    pub fn requested_token_type(mut self, token_type: impl Into<String>) -> Self {
        self.requested_token_type = Some(token_type.into());
        self
    }

    pub fn actor_token(mut self, token: impl Into<String>, token_type: impl Into<String>) -> Self {
        self.actor_token = Some(token.into());
        self.actor_token_type = Some(token_type.into());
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
        if self.subject_token.is_empty() {
            return Err(Error::configuration(
                ConfigurationErrorKind::MissingRequiredValue,
                "subject token cannot be empty",
            ));
        }
        let mut form = vec![
            ("grant_type", TOKEN_EXCHANGE_GRANT.into()),
            ("subject_token", self.subject_token),
            ("subject_token_type", self.subject_token_type),
        ];
        push(&mut form, "resource", self.resource);
        push(&mut form, "audience", self.audience);
        push_joined(&mut form, "scope", self.scopes);
        push(&mut form, "requested_token_type", self.requested_token_type);
        push(&mut form, "actor_token", self.actor_token);
        push(&mut form, "actor_token_type", self.actor_token_type);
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

/// Fluent Keycard substitute-user token exchange.
#[must_use = "an impersonation request does nothing until send is called"]
pub struct ImpersonationBuilder {
    pub(super) client: Client,
    pub(super) user_identifier: String,
    pub(super) resource: String,
    pub(super) scopes: Vec<String>,
}

impl ImpersonationBuilder {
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

    pub async fn send(self) -> Result<TokenResponse> {
        if self.resource.is_empty() {
            return Err(Error::configuration(
                ConfigurationErrorKind::MissingRequiredValue,
                "impersonation resource cannot be empty",
            ));
        }
        let subject_token = substitute_user_token(&self.user_identifier)?;
        self.client
            .exchange(subject_token)
            .subject_token_type(SUBSTITUTE_USER_TOKEN_TYPE)
            .resource(self.resource)
            .scopes(self.scopes)
            .send()
            .await
    }
}

impl Client {
    pub fn exchange(&self, subject_token: impl Into<String>) -> TokenExchangeBuilder {
        TokenExchangeBuilder {
            client: self.clone(),
            subject_token: subject_token.into(),
            subject_token_type: ACCESS_TOKEN_TYPE.into(),
            resource: None,
            audience: None,
            scopes: Vec::new(),
            requested_token_type: None,
            actor_token: None,
            actor_token_type: None,
            client_assertion: None,
            client_assertion_type: None,
            client_id: None,
        }
    }

    pub fn impersonate(
        &self,
        user_identifier: impl Into<String>,
        resource: impl Into<String>,
    ) -> ImpersonationBuilder {
        ImpersonationBuilder {
            client: self.clone(),
            user_identifier: user_identifier.into(),
            resource: resource.into(),
            scopes: Vec::new(),
        }
    }
}
