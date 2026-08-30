use std::{sync::Arc, time::Duration};

use reqwest::RequestBuilder;
use serde::de::DeserializeOwned;
use tokio::sync::OnceCell;
use url::Url;

use crate::{
    protocol::{
        discovery_url, parse_token, response_error, substitute_user_token, validate_metadata,
    },
    AuthorizationServerMetadata, ClientRegistration, ClientRegistrationResponse, Error, Result,
    TokenResponse, ACCESS_TOKEN_TYPE, SUBSTITUTE_USER_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT,
};

#[derive(Clone, Debug)]
struct BasicAuth {
    client_id: String,
    client_secret: String,
}

#[derive(Clone)]
struct Inner {
    issuer: Url,
    http: reqwest::Client,
    auth: Option<BasicAuth>,
    initial_access_token: Option<String>,
    token_endpoint: Option<Url>,
    registration_endpoint: Option<Url>,
    metadata: OnceCell<AuthorizationServerMetadata>,
}

/// Asynchronous Keycard OAuth client.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

/// Fluent configuration for an asynchronous [`Client`].
pub struct ClientBuilder {
    issuer: String,
    auth: Option<BasicAuth>,
    initial_access_token: Option<String>,
    token_endpoint: Option<Url>,
    registration_endpoint: Option<Url>,
    timeout: Duration,
    http: Option<reqwest::Client>,
}

impl Client {
    pub fn builder(issuer: impl Into<String>) -> ClientBuilder {
        ClientBuilder {
            issuer: issuer.into(),
            auth: None,
            initial_access_token: None,
            token_endpoint: None,
            registration_endpoint: None,
            timeout: Duration::from_secs(30),
            http: None,
        }
    }

    pub fn new(issuer: impl Into<String>) -> Result<Self> {
        Self::builder(issuer).build()
    }

    /// Returns cached metadata, discovering it on the first call.
    pub async fn discover(&self) -> Result<&AuthorizationServerMetadata> {
        self.inner
            .metadata
            .get_or_try_init(|| async {
                let response = self
                    .inner
                    .http
                    .get(discovery_url(&self.inner.issuer))
                    .header(reqwest::header::ACCEPT, "application/json")
                    .send()
                    .await?;
                parse_json_response(response, |metadata| {
                    validate_metadata(&self.inner.issuer, metadata)
                })
                .await
            })
            .await
    }

    /// Resolves the token endpoint from an override or cached discovery.
    pub async fn token_endpoint(&self) -> Result<Url> {
        if let Some(endpoint) = &self.inner.token_endpoint {
            return Ok(endpoint.clone());
        }
        self.discover()
            .await?
            .token_endpoint
            .clone()
            .ok_or_else(|| Error::Protocol("metadata does not advertise a token_endpoint".into()))
    }

    async fn registration_endpoint(&self) -> Result<Url> {
        if let Some(endpoint) = &self.inner.registration_endpoint {
            return Ok(endpoint.clone());
        }
        self.discover()
            .await?
            .registration_endpoint
            .clone()
            .ok_or_else(|| {
                Error::Protocol("metadata does not advertise a registration_endpoint".into())
            })
    }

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

    pub fn register(&self, registration: ClientRegistration) -> RegistrationBuilder {
        RegistrationBuilder {
            client: self.clone(),
            registration,
            initial_access_token: None,
        }
    }

    async fn post_form(&self, form: Vec<(&'static str, String)>) -> Result<TokenResponse> {
        let endpoint = self.token_endpoint().await?;
        let mut request = self.inner.http.post(endpoint).form(&form);
        request = self.authenticate(request);
        let response = request.send().await?;
        let status = response.status();
        let body = response.bytes().await?;
        if !status.is_success() {
            return Err(response_error(status, &body));
        }
        parse_token(&body)
    }

    fn authenticate(&self, request: RequestBuilder) -> RequestBuilder {
        if let Some(auth) = &self.inner.auth {
            request.basic_auth(&auth.client_id, Some(&auth.client_secret))
        } else {
            request
        }
    }
}

impl ClientBuilder {
    pub fn basic_auth(
        mut self,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        self.auth = Some(BasicAuth {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
        });
        self
    }

    pub fn initial_access_token(mut self, token: impl Into<String>) -> Self {
        self.initial_access_token = Some(token.into());
        self
    }

    pub fn token_endpoint(mut self, endpoint: Url) -> Self {
        self.token_endpoint = Some(endpoint);
        self
    }

    pub fn registration_endpoint(mut self, endpoint: Url) -> Self {
        self.registration_endpoint = Some(endpoint);
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http = Some(client);
        self
    }

    pub fn build(self) -> Result<Client> {
        let issuer = Url::parse(&self.issuer)
            .map_err(|error| Error::Configuration(format!("invalid issuer URL: {error}")))?;
        if !matches!(issuer.scheme(), "http" | "https") || issuer.host_str().is_none() {
            return Err(Error::Configuration(
                "issuer must be an absolute HTTP(S) URL".into(),
            ));
        }
        if issuer.query().is_some() || issuer.fragment().is_some() {
            return Err(Error::Configuration(
                "issuer URL cannot contain a query or fragment".into(),
            ));
        }
        let http = match self.http {
            Some(client) => client,
            None => reqwest::Client::builder().timeout(self.timeout).build()?,
        };
        Ok(Client {
            inner: Arc::new(Inner {
                issuer,
                http,
                auth: self.auth,
                initial_access_token: self.initial_access_token,
                token_endpoint: self.token_endpoint,
                registration_endpoint: self.registration_endpoint,
                metadata: OnceCell::new(),
            }),
        })
    }
}

/// Fluent client-credentials grant.
pub struct ClientCredentialsBuilder {
    client: Client,
    resource: Option<String>,
    scopes: Vec<String>,
    client_assertion: Option<String>,
    client_assertion_type: Option<String>,
    client_id: Option<String>,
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

/// Fluent RFC 8693 token exchange.
pub struct TokenExchangeBuilder {
    client: Client,
    subject_token: String,
    subject_token_type: String,
    resource: Option<String>,
    audience: Option<String>,
    scopes: Vec<String>,
    requested_token_type: Option<String>,
    actor_token: Option<String>,
    actor_token_type: Option<String>,
    client_assertion: Option<String>,
    client_assertion_type: Option<String>,
    client_id: Option<String>,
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
            return Err(Error::Configuration("subject token cannot be empty".into()));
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
pub struct ImpersonationBuilder {
    client: Client,
    user_identifier: String,
    resource: String,
    scopes: Vec<String>,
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
            return Err(Error::Configuration(
                "impersonation resource cannot be empty".into(),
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

/// Fluent authorization-code exchange.
pub struct AuthorizationCodeBuilder {
    client: Client,
    code: String,
    verifier: String,
    redirect_uri: Url,
    resource: Option<String>,
    client_id: Option<String>,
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
        if self.client.inner.auth.is_none() && self.client_id.is_none() {
            return Err(Error::Configuration(
                "authorization-code exchange requires basic auth or client_id".into(),
            ));
        }
        let mut form = vec![
            ("grant_type", "authorization_code".into()),
            ("code", self.code),
            ("code_verifier", self.verifier),
            ("redirect_uri", self.redirect_uri.into()),
        ];
        push(&mut form, "resource", self.resource);
        if self.client.inner.auth.is_none() {
            push(&mut form, "client_id", self.client_id);
        }
        self.client.post_form(form).await
    }
}

/// Fluent dynamic-client registration.
pub struct RegistrationBuilder {
    client: Client,
    registration: ClientRegistration,
    initial_access_token: Option<String>,
}

impl RegistrationBuilder {
    pub fn initial_access_token(mut self, token: impl Into<String>) -> Self {
        self.initial_access_token = Some(token.into());
        self
    }

    pub async fn send(self) -> Result<ClientRegistrationResponse> {
        let endpoint = self.client.registration_endpoint().await?;
        let mut request = self
            .client
            .inner
            .http
            .post(endpoint)
            .json(&self.registration);
        let token =
            self.initial_access_token
                .as_ref()
                .or(self.client.inner.initial_access_token.as_ref());
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await?;
        parse_json_response(response, |registration: ClientRegistrationResponse| {
            if registration.client_id.is_empty() {
                Err(Error::Protocol(
                    "registration response contains an empty client_id".into(),
                ))
            } else {
                Ok(registration)
            }
        })
        .await
    }
}

fn push(form: &mut Vec<(&'static str, String)>, key: &'static str, value: Option<String>) {
    if let Some(value) = value {
        form.push((key, value));
    }
}

fn push_joined(form: &mut Vec<(&'static str, String)>, key: &'static str, values: Vec<String>) {
    if !values.is_empty() {
        form.push((key, values.join(" ")));
    }
}

async fn parse_json_response<T, F>(response: reqwest::Response, validate: F) -> Result<T>
where
    T: DeserializeOwned,
    F: FnOnce(T) -> Result<T>,
{
    let status = response.status();
    let body = response.bytes().await?;
    if !status.is_success() {
        return Err(response_error(status, &body));
    }
    let parsed = serde_json::from_slice(&body)
        .map_err(|error| Error::Protocol(format!("response is not valid JSON: {error}")))?;
    validate(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_http_issuers() {
        assert!(matches!(
            Client::new("file:///tmp/issuer"),
            Err(Error::Configuration(_))
        ));
    }

    #[test]
    fn accepts_endpoint_overrides() {
        let client = Client::builder("https://issuer.example")
            .token_endpoint(Url::parse("https://issuer.example/token").unwrap())
            .build()
            .unwrap();
        assert_eq!(
            client.inner.token_endpoint.as_ref().unwrap().as_str(),
            "https://issuer.example/token"
        );
    }
}
